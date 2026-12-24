#include "parallel_import.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"

#include <algorithm>
#include <atomic>
#include <thread>
#include <utility>

namespace shardc {
namespace {

constexpr unsigned kImportInstrLimit = 100;
constexpr float kImportInstrFactor = 0.7f;
constexpr float kImportHotInstrFactor = 1.0f;
constexpr float kImportHotMultiplier = 10.0f;
constexpr float kImportCriticalMultiplier = 100.0f;
constexpr float kImportColdMultiplier = 0.0f;

using EdgeInfo = std::pair<const llvm::FunctionSummary *, unsigned>;
using ImportThresholdsMap = llvm::DenseMap<
    llvm::GlobalValue::GUID,
    std::pair<unsigned /*ProcessedThreshold*/,
              const llvm::GlobalValueSummary * /*CalleeSummary*/>>;

bool should_skip_local_in_another_module(
    const llvm::GlobalValueSummary *ref_summary, size_t num_defs,
    llvm::StringRef importer_module) {
  if (num_defs == 1) {
    return false;
  }
  return llvm::GlobalValue::isLocalLinkage(ref_summary->linkage()) &&
         ref_summary->modulePath() != importer_module;
}

const llvm::FunctionSummary *select_callee(
    const llvm::ModuleSummaryIndex &index,
    llvm::ArrayRef<std::unique_ptr<llvm::GlobalValueSummary>>
        callee_summary_list,
    unsigned threshold, llvm::StringRef caller_module_path) {
  for (const std::unique_ptr<llvm::GlobalValueSummary> &summary_ptr :
       callee_summary_list) {
    const llvm::GlobalValueSummary *gv_summary = summary_ptr.get();
    if (!index.isGlobalValueLive(gv_summary)) {
      continue;
    }
    if (llvm::GlobalValue::isInterposableLinkage(gv_summary->linkage())) {
      continue;
    }
    const auto *summary =
        llvm::dyn_cast<llvm::FunctionSummary>(gv_summary->getBaseObject());
    if (!summary) {
      continue;
    }
    if (should_skip_local_in_another_module(summary, callee_summary_list.size(),
                                            caller_module_path)) {
      continue;
    }
    if (summary->notEligibleToImport()) {
      continue;
    }
    if (summary->instCount() > threshold && !summary->fflags().AlwaysInline) {
      continue;
    }
    if (summary->fflags().NoInline) {
      continue;
    }
    return summary;
  }
  return nullptr;
}

class GlobalsImporter final {
public:
  GlobalsImporter(
      const llvm::ModuleSummaryIndex &index,
      const llvm::GVSummaryMapTy &defined_gv_summaries,
      llvm::function_ref<bool(llvm::GlobalValue::GUID,
                              const llvm::GlobalValueSummary *)> is_prevailing,
      llvm::FunctionImporter::ImportMapTy &import_list,
      llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
          &export_lists)
      : index_(index), defined_gv_summaries_(defined_gv_summaries),
        is_prevailing_(is_prevailing), import_list_(import_list),
        export_lists_(export_lists) {}

  void on_importing_summary(const llvm::GlobalValueSummary &summary) {
    llvm::SmallVector<const llvm::GlobalVarSummary *, 128> worklist;
    on_importing_summary_impl(summary, worklist);
    while (!worklist.empty()) {
      on_importing_summary_impl(*worklist.pop_back_val(), worklist);
    }
  }

private:
  bool should_import_global(const llvm::ValueInfo &vi) const {
    const auto gvs = defined_gv_summaries_.find(vi.getGUID());
    if (gvs == defined_gv_summaries_.end()) {
      return true;
    }
    if (vi.getSummaryList().size() > 1 &&
        llvm::GlobalValue::isInterposableLinkage(gvs->second->linkage()) &&
        !is_prevailing_(vi.getGUID(), gvs->second)) {
      return true;
    }
    return false;
  }

  void on_importing_summary_impl(
      const llvm::GlobalValueSummary &summary,
      llvm::SmallVectorImpl<const llvm::GlobalVarSummary *> &worklist) {
    for (const llvm::ValueInfo &vi : summary.refs()) {
      if (!should_import_global(vi)) {
        continue;
      }

      for (const std::unique_ptr<llvm::GlobalValueSummary> &ref_summary :
           vi.getSummaryList()) {
        const auto *gvs =
            llvm::dyn_cast<llvm::GlobalVarSummary>(ref_summary.get());
        if (!gvs ||
            should_skip_local_in_another_module(gvs, vi.getSummaryList().size(),
                                                summary.modulePath()) ||
            !index_.canImportGlobalVar(gvs, /*AnalyzeRefs=*/true)) {
          continue;
        }

        if (import_list_.addDefinition(ref_summary->modulePath(),
                                       vi.getGUID()) !=
            llvm::FunctionImporter::ImportMapTy::AddDefinitionStatus::
                Inserted) {
          break;
        }

        export_lists_[ref_summary->modulePath()].insert(vi);

        if (!index_.isWriteOnly(gvs)) {
          worklist.emplace_back(gvs);
        }
        break;
      }
    }
  }

  const llvm::ModuleSummaryIndex &index_;
  const llvm::GVSummaryMapTy &defined_gv_summaries_;
  llvm::function_ref<bool(llvm::GlobalValue::GUID,
                          const llvm::GlobalValueSummary *)>
      is_prevailing_;
  llvm::FunctionImporter::ImportMapTy &import_list_;
  llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
      &export_lists_;
};

void compute_import_for_function(
    const llvm::FunctionSummary &summary,
    const llvm::ModuleSummaryIndex &index, unsigned threshold,
    const llvm::GVSummaryMapTy &defined_gv_summaries,
    llvm::SmallVectorImpl<EdgeInfo> &worklist, GlobalsImporter &gv_importer,
    llvm::FunctionImporter::ImportMapTy &import_list,
    llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
        &export_lists,
    ImportThresholdsMap &import_thresholds) {
  gv_importer.on_importing_summary(summary);

  auto get_bonus_multiplier =
      [](llvm::CalleeInfo::HotnessType hotness) -> float {
    if (hotness == llvm::CalleeInfo::HotnessType::Hot) {
      return kImportHotMultiplier;
    }
    if (hotness == llvm::CalleeInfo::HotnessType::Cold) {
      return kImportColdMultiplier;
    }
    if (hotness == llvm::CalleeInfo::HotnessType::Critical) {
      return kImportCriticalMultiplier;
    }
    return 1.0f;
  };

  for (const auto &edge : summary.calls()) {
    llvm::ValueInfo vi = edge.first;

    if (defined_gv_summaries.count(vi.getGUID())) {
      continue;
    }

    const float new_threshold =
        threshold * get_bonus_multiplier(edge.second.getHotness());

    auto it = import_thresholds.insert(std::make_pair(
        vi.getGUID(),
        std::make_pair(static_cast<unsigned>(new_threshold),
                       static_cast<const llvm::GlobalValueSummary *>(nullptr))));
    const bool previously_visited = !it.second;
    unsigned &processed_threshold = it.first->second.first;
    const llvm::GlobalValueSummary *&callee_summary = it.first->second.second;

    const bool is_hot_callsite =
        edge.second.getHotness() == llvm::CalleeInfo::HotnessType::Hot;

    const llvm::FunctionSummary *resolved_callee_summary = nullptr;
    if (callee_summary) {
      if (new_threshold <= processed_threshold) {
        continue;
      }
      processed_threshold = static_cast<unsigned>(new_threshold);
      resolved_callee_summary =
          llvm::cast<llvm::FunctionSummary>(callee_summary);
    } else {
      if (previously_visited && new_threshold <= processed_threshold) {
        continue;
      }

      callee_summary = select_callee(index, vi.getSummaryList(),
                                     static_cast<unsigned>(new_threshold),
                                     summary.modulePath());
      if (!callee_summary) {
        if (previously_visited) {
          processed_threshold = static_cast<unsigned>(new_threshold);
        }
        continue;
      }

      callee_summary = callee_summary->getBaseObject();
      resolved_callee_summary =
          llvm::cast<llvm::FunctionSummary>(callee_summary);

      llvm::StringRef export_module_path = resolved_callee_summary->modulePath();
      import_list.addDefinition(export_module_path, vi.getGUID());
      export_lists[export_module_path].insert(vi);
    }

    const unsigned adj_threshold = static_cast<unsigned>(
        threshold *
        (is_hot_callsite ? kImportHotInstrFactor : kImportInstrFactor));
    worklist.emplace_back(resolved_callee_summary, adj_threshold);
  }
}

void compute_import_for_module(
    const llvm::ModuleSummaryIndex &index,
    const llvm::GVSummaryMapTy &defined_gv_summaries,
    llvm::function_ref<bool(llvm::GlobalValue::GUID,
                            const llvm::GlobalValueSummary *)> is_prevailing,
    llvm::FunctionImporter::ImportMapTy &import_list,
    llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
        &export_lists) {
  llvm::SmallVector<EdgeInfo, 128> worklist;
  GlobalsImporter gvi(index, defined_gv_summaries, is_prevailing, import_list,
                      export_lists);
  ImportThresholdsMap import_thresholds;

  for (const auto &gv_summary : defined_gv_summaries) {
    if (!index.isGlobalValueLive(gv_summary.second)) {
      continue;
    }
    const auto *func_summary = llvm::dyn_cast<llvm::FunctionSummary>(
        gv_summary.second->getBaseObject());
    if (!func_summary) {
      continue;
    }
    compute_import_for_function(*func_summary, index, kImportInstrLimit,
                                defined_gv_summaries, worklist, gvi,
                                import_list, export_lists, import_thresholds);
  }

  while (!worklist.empty()) {
    auto gv_info = worklist.pop_back_val();
    const llvm::FunctionSummary *summary = gv_info.first;
    const unsigned threshold = gv_info.second;
    if (summary) {
      compute_import_for_function(*summary, index, threshold,
                                  defined_gv_summaries, worklist, gvi,
                                  import_list, export_lists, import_thresholds);
    }
  }
}

} // namespace

void compute_cross_module_import_parallel(
    const llvm::ModuleSummaryIndex &index,
    const llvm::DenseMap<llvm::StringRef, llvm::GVSummaryMapTy>
        &module_to_defined_gv_summaries,
    llvm::function_ref<bool(llvm::GlobalValue::GUID,
                            const llvm::GlobalValueSummary *)> is_prevailing,
    unsigned num_threads, ParallelImportLists &out_import_lists,
    llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
        &out_export_lists) {
  out_import_lists.shards.clear();
  out_import_lists.module_to_shard.clear();
  out_export_lists.clear();

  std::vector<std::pair<llvm::StringRef, const llvm::GVSummaryMapTy *>>
      work_items;
  work_items.reserve(module_to_defined_gv_summaries.size());
  for (const auto &kv : module_to_defined_gv_summaries) {
    work_items.emplace_back(kv.first, &kv.second);
  }

  if (work_items.empty()) {
    return;
  }

  const unsigned workers = std::min<unsigned>(
      std::max(1u, num_threads), static_cast<unsigned>(work_items.size()));

  out_import_lists.shards.resize(workers);
  const size_t shard_reserve = work_items.size() / workers + 16;
  for (unsigned t = 0; t < workers; ++t) {
    out_import_lists.shards[t] =
        std::make_unique<llvm::FunctionImporter::ImportListsTy>(shard_reserve);
  }

  std::vector<size_t> item_owner(work_items.size(), 0);
  std::vector<
      llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>>
      shard_exports(workers);

  // Stage A: Compute per-module imports and per-shard exports in parallel.
  {
    std::atomic<size_t> next_item{0};
    auto import_worker = [&](unsigned t) {
      llvm::FunctionImporter::ImportListsTy &shard_imports =
          *out_import_lists.shards[t];
      llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
          &local_exports = shard_exports[t];
      while (true) {
        const size_t i = next_item.fetch_add(1, std::memory_order_relaxed);
        if (i >= work_items.size()) {
          break;
        }
        item_owner[i] = t;
        compute_import_for_module(index, *work_items[i].second, is_prevailing,
                                  shard_imports[work_items[i].first],
                                  local_exports);
      }
    };

    if (workers <= 1) {
      import_worker(0);
    } else {
      std::vector<std::thread> threads;
      threads.reserve(workers);
      for (unsigned t = 0; t < workers; ++t) {
        threads.emplace_back(import_worker, t);
      }
      for (std::thread &th : threads) {
        th.join();
      }
    }
  }

  out_import_lists.module_to_shard.reserve(work_items.size());
  for (size_t i = 0; i < work_items.size(); ++i) {
    out_import_lists.module_to_shard[work_items[i].first] = item_owner[i];
  }

  // Pre-insert all distinct exporting module keys before Stage B so worker
  // threads only mutate disjoint ExportSetTy values without structural changes.
  std::vector<llvm::StringRef> export_mods;
  for (unsigned t = 0; t < workers; ++t) {
    for (const auto &kv : shard_exports[t]) {
      if (out_export_lists.try_emplace(kv.first).second) {
        export_mods.push_back(kv.first);
      }
    }
  }

  // Stage B: Merge per-shard exports and expand NewExports in parallel.
  if (!export_mods.empty()) {
    const unsigned export_workers = std::min<unsigned>(
        workers, static_cast<unsigned>(export_mods.size()));
    std::atomic<size_t> next_export{0};
    auto export_worker = [&]() {
      while (true) {
        const size_t idx =
            next_export.fetch_add(1, std::memory_order_relaxed);
        if (idx >= export_mods.size()) {
          break;
        }
        llvm::StringRef mod = export_mods[idx];
        llvm::FunctionImporter::ExportSetTy &export_set =
            out_export_lists.find(mod)->second;
        for (unsigned t = 0; t < workers; ++t) {
          auto it = shard_exports[t].find(mod);
          if (it != shard_exports[t].end()) {
            export_set.insert(it->second.begin(), it->second.end());
          }
        }

        auto def_it = module_to_defined_gv_summaries.find(mod);
        if (def_it == module_to_defined_gv_summaries.end()) {
          continue;
        }
        const llvm::GVSummaryMapTy &defined_gv_summaries = def_it->second;
        llvm::FunctionImporter::ExportSetTy new_exports;
        for (const llvm::ValueInfo &vi : export_set) {
          auto ds = defined_gv_summaries.find(vi.getGUID());
          if (ds == defined_gv_summaries.end()) {
            continue;
          }
          const llvm::GlobalValueSummary *s = ds->second->getBaseObject();
          if (const auto *gvs = llvm::dyn_cast<llvm::GlobalVarSummary>(s)) {
            if (!index.isWriteOnly(gvs)) {
              for (const llvm::ValueInfo &ref_vi : gvs->refs()) {
                new_exports.insert(ref_vi);
              }
            }
          } else if (const auto *fs =
                         llvm::dyn_cast<llvm::FunctionSummary>(s)) {
            for (const auto &edge : fs->calls()) {
              new_exports.insert(edge.first);
            }
            for (const llvm::ValueInfo &ref_vi : fs->refs()) {
              new_exports.insert(ref_vi);
            }
          }
        }
        for (auto ei = new_exports.begin(); ei != new_exports.end();) {
          if (!defined_gv_summaries.count(ei->getGUID())) {
            new_exports.erase(ei++);
          } else {
            ++ei;
          }
        }
        export_set.insert(new_exports.begin(), new_exports.end());
      }
    };

    if (export_workers <= 1) {
      export_worker();
    } else {
      std::vector<std::thread> threads;
      threads.reserve(export_workers);
      for (unsigned t = 0; t < export_workers; ++t) {
        threads.emplace_back(export_worker);
      }
      for (std::thread &th : threads) {
        th.join();
      }
    }
  }
}

} // namespace shardc
