#include "parallel_import.h"
#include "summary_cache.h"
#include "thin_link.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Analysis/StackSafetyAnalysis.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/ModuleSummaryIndex.h"
#include "llvm/LTO/Config.h"
#include "llvm/LTO/LTO.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/IPO/FunctionAttrs.h"
#include "llvm/Transforms/IPO/FunctionImport.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace shardc {
namespace {

using Clock = std::chrono::steady_clock;

double elapsed_ms(Clock::time_point start, Clock::time_point end) {
  return std::chrono::duration<double, std::milli>(end - start).count();
}

std::string join_dir_file(const std::string &dir, const std::string &filename) {
  if (dir == "/") {
    return "/" + filename;
  }
  return dir + "/" + filename;
}

} // namespace

int run_thin_link_and_emit(const ThinLinkManifest &manifest,
                           ResolutionResult &resolved,
                           unsigned num_threads,
                           std::string &err,
                           ThinLinkStats *stats,
                           bool verify_parallel_import,
                           bool skip_teardown_on_ok) {
  err.clear();
  if (stats) {
    *stats = ThinLinkStats{};
  }

  if (resolved.bitcode_modules.empty()) {
    err = "no participating ThinLTO bitcode modules";
    return kExitUnsupported;
  }

  const size_t num_modules = resolved.bitcode_modules.size();
  const unsigned workers = std::min<unsigned>(
      std::max(1u, num_threads), static_cast<unsigned>(num_modules));

  // Stage 1: Parallel cached summary construction & deterministic index merge.
  // MemoryBuffers were already read in parallel in Stage 1 of resolve_link_inputs.
  const Clock::time_point t_summary_start = Clock::now();
  auto CombinedIndexPtr =
      std::make_unique<llvm::ModuleSummaryIndex>(/*HaveGVs=*/false);
  auto &CombinedIndex = *CombinedIndexPtr;
  auto ModuleToDefinedPtr = std::make_unique<
      llvm::DenseMap<llvm::StringRef, llvm::GVSummaryMapTy>>();
  auto &ModuleToDefinedGVSummaries = *ModuleToDefinedPtr;
  ModuleToDefinedGVSummaries.reserve(num_modules);
  std::vector<const char *> mod_interned_ptrs(num_modules, nullptr);
  std::vector<llvm::StringRef> mod_interned_refs(num_modules);

  std::vector<size_t> cached_mod_indices;
  std::vector<int64_t> mod_to_cached_pos(num_modules, -1);
  cached_mod_indices.reserve(num_modules);
  for (size_t mod_idx = 0; mod_idx < num_modules; ++mod_idx) {
    ResolvedBitcodeModule &mod = resolved.bitcode_modules[mod_idx];
    if (mod.cached_summary.has_value()) {
      if (validate_cached_summary_module(*mod.cached_summary)) {
        mod_to_cached_pos[mod_idx] =
            static_cast<int64_t>(cached_mod_indices.size());
        cached_mod_indices.push_back(mod_idx);
      } else {
        mod.cached_summary.reset();
      }
    }
  }

  std::vector<BuiltCachedSummaryModule> built_mods(cached_mod_indices.size());
  std::vector<uint8_t> build_ok(cached_mod_indices.size(), 0);

  if (!cached_mod_indices.empty()) {
    const unsigned sum_workers = std::min<unsigned>(
        workers, static_cast<unsigned>(cached_mod_indices.size()));

    // Pass 1a: Collect & deduplicate GUIDs per cached module in parallel.
    std::vector<std::vector<llvm::GlobalValue::GUID>> per_mod_guids(
        cached_mod_indices.size());
    {
      std::atomic<size_t> next_pos{0};
      auto collect_worker = [&]() {
        while (true) {
          const size_t pos =
              next_pos.fetch_add(1, std::memory_order_relaxed);
          if (pos >= cached_mod_indices.size()) {
            break;
          }
          const CachedSummaryModule &cached =
              *resolved.bitcode_modules[cached_mod_indices[pos]].cached_summary;
          auto &guids = per_mod_guids[pos];
          collect_cached_summary_guids(cached, guids);
          std::sort(guids.begin(), guids.end());
          guids.erase(std::unique(guids.begin(), guids.end()), guids.end());
        }
      };
      if (sum_workers <= 1) {
        collect_worker();
      } else {
        std::vector<std::thread> threads;
        threads.reserve(sum_workers);
        for (unsigned t = 0; t < sum_workers; ++t) {
          threads.emplace_back(collect_worker);
        }
        for (std::thread &th : threads) {
          th.join();
        }
      }
    }

    // Pass 1b: Pre-register all unique GUIDs into CombinedIndex once (read-only during Pass 2).
    size_t total_guids = 0;
    for (const auto &guids : per_mod_guids) {
      total_guids += guids.size();
    }
    llvm::DenseMap<llvm::GlobalValue::GUID, llvm::ValueInfo> shared_vi_map;
    shared_vi_map.reserve(std::min<size_t>(total_guids, size_t{1} << 22));
    for (size_t pos = 0; pos < cached_mod_indices.size(); ++pos) {
      for (llvm::GlobalValue::GUID g : per_mod_guids[pos]) {
        auto [it, inserted] = shared_vi_map.try_emplace(g);
        if (inserted) {
          it->second = CombinedIndex.getOrInsertValueInfo(g);
        }
      }
    }
    std::vector<std::vector<llvm::GlobalValue::GUID>>().swap(per_mod_guids);

    // Pass 2: Build GlobalValueSummary objects in parallel using shared_vi_map.
    {
      std::atomic<size_t> next_pos{0};
      auto build_worker = [&]() {
        while (true) {
          const size_t pos =
              next_pos.fetch_add(1, std::memory_order_relaxed);
          if (pos >= cached_mod_indices.size()) {
            break;
          }
          const CachedSummaryModule &cached =
              *resolved.bitcode_modules[cached_mod_indices[pos]].cached_summary;
          build_ok[pos] = build_cached_summary_module_parallel(
                              cached, shared_vi_map, built_mods[pos])
                              ? 1
                              : 0;
        }
      };
      if (sum_workers <= 1) {
        build_worker();
      } else {
        std::vector<std::thread> threads;
        threads.reserve(sum_workers);
        for (unsigned t = 0; t < sum_workers; ++t) {
          threads.emplace_back(build_worker);
        }
        for (std::thread &th : threads) {
          th.join();
        }
      }
    }
  }

  bool any_uncached_fallback = cached_mod_indices.size() < num_modules;
  if (!any_uncached_fallback) {
    for (uint8_t ok : build_ok) {
      if (ok == 0) {
        any_uncached_fallback = true;
        break;
      }
    }
  }

  // Pass 3: Commit pre-built cached modules and read uncached/fallback .bc in module order.
  for (size_t mod_idx = 0; mod_idx < num_modules; ++mod_idx) {
    ResolvedBitcodeModule &mod = resolved.bitcode_modules[mod_idx];
    const int64_t pos = mod_to_cached_pos[mod_idx];
    if (pos >= 0 && build_ok[static_cast<size_t>(pos)] != 0) {
      auto *mod_info = CombinedIndex.addModule(mod.canonical_path);
      mod_info->second = mod.cached_summary->module_hash;
      CombinedIndex.setFlags(mod.cached_summary->index_flags);
      mod_interned_refs[mod_idx] = mod_info->first();
      mod_interned_ptrs[mod_idx] = mod_info->first().data();
      llvm::GVSummaryMapTy *defined_dst =
          any_uncached_fallback
              ? nullptr
              : &ModuleToDefinedGVSummaries[mod_interned_refs[mod_idx]];
      commit_built_cached_summary_module(built_mods[static_cast<size_t>(pos)],
                                         mod_interned_refs[mod_idx],
                                         CombinedIndex, defined_dst);
      continue;
    }

    mod.cached_summary.reset();
    if (!mod.buffer) {
      auto buf_or_err = llvm::MemoryBuffer::getFile(mod.path);
      if (std::error_code buf_ec = buf_or_err.getError()) {
        err = "failed to read bitcode '" + mod.path +
              "' during cache fallback: " + buf_ec.message();
        return kExitError;
      }
      mod.buffer = std::move(*buf_or_err);
    }

    if (!mod.buffer) {
      err = "missing bitcode buffer for '" + mod.path + "'";
      return kExitError;
    }

    llvm::Expected<llvm::BitcodeFileContents> ContentsOrErr =
        llvm::getBitcodeFileContents(mod.buffer->getMemBufferRef());
    if (!ContentsOrErr) {
      err = "unsupported or unreadable bitcode '" + mod.path +
            "': " + llvm::toString(ContentsOrErr.takeError());
      return kExitUnsupported;
    }
    if (ContentsOrErr->Mods.size() != 1) {
      err = "multi-module bitcode '" + mod.path + "' is unsupported";
      return kExitUnsupported;
    }

    llvm::Expected<llvm::BitcodeLTOInfo> Info =
        ContentsOrErr->Mods[0].getLTOInfo();
    if (!Info) {
      err = "unsupported bitcode LTO info for '" + mod.path +
            "': " + llvm::toString(Info.takeError());
      return kExitUnsupported;
    }
    if (!Info->IsThinLTO || !Info->HasSummary || Info->EnableSplitLTOUnit) {
      err = "non-ThinLTO or split-LTO-unit bitcode '" + mod.path +
            "' is unsupported";
      return kExitUnsupported;
    }

    any_uncached_fallback = true;
    if (llvm::Error ReadErr =
            ContentsOrErr->Mods[0].readSummary(CombinedIndex, mod.canonical_path)) {
      err = "failed reading ThinLTO summary for '" + mod.path +
            "': " + llvm::toString(std::move(ReadErr));
      return kExitError;
    }
    auto it = CombinedIndex.modulePaths().find(mod.canonical_path);
    if (it != CombinedIndex.modulePaths().end()) {
      mod_interned_refs[mod_idx] = it->first();
      mod_interned_ptrs[mod_idx] = it->first().data();
    } else {
      mod_interned_refs[mod_idx] = mod.canonical_path;
      mod_interned_ptrs[mod_idx] = nullptr;
    }
  }
  const Clock::time_point t_summary_end = Clock::now();

  // Stage 2: Apply per-symbol resolutions and run LLVM ThinLTO global analysis.
  const Clock::time_point t_analyze_start = Clock::now();

  if (any_uncached_fallback) {
    ModuleToDefinedGVSummaries.clear();
    CombinedIndex.collectDefinedGVSummariesPerModule(
        ModuleToDefinedGVSummaries);
    for (size_t mod_idx = 0; mod_idx < num_modules; ++mod_idx) {
      ModuleToDefinedGVSummaries.try_emplace(mod_interned_refs[mod_idx]);
    }
  }

  {
    const auto &defined_by_mod = ModuleToDefinedGVSummaries;
    std::atomic<size_t> next_res_idx{0};
    auto res_worker = [&]() {
      while (true) {
        const size_t mod_idx =
            next_res_idx.fetch_add(1, std::memory_order_relaxed);
        if (mod_idx >= num_modules) {
          break;
        }
        const ResolvedBitcodeModule &mod = resolved.bitcode_modules[mod_idx];
        if (mod.symbols.empty()) {
          continue;
        }
        auto mod_it = defined_by_mod.find(mod_interned_refs[mod_idx]);
        if (mod_it == defined_by_mod.end()) {
          continue;
        }
        const llvm::GVSummaryMapTy &defined_map = mod_it->second;
        for (const ResolvedBitcodeSymbol &sym : mod.symbols) {
          auto sym_it = defined_map.find(sym.guid);
          if (sym_it == defined_map.end()) {
            continue;
          }
          if (sym.res.VisibleToRegularObj) {
            sym_it->second->setCanAutoHide(false);
          }
          if (sym.res.FinalDefinitionInLinkageUnit) {
            sym_it->second->setDSOLocal(true);
          }
        }
      }
    };

    if (workers <= 1) {
      res_worker();
    } else {
      std::vector<std::thread> threads;
      threads.reserve(workers);
      for (unsigned t = 0; t < workers; ++t) {
        threads.emplace_back(res_worker);
      }
      for (std::thread &th : threads) {
        th.join();
      }
    }
  }

  auto prevailing_mod_ptr_up =
      std::make_unique<llvm::DenseMap<llvm::GlobalValue::GUID, const char *>>();
  auto &prevailing_mod_ptr = *prevailing_mod_ptr_up;
  prevailing_mod_ptr.reserve(resolved.prevailing_module_by_guid.size());
  for (const auto &[guid, mod_idx] : resolved.prevailing_module_by_guid) {
    if (mod_interned_ptrs[mod_idx] != nullptr) {
      prevailing_mod_ptr.try_emplace(guid, mod_interned_ptrs[mod_idx]);
    }
  }
  auto prevailing_overflow_up = std::make_unique<
      llvm::DenseSet<std::pair<llvm::GlobalValue::GUID, const char *>>>();
  auto &prevailing_overflow = *prevailing_overflow_up;
  for (const auto &[guid, mod_idx] : resolved.prevailing_guid_collisions) {
    if (mod_interned_ptrs[mod_idx] != nullptr) {
      prevailing_overflow.insert({guid, mod_interned_ptrs[mod_idx]});
    }
  }

  auto isPrevailingSummary = [&](llvm::GlobalValue::GUID GUID,
                                 const llvm::GlobalValueSummary *S) {
    if (llvm::GlobalValue::isLocalLinkage(S->linkage())) {
      return true;
    }
    const char *mod_ptr = S->modulePath().data();
    auto It = prevailing_mod_ptr.find(GUID);
    if (It != prevailing_mod_ptr.end() && It->second == mod_ptr) {
      return true;
    }
    return !prevailing_overflow.empty() &&
           prevailing_overflow.count({GUID, mod_ptr}) != 0;
  };

  auto isPrevailingType = [&](llvm::GlobalValue::GUID GUID) {
    if (resolved.all_prevailing_bitcode_guids.count(GUID)) {
      return llvm::PrevailingType::Yes;
    }
    if (resolved.all_seen_bitcode_guids.count(GUID)) {
      return llvm::PrevailingType::No;
    }
    return llvm::PrevailingType::Unknown;
  };

  auto ImportListsPtr = std::make_unique<ParallelImportLists>();
  auto &ImportLists = *ImportListsPtr;
  auto ExportListsPtr = std::make_unique<
      llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>>();
  auto &ExportLists = *ExportListsPtr;

  auto isExported = [&](llvm::StringRef ModuleIdentifier, llvm::ValueInfo VI) {
    auto It = ExportLists.find(ModuleIdentifier);
    return (It != ExportLists.end() && It->second.count(VI)) ||
           (resolved.exported_guids.count(VI.getGUID()) &&
            CombinedIndex.isGUIDLive(VI.getGUID()));
  };

  llvm::lto::Config LtoCfg;
  LtoCfg.VisibilityScheme = llvm::lto::Config::ELF;
  auto recordNewLinkage = [](llvm::StringRef, llvm::GlobalValue::GUID,
                             llvm::GlobalValue::LinkageTypes) {};

  const Clock::time_point t_dead_start = Clock::now();
  llvm::computeDeadSymbolsWithConstProp(CombinedIndex, resolved.preserved_guids,
                                        isPrevailingType,
                                        /*ImportEnabled=*/true);
  const Clock::time_point t_import_start = Clock::now();
  compute_cross_module_import_parallel(CombinedIndex,
                                       ModuleToDefinedGVSummaries,
                                       isPrevailingSummary, workers,
                                       ImportLists, ExportLists);
  const Clock::time_point t_import_end = Clock::now();
  if (verify_parallel_import) {
    llvm::FunctionImporter::ImportListsTy RefImportLists(num_modules);
    llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
        RefExportLists;
    llvm::ComputeCrossModuleImport(CombinedIndex, ModuleToDefinedGVSummaries,
                                   isPrevailingSummary, RefImportLists,
                                   RefExportLists);

    using ImportTuple = std::tuple<std::string, uint64_t, uint8_t>;
    auto collect_imports = [](const llvm::FunctionImporter::ImportMapTy &map) {
      std::vector<ImportTuple> out;
      for (const auto &entry : map) {
        out.emplace_back(std::get<0>(entry).str(),
                         static_cast<uint64_t>(std::get<1>(entry)),
                         static_cast<uint8_t>(std::get<2>(entry)));
      }
      std::sort(out.begin(), out.end());
      return out;
    };

    for (const ResolvedBitcodeModule &mod : resolved.bitcode_modules) {
      auto par_imports = collect_imports(ImportLists.lookup(mod.canonical_path));
      auto ref_imports =
          collect_imports(RefImportLists.lookup(mod.canonical_path));
      if (par_imports != ref_imports) {
        err = "parallel import verification mismatch: import list differs for '" +
              mod.canonical_path + "' (parallel=" +
              std::to_string(par_imports.size()) +
              ", reference=" + std::to_string(ref_imports.size()) + ")";
        return kExitError;
      }
    }

    using ExportEntry = std::pair<std::string, std::vector<uint64_t>>;
    auto collect_exports =
        [](const llvm::DenseMap<llvm::StringRef,
                                llvm::FunctionImporter::ExportSetTy> &exports) {
          std::vector<ExportEntry> out;
          for (const auto &kv : exports) {
            if (kv.second.empty()) {
              continue;
            }
            std::vector<uint64_t> guids;
            guids.reserve(kv.second.size());
            for (const llvm::ValueInfo &vi : kv.second) {
              guids.push_back(static_cast<uint64_t>(vi.getGUID()));
            }
            std::sort(guids.begin(), guids.end());
            out.emplace_back(kv.first.str(), std::move(guids));
          }
          std::sort(out.begin(), out.end(),
                    [](const ExportEntry &a, const ExportEntry &b) {
                      return a.first < b.first;
                    });
          return out;
        };

    auto par_exports = collect_exports(ExportLists);
    auto ref_exports = collect_exports(RefExportLists);
    if (par_exports != ref_exports) {
      err = "parallel import verification mismatch: export lists differ "
            "(parallel_modules=" +
            std::to_string(par_exports.size()) +
            ", reference_modules=" + std::to_string(ref_exports.size()) + ")";
      return kExitError;
    }
  }
  const Clock::time_point t_post_start = Clock::now();
  llvm::thinLTOInternalizeAndPromoteInIndex(CombinedIndex, isExported,
                                            isPrevailingSummary);
  llvm::thinLTOResolvePrevailingInIndex(LtoCfg, CombinedIndex,
                                        isPrevailingSummary, recordNewLinkage,
                                        resolved.preserved_guids);
  llvm::thinLTOPropagateFunctionAttrs(CombinedIndex, isPrevailingSummary);
  llvm::generateParamAccessSummary(CombinedIndex);

  const Clock::time_point t_analyze_end = Clock::now();

  // Stage 3: Parallel .thinlto.bc emission and dist-file.json output.
  const Clock::time_point t_emit_start = Clock::now();

  std::error_code dir_ec;
  std::filesystem::create_directories(manifest.emit_dir, dir_ec);
  if (dir_ec) {
    err = "failed to create emit_dir '" + manifest.emit_dir +
          "': " + dir_ec.message();
    return kExitError;
  }

  auto jobs_ptr = std::make_unique<std::vector<DistJob>>(num_modules);
  auto &jobs = *jobs_ptr;

  std::atomic<bool> has_error{false};
  std::mutex err_mu;
  auto record_error = [&](std::string msg) {
    bool expected = false;
    if (has_error.compare_exchange_strong(expected, true,
                                          std::memory_order_acq_rel)) {
      std::lock_guard<std::mutex> lock(err_mu);
      err = std::move(msg);
    }
  };

  std::atomic<size_t> next_idx{0};

  auto emit_worker = [&]() {
    while (!has_error.load(std::memory_order_acquire)) {
      const size_t i = next_idx.fetch_add(1, std::memory_order_relaxed);
      if (i >= num_modules) {
        break;
      }

      const ResolvedBitcodeModule &mod = resolved.bitcode_modules[i];

      char index_name[48];
      char obj_name[48];
      std::snprintf(index_name, sizeof(index_name), "%06zu.thinlto.bc", i);
      std::snprintf(obj_name, sizeof(obj_name), "%06zu.o", i);

      const std::string index_fs_path =
          join_dir_file(manifest.emit_dir, index_name);
      const std::string index_canonical_path =
          join_dir_file(manifest.emit_canonical_dir, index_name);
      const std::string output_canonical_path =
          join_dir_file(manifest.emit_canonical_dir, obj_name);

      // ImportListsTy::lookup is const and thread-safe (never use operator[]).
      const auto &ImportList = ImportLists.lookup(mod.canonical_path);

      llvm::ModuleToSummariesForIndexTy ModuleToSummariesForIndex;
      llvm::GVSummaryPtrSet DecSummaries;
      llvm::gatherImportedSummariesForModule(
          mod.canonical_path, ModuleToDefinedGVSummaries, ImportList,
          ModuleToSummariesForIndex, DecSummaries);

      std::error_code ec;
      llvm::raw_fd_ostream OS(index_fs_path, ec);
      if (ec) {
        record_error("failed to open ThinLTO index '" + index_fs_path +
                     "': " + ec.message());
        return;
      }

      llvm::writeIndexToFile(CombinedIndex, OS, &ModuleToSummariesForIndex,
                             &DecSummaries);
      OS.flush();
      OS.close();
      if (OS.has_error()) {
        std::error_code os_ec = OS.error();
        OS.clear_error();
        record_error("failed writing ThinLTO index '" + index_fs_path +
                     "': " + os_ec.message());
        return;
      }

      DistJob &job = jobs[i];
      job.primary_bc_canonical = mod.canonical_path;
      job.index_bc_canonical = index_canonical_path;
      job.output_obj_canonical = output_canonical_path;
      job.import_bc_canonicals.reserve(ModuleToSummariesForIndex.size());
      for (const auto &kv : ModuleToSummariesForIndex) {
        if (kv.first != mod.canonical_path) {
          job.import_bc_canonicals.push_back(kv.first);
        }
      }
      std::sort(job.import_bc_canonicals.begin(),
                job.import_bc_canonicals.end());
      job.import_bc_canonicals.erase(
          std::unique(job.import_bc_canonicals.begin(),
                      job.import_bc_canonicals.end()),
          job.import_bc_canonicals.end());
    }
  };

  if (workers <= 1) {
    emit_worker();
  } else {
    std::vector<std::thread> threads;
    threads.reserve(workers);
    for (unsigned t = 0; t < workers; ++t) {
      threads.emplace_back(emit_worker);
    }
    for (std::thread &th : threads) {
      th.join();
    }
  }

  if (has_error.load(std::memory_order_acquire)) {
    return kExitError;
  }

  int rc = write_dist_file_json(manifest, jobs, err);
  if (rc != kExitOk) {
    return rc;
  }

  const Clock::time_point t_emit_end = Clock::now();
  if (stats) {
    stats->summary_ms = elapsed_ms(t_summary_start, t_summary_end);
    stats->analyze_ms = elapsed_ms(t_analyze_start, t_analyze_end);
    stats->dead_ms = elapsed_ms(t_dead_start, t_import_start);
    stats->import_ms = elapsed_ms(t_import_start, t_import_end);
    stats->post_ms = elapsed_ms(t_post_start, t_analyze_end);
    stats->emit_ms = elapsed_ms(t_emit_start, t_emit_end);
  }

  if (skip_teardown_on_ok) {
#if !defined(__SANITIZE_ADDRESS__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer) && !__has_feature(leak_sanitizer)
    CombinedIndexPtr.release();
    ModuleToDefinedPtr.release();
    prevailing_mod_ptr_up.release();
    prevailing_overflow_up.release();
    ImportListsPtr.release();
    ExportListsPtr.release();
    jobs_ptr.release();
#endif
#else
    CombinedIndexPtr.release();
    ModuleToDefinedPtr.release();
    prevailing_mod_ptr_up.release();
    prevailing_overflow_up.release();
    ImportListsPtr.release();
    ExportListsPtr.release();
    jobs_ptr.release();
#endif
#endif
  }

  return kExitOk;
}

} // namespace shardc
