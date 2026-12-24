#include "summary_cache.h"
#include "thin_link.h"

#include "llvm/ADT/DenseMap.h"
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
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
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
                           ThinLinkStats *stats) {
  err.clear();
  if (stats) {
    *stats = ThinLinkStats{};
  }

  if (resolved.bitcode_modules.empty()) {
    err = "no participating ThinLTO bitcode modules";
    return kExitUnsupported;
  }

  // Stage 1: Sequential summary loading into ModuleSummaryIndex.
  // MemoryBuffers were already read in parallel in Stage 1 of resolve_link_inputs.
  const Clock::time_point t_summary_start = Clock::now();
  llvm::ModuleSummaryIndex CombinedIndex(/*HaveGVs=*/false);

  for (ResolvedBitcodeModule &mod : resolved.bitcode_modules) {
    if (mod.cached_summary.has_value()) {
      if (apply_cached_summary_module(*mod.cached_summary, mod.canonical_path,
                                      CombinedIndex)) {
        continue;
      }
      mod.cached_summary.reset();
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

    if (llvm::Error ReadErr =
            ContentsOrErr->Mods[0].readSummary(CombinedIndex, mod.canonical_path)) {
      err = "failed reading ThinLTO summary for '" + mod.path +
            "': " + llvm::toString(std::move(ReadErr));
      return kExitError;
    }
  }
  const Clock::time_point t_summary_end = Clock::now();

  // Stage 2: Apply per-symbol resolutions and run LLVM ThinLTO global analysis.
  const Clock::time_point t_analyze_start = Clock::now();

  for (const ResolvedBitcodeModule &mod : resolved.bitcode_modules) {
    for (const ResolvedBitcodeSymbol &sym : mod.symbols) {
      if (sym.guid == 0) {
        continue;
      }
      llvm::ValueInfo VI = CombinedIndex.getValueInfo(sym.guid);
      if (!VI) {
        continue;
      }
      for (const auto &S : VI.getSummaryList()) {
        if (S->modulePath() == mod.canonical_path) {
          if (sym.res.VisibleToRegularObj) {
            S->setCanAutoHide(false);
          }
          if (sym.res.FinalDefinitionInLinkageUnit) {
            S->setDSOLocal(true);
          }
        }
      }
    }
  }

  llvm::DenseMap<llvm::StringRef, llvm::GVSummaryMapTy>
      ModuleToDefinedGVSummaries;
  CombinedIndex.collectDefinedGVSummariesPerModule(ModuleToDefinedGVSummaries);
  for (const auto &mod : resolved.bitcode_modules) {
    ModuleToDefinedGVSummaries.try_emplace(mod.canonical_path);
  }

  auto isPrevailingSummary = [&](llvm::GlobalValue::GUID GUID,
                                 const llvm::GlobalValueSummary *S) {
    if (llvm::GlobalValue::isLocalLinkage(S->linkage())) {
      return true;
    }
    auto It = resolved.prevailing_guids_by_module.find(S->modulePath());
    return It != resolved.prevailing_guids_by_module.end() &&
           It->second.count(GUID) != 0;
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

  llvm::FunctionImporter::ImportListsTy ImportLists(
      resolved.bitcode_modules.size());
  llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
      ExportLists;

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

  llvm::computeDeadSymbolsWithConstProp(CombinedIndex, resolved.preserved_guids,
                                        isPrevailingType,
                                        /*ImportEnabled=*/true);
  llvm::ComputeCrossModuleImport(CombinedIndex, ModuleToDefinedGVSummaries,
                                 isPrevailingSummary, ImportLists, ExportLists);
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

  const size_t num_modules = resolved.bitcode_modules.size();
  std::vector<DistJob> jobs(num_modules);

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

  const unsigned workers = std::min<unsigned>(
      std::max(1u, num_threads), static_cast<unsigned>(num_modules));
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
    stats->emit_ms = elapsed_ms(t_emit_start, t_emit_end);
  }

  return kExitOk;
}

} // namespace shardc
