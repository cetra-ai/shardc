#pragma once

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/ModuleSummaryIndex.h"
#include "llvm/Transforms/IPO/FunctionImport.h"

#include <cstddef>
#include <memory>
#include <vector>

namespace shardc {

struct ParallelImportLists {
  std::vector<std::unique_ptr<llvm::FunctionImporter::ImportListsTy>> shards;
  llvm::DenseMap<llvm::StringRef, size_t> module_to_shard;
  llvm::FunctionImporter::ImportListsTy empty_fallback;

  const llvm::FunctionImporter::ImportMapTy &lookup(llvm::StringRef mod) const {
    auto it = module_to_shard.find(mod);
    if (it != module_to_shard.end()) {
      return shards[it->second]->lookup(mod);
    }
    return empty_fallback.lookup(mod);
  }
};

// Parallel equivalent of llvm::ComputeCrossModuleImport using LLVM 23 default
// import thresholds. `is_prevailing` must be thread-safe for concurrent calls.
void compute_cross_module_import_parallel(
    const llvm::ModuleSummaryIndex &index,
    const llvm::DenseMap<llvm::StringRef, llvm::GVSummaryMapTy>
        &module_to_defined_gv_summaries,
    llvm::function_ref<bool(llvm::GlobalValue::GUID,
                            const llvm::GlobalValueSummary *)> is_prevailing,
    unsigned num_threads,
    ParallelImportLists &out_import_lists,
    llvm::DenseMap<llvm::StringRef, llvm::FunctionImporter::ExportSetTy>
        &out_export_lists);

} // namespace shardc
