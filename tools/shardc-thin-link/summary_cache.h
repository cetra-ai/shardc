#pragma once

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/ModuleSummaryIndex.h"

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace shardc {

struct CachedComdatGroup {
  std::string name;
  bool no_deduplicate = false;
};

struct CachedBitcodeSym {
  std::string name;
  llvm::GlobalValue::GUID guid = 0;
  bool ir_name_empty = false;
  bool is_undefined = false;
  uint8_t strength = 0;    // maps to SymStrength (0..3)
  bool is_used = false;
  bool is_libcall = false;
  uint8_t visibility = 0;  // llvm::GlobalValue::VisibilityTypes (0..2)
  std::string section_name;
  int32_t comdat_idx = -1;
  uint64_t common_size = 0;
};

struct CachedRefEdge {
  llvm::GlobalValue::GUID guid = 0;
  uint8_t access_specifier = 0; // 0 = none, 1 = ReadOnly, 2 = WriteOnly
};

struct CachedCallEdge {
  llvm::GlobalValue::GUID callee_guid = 0;
  uint8_t hotness = 0;      // llvm::CalleeInfo::HotnessType (0..4)
  bool has_tail_call = false;
};

struct CachedSummaryEntry {
  uint8_t kind = 0; // 0 = Alias, 1 = Function, 2 = GlobalVar
  llvm::GlobalValue::GUID guid = 0;
  llvm::GlobalValue::GUID original_name = 0;
  // GVFlags fields
  uint8_t linkage = 0;
  uint8_t visibility = 0;
  uint8_t import_type = 0;
  uint8_t gv_bool_flags = 0; // bit0=NotEligibleToImport, bit1=Live, bit2=DSOLocal, bit3=CanAutoHide, bit4=NoRenameOnPromotion
  // FunctionSummary fields (kind == 1)
  uint32_t inst_count = 0;
  uint16_t func_flags = 0; // 10 FFlags bits
  std::vector<CachedCallEdge> calls;
  // GlobalVarSummary fields (kind == 2)
  uint8_t gvar_flags = 0; // bit0=MaybeReadOnly, bit1=MaybeWriteOnly, bit2=Constant, bits3..4=VCallVisibility
  // AliasSummary fields (kind == 0)
  llvm::GlobalValue::GUID aliasee_guid = 0;
  // Shared Refs (Function & GlobalVar)
  std::vector<CachedRefEdge> refs;
};

struct CachedSummaryModule {
  std::array<uint32_t, 5> module_hash = {0, 0, 0, 0, 0};
  uint64_t index_flags = 0;
  std::vector<CachedSummaryEntry> entries;
};

struct CachedBitcodeData {
  std::string target_triple;
  std::vector<CachedComdatGroup> comdat_groups;
  std::vector<CachedBitcodeSym> syms;
  CachedSummaryModule summary;
};

// Extracts a lossless CachedSummaryModule from a single-module ModuleSummaryIndex.
// Returns false (skip caching -> fail open to full .bc) if any summary has unsupported
// extensions (CFI type tests/vcalls, MemProf callsites/allocs, ParamAccesses, VTableFuncs,
// or CFI function defs/decls).
bool extract_cached_summary_module(const llvm::ModuleSummaryIndex &single_idx,
                                   const std::string &canonical_path,
                                   CachedSummaryModule &out);

struct BuiltCachedSummaryEntry {
  llvm::ValueInfo vi;
  std::unique_ptr<llvm::GlobalValueSummary> summary;
};

struct BuiltCachedSummaryModule {
  std::vector<BuiltCachedSummaryEntry> entries;
  llvm::GVSummaryMapTy defined_summaries;
};

// Pre-validates that every entry has a valid kind (<= GlobalVar) and every
// AliasSummary in `cached` references an existing non-alias entry in the same module.
bool validate_cached_summary_module(const CachedSummaryModule &cached);

// Collects all GUIDs referenced or defined by `cached` (entry.guid, refs, calls,
// aliasee_guid) into `out_guids`. Safe to run concurrently on disjoint vectors.
void collect_cached_summary_guids(
    const CachedSummaryModule &cached,
    std::vector<llvm::GlobalValue::GUID> &out_guids);

// Builds all FunctionSummary, GlobalVarSummary, and AliasSummary objects for
// one validated CachedSummaryModule using a read-only pre-populated
// `shared_vi_map` (leaving modulePath to be stamped during commit).
// Completely thread-safe; clears `out` and returns false on any inconsistency.
bool build_cached_summary_module_parallel(
    const CachedSummaryModule &cached,
    const llvm::DenseMap<llvm::GlobalValue::GUID, llvm::ValueInfo> &shared_vi_map,
    BuiltCachedSummaryModule &out);

// Commits a pre-built module into `combined_index` in deterministic module order,
// stamping interned `mod_path` on every summary (zero map lookups; infallible).
void commit_built_cached_summary_module(
    BuiltCachedSummaryModule &built,
    llvm::StringRef mod_path,
    llvm::ModuleSummaryIndex &combined_index,
    llvm::GVSummaryMapTy *out_defined_summaries = nullptr);

// Returns true iff digest is exactly 64 lowercase ASCII hex characters [0-9a-f].
bool is_valid_blake3_hex(const std::string &digest);

// Attempts to load <cache_dir>/<blake3_digest>.tlcache.
// Returns true iff the file exists, passes magic + xxh3_64bits checksum +
// LLVM_VERSION_STRING + canonical_path + effective_triple + bounds checks,
// and populates `out` atomically (leaving `out` untouched on failure).
// Returns false silently on miss, mismatch, or corrupt/truncated file.
bool try_load_summary_cache_entry(const std::string &cache_dir,
                                  const std::string &blake3_digest,
                                  const std::string &expected_canonical_path,
                                  const std::string &expected_manifest_triple,
                                  CachedBitcodeData &out);

// Atomically writes <cache_dir>/<blake3_digest>.tlcache via temp file + rename.
// `effective_triple` is `manifest_triple.empty() ? data.target_triple : manifest_triple`.
// Best-effort: returns false on I/O error without leaving partial files behind.
bool write_summary_cache_entry_atomic(const std::string &cache_dir,
                                      const std::string &blake3_digest,
                                      const std::string &canonical_path,
                                      const std::string &effective_triple,
                                      const CachedBitcodeData &data);

} // namespace shardc
