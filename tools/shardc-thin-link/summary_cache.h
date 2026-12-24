#pragma once

#include "llvm/IR/GlobalValue.h"
#include "llvm/Support/MemoryBuffer.h"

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

struct CachedBitcodeData {
  std::string target_triple;
  std::vector<CachedComdatGroup> comdat_groups;
  std::vector<CachedBitcodeSym> syms;
  // Owned MemoryBuffer holding the compact summary-only bitcode slice
  // (written by llvm::writeIndexToFile on a single-module ModuleSummaryIndex).
  std::unique_ptr<llvm::MemoryBuffer> summary_bc_buffer;
};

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
                                      const CachedBitcodeData &data,
                                      llvm::StringRef summary_bc_bytes);

} // namespace shardc
