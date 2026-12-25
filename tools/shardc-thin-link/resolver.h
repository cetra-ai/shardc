#pragma once

#include "manifest.h"
#include "summary_cache.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/LTO/LTO.h"
#include "llvm/Support/MemoryBuffer.h"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace shardc {

enum class ScannedFileKind {
  ElfObject,       // native ELF .o (no .llvmbc / .llvm.lto section)
  ElfShared,       // ELF .so (ET_DYN)
  Bitcode,         // LLVM IR bitcode (.bc)
  Archive,         // GNU ar archive (.a / .rlib)
};

struct ResolvedBitcodeSymbol {
  llvm::GlobalValue::GUID guid = 0;  // 0 if sym.getIRName().empty() (inline asm)
  llvm::lto::SymbolResolution res;
};

struct ResolvedBitcodeModule {
  size_t input_index = 0;            // index into manifest.inputs
  std::string path;
  std::string canonical_path;
  // Owned buffer kept alive for M1-3 BitcodeModule::readSummary without re-reading disk!
  std::unique_ptr<llvm::MemoryBuffer> buffer;
  // Lossless cached module summary (buffer is null on cache hit).
  std::optional<CachedSummaryModule> cached_summary;
  // Actionable defined symbols with guid != 0 and
  // (res.VisibleToRegularObj || res.FinalDefinitionInLinkageUnit)
  std::vector<ResolvedBitcodeSymbol> symbols;
};

struct ResolutionResult {
  std::vector<ResolvedBitcodeModule> bitcode_modules;
  // Prevailing bitcode GUIDs visible outside ThinLTO (native, DSO, used, libcall,
  // __start_/__stop_, entry, -u, version script). Passed to computeDeadSymbolsWithConstProp.
  llvm::DenseSet<llvm::GlobalValue::GUID> preserved_guids;
  // All bitcode GUIDs that must remain externally visible after internalization/promotion:
  // union of preserved_guids AND any GUID referenced/defined in >1 participating ThinLTO module
  // (mirrors llvm::lto::LTO::addModuleToGlobalRes Partition == GlobalResolution::External).
  llvm::DenseSet<llvm::GlobalValue::GUID> exported_guids;
  // Maps prevailing GUID -> index into bitcode_modules (fast O(1) path).
  llvm::DenseMap<llvm::GlobalValue::GUID, size_t> prevailing_module_by_guid{};
  // Overflow list populated only if two distinct symbol names collide to the same GUID.
  std::vector<std::pair<llvm::GlobalValue::GUID, size_t>> prevailing_guid_collisions;
  // Global set of prevailing GUIDs (any bitcode module is prevailing)
  llvm::DenseSet<llvm::GlobalValue::GUID> all_prevailing_bitcode_guids;
  // All non-zero global GUIDs seen in IRSymtab across participating bitcode modules
  // (distinguishes non-prevailing global symbols from internal/local symbols in PrevailingType)
  llvm::DenseSet<llvm::GlobalValue::GUID> all_seen_bitcode_guids;
  size_t summary_cache_hits = 0;
  size_t summary_cache_misses = 0;
  double scan_ms = 0.0;
  double resolve_only_ms = 0.0;
};

// Returns kExitOk, kExitUnsupported (2) on fat-LTO .o / bitcode-in-archive / complex version script,
// or kExitError (1) on I/O or corrupt ELF/bitcode error.
int resolve_link_inputs(const ThinLinkManifest &manifest,
                        unsigned num_threads,
                        ResolutionResult &out,
                        std::string &err,
                        const std::string &summary_cache_dir = "");

} // namespace shardc
