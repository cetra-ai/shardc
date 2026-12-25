#pragma once

#include "manifest.h"
#include "resolver.h"

#include <string>

namespace shardc {

struct ThinLinkStats {
  double summary_ms = 0.0;
  double analyze_ms = 0.0;
  double dead_ms = 0.0;
  double import_ms = 0.0;
  double post_ms = 0.0;
  double emit_ms = 0.0;
};

// Runs ThinLTO index construction, dead-symbol analysis, cross-module import
// computation, prevailing resolution, internalization/promotion, parallel
// .thinlto.bc writing, and dist-file.json emission.
// Returns kExitOk (0), kExitUnsupported (2) if any participating .bc lacks a
// ThinLTO summary or no bitcode modules participate, or kExitError (1) on I/O
// or LLVM error.
int run_thin_link_and_emit(const ThinLinkManifest &manifest,
                           ResolutionResult &resolved,
                           unsigned num_threads,
                           std::string &err,
                           ThinLinkStats *stats = nullptr,
                           bool verify_parallel_import = false,
                           bool skip_teardown_on_ok = false);

} // namespace shardc
