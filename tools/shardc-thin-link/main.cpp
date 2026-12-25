#include "manifest.h"
#include "resolver.h"
#include "thin_link.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace {

constexpr unsigned kMinThreads = 1;
constexpr unsigned kMaxThreads = 64;

unsigned default_num_threads() {
  unsigned hw = std::thread::hardware_concurrency();
  if (hw == 0) {
    hw = 1;
  }
  return std::clamp(hw, kMinThreads, kMaxThreads);
}

struct CliOptions {
  bool show_version = false;
  bool dry_run_manifest = false;
  bool dry_run_resolve = false;
  bool stats = false;
  bool verify_parallel_import = false;
  std::string manifest_path;
  std::string summary_cache_dir;
  unsigned num_threads = default_num_threads();
};

void strip_trailing_slashes(std::string &dir) {
  while (dir.size() > 1 && dir.back() == '/') {
    dir.pop_back();
  }
}

void print_usage() {
  llvm::errs()
      << "Usage: shardc-thin-link --manifest <path> [-j <N>] "
         "[--summary-cache-dir <dir>] "
         "[--dry-run-manifest] [--dry-run-resolve] [--stats] "
         "[--verify-parallel-import]\n"
         "       shardc-thin-link --version\n";
}

bool parse_thread_count(llvm::StringRef val, unsigned &out) {
  unsigned parsed = 0;
  if (val.empty() || !llvm::to_integer(val, parsed, 10) || parsed == 0) {
    return false;
  }
  out = std::clamp(parsed, kMinThreads, kMaxThreads);
  return true;
}

int parse_args(int argc, char **argv, CliOptions &opts) {
  for (int i = 1; i < argc; ++i) {
    llvm::StringRef arg(argv[i]);
    if (arg == "--version") {
      opts.show_version = true;
      return shardc::kExitOk;
    } else if (arg == "--manifest") {
      if (i + 1 >= argc) {
        llvm::errs() << "shardc-thin-link: missing value for --manifest\n";
        return shardc::kExitError;
      }
      llvm::StringRef val(argv[++i]);
      if (val.empty()) {
        llvm::errs() << "shardc-thin-link: --manifest must not be empty\n";
        return shardc::kExitError;
      }
      opts.manifest_path = val.str();
    } else if (arg.starts_with("--manifest=")) {
      llvm::StringRef val = arg.drop_front(sizeof("--manifest=") - 1);
      if (val.empty()) {
        llvm::errs() << "shardc-thin-link: --manifest must not be empty\n";
        return shardc::kExitError;
      }
      opts.manifest_path = val.str();
    } else if (arg == "-j") {
      if (i + 1 >= argc) {
        llvm::errs() << "shardc-thin-link: missing value for -j\n";
        return shardc::kExitError;
      }
      llvm::StringRef val(argv[++i]);
      if (!parse_thread_count(val, opts.num_threads)) {
        llvm::errs() << "shardc-thin-link: invalid -j '" << val << "'\n";
        return shardc::kExitError;
      }
    } else if (arg.starts_with("-j=")) {
      llvm::StringRef val = arg.drop_front(3);
      if (!parse_thread_count(val, opts.num_threads)) {
        llvm::errs() << "shardc-thin-link: invalid -j '" << val << "'\n";
        return shardc::kExitError;
      }
    } else if (arg == "--summary-cache-dir") {
      if (i + 1 >= argc) {
        llvm::errs()
            << "shardc-thin-link: missing value for --summary-cache-dir\n";
        return shardc::kExitError;
      }
      llvm::StringRef val(argv[++i]);
      if (val.empty()) {
        llvm::errs()
            << "shardc-thin-link: --summary-cache-dir must not be empty\n";
        return shardc::kExitError;
      }
      opts.summary_cache_dir = val.str();
      strip_trailing_slashes(opts.summary_cache_dir);
    } else if (arg.starts_with("--summary-cache-dir=")) {
      llvm::StringRef val = arg.drop_front(sizeof("--summary-cache-dir=") - 1);
      if (val.empty()) {
        llvm::errs()
            << "shardc-thin-link: --summary-cache-dir must not be empty\n";
        return shardc::kExitError;
      }
      opts.summary_cache_dir = val.str();
      strip_trailing_slashes(opts.summary_cache_dir);
    } else if (arg == "--dry-run-manifest") {
      opts.dry_run_manifest = true;
    } else if (arg == "--dry-run-resolve") {
      opts.dry_run_resolve = true;
    } else if (arg == "--stats") {
      opts.stats = true;
    } else if (arg == "--verify-parallel-import") {
      opts.verify_parallel_import = true;
    } else {
      llvm::errs() << "shardc-thin-link: unknown argument '" << arg << "'\n";
      return shardc::kExitUnsupported;
    }
  }

  if (opts.manifest_path.empty()) {
    print_usage();
    return shardc::kExitError;
  }
  return shardc::kExitOk;
}

} // namespace

int main(int argc, char **argv) {
  CliOptions opts;
  int arg_rc = parse_args(argc, argv, opts);
  if (arg_rc != shardc::kExitOk) {
    return arg_rc;
  }

  if (opts.show_version) {
    llvm::outs() << "shardc-thin-link LLVM version " << LLVM_VERSION_STRING
                 << "\n";
    return shardc::kExitOk;
  }

  shardc::ThinLinkManifest manifest;
  std::string err;
  int rc = shardc::parse_manifest_file(opts.manifest_path, manifest, err);
  if (rc != shardc::kExitOk) {
    llvm::errs() << "shardc-thin-link: " << err << "\n";
    return rc;
  }

  if (opts.dry_run_manifest) {
    return shardc::kExitOk;
  }

  if (!opts.summary_cache_dir.empty()) {
    std::error_code dir_ec;
    std::filesystem::create_directories(opts.summary_cache_dir, dir_ec);
    (void)dir_ec;
  }

  using Clock = std::chrono::steady_clock;
  const Clock::time_point t_resolve_start = Clock::now();
  shardc::ResolutionResult resolved;
  rc = shardc::resolve_link_inputs(manifest, opts.num_threads, resolved, err,
                                   opts.summary_cache_dir);
  const Clock::time_point t_resolve_end = Clock::now();
  if (rc != shardc::kExitOk) {
    llvm::errs() << "shardc-thin-link: " << err << "\n";
    return rc;
  }

  if (opts.dry_run_resolve) {
    llvm::outs() << "bitcode_modules=" << resolved.bitcode_modules.size()
                 << " preserved_guids=" << resolved.preserved_guids.size()
                 << "\n";
    return shardc::kExitOk;
  }

  shardc::ThinLinkStats tl_stats;
  rc = shardc::run_thin_link_and_emit(manifest, resolved, opts.num_threads, err,
                                      opts.stats ? &tl_stats : nullptr,
                                      opts.verify_parallel_import,
                                      /*skip_teardown_on_ok=*/true);
  if (rc != shardc::kExitOk) {
    llvm::errs() << "shardc-thin-link: " << err << "\n";
    return rc;
  }

  if (opts.stats) {
    const double total_resolve_ms =
        std::chrono::duration<double, std::milli>(t_resolve_end -
                                                  t_resolve_start)
            .count();
    const double resolve_only_ms =
        resolved.resolve_only_ms > 0.0 || resolved.scan_ms > 0.0
            ? resolved.resolve_only_ms
            : total_resolve_ms;
    llvm::errs() << "shardc-thin-link: stats modules="
                 << resolved.bitcode_modules.size()
                 << " scan_ms=" << llvm::format("%.2f", resolved.scan_ms)
                 << " resolve_ms=" << llvm::format("%.2f", resolve_only_ms)
                 << " summary_ms=" << llvm::format("%.2f", tl_stats.summary_ms)
                 << " analyze_ms=" << llvm::format("%.2f", tl_stats.analyze_ms)
                 << " dead_ms=" << llvm::format("%.2f", tl_stats.dead_ms)
                 << " import_ms=" << llvm::format("%.2f", tl_stats.import_ms)
                 << " post_ms=" << llvm::format("%.2f", tl_stats.post_ms)
                 << " emit_ms=" << llvm::format("%.2f", tl_stats.emit_ms)
                 << " cache_hits=" << resolved.summary_cache_hits
                 << " cache_misses=" << resolved.summary_cache_misses
                 << "\n";
  }

  llvm::outs().flush();
  llvm::errs().flush();
  std::fflush(nullptr);
#if !defined(__SANITIZE_ADDRESS__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer) && !__has_feature(leak_sanitizer)
  ::_exit(shardc::kExitOk);
#endif
#else
  ::_exit(shardc::kExitOk);
#endif
#endif
  return shardc::kExitOk;
}
