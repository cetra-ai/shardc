#include "manifest.h"
#include "resolver.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <string>
#include <thread>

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
  std::string manifest_path;
  unsigned num_threads = default_num_threads();
};

void print_usage() {
  llvm::errs()
      << "Usage: shardc-thin-link --manifest <path> [-j <N>] "
         "[--dry-run-manifest] [--dry-run-resolve]\n"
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
    } else if (arg == "--dry-run-manifest") {
      opts.dry_run_manifest = true;
    } else if (arg == "--dry-run-resolve") {
      opts.dry_run_resolve = true;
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

  shardc::ResolutionResult resolved;
  rc = shardc::resolve_link_inputs(manifest, opts.num_threads, resolved, err);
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

  llvm::errs() << "shardc-thin-link: thin-link execution requires M1-3 "
                  "(pass --dry-run-manifest or --dry-run-resolve)\n";
  return shardc::kExitUnsupported;
}
