#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Analysis/ModuleSummaryAnalysis.h"
#include "llvm/Analysis/ProfileSummaryInfo.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/IPO/StripDeadPrototypes.h"
#include "llvm/Transforms/IPO/StripSymbols.h"
#include "llvm/Transforms/Utils/SplitModule.h"

#include <cstddef>
#include <memory>
#include <string>
#include <system_error>
#include <type_traits>

namespace {

constexpr unsigned kMinSplitWays = 2;
constexpr unsigned kMaxSplitWays = 256;

bool isAsciiWs(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

struct Options {
  unsigned ways = 0;
  bool has_ways = false;
  std::string suffix;
  bool has_suffix = false;
  std::string out_prefix;
  bool has_out_prefix = false;
  bool prune_dead_debug = true;
  std::string in_bc;
  bool has_in_bc = false;
};

void printUsage() {
  llvm::errs()
      << "Usage: shardc-bc-split --ways <N> --suffix <S> --out-prefix <PREFIX> "
         "[--prune-dead-debug <0|1>] <IN_BC>\n"
         "       shardc-bc-split --version\n";
}

bool parseArgs(int argc, char **argv, Options &opts) {
  for (int i = 1; i < argc; ++i) {
    llvm::StringRef arg(argv[i]);
    if (arg == "--ways") {
      if (i + 1 >= argc) {
        llvm::errs() << "shardc-bc-split: missing value for --ways\n";
        return false;
      }
      llvm::StringRef val(argv[++i]);
      unsigned parsed = 0;
      if (!llvm::to_integer(val, parsed, 10) || parsed < kMinSplitWays ||
          parsed > kMaxSplitWays) {
        llvm::errs() << "shardc-bc-split: invalid --ways '" << val
                     << "' (expected " << kMinSplitWays << ".." << kMaxSplitWays
                     << ")\n";
        return false;
      }
      opts.ways = parsed;
      opts.has_ways = true;
    } else if (arg == "--suffix") {
      if (i + 1 >= argc) {
        llvm::errs() << "shardc-bc-split: missing value for --suffix\n";
        return false;
      }
      llvm::StringRef val(argv[++i]);
      if (val.empty()) {
        llvm::errs() << "shardc-bc-split: --suffix must not be empty\n";
        return false;
      }
      opts.suffix = val.str();
      opts.has_suffix = true;
    } else if (arg == "--out-prefix") {
      if (i + 1 >= argc) {
        llvm::errs() << "shardc-bc-split: missing value for --out-prefix\n";
        return false;
      }
      llvm::StringRef val(argv[++i]);
      if (val.empty()) {
        llvm::errs() << "shardc-bc-split: --out-prefix must not be empty\n";
        return false;
      }
      opts.out_prefix = val.str();
      opts.has_out_prefix = true;
    } else if (arg == "--prune-dead-debug") {
      if (i + 1 >= argc) {
        llvm::errs()
            << "shardc-bc-split: missing value for --prune-dead-debug\n";
        return false;
      }
      llvm::StringRef val(argv[++i]);
      if (val == "1") {
        opts.prune_dead_debug = true;
      } else if (val == "0") {
        opts.prune_dead_debug = false;
      } else {
        llvm::errs() << "shardc-bc-split: invalid --prune-dead-debug '" << val
                     << "' (expected 0 or 1)\n";
        return false;
      }
    } else if (arg.starts_with("-")) {
      llvm::errs() << "shardc-bc-split: unknown option '" << arg << "'\n";
      return false;
    } else {
      if (opts.has_in_bc) {
        llvm::errs() << "shardc-bc-split: unexpected extra positional argument '"
                     << arg << "'\n";
        return false;
      }
      if (arg.empty()) {
        llvm::errs() << "shardc-bc-split: input path must not be empty\n";
        return false;
      }
      opts.in_bc = arg.str();
      opts.has_in_bc = true;
    }
  }

  if (!opts.has_ways || !opts.has_suffix || !opts.has_out_prefix ||
      !opts.has_in_bc) {
    printUsage();
    return false;
  }
  return true;
}

template <typename RangeT>
void uniquifyRange(RangeT &&range, llvm::StringRef suffix,
                   std::size_t &anon_idx) {
  for (auto &gv : range) {
    if (gv.isDeclaration()) {
      continue;
    }
    const auto linkage = gv.getLinkage();
    if (linkage != llvm::GlobalValue::InternalLinkage &&
        linkage != llvm::GlobalValue::PrivateLinkage) {
      continue;
    }
    llvm::StringRef name = gv.getName();
    if (name.starts_with("llvm.")) {
      continue;
    }
    std::string new_name;
    if (name.empty()) {
      new_name = "__shardc_anon_" + std::to_string(anon_idx) + ".";
      new_name.append(suffix.data(), suffix.size());
      ++anon_idx;
    } else if (name.starts_with(".L")) {
      llvm::StringRef rest = name.drop_front(2);
      new_name.reserve(9 + rest.size() + 10 + suffix.size());
      new_name.append("shardc_p_");
      new_name.append(rest.data(), rest.size());
      new_name.append(".shardc_s.");
      new_name.append(suffix.data(), suffix.size());
    } else {
      new_name.reserve(name.size() + 10 + suffix.size());
      new_name.append(name.data(), name.size());
      new_name.append(".shardc_s.");
      new_name.append(suffix.data(), suffix.size());
    }
    gv.setName(new_name);
  }
}

template <typename ModuleT>
bool hasNonWhitespaceInlineAsmAndClear(ModuleT &M) {
  const auto &inline_asm = M.getModuleInlineAsm();
  if constexpr (std::is_same_v<std::decay_t<decltype(inline_asm)>,
                               std::string>) {
    if (!inline_asm.empty()) {
      for (unsigned char c : inline_asm) {
        if (!isAsciiWs(c)) {
          return true;
        }
      }
      M.setModuleInlineAsm("");
    }
  } else {
    if (!inline_asm.empty()) {
      for (const auto &frag : inline_asm) {
        for (unsigned char c : frag.Asm) {
          if (!isAsciiWs(c)) {
            return true;
          }
        }
      }
      M.removeModuleInlineAsm();
    }
  }
  return false;
}

void uniquifyInternalGlobals(llvm::Module &M, llvm::StringRef suffix) {
  std::size_t anon_idx = 0;
  uniquifyRange(M.functions(), suffix, anon_idx);
  uniquifyRange(M.globals(), suffix, anon_idx);
  uniquifyRange(M.aliases(), suffix, anon_idx);
  uniquifyRange(M.ifuncs(), suffix, anon_idx);
}

void pruneDeadMetadataAndPrototypes(llvm::Module &M) {
  llvm::PassBuilder PB;
  llvm::LoopAnalysisManager LAM;
  llvm::FunctionAnalysisManager FAM;
  llvm::CGSCCAnalysisManager CGAM;
  llvm::ModuleAnalysisManager MAM;

  PB.registerModuleAnalyses(MAM);
  PB.registerCGSCCAnalyses(CGAM);
  PB.registerFunctionAnalyses(FAM);
  PB.registerLoopAnalyses(LAM);
  PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

  llvm::ModulePassManager MPM;
  MPM.addPass(llvm::StripDeadPrototypesPass());
  MPM.addPass(llvm::StripDeadDebugInfoPass());
  MPM.run(M, MAM);
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 2 && llvm::StringRef(argv[1]) == "--version") {
    llvm::outs() << "shardc-bc-split LLVM version " << LLVM_VERSION_STRING
                 << "\n";
    return 0;
  }

  Options opts;
  if (!parseArgs(argc, argv, opts)) {
    return 1;
  }

  llvm::ErrorOr<std::unique_ptr<llvm::MemoryBuffer>> buf_or_err =
      llvm::MemoryBuffer::getFile(opts.in_bc);
  if (std::error_code ec = buf_or_err.getError()) {
    llvm::errs() << "shardc-bc-split: failed to read '" << opts.in_bc
                 << "': " << ec.message() << "\n";
    return 1;
  }

  llvm::LLVMContext ctx;
  llvm::Expected<std::unique_ptr<llvm::Module>> mod_or_err =
      llvm::parseBitcodeFile((*buf_or_err)->getMemBufferRef(), ctx);
  if (!mod_or_err) {
    llvm::errs() << "shardc-bc-split: failed to parse bitcode '" << opts.in_bc
                 << "': " << llvm::toString(mod_or_err.takeError()) << "\n";
    return 1;
  }
  std::unique_ptr<llvm::Module> M = std::move(*mod_or_err);

  if (hasNonWhitespaceInlineAsmAndClear(*M)) {
    llvm::errs()
        << "shardc-bc-split: module has non-empty inline assembly; "
           "skipping split\n";
    return 2;
  }

  uniquifyInternalGlobals(*M, opts.suffix);

  unsigned written = 0;
  bool had_error = false;
  llvm::SplitModule(
      *M, opts.ways,
      [&](std::unique_ptr<llvm::Module> MPart) {
        if (had_error) {
          return;
        }
        const unsigned part_idx = written++;
        if (opts.prune_dead_debug) {
          pruneDeadMetadataAndPrototypes(*MPart);
        }

        llvm::ProfileSummaryInfo PSI(*MPart);
        llvm::ModuleSummaryIndex summary_index = llvm::buildModuleSummaryIndex(
            *MPart,
            [](const llvm::Function &) -> llvm::BlockFrequencyInfo * {
              return nullptr;
            },
            &PSI);

        std::string out_path =
            opts.out_prefix + std::to_string(part_idx) + ".bc";
        std::error_code ec;
        llvm::raw_fd_ostream OS(out_path, ec, llvm::sys::fs::OF_None);
        if (ec) {
          llvm::errs() << "shardc-bc-split: failed to open '" << out_path
                       << "': " << ec.message() << "\n";
          had_error = true;
          return;
        }

        llvm::WriteBitcodeToFile(*MPart, OS,
                                 /*ShouldPreserveUseListOrder=*/false,
                                 &summary_index, /*GenerateHash=*/true);
        OS.flush();
        OS.close();
        if (OS.has_error()) {
          llvm::errs() << "shardc-bc-split: failed to write '" << out_path
                       << "': " << OS.error().message() << "\n";
          OS.clear_error();
          had_error = true;
          return;
        }
      },
      /*PreserveLocals=*/false, /*RoundRobin=*/false);

  if (had_error || written != opts.ways) {
    if (!had_error) {
      llvm::errs() << "shardc-bc-split: expected " << opts.ways
                   << " partitions, wrote " << written << "\n";
    }
    return 1;
  }

  return 0;
}
