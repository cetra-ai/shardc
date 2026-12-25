#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Analysis/ModuleSummaryAnalysis.h"
#include "llvm/Analysis/ProfileSummaryInfo.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/Comdat.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/GlobalIFunc.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/GlobalVariable.h"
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
#include "llvm/Transforms/Utils/AssignGUID.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace {

constexpr unsigned kMinSplitWays = 2;
constexpr unsigned kMaxSplitWays = 256;
constexpr unsigned kMinThreads = 1;
constexpr unsigned kMaxThreads = 256;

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
  unsigned threads = 0;
  bool has_threads = false;
  std::string in_bc;
  bool has_in_bc = false;
};

void printUsage() {
  llvm::errs()
      << "Usage: shardc-bc-split --ways <N> --suffix <S> --out-prefix <PREFIX> "
         "[--prune-dead-debug <0|1>] [--threads <N>] <IN_BC>\n"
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
    } else if (arg == "--threads") {
      if (i + 1 >= argc) {
        llvm::errs() << "shardc-bc-split: missing value for --threads\n";
        return false;
      }
      llvm::StringRef val(argv[++i]);
      unsigned parsed = 0;
      if (!llvm::to_integer(val, parsed, 10) || parsed < kMinThreads ||
          parsed > kMaxThreads) {
        llvm::errs() << "shardc-bc-split: invalid --threads '" << val
                     << "' (expected " << kMinThreads << ".." << kMaxThreads
                     << ")\n";
        return false;
      }
      opts.threads = parsed;
      opts.has_threads = true;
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
    // ORDERING CRITICAL (LLVM 23 assertion): set ExternalLinkage before
    // HiddenVisibility.
    gv.setLinkage(llvm::GlobalValue::ExternalLinkage);
    gv.setVisibility(llvm::GlobalValue::HiddenVisibility);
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

void uniquifyAndExternalize(llvm::Module &M, llvm::StringRef suffix) {
  std::size_t anon_idx = 0;
  uniquifyRange(M.functions(), suffix, anon_idx);
  uniquifyRange(M.globals(), suffix, anon_idx);
  uniquifyRange(M.aliases(), suffix, anon_idx);
  uniquifyRange(M.ifuncs(), suffix, anon_idx);
}

std::unordered_map<std::string, unsigned>
computePartitions(const llvm::Module &M, unsigned ways) {
  std::unordered_map<std::string, unsigned> gv_part;
  std::unordered_map<std::string, unsigned> comdat_part;
  unsigned rr = 0;

  auto assignPass1 = [&](const llvm::GlobalValue &gv) {
    if (gv.isDeclaration()) {
      return;
    }
    llvm::StringRef name = gv.getName();
    if (name.starts_with("llvm.") || gv.hasAppendingLinkage()) {
      gv_part[name.str()] = 0;
      return;
    }
    if (const llvm::Comdat *C = gv.getComdat()) {
      std::string cname = C->getName().str();
      auto [it, inserted] = comdat_part.try_emplace(cname, rr);
      if (inserted) {
        rr = (rr + 1) % ways;
      }
      gv_part[name.str()] = it->second;
      return;
    }
    gv_part[name.str()] = rr;
    rr = (rr + 1) % ways;
  };

  for (const llvm::Function &F : M.functions()) {
    assignPass1(F);
  }
  for (const llvm::GlobalVariable &G : M.globals()) {
    assignPass1(G);
  }

  // Pass 2: process ifuncs BEFORE aliases so any GlobalAlias targeting an
  // ifunc or unified comdat observes the final partition.
  for (const llvm::GlobalIFunc &I : M.ifuncs()) {
    if (I.isDeclaration()) {
      continue;
    }
    unsigned part = 0;
    if (const llvm::Function *resolver = I.getResolverFunction()) {
      auto it = gv_part.find(resolver->getName().str());
      if (it != gv_part.end()) {
        part = it->second;
      }
    }
    if (const llvm::Comdat *C = I.getComdat()) {
      std::string cname = C->getName().str();
      auto cit = comdat_part.find(cname);
      if (cit != comdat_part.end() && cit->second != part) {
        for (const llvm::Function &F : M.functions()) {
          if (!F.isDeclaration() && F.getComdat() == C) {
            gv_part[F.getName().str()] = part;
          }
        }
        for (const llvm::GlobalVariable &G : M.globals()) {
          if (!G.isDeclaration() && G.getComdat() == C) {
            gv_part[G.getName().str()] = part;
          }
        }
      }
      comdat_part[cname] = part;
    }
    gv_part[I.getName().str()] = part;
  }

  for (const llvm::GlobalAlias &A : M.aliases()) {
    if (A.isDeclaration()) {
      continue;
    }
    unsigned part = 0;
    if (const llvm::GlobalObject *target = A.getAliaseeObject()) {
      auto it = gv_part.find(target->getName().str());
      if (it != gv_part.end()) {
        part = it->second;
      }
    }
    gv_part[A.getName().str()] = part;
  }

  return gv_part;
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

void copyDeclAttrs(llvm::GlobalValue *decl, const llvm::GlobalValue &src) {
  decl->setVisibility(src.getVisibility());
  decl->setDSOLocal(src.isDSOLocal());
  decl->setDLLStorageClass(src.getDLLStorageClass());
  decl->setUnnamedAddr(src.getUnnamedAddr());
}

bool emitPartition(llvm::MemoryBufferRef mem_ref, const Options &opts,
                   const std::unordered_map<std::string, unsigned> &gv_part,
                   unsigned part_idx, std::mutex &err_mu) {
  llvm::LLVMContext ctx;
  llvm::Expected<std::unique_ptr<llvm::Module>> mod_or_err =
      llvm::getLazyBitcodeModule(mem_ref, ctx, /*ShouldLazyLoadMetadata=*/true);
  if (!mod_or_err) {
    std::lock_guard<std::mutex> lock(err_mu);
    llvm::errs() << "shardc-bc-split: failed to parse bitcode '" << opts.in_bc
                 << "': " << llvm::toString(mod_or_err.takeError()) << "\n";
    return false;
  }
  std::unique_ptr<llvm::Module> M = std::move(*mod_or_err);

  if (hasNonWhitespaceInlineAsmAndClear(*M)) {
    std::lock_guard<std::mutex> lock(err_mu);
    llvm::errs()
        << "shardc-bc-split: module has non-empty inline assembly; "
           "skipping split\n";
    return false;
  }

  uniquifyAndExternalize(*M, opts.suffix);

  if (llvm::Error err = M->materializeMetadata()) {
    std::lock_guard<std::mutex> lock(err_mu);
    llvm::errs() << "shardc-bc-split: failed to materialize metadata for '"
                 << opts.in_bc << "': " << llvm::toString(std::move(err))
                 << "\n";
    return false;
  }

  auto isOwned = [&](const llvm::GlobalValue &gv) -> bool {
    auto it = gv_part.find(gv.getName().str());
    return it != gv_part.end() && it->second == part_idx;
  };

  for (llvm::Function &F : M->functions()) {
    if (F.isDeclaration()) {
      continue;
    }
    if (isOwned(F)) {
      if (llvm::Error err = F.materialize()) {
        std::lock_guard<std::mutex> lock(err_mu);
        llvm::errs() << "shardc-bc-split: failed to materialize function '"
                     << F.getName() << "': " << llvm::toString(std::move(err))
                     << "\n";
        return false;
      }
    } else {
      F.deleteBody();
      F.setComdat(nullptr);
    }
  }

  std::vector<llvm::GlobalVariable *> to_erase;
  for (llvm::GlobalVariable &G : M->globals()) {
    if (G.isDeclaration()) {
      continue;
    }
    if (isOwned(G)) {
      if (llvm::Error err = G.materialize()) {
        std::lock_guard<std::mutex> lock(err_mu);
        llvm::errs() << "shardc-bc-split: failed to materialize global '"
                     << G.getName() << "': " << llvm::toString(std::move(err))
                     << "\n";
        return false;
      }
      continue;
    }
    if (part_idx != 0 &&
        (G.hasAppendingLinkage() ||
         (G.getName().starts_with("llvm.") && G.use_empty()))) {
      to_erase.push_back(&G);
      continue;
    }
    G.setInitializer(nullptr);
    G.setComdat(nullptr);
    G.clearMetadata();
    G.setLinkage(llvm::GlobalValue::ExternalLinkage);
  }
  for (llvm::GlobalVariable *G : to_erase) {
    G->eraseFromParent();
  }

  std::vector<llvm::GlobalAlias *> non_owned_aliases;
  for (llvm::GlobalAlias &A : M->aliases()) {
    if (!A.isDeclaration() && !isOwned(A)) {
      non_owned_aliases.push_back(&A);
    }
  }
  for (llvm::GlobalAlias *A : non_owned_aliases) {
    std::string name = A->getName().str();
    A->setName("");
    llvm::GlobalValue *decl = nullptr;
    if (auto *FT = llvm::dyn_cast<llvm::FunctionType>(A->getValueType())) {
      decl = llvm::Function::Create(FT, llvm::GlobalValue::ExternalLinkage,
                                    A->getAddressSpace(), name, M.get());
    } else {
      decl = new llvm::GlobalVariable(
          *M, A->getValueType(), /*isConstant=*/false,
          llvm::GlobalValue::ExternalLinkage, nullptr, name, nullptr,
          A->getThreadLocalMode(), A->getAddressSpace());
    }
    copyDeclAttrs(decl, *A);
    A->replaceAllUsesWith(decl);
    A->eraseFromParent();
  }

  std::vector<llvm::GlobalIFunc *> non_owned_ifuncs;
  for (llvm::GlobalIFunc &I : M->ifuncs()) {
    if (!I.isDeclaration() && !isOwned(I)) {
      non_owned_ifuncs.push_back(&I);
    }
  }
  for (llvm::GlobalIFunc *I : non_owned_ifuncs) {
    std::string name = I->getName().str();
    I->setName("");
    auto *FT = llvm::cast<llvm::FunctionType>(I->getValueType());
    auto *decl = llvm::Function::Create(FT, llvm::GlobalValue::ExternalLinkage,
                                        I->getAddressSpace(), name, M.get());
    copyDeclAttrs(decl, *I);
    I->replaceAllUsesWith(decl);
    I->eraseFromParent();
  }

  if (opts.prune_dead_debug) {
    pruneDeadMetadataAndPrototypes(*M);
  }

  // Recompute all LLVM 23 !guid metadata after uniquification, externalization,
  // and non-owned body/metadata stripping so ThinLTO summary GUIDs match
  // identically across all split shards (both definitions and declarations).
  for (auto &F : M->functions()) {
    F.setMetadata("guid", nullptr);
  }
  for (auto &G : M->globals()) {
    G.setMetadata("guid", nullptr);
  }
  llvm::AssignGUIDPass::runOnModule(*M);

  llvm::ProfileSummaryInfo PSI(*M);
  llvm::ModuleSummaryIndex summary_index = llvm::buildModuleSummaryIndex(
      *M,
      [](const llvm::Function &) -> llvm::BlockFrequencyInfo * {
        return nullptr;
      },
      &PSI);

  std::string out_path = opts.out_prefix + std::to_string(part_idx) + ".bc";
  std::error_code ec;
  llvm::raw_fd_ostream OS(out_path, ec, llvm::sys::fs::OF_None);
  if (ec) {
    std::lock_guard<std::mutex> lock(err_mu);
    llvm::errs() << "shardc-bc-split: failed to open '" << out_path
                 << "': " << ec.message() << "\n";
    return false;
  }

  llvm::WriteBitcodeToFile(*M, OS, /*ShouldPreserveUseListOrder=*/false,
                           &summary_index, /*GenerateHash=*/true);
  OS.flush();
  OS.close();
  if (OS.has_error()) {
    std::lock_guard<std::mutex> lock(err_mu);
    llvm::errs() << "shardc-bc-split: failed to write '" << out_path
                 << "': " << OS.error().message() << "\n";
    OS.clear_error();
    return false;
  }

  return true;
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
  const llvm::MemoryBufferRef mem_ref = (*buf_or_err)->getMemBufferRef();

  std::unordered_map<std::string, unsigned> gv_part;
  {
    llvm::LLVMContext ctx;
    llvm::Expected<std::unique_ptr<llvm::Module>> mod_or_err =
        llvm::getLazyBitcodeModule(mem_ref, ctx,
                                   /*ShouldLazyLoadMetadata=*/true);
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

    uniquifyAndExternalize(*M, opts.suffix);
    gv_part = computePartitions(*M, opts.ways);
  }

  const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
  const unsigned effective_threads =
      opts.has_threads ? opts.threads : std::min(opts.ways, std::min(16u, hw));
  const unsigned num_threads = std::min(opts.ways, effective_threads);

  std::atomic<unsigned> next_part{0};
  std::atomic<bool> had_error{false};
  std::mutex err_mu;

  std::vector<std::thread> workers;
  workers.reserve(num_threads);
  for (unsigned t = 0; t < num_threads; ++t) {
    workers.emplace_back([&]() {
      while (!had_error.load(std::memory_order_relaxed)) {
        const unsigned part_idx =
            next_part.fetch_add(1, std::memory_order_relaxed);
        if (part_idx >= opts.ways) {
          break;
        }
        if (!emitPartition(mem_ref, opts, gv_part, part_idx, err_mu)) {
          had_error.store(true, std::memory_order_relaxed);
          break;
        }
      }
    });
  }

  for (std::thread &worker : workers) {
    worker.join();
  }

  return had_error.load() ? 1 : 0;
}
