#include "resolver.h"
#include "summary_cache.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Analysis/TargetLibraryInfo.h"
#include "llvm/BinaryFormat/ELF.h"
#include "llvm/BinaryFormat/Magic.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/IR/Comdat.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/ModuleSummaryIndex.h"
#include "llvm/IR/RuntimeLibcalls.h"
#include "llvm/LTO/LTO.h"
#include "llvm/Object/Archive.h"
#include "llvm/Object/ELFObjectFile.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/xxhash.h"
#include "llvm/TargetParser/Triple.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace shardc {

namespace {

constexpr int kMaxLinkerScriptDepth = 8;
constexpr size_t kNoIndex = std::numeric_limits<size_t>::max();
constexpr size_t kPartitionExternal = kNoIndex - 1;
constexpr uint32_t kNoSymId = std::numeric_limits<uint32_t>::max();

enum class OwnerKind {
  None,
  SharedLib,
  NativeObj,
  Bitcode,
};

enum class SymStrength : int {
  None = 0,
  Weak = 1,
  Common = 2,
  Strong = 3,
};

struct VersionScriptInfo {
  bool has_script = false;
  bool export_all = false;
  bool has_local_star = false;
  llvm::StringSet<> globals;
};

struct HashedStrRef {
  const char *data = nullptr;
  size_t len = 0;
  uint64_t hash = 0;

  llvm::StringRef str_ref() const { return llvm::StringRef(data, len); }
};

inline HashedStrRef make_hashed_str(const std::string &s, uint64_t hash) {
  return HashedStrRef{s.data(), s.size(), hash};
}

inline HashedStrRef hash_str_ref(llvm::StringRef s) {
  return HashedStrRef{s.data(), s.size(), llvm::xxh3_64bits(s)};
}

struct HashedStrRefInfo {
  static HashedStrRef getEmptyKey() {
    return {reinterpret_cast<const char *>(~uintptr_t(0)), 0, 0};
  }
  static HashedStrRef getTombstoneKey() {
    return {reinterpret_cast<const char *>(~uintptr_t(0) - 1), 0, 0};
  }
  static unsigned getHashValue(const HashedStrRef &k) {
    return static_cast<unsigned>(k.hash ^ (k.hash >> 32));
  }
  static bool isEqual(const HashedStrRef &a, const HashedStrRef &b) {
    if (a.data == b.data && a.len == b.len) {
      return true;
    }
    if (a.hash != b.hash || a.len != b.len) {
      return false;
    }
    const uintptr_t empty_ptr = ~uintptr_t(0);
    const uintptr_t tomb_ptr = ~uintptr_t(0) - 1;
    const uintptr_t ap = reinterpret_cast<uintptr_t>(a.data);
    const uintptr_t bp = reinterpret_cast<uintptr_t>(b.data);
    if (ap == empty_ptr || ap == tomb_ptr || bp == empty_ptr || bp == tomb_ptr) {
      return false;
    }
    return a.len == 0 || std::memcmp(a.data, b.data, a.len) == 0;
  }
};

struct ComdatGroup {
  std::string name;
  bool no_deduplicate = false;
  uint64_t name_hash = 0;
};

struct ScannedElfSym {
  std::string name;
  uint64_t name_hash = 0;
  bool is_undefined = false;
  SymStrength strength = SymStrength::Strong;
  uint64_t common_size = 0;
  bool is_absolute = false;
  int32_t comdat_group_idx = -1;
  uint8_t visibility = llvm::ELF::STV_DEFAULT;
};

struct ScannedBitcodeSym {
  std::string name;
  uint64_t name_hash = 0;
  llvm::GlobalValue::GUID guid = 0;
  bool ir_name_empty = false;
  bool is_undefined = false;
  SymStrength strength = SymStrength::Strong;
  bool is_used = false;
  bool is_libcall = false;
  llvm::GlobalValue::VisibilityTypes visibility =
      llvm::GlobalValue::DefaultVisibility;
  std::string section_name;
  int32_t comdat_idx = -1;
  uint64_t common_size = 0;
};

struct ArchiveSymEntry {
  std::string name;
  uint64_t name_hash = 0;
  size_t member_idx = 0;
};

struct ScannedArchiveMember {
  std::vector<ScannedElfSym> syms;
  std::vector<ComdatGroup> comdat_groups;
};

struct ScannedFile {
  ScannedFileKind kind = ScannedFileKind::ElfObject;
  std::string path;

  // Used for ElfObject and ElfShared.
  std::vector<ScannedElfSym> elf_syms;

  // Used for ElfObject and Bitcode.
  std::vector<ComdatGroup> comdat_groups;

  // Used for Bitcode.
  std::unique_ptr<llvm::MemoryBuffer> bc_buffer;
  std::optional<CachedSummaryModule> cached_summary;
  std::string bc_target_triple;
  std::vector<ScannedBitcodeSym> bc_syms;

  // Used for Archive.
  std::unique_ptr<llvm::MemoryBuffer> ar_buffer;
  std::unique_ptr<llvm::object::Archive> archive;
  std::vector<llvm::object::Archive::Child> ar_unique_members;
  std::vector<ArchiveSymEntry> ar_symtab;
  std::vector<ScannedArchiveMember> whole_archive_members;
};

struct ScannedInput {
  int status = kExitOk;
  std::string err;
  std::vector<ScannedFile> files;
};

// Strips /* ... */ block comments and # ... line comments, replacing them with
// spaces so adjacent tokens never merge. Returns kExitUnsupported on unclosed
// block comments.
int strip_script_comments(llvm::StringRef raw,
                          std::string &out,
                          const std::string &path,
                          std::string &err) {
  out.clear();
  out.reserve(raw.size());
  size_t i = 0;
  const size_t n = raw.size();
  bool in_quotes = false;

  while (i < n) {
    char c = raw[i];
    if (in_quotes) {
      out.push_back(c);
      if (c == '"') {
        in_quotes = false;
      }
      ++i;
      continue;
    }

    if (c == '"') {
      in_quotes = true;
      out.push_back(c);
      ++i;
      continue;
    }

    if (c == '/' && i + 1 < n && raw[i + 1] == '*') {
      i += 2;
      bool closed = false;
      while (i + 1 < n) {
        if (raw[i] == '*' && raw[i + 1] == '/') {
          i += 2;
          closed = true;
          break;
        }
        ++i;
      }
      if (!closed) {
        err = "unclosed /* comment in script '" + path + "'";
        return kExitUnsupported;
      }
      out.push_back(' ');
      continue;
    }

    if (c == '#') {
      while (i < n && raw[i] != '\n') {
        ++i;
      }
      out.push_back(' ');
      continue;
    }

    out.push_back(c);
    ++i;
  }

  return kExitOk;
}

bool contains_glob_chars(llvm::StringRef s) {
  return s.find_first_of("*?[]") != llvm::StringRef::npos;
}

// Parses simple rustc anonymous version scripts:
//   { [global: <ident>; ...] [local: *;]; };
// Any named version node, extern "C++" block, nested {, or non-* glob returns
// kExitUnsupported (2).
int parse_version_script(const std::string &path,
                         VersionScriptInfo &out,
                         std::string &err) {
  out = VersionScriptInfo{};
  if (path.empty()) {
    return kExitOk;
  }

  auto buf_or_err = llvm::MemoryBuffer::getFile(path);
  if (std::error_code ec = buf_or_err.getError()) {
    err = "failed to read version script '" + path + "': " + ec.message();
    return kExitError;
  }

  std::string stripped;
  int rc = strip_script_comments((*buf_or_err)->getBuffer(), stripped, path, err);
  if (rc != kExitOk) {
    return rc;
  }

  struct Token {
    std::string text;
    bool quoted = false;
  };
  std::vector<Token> tokens;

  size_t i = 0;
  const size_t n = stripped.size();
  while (i < n) {
    unsigned char uc = static_cast<unsigned char>(stripped[i]);
    if (std::isspace(uc)) {
      ++i;
      continue;
    }
    char c = stripped[i];
    if (c == '{' || c == '}' || c == ';' || c == ':') {
      tokens.push_back({std::string(1, c), false});
      ++i;
      continue;
    }
    if (c == '"') {
      // Quoted strings in version scripts (e.g. extern "C++") are unsupported.
      err = "unsupported quoted token in version script '" + path + "'";
      return kExitUnsupported;
    }
    size_t start = i;
    while (i < n) {
      unsigned char ch = static_cast<unsigned char>(stripped[i]);
      if (std::isspace(ch) || ch == '{' || ch == '}' || ch == ';' ||
          ch == ':' || ch == '"') {
        break;
      }
      ++i;
    }
    tokens.push_back({stripped.substr(start, i - start), false});
  }

  size_t pos = 0;
  if (pos >= tokens.size() || tokens[pos].text != "{") {
    err = "unsupported version script '" + path +
          "': expected anonymous '{ ... };'";
    return kExitUnsupported;
  }
  ++pos;

  enum class Section { None, Global, Local };
  Section sec = Section::None;
  bool saw_global = false;
  bool saw_local = false;
  bool saw_local_star = false;

  while (pos < tokens.size() && tokens[pos].text != "}") {
    const std::string &tok = tokens[pos].text;
    if (tok == "{" || tok == "extern") {
      err = "unsupported construct '" + tok + "' in version script '" + path +
            "'";
      return kExitUnsupported;
    }

    if (pos + 1 < tokens.size() && tokens[pos + 1].text == ":") {
      if (tok == "global") {
        if (saw_global || saw_local) {
          err = "unsupported section order in version script '" + path + "'";
          return kExitUnsupported;
        }
        sec = Section::Global;
        saw_global = true;
        pos += 2;
        continue;
      } else if (tok == "local") {
        if (saw_local) {
          err = "duplicate 'local:' in version script '" + path + "'";
          return kExitUnsupported;
        }
        sec = Section::Local;
        saw_local = true;
        pos += 2;
        continue;
      } else {
        err = "unsupported label '" + tok + "' in version script '" + path +
              "'";
        return kExitUnsupported;
      }
    }

    if (sec == Section::None) {
      err = "unexpected token '" + tok + "' outside global/local in '" + path +
            "'";
      return kExitUnsupported;
    }

    if (sec == Section::Global) {
      if (tok == ";") {
        ++pos;
        continue;
      }
      if (pos + 1 >= tokens.size() || tokens[pos + 1].text != ";") {
        err = "expected ';' after symbol '" + tok + "' in version script '" +
              path + "'";
        return kExitUnsupported;
      }
      if (tok == "*") {
        out.export_all = true;
      } else if (contains_glob_chars(tok)) {
        err = "unsupported glob pattern '" + tok + "' in version script '" +
              path + "'";
        return kExitUnsupported;
      } else {
        out.globals.insert(tok);
      }
      pos += 2;
    } else { // Section::Local
      if (tok != "*" || saw_local_star) {
        err = "unsupported local entry '" + tok + "' in version script '" +
              path + "'";
        return kExitUnsupported;
      }
      if (pos + 1 >= tokens.size() || tokens[pos + 1].text != ";") {
        err = "expected ';' after 'local: *' in version script '" + path + "'";
        return kExitUnsupported;
      }
      saw_local_star = true;
      pos += 2;
    }
  }

  if (pos >= tokens.size() || tokens[pos].text != "}") {
    err = "unclosed '{' in version script '" + path + "'";
    return kExitUnsupported;
  }
  ++pos;

  if (pos >= tokens.size() || tokens[pos].text != ";") {
    err = "expected ';' after '}' in version script '" + path + "'";
    return kExitUnsupported;
  }
  ++pos;

  if (pos != tokens.size() || (!saw_global && !saw_local)) {
    err = "unsupported trailing or empty body in version script '" + path +
          "'";
    return kExitUnsupported;
  }

  if (saw_local && !saw_local_star) {
    err = "empty 'local:' section in version script '" + path + "'";
    return kExitUnsupported;
  }

  out.has_script = true;
  out.has_local_star = saw_local_star;
  return kExitOk;
}

template <class Fn>
int dispatch_elf_object(const llvm::object::ELFObjectFileBase *elf_obj,
                        const std::string &path,
                        std::string &err,
                        Fn &&fn) {
  if (const auto *e =
          llvm::dyn_cast<llvm::object::ELF64LEObjectFile>(elf_obj)) {
    return fn(*e);
  }
  if (const auto *e =
          llvm::dyn_cast<llvm::object::ELF32LEObjectFile>(elf_obj)) {
    return fn(*e);
  }
  if (const auto *e =
          llvm::dyn_cast<llvm::object::ELF64BEObjectFile>(elf_obj)) {
    return fn(*e);
  }
  if (const auto *e =
          llvm::dyn_cast<llvm::object::ELF32BEObjectFile>(elf_obj)) {
    return fn(*e);
  }
  err = "unsupported ELF class/endianness in '" + path + "'";
  return kExitUnsupported;
}

template <class ELFT>
int extract_elf_relocatable_impl(
    const llvm::object::ELFObjectFile<ELFT> &elf_obj,
    const std::string &path,
    std::vector<ScannedElfSym> &out_syms,
    std::vector<ComdatGroup> &out_comdat_groups,
    std::string &err) {
  const llvm::object::ELFFile<ELFT> &ElfFile = elf_obj.getELFFile();
  auto secs_or_err = ElfFile.sections();
  if (!secs_or_err) {
    err = "failed reading ELF sections in '" + path +
          "': " + llvm::toString(secs_or_err.takeError());
    return kExitError;
  }
  const auto &secs = *secs_or_err;

  const typename ELFT::Shdr *symtab_sec = nullptr;
  const typename ELFT::Shdr *shndx_sec = nullptr;
  for (const auto &sec : secs) {
    if (sec.sh_type == llvm::ELF::SHT_SYMTAB && !symtab_sec) {
      symtab_sec = &sec;
    } else if (sec.sh_type == llvm::ELF::SHT_SYMTAB_SHNDX && !shndx_sec) {
      shndx_sec = &sec;
    }
  }
  if (!symtab_sec) {
    return kExitOk;
  }

  auto syms_or_err = ElfFile.symbols(symtab_sec);
  if (!syms_or_err) {
    err = "failed reading ELF symbol table in '" + path +
          "': " + llvm::toString(syms_or_err.takeError());
    return kExitError;
  }
  const auto syms = *syms_or_err;

  auto strtab_or_err = ElfFile.getStringTableForSymtab(*symtab_sec, secs);
  if (!strtab_or_err) {
    err = "failed reading ELF string table in '" + path +
          "': " + llvm::toString(strtab_or_err.takeError());
    return kExitError;
  }
  llvm::StringRef strtab = *strtab_or_err;

  llvm::ArrayRef<typename ELFT::Word> shndx_arr;
  if (shndx_sec) {
    auto shndx_or_err = ElfFile.getSHNDXTable(*shndx_sec, secs);
    if (!shndx_or_err) {
      err = "failed reading SHT_SYMTAB_SHNDX in '" + path +
            "': " + llvm::toString(shndx_or_err.takeError());
      return kExitError;
    }
    shndx_arr = *shndx_or_err;
  }
  llvm::object::DataRegion<typename ELFT::Word> shndx_table(shndx_arr);

  llvm::DenseMap<uint32_t, int32_t> sec_to_comdat;
  for (const auto &sec : secs) {
    if (sec.sh_type != llvm::ELF::SHT_GROUP) {
      continue;
    }
    auto entries_or_err =
        ElfFile.template getSectionContentsAsArray<typename ELFT::Word>(sec);
    if (!entries_or_err) {
      err = "failed reading SHT_GROUP in '" + path +
            "': " + llvm::toString(entries_or_err.takeError());
      return kExitError;
    }
    llvm::ArrayRef<typename ELFT::Word> entries = *entries_or_err;
    if (entries.empty()) {
      continue;
    }
    if ((entries[0] & llvm::ELF::GRP_COMDAT) == 0) {
      continue;
    }

    if (sec.sh_link >= secs.size()) {
      err = "invalid SHT_GROUP sh_link in '" + path + "'";
      return kExitError;
    }
    const auto &group_symtab_sec = secs[sec.sh_link];
    typename ELFT::SymRange group_syms = syms;
    llvm::StringRef group_strtab = strtab;
    if (&group_symtab_sec != symtab_sec) {
      auto gsyms_or_err = ElfFile.symbols(&group_symtab_sec);
      if (!gsyms_or_err) {
        err = "failed reading SHT_GROUP symbol table in '" + path +
              "': " + llvm::toString(gsyms_or_err.takeError());
        return kExitError;
      }
      group_syms = *gsyms_or_err;
      auto gstr_or_err =
          ElfFile.getStringTableForSymtab(group_symtab_sec, secs);
      if (!gstr_or_err) {
        err = "failed reading SHT_GROUP string table in '" + path +
              "': " + llvm::toString(gstr_or_err.takeError());
        return kExitError;
      }
      group_strtab = *gstr_or_err;
    }

    if (sec.sh_info >= group_syms.size()) {
      err = "invalid SHT_GROUP sh_info symbol index in '" + path + "'";
      return kExitError;
    }
    auto sig_or_err = group_syms[sec.sh_info].getName(group_strtab);
    if (!sig_or_err) {
      err = "failed reading SHT_GROUP signature symbol name in '" + path +
            "': " + llvm::toString(sig_or_err.takeError());
      return kExitError;
    }

    int32_t group_idx = static_cast<int32_t>(out_comdat_groups.size());
    std::string sig_name = sig_or_err->str();
    const uint64_t sig_hash = llvm::xxh3_64bits(sig_name);
    out_comdat_groups.push_back(
        ComdatGroup{std::move(sig_name), /*no_deduplicate=*/false, sig_hash});
    for (size_t k = 1; k < entries.size(); ++k) {
      sec_to_comdat.try_emplace(static_cast<uint32_t>(entries[k]), group_idx);
    }
  }

  for (size_t i = 1; i < syms.size(); ++i) {
    const typename ELFT::Sym &sym = syms[i];
    if (sym.getBinding() == llvm::ELF::STB_LOCAL) {
      continue;
    }

    auto name_or_err = sym.getName(strtab);
    if (!name_or_err) {
      err = "failed reading ELF symbol name in '" + path +
            "': " + llvm::toString(name_or_err.takeError());
      return kExitError;
    }
    if (name_or_err->empty()) {
      continue;
    }

    ScannedElfSym entry;
    entry.name.assign(name_or_err->data(), name_or_err->size());
    entry.name_hash = llvm::xxh3_64bits(*name_or_err);
    entry.is_undefined = sym.isUndefined();
    const bool is_common = sym.isCommon();
    entry.is_absolute = sym.isAbsolute();
    if (is_common) {
      entry.strength = SymStrength::Common;
      entry.common_size = static_cast<uint64_t>(sym.st_size);
    } else if (sym.getBinding() == llvm::ELF::STB_WEAK ||
               sym.getBinding() == llvm::ELF::STB_GNU_UNIQUE) {
      entry.strength = SymStrength::Weak;
    } else {
      entry.strength = SymStrength::Strong;
    }
    entry.visibility = sym.getVisibility();

    if (!entry.is_undefined && !is_common && !entry.is_absolute &&
        !sec_to_comdat.empty()) {
      auto sec_idx_or_err = ElfFile.getSectionIndex(sym, syms, shndx_table);
      if (!sec_idx_or_err) {
        err = "failed reading ELF symbol section index in '" + path +
              "': " + llvm::toString(sec_idx_or_err.takeError());
        return kExitError;
      }
      if (auto it = sec_to_comdat.find(*sec_idx_or_err);
          it != sec_to_comdat.end()) {
        entry.comdat_group_idx = it->second;
      }
    }

    out_syms.push_back(std::move(entry));
  }
  return kExitOk;
}

template <class ELFT>
int extract_elf_shared_impl(const llvm::object::ELFObjectFile<ELFT> &elf_obj,
                            const std::string &path,
                            std::vector<ScannedElfSym> &out_syms,
                            std::string &err) {
  const llvm::object::ELFFile<ELFT> &ElfFile = elf_obj.getELFFile();
  auto secs_or_err = ElfFile.sections();
  if (!secs_or_err) {
    err = "failed reading ELF sections in '" + path +
          "': " + llvm::toString(secs_or_err.takeError());
    return kExitError;
  }
  const auto &secs = *secs_or_err;

  const typename ELFT::Shdr *dynsym_sec = nullptr;
  const typename ELFT::Shdr *versym_sec = nullptr;
  const typename ELFT::Shdr *verdef_sec = nullptr;
  const typename ELFT::Shdr *verneed_sec = nullptr;
  for (const auto &sec : secs) {
    switch (sec.sh_type) {
    case llvm::ELF::SHT_DYNSYM:
      if (!dynsym_sec) {
        dynsym_sec = &sec;
      }
      break;
    case llvm::ELF::SHT_GNU_versym:
      if (!versym_sec) {
        versym_sec = &sec;
      }
      break;
    case llvm::ELF::SHT_GNU_verdef:
      if (!verdef_sec) {
        verdef_sec = &sec;
      }
      break;
    case llvm::ELF::SHT_GNU_verneed:
      if (!verneed_sec) {
        verneed_sec = &sec;
      }
      break;
    default:
      break;
    }
  }

  if (!dynsym_sec) {
    return kExitOk;
  }

  auto syms_or_err = ElfFile.symbols(dynsym_sec);
  if (!syms_or_err) {
    err = "failed reading SHT_DYNSYM in '" + path +
          "': " + llvm::toString(syms_or_err.takeError());
    return kExitError;
  }
  const auto syms = *syms_or_err;
  if (syms.size() <= 1) {
    return kExitOk;
  }

  auto strtab_or_err = ElfFile.getStringTableForSymtab(*dynsym_sec, secs);
  if (!strtab_or_err) {
    err = "failed reading dynamic string table in '" + path +
          "': " + llvm::toString(strtab_or_err.takeError());
    return kExitError;
  }
  llvm::StringRef strtab = *strtab_or_err;

  llvm::ArrayRef<typename ELFT::Versym> versym;
  llvm::SmallVector<std::optional<llvm::object::VersionEntry>, 0> version_map;
  if (versym_sec) {
    auto versym_or_err =
        ElfFile.template getSectionContentsAsArray<typename ELFT::Versym>(
            *versym_sec);
    if (!versym_or_err) {
      err = "failed reading SHT_GNU_versym in '" + path +
            "': " + llvm::toString(versym_or_err.takeError());
      return kExitError;
    }
    versym = *versym_or_err;
    if (versym.size() != syms.size()) {
      err = "SHT_GNU_versym size mismatch with SHT_DYNSYM in '" + path + "'";
      return kExitError;
    }
    auto vmap_or_err = ElfFile.loadVersionMap(verneed_sec, verdef_sec);
    if (!vmap_or_err) {
      err = "failed loading ELF version map in '" + path +
            "': " + llvm::toString(vmap_or_err.takeError());
      return kExitError;
    }
    version_map = std::move(*vmap_or_err);
  }

  for (size_t i = 1; i < syms.size(); ++i) {
    const typename ELFT::Sym &sym = syms[i];
    if (sym.getBinding() == llvm::ELF::STB_LOCAL) {
      continue;
    }

    auto name_or_err = sym.getName(strtab);
    if (!name_or_err) {
      err = "failed reading dynamic symbol name in '" + path +
            "': " + llvm::toString(name_or_err.takeError());
      return kExitError;
    }
    if (name_or_err->empty()) {
      continue;
    }

    ScannedElfSym base;
    base.is_undefined = sym.isUndefined();
    if (sym.isCommon()) {
      base.strength = SymStrength::Common;
    } else if (sym.getBinding() == llvm::ELF::STB_WEAK ||
               sym.getBinding() == llvm::ELF::STB_GNU_UNIQUE) {
      base.strength = SymStrength::Weak;
    } else {
      base.strength = SymStrength::Strong;
    }
    base.visibility = sym.getVisibility();

    const bool has_versym = !versym.empty();
    const uint16_t ver =
        has_versym ? static_cast<uint16_t>(versym[i].vs_index)
                   : static_cast<uint16_t>(llvm::ELF::VER_NDX_GLOBAL);

    if (base.is_undefined) {
      if (!has_versym || ver == llvm::ELF::VER_NDX_LOCAL ||
          ver == llvm::ELF::VER_NDX_GLOBAL) {
        base.name.assign(name_or_err->data(), name_or_err->size());
        out_syms.push_back(std::move(base));
      } else {
        bool is_default = false;
        auto ver_or_err = ElfFile.getSymbolVersionByIndex(ver, is_default,
                                                          version_map, std::nullopt);
        if (!ver_or_err) {
          err = "failed resolving dynamic symbol version for '" +
                name_or_err->str() + "' in '" + path +
                "': " + llvm::toString(ver_or_err.takeError());
          return kExitError;
        }
        if (!ver_or_err->empty()) {
          base.name = (llvm::Twine(*name_or_err) + "@" + *ver_or_err).str();
        } else {
          base.name.assign(name_or_err->data(), name_or_err->size());
        }
        out_syms.push_back(std::move(base));
      }
      continue;
    }

    // Defined symbol in SHT_DYNSYM.
    if (has_versym && ver == llvm::ELF::VER_NDX_LOCAL) {
      continue;
    }
    if (!has_versym || ver == llvm::ELF::VER_NDX_GLOBAL) {
      base.name.assign(name_or_err->data(), name_or_err->size());
      out_syms.push_back(std::move(base));
      continue;
    }

    bool is_default = false;
    auto ver_or_err = ElfFile.getSymbolVersionByIndex(ver, is_default,
                                                      version_map, std::nullopt);
    if (!ver_or_err) {
      err = "failed resolving dynamic symbol version for '" +
            name_or_err->str() + "' in '" + path +
            "': " + llvm::toString(ver_or_err.takeError());
      return kExitError;
    }
    if (!ver_or_err->empty()) {
      ScannedElfSym versioned = base;
      versioned.name = (llvm::Twine(*name_or_err) + "@" + *ver_or_err).str();
      out_syms.push_back(std::move(versioned));
      if (is_default) {
        base.name.assign(name_or_err->data(), name_or_err->size());
        out_syms.push_back(std::move(base));
      }
    } else {
      base.name.assign(name_or_err->data(), name_or_err->size());
      out_syms.push_back(std::move(base));
    }
  }
  return kExitOk;
}

int parse_elf_relocatable_mem(llvm::MemoryBufferRef mb,
                              const std::string &path,
                              std::vector<ScannedElfSym> &out_syms,
                              std::vector<ComdatGroup> &out_comdat_groups,
                              std::string &err) {
  llvm::Expected<std::unique_ptr<llvm::object::ObjectFile>> obj_or_err =
      llvm::object::ObjectFile::createELFObjectFile(mb);
  if (!obj_or_err) {
    err = "failed parsing ELF object '" + path +
          "': " + llvm::toString(obj_or_err.takeError());
    return kExitError;
  }

  auto *elf_obj =
      llvm::dyn_cast<llvm::object::ELFObjectFileBase>(obj_or_err->get());
  if (!elf_obj) {
    err = "expected ELF object in '" + path + "'";
    return kExitError;
  }

  // Note: Without --fat-lto-objects (which shardc's manifest builder rejects),
  // lld/ELF ignores embedded .llvmbc / .llvm.lto sections in ELF objects (e.g.,
  // Rust sysroot libstd/libcompiler_builtins .rlib members) and links them as
  // normal native ELF relocatable objects.
  return dispatch_elf_object(elf_obj, path, err, [&](const auto &typed_elf) {
    return extract_elf_relocatable_impl(typed_elf, path, out_syms,
                                        out_comdat_groups, err);
  });
}

int parse_elf_shared_mem(llvm::MemoryBufferRef mb,
                         const std::string &path,
                         std::vector<ScannedElfSym> &out_syms,
                         std::string &err) {
  llvm::Expected<std::unique_ptr<llvm::object::ObjectFile>> obj_or_err =
      llvm::object::ObjectFile::createELFObjectFile(mb);
  if (!obj_or_err) {
    err = "failed parsing ELF shared object '" + path +
          "': " + llvm::toString(obj_or_err.takeError());
    return kExitError;
  }

  auto *elf_obj =
      llvm::dyn_cast<llvm::object::ELFObjectFileBase>(obj_or_err->get());
  if (!elf_obj) {
    err = "expected ELF shared object in '" + path + "'";
    return kExitError;
  }

  int rc = dispatch_elf_object(elf_obj, path, err, [&](const auto &typed_elf) {
    return extract_elf_shared_impl(typed_elf, path, out_syms, err);
  });
  if (rc == kExitOk) {
    for (auto &s : out_syms) {
      s.name_hash = llvm::xxh3_64bits(s.name);
    }
  }
  return rc;
}

int parse_archive_member(const llvm::object::Archive::Child &child,
                         const std::string &archive_path,
                         std::vector<ScannedElfSym> &out_syms,
                         std::vector<ComdatGroup> &out_comdat_groups,
                         std::string &err) {
  llvm::Expected<llvm::MemoryBufferRef> mb_or_err = child.getMemoryBufferRef();
  if (!mb_or_err) {
    err = "failed reading member from archive '" + archive_path +
          "': " + llvm::toString(mb_or_err.takeError());
    return kExitError;
  }

  std::string member_label = archive_path;
  if (llvm::Expected<llvm::StringRef> name_or_err = child.getName()) {
    member_label += "(" + name_or_err->str() + ")";
  } else {
    llvm::consumeError(name_or_err.takeError());
  }

  llvm::file_magic magic = llvm::identify_magic(mb_or_err->getBuffer());
  if (magic != llvm::file_magic::elf_relocatable) {
    err = "non-ELF archive member '" + member_label + "' is unsupported";
    return kExitUnsupported;
  }

  return parse_elf_relocatable_mem(*mb_or_err, member_label, out_syms,
                                   out_comdat_groups, err);
}

int scan_file_recursive(const std::string &path,
                        const std::string &canonical_path,
                        const std::string &blake3_digest,
                        const std::string &manifest_triple,
                        const std::string &summary_cache_dir,
                        bool whole_archive,
                        bool allow_bitcode,
                        int script_depth,
                        std::vector<ScannedFile> &out_files,
                        std::atomic<size_t> *cache_hits,
                        std::atomic<size_t> *cache_misses,
                        std::string &err);

struct ScriptToken {
  std::string text;
  bool quoted = false;
};

int tokenize_linker_script(llvm::StringRef stripped,
                           const std::string &path,
                           std::vector<ScriptToken> &tokens,
                           std::string &err) {
  tokens.clear();
  size_t i = 0;
  const size_t n = stripped.size();

  while (i < n) {
    unsigned char uc = static_cast<unsigned char>(stripped[i]);
    if (std::isspace(uc)) {
      ++i;
      continue;
    }
    char c = stripped[i];
    if (c == '(' || c == ')' || c == ',') {
      tokens.push_back({std::string(1, c), false});
      ++i;
      continue;
    }
    if (c == '"') {
      ++i;
      size_t start = i;
      while (i < n && stripped[i] != '"') {
        ++i;
      }
      if (i >= n) {
        err = "unclosed string literal in linker script '" + path + "'";
        return kExitUnsupported;
      }
      tokens.push_back(
          {std::string(stripped.data() + start, i - start), true});
      ++i;
      continue;
    }
    size_t start = i;
    while (i < n) {
      unsigned char ch = static_cast<unsigned char>(stripped[i]);
      if (std::isspace(ch) || ch == '(' || ch == ')' || ch == ',' ||
          ch == '"') {
        break;
      }
      ++i;
    }
    tokens.push_back({std::string(stripped.data() + start, i - start), false});
  }
  return kExitOk;
}

int parse_script_group_items(const std::vector<ScriptToken> &tokens,
                             size_t &pos,
                             const std::filesystem::path &script_dir,
                             const std::string &script_path,
                             const std::string &manifest_triple,
                             bool whole_archive,
                             int script_depth,
                             int nested_depth,
                             std::vector<ScannedFile> &out_files,
                             std::string &err) {
  if (nested_depth > kMaxLinkerScriptDepth) {
    err = "linker script AS_NEEDED nesting depth exceeded in '" + script_path +
          "'";
    return kExitUnsupported;
  }
  if (pos >= tokens.size() || tokens[pos].quoted || tokens[pos].text != "(") {
    err = "expected '(' in linker script '" + script_path + "'";
    return kExitUnsupported;
  }
  ++pos;

  while (pos < tokens.size()) {
    const ScriptToken &tok = tokens[pos];
    if (!tok.quoted && tok.text == ")") {
      ++pos;
      return kExitOk;
    }
    if (!tok.quoted && tok.text == ",") {
      ++pos;
      continue;
    }
    if (!tok.quoted && tok.text == "AS_NEEDED") {
      ++pos;
      int rc = parse_script_group_items(
          tokens, pos, script_dir, script_path, manifest_triple, whole_archive,
          script_depth, nested_depth + 1, out_files, err);
      if (rc != kExitOk) {
        return rc;
      }
      continue;
    }
    if (!tok.quoted && tok.text == "(") {
      err = "unexpected '(' in linker script '" + script_path + "'";
      return kExitUnsupported;
    }

    if (tok.text.empty() || tok.text == "-l" ||
        llvm::StringRef(tok.text).starts_with("-l")) {
      err = "unsupported linker script token '" + tok.text + "' in '" +
            script_path + "'";
      return kExitUnsupported;
    }

    std::filesystem::path target_path(tok.text);
    if (target_path.is_relative() && !script_dir.empty()) {
      target_path = (script_dir / target_path).lexically_normal();
    }

    int rc = scan_file_recursive(
        target_path.string(), /*canonical_path=*/"", /*blake3_digest=*/"",
        manifest_triple, /*summary_cache_dir=*/"", whole_archive,
        /*allow_bitcode=*/false, script_depth + 1, out_files,
        /*cache_hits=*/nullptr, /*cache_misses=*/nullptr, err);
    if (rc != kExitOk) {
      return rc;
    }
    ++pos;
  }

  err = "unclosed '(' in linker script '" + script_path + "'";
  return kExitUnsupported;
}

int scan_linker_script(llvm::StringRef raw,
                       const std::string &path,
                       const std::string &manifest_triple,
                       bool whole_archive,
                       int script_depth,
                       std::vector<ScannedFile> &out_files,
                       std::string &err) {
  if (script_depth > kMaxLinkerScriptDepth) {
    err = "linker script recursion depth exceeded at '" + path + "'";
    return kExitUnsupported;
  }
  if (raw.find('\0') != llvm::StringRef::npos) {
    err = "unrecognized binary file format '" + path + "'";
    return kExitUnsupported;
  }

  std::string stripped;
  int rc = strip_script_comments(raw, stripped, path, err);
  if (rc != kExitOk) {
    return rc;
  }

  std::vector<ScriptToken> tokens;
  rc = tokenize_linker_script(stripped, path, tokens, err);
  if (rc != kExitOk) {
    return rc;
  }
  if (tokens.empty()) {
    err = "empty or unrecognized linker script '" + path + "'";
    return kExitUnsupported;
  }

  std::filesystem::path script_dir = std::filesystem::path(path).parent_path();
  size_t pos = 0;
  bool saw_directive = false;

  while (pos < tokens.size()) {
    const ScriptToken &tok = tokens[pos];
    if (!tok.quoted && tok.text == ";") {
      ++pos;
      continue;
    }
    if (!tok.quoted && tok.text == "OUTPUT_FORMAT") {
      saw_directive = true;
      ++pos;
      if (pos >= tokens.size() || tokens[pos].quoted ||
          tokens[pos].text != "(") {
        err = "expected '(' after OUTPUT_FORMAT in '" + path + "'";
        return kExitUnsupported;
      }
      int paren_depth = 0;
      while (pos < tokens.size()) {
        if (!tokens[pos].quoted && tokens[pos].text == "(") {
          ++paren_depth;
        } else if (!tokens[pos].quoted && tokens[pos].text == ")") {
          --paren_depth;
          if (paren_depth == 0) {
            ++pos;
            break;
          }
        }
        ++pos;
      }
      if (paren_depth != 0) {
        err = "unclosed OUTPUT_FORMAT in '" + path + "'";
        return kExitUnsupported;
      }
      continue;
    }

    if (!tok.quoted && (tok.text == "GROUP" || tok.text == "INPUT")) {
      saw_directive = true;
      ++pos;
      rc = parse_script_group_items(tokens, pos, script_dir, path,
                                    manifest_triple, whole_archive,
                                    script_depth, /*nested_depth=*/0,
                                    out_files, err);
      if (rc != kExitOk) {
        return rc;
      }
      continue;
    }

    err = "unsupported linker script directive '" + tok.text + "' in '" +
          path + "'";
    return kExitUnsupported;
  }

  if (!saw_directive) {
    err = "no supported directives in linker script '" + path + "'";
    return kExitUnsupported;
  }
  return kExitOk;
}

int scan_file_recursive(const std::string &path,
                        const std::string &canonical_path,
                        const std::string &blake3_digest,
                        const std::string &manifest_triple,
                        const std::string &summary_cache_dir,
                        bool whole_archive,
                        bool allow_bitcode,
                        int script_depth,
                        std::vector<ScannedFile> &out_files,
                        std::atomic<size_t> *cache_hits,
                        std::atomic<size_t> *cache_misses,
                        std::string &err) {
  const bool can_use_cache = allow_bitcode && script_depth == 0 &&
                             !summary_cache_dir.empty() &&
                             is_valid_blake3_hex(blake3_digest);
  if (can_use_cache) {
    CachedBitcodeData cached;
    if (try_load_summary_cache_entry(summary_cache_dir, blake3_digest,
                                     canonical_path, manifest_triple,
                                     cached)) {
      ScannedFile file;
      file.kind = ScannedFileKind::Bitcode;
      file.path = path;
      file.bc_target_triple = std::move(cached.target_triple);
      file.comdat_groups.reserve(cached.comdat_groups.size());
      for (CachedComdatGroup &grp : cached.comdat_groups) {
        const uint64_t h = llvm::xxh3_64bits(grp.name);
        file.comdat_groups.push_back(
            ComdatGroup{std::move(grp.name), grp.no_deduplicate, h});
      }
      file.bc_syms.reserve(cached.syms.size());
      for (CachedBitcodeSym &cs : cached.syms) {
        ScannedBitcodeSym s;
        s.name = std::move(cs.name);
        s.name_hash = llvm::xxh3_64bits(s.name);
        s.guid = cs.guid;
        s.ir_name_empty = cs.ir_name_empty;
        s.is_undefined = cs.is_undefined;
        s.strength = static_cast<SymStrength>(cs.strength);
        s.is_used = cs.is_used;
        s.is_libcall = cs.is_libcall;
        s.visibility =
            static_cast<llvm::GlobalValue::VisibilityTypes>(cs.visibility);
        s.section_name = std::move(cs.section_name);
        s.comdat_idx = cs.comdat_idx;
        s.common_size = cs.common_size;
        file.bc_syms.push_back(std::move(s));
      }
      file.cached_summary = std::move(cached.summary);
      out_files.push_back(std::move(file));
      if (cache_hits) {
        cache_hits->fetch_add(1, std::memory_order_relaxed);
      }
      return kExitOk;
    }
  }

  auto buf_or_err = llvm::MemoryBuffer::getFile(path);
  if (std::error_code ec = buf_or_err.getError()) {
    err = "failed to read input file '" + path + "': " + ec.message();
    if (script_depth > 0 && ec == std::errc::no_such_file_or_directory) {
      return kExitUnsupported;
    }
    return kExitError;
  }
  std::unique_ptr<llvm::MemoryBuffer> buf = std::move(*buf_or_err);
  llvm::file_magic magic = llvm::identify_magic(buf->getBuffer());

  if (magic == llvm::file_magic::bitcode) {
    if (!allow_bitcode) {
      err = "bitcode file '" + path + "' inside linker script is unsupported";
      return kExitUnsupported;
    }

    llvm::Expected<llvm::BitcodeFileContents> contents_or_err =
        llvm::getBitcodeFileContents(buf->getMemBufferRef());
    if (!contents_or_err) {
      err = "failed reading bitcode file contents '" + path +
            "': " + llvm::toString(contents_or_err.takeError());
      return kExitError;
    }
    if (contents_or_err->Mods.size() != 1) {
      err = "multi-module bitcode '" + path + "' is unsupported";
      return kExitUnsupported;
    }

    llvm::Expected<llvm::BitcodeLTOInfo> lto_info_or_err =
        contents_or_err->Mods[0].getLTOInfo();
    if (!lto_info_or_err) {
      err = "failed reading LTO info for bitcode '" + path +
            "': " + llvm::toString(lto_info_or_err.takeError());
      return kExitError;
    }
    if (!lto_info_or_err->IsThinLTO || !lto_info_or_err->HasSummary ||
        lto_info_or_err->EnableSplitLTOUnit) {
      err = "non-ThinLTO bitcode '" + path + "' is unsupported";
      return kExitUnsupported;
    }

    llvm::Expected<std::unique_ptr<llvm::lto::InputFile>> input_or_err =
        llvm::lto::InputFile::create(buf->getMemBufferRef());
    if (!input_or_err) {
      err = "failed parsing bitcode '" + path +
            "': " + llvm::toString(input_or_err.takeError());
      return kExitError;
    }
    std::unique_ptr<llvm::lto::InputFile> input = std::move(*input_or_err);

    llvm::Triple tt(manifest_triple.empty()
                        ? input->getTargetTriple()
                        : llvm::StringRef(manifest_triple));
    llvm::TargetLibraryInfoImpl tlii(tt);
    llvm::TargetLibraryInfo tli(tlii);
    llvm::RTLIB::RuntimeLibcallsInfo libcalls(tt);

    ScannedFile file;
    file.kind = ScannedFileKind::Bitcode;
    file.path = path;
    file.bc_buffer = std::move(buf);
    file.bc_target_triple = input->getTargetTriple().str();
    for (const auto &entry : input->getComdatTable()) {
      file.comdat_groups.push_back(
          ComdatGroup{entry.first.str(),
                      entry.second == llvm::Comdat::NoDeduplicate,
                      llvm::xxh3_64bits(entry.first)});
    }
    file.bc_syms.reserve(input->symbols().size());

    // Parse the per-module ThinLTO summary up front in parallel so we capture
    // any explicit `!guid` overrides from the bitcode GUID table (matching
    // `LTO::addThinLTO`'s `IRSpecifiedGUIDs` map) AND avoid sequential re-parsing
    // in `thin_link.cpp`.
    if (can_use_cache && cache_misses) {
      cache_misses->fetch_add(1, std::memory_order_relaxed);
    }
    llvm::StringMap<llvm::GlobalValue::GUID> ir_specified_guids;
    llvm::ModuleSummaryIndex single_idx(/*HaveGVs=*/false);
    bool summary_read_ok = false;
    if (llvm::Error read_err = contents_or_err->Mods[0].readSummary(
            single_idx, canonical_path,
            [](llvm::StringRef) { return true; },
            [&](llvm::ValueInfo VI) {
              ir_specified_guids[VI.name()] = VI.getGUID();
            })) {
      llvm::consumeError(std::move(read_err));
    } else {
      summary_read_ok = true;
    }

    for (const llvm::lto::InputFile::Symbol &sym : input->symbols()) {
      ScannedBitcodeSym s;
      llvm::StringRef sym_name = sym.getName();
      s.name.assign(sym_name.data(), sym_name.size());
      s.name_hash = llvm::xxh3_64bits(sym_name);
      llvm::StringRef ir_name = sym.getIRName();
      s.ir_name_empty = ir_name.empty();
      if (ir_name.empty()) {
        s.guid = 0;
      } else {
        auto guid_it = ir_specified_guids.find(ir_name);
        if (guid_it != ir_specified_guids.end()) {
          s.guid = guid_it->second;
        } else {
          s.guid = llvm::GlobalValue::getGUIDAssumingExternalLinkage(
              llvm::GlobalValue::dropLLVMManglingEscape(ir_name));
        }
      }
      s.is_undefined = sym.isUndefined();
      if (sym.isCommon()) {
        s.strength = SymStrength::Common;
        s.common_size = sym.getCommonSize();
      } else if (sym.isWeak()) {
        s.strength = SymStrength::Weak;
      } else {
        s.strength = SymStrength::Strong;
      }
      s.is_used = sym.isUsed();
      s.is_libcall = sym.isLibcall(tli, libcalls);
      s.visibility = sym.getVisibility();
      llvm::StringRef sec_name = sym.getSectionName();
      s.section_name.assign(sec_name.data(), sec_name.size());
      s.comdat_idx = sym.getComdatIndex();
      file.bc_syms.push_back(std::move(s));
    }

    if (summary_read_ok) {
      CachedSummaryModule cached_summary;
      if (extract_cached_summary_module(single_idx, canonical_path,
                                        cached_summary)) {
        if (can_use_cache) {
          const std::string effective_triple =
              manifest_triple.empty() ? file.bc_target_triple : manifest_triple;
          CachedBitcodeData cached_data;
          cached_data.target_triple = file.bc_target_triple;
          cached_data.comdat_groups.reserve(file.comdat_groups.size());
          for (const ComdatGroup &grp : file.comdat_groups) {
            cached_data.comdat_groups.push_back(
                CachedComdatGroup{grp.name, grp.no_deduplicate});
          }
          cached_data.syms.reserve(file.bc_syms.size());
          for (const ScannedBitcodeSym &s : file.bc_syms) {
            CachedBitcodeSym cs;
            cs.name = s.name;
            cs.guid = s.guid;
            cs.ir_name_empty = s.ir_name_empty;
            cs.is_undefined = s.is_undefined;
            cs.strength = static_cast<uint8_t>(s.strength);
            cs.is_used = s.is_used;
            cs.is_libcall = s.is_libcall;
            cs.visibility = static_cast<uint8_t>(s.visibility);
            cs.section_name = s.section_name;
            cs.comdat_idx = s.comdat_idx;
            cs.common_size = s.common_size;
            cached_data.syms.push_back(std::move(cs));
          }
          cached_data.summary = std::move(cached_summary);
          (void)write_summary_cache_entry_atomic(
              summary_cache_dir, blake3_digest, canonical_path,
              effective_triple, cached_data);
          cached_summary = std::move(cached_data.summary);
        }
        file.cached_summary = std::move(cached_summary);
        input.reset();
        file.bc_buffer.reset();
      }
    }

    out_files.push_back(std::move(file));
    return kExitOk;
  }

  if (magic == llvm::file_magic::elf_relocatable) {
    ScannedFile file;
    file.kind = ScannedFileKind::ElfObject;
    file.path = path;
    int rc = parse_elf_relocatable_mem(buf->getMemBufferRef(), path,
                                       file.elf_syms, file.comdat_groups, err);
    if (rc != kExitOk) {
      return rc;
    }
    out_files.push_back(std::move(file));
    return kExitOk;
  }

  if (magic == llvm::file_magic::elf_shared_object) {
    ScannedFile file;
    file.kind = ScannedFileKind::ElfShared;
    file.path = path;
    int rc =
        parse_elf_shared_mem(buf->getMemBufferRef(), path, file.elf_syms, err);
    if (rc != kExitOk) {
      return rc;
    }
    out_files.push_back(std::move(file));
    return kExitOk;
  }

  if (magic == llvm::file_magic::archive) {
    llvm::Expected<std::unique_ptr<llvm::object::Archive>> arch_or_err =
        llvm::object::Archive::create(buf->getMemBufferRef());
    if (!arch_or_err) {
      err = "failed parsing archive '" + path +
            "': " + llvm::toString(arch_or_err.takeError());
      return kExitError;
    }
    std::unique_ptr<llvm::object::Archive> arch = std::move(*arch_or_err);
    if (!whole_archive && !arch->isEmpty() && !arch->hasSymbolTable()) {
      err = "archive '" + path + "' has no symbol table";
      return kExitUnsupported;
    }

    ScannedFile file;
    file.kind = ScannedFileKind::Archive;
    file.path = path;
    file.ar_buffer = std::move(buf);
    file.archive = std::move(arch);

    if (whole_archive) {
      llvm::Error child_err = llvm::Error::success();
      for (const llvm::object::Archive::Child &child :
           file.archive->children(child_err)) {
        ScannedArchiveMember member;
        int rc = parse_archive_member(child, path, member.syms,
                                      member.comdat_groups, err);
        if (rc != kExitOk) {
          if (child_err) {
            llvm::consumeError(std::move(child_err));
          }
          return rc;
        }
        file.whole_archive_members.push_back(std::move(member));
      }
      if (child_err) {
        err = "failed iterating archive '" + path +
              "': " + llvm::toString(std::move(child_err));
        return kExitError;
      }
    } else {
      llvm::DenseMap<uint64_t, size_t> offset_to_member_idx;
      for (const llvm::object::Archive::Symbol &sym :
           file.archive->symbols()) {
        llvm::Expected<llvm::object::Archive::Child> child_or_err =
            sym.getMember();
        if (!child_or_err) {
          err = "failed reading archive member for symbol '" +
                sym.getName().str() + "' in '" + path +
                "': " + llvm::toString(child_or_err.takeError());
          return kExitError;
        }
        uint64_t offset = child_or_err->getChildOffset();
        auto [it, inserted] = offset_to_member_idx.try_emplace(
            offset, file.ar_unique_members.size());
        if (inserted) {
          file.ar_unique_members.push_back(std::move(*child_or_err));
        }
        ArchiveSymEntry entry;
        llvm::StringRef sname = sym.getName();
        entry.name.assign(sname.data(), sname.size());
        entry.name_hash = llvm::xxh3_64bits(sname);
        entry.member_idx = it->second;
        file.ar_symtab.push_back(std::move(entry));
      }
    }

    out_files.push_back(std::move(file));
    return kExitOk;
  }

  if (magic != llvm::file_magic::unknown) {
    err = "unsupported input file format for '" + path + "'";
    return kExitUnsupported;
  }

  return scan_linker_script(buf->getBuffer(), path, manifest_triple,
                            whole_archive, script_depth, out_files, err);
}

struct SymState {
  OwnerKind owner_kind = OwnerKind::None;
  size_t owner_input_idx = kNoIndex;
  size_t owner_sym_idx = kNoIndex;
  SymStrength strength = SymStrength::None;
  uint8_t merged_visibility = llvm::ELF::STV_DEFAULT;
  uint64_t owner_common_size = 0;
  bool owner_is_absolute = false;
  size_t bc_partition = kNoIndex;

  bool has_strong_undef = false;
  bool referenced_by_native = false;
  bool visible_outside_summary = false;
  bool exported_to_dso = false;
  bool is_undefined_root = false;
};

struct LazyProvider {
  bool is_archive_member = false;
  size_t input_idx = 0;
  size_t file_idx = 0;
  size_t member_idx = 0;
};

struct WorklistItem {
  uint32_t triggering_sym_id = kNoSymId;
  LazyProvider provider;
  bool force = false;
};

struct ArchiveCacheKey {
  size_t input_idx = 0;
  size_t file_idx = 0;
  size_t member_idx = 0;

  bool operator==(const ArchiveCacheKey &other) const {
    return input_idx == other.input_idx && file_idx == other.file_idx &&
           member_idx == other.member_idx;
  }
};

struct ArchiveCacheKeyInfo {
  static ArchiveCacheKey getEmptyKey() {
    return {kNoIndex, kNoIndex, kNoIndex};
  }
  static ArchiveCacheKey getTombstoneKey() {
    return {kNoIndex - 1, kNoIndex - 1, kNoIndex - 1};
  }
  static unsigned getHashValue(const ArchiveCacheKey &k) {
    return llvm::hash_combine(k.input_idx, k.file_idx, k.member_idx);
  }
  static bool isEqual(const ArchiveCacheKey &a, const ArchiveCacheKey &b) {
    return a == b;
  }
};

int visibility_rank(uint8_t vis) {
  switch (vis) {
  case llvm::ELF::STV_DEFAULT:
    return 3;
  case llvm::ELF::STV_PROTECTED:
    return 2;
  case llvm::ELF::STV_HIDDEN:
    return 1;
  case llvm::ELF::STV_INTERNAL:
    return 0;
  default:
    return 3;
  }
}

uint8_t bc_visibility_to_elf(llvm::GlobalValue::VisibilityTypes vis) {
  switch (vis) {
  case llvm::GlobalValue::HiddenVisibility:
    return llvm::ELF::STV_HIDDEN;
  case llvm::GlobalValue::ProtectedVisibility:
    return llvm::ELF::STV_PROTECTED;
  case llvm::GlobalValue::DefaultVisibility:
  default:
    return llvm::ELF::STV_DEFAULT;
  }
}

void merge_visibility(SymState &st, uint8_t vis) {
  if (visibility_rank(vis) < visibility_rank(st.merged_visibility)) {
    st.merged_visibility = vis;
  }
}

unsigned compute_symtab_init_size(const std::vector<ScannedInput> &scanned) {
  size_t est = 0;
  for (const ScannedInput &inp : scanned) {
    for (const ScannedFile &f : inp.files) {
      est += f.bc_syms.size() + f.elf_syms.size();
    }
  }
  est = std::min<size_t>(est, 1u << 22);
  return static_cast<unsigned>(est);
}

unsigned compute_comdat_init_size(const std::vector<ScannedInput> &scanned) {
  size_t est = 0;
  for (const ScannedInput &inp : scanned) {
    for (const ScannedFile &f : inp.files) {
      est += f.comdat_groups.size();
      for (const ScannedArchiveMember &m : f.whole_archive_members) {
        est += m.comdat_groups.size();
      }
    }
  }
  est = std::min<size_t>(est, 1u << 21);
  return static_cast<unsigned>(est);
}

unsigned compute_lazy_init_size(const ThinLinkManifest &manifest,
                                const std::vector<ScannedInput> &scanned) {
  size_t est = 0;
  bool in_start_lib = false;
  for (size_t idx = 0; idx < manifest.inputs.size(); ++idx) {
    switch (manifest.inputs[idx].kind) {
    case InputEntryKind::StartLib:
      in_start_lib = true;
      break;
    case InputEntryKind::EndLib:
      in_start_lib = false;
      break;
    case InputEntryKind::File:
      for (const ScannedFile &f : scanned[idx].files) {
        est += f.ar_symtab.size();
        if (in_start_lib &&
            (f.kind == ScannedFileKind::Bitcode ||
             f.kind == ScannedFileKind::ElfObject)) {
          est += f.bc_syms.size() + f.elf_syms.size();
        }
      }
      break;
    default:
      break;
    }
  }
  est = std::min<size_t>(est, 1u << 21);
  return static_cast<unsigned>(est);
}

class SymbolResolver {
public:
  SymbolResolver(const ThinLinkManifest &manifest,
                 const VersionScriptInfo &version_script,
                 std::vector<ScannedInput> &scanned,
                 unsigned num_threads)
      : manifest_(manifest),
        version_script_(version_script),
        scanned_(scanned),
        num_threads_(num_threads),
        participating_bitcode_(manifest.inputs.size(), false),
        extracted_start_lib_(manifest.inputs.size(), false),
        bc_sym_states_(manifest.inputs.size()) {
    const unsigned init_syms = compute_symtab_init_size(scanned);
    symtab_.reserve(init_syms);
    sym_states_.reserve(init_syms);
    seen_comdats_.reserve(compute_comdat_init_size(scanned));
    lazy_providers_.reserve(compute_lazy_init_size(manifest, scanned));
  }

  int run(ResolutionResult &out, std::string &err) {
    seed_undefined_roots();

    bool in_start_lib = false;
    bool in_whole_archive = false;

    for (size_t idx = 0; idx < manifest_.inputs.size(); ++idx) {
      const InputEntry &entry = manifest_.inputs[idx];
      switch (entry.kind) {
      case InputEntryKind::StartLib:
        in_start_lib = true;
        break;
      case InputEntryKind::EndLib:
        in_start_lib = false;
        break;
      case InputEntryKind::WholeArchive:
        in_whole_archive = true;
        break;
      case InputEntryKind::NoWholeArchive:
        in_whole_archive = false;
        break;
      case InputEntryKind::AsNeeded:
      case InputEntryKind::NoAsNeeded:
      case InputEntryKind::StartGroup:
      case InputEntryKind::EndGroup:
        break;
      case InputEntryKind::File: {
        std::vector<ScannedFile> &files = scanned_[idx].files;
        if (in_start_lib) {
          if (files.size() != 1) {
            err = "linker script '" + entry.path +
                  "' inside --start-lib is unsupported";
            return kExitUnsupported;
          }
          const ScannedFile &f = files[0];
          if (f.kind == ScannedFileKind::Bitcode ||
              f.kind == ScannedFileKind::ElfObject) {
            register_start_lib_member(idx, f);
          } else if (f.kind == ScannedFileKind::Archive) {
            process_archive(idx, 0, f, in_whole_archive);
          } else {
            err = "shared object '" + entry.path +
                  "' inside --start-lib is unsupported";
            return kExitUnsupported;
          }
        } else {
          for (size_t f_idx = 0; f_idx < files.size(); ++f_idx) {
            const ScannedFile &f = files[f_idx];
            switch (f.kind) {
            case ScannedFileKind::Bitcode:
              include_bitcode_module(idx, f);
              break;
            case ScannedFileKind::ElfObject:
              include_elf_symbols(f.elf_syms, f.comdat_groups, /*input_idx=*/idx);
              break;
            case ScannedFileKind::Archive:
              process_archive(idx, f_idx, f, in_whole_archive);
              break;
            case ScannedFileKind::ElfShared:
              apply_shared_object(f);
              break;
            }
          }
        }

        int rc = drain_worklist(err);
        if (rc != kExitOk) {
          return rc;
        }
        break;
      }
      }
    }

    // Seed entry_symbol after all inputs so it only extracts lazy members if
    // not already defined (lld/ELF/Driver.cpp:3273).
    if (!manifest_.entry_symbol.empty()) {
      const HashedStrRef key = hash_str_ref(manifest_.entry_symbol);
      const uint32_t sym_id = get_or_create_sym_id(key);
      SymState &st = sym_states_[sym_id];
      st.has_strong_undef = true;
      st.is_undefined_root = true;
      if (st.owner_kind == OwnerKind::None) {
        enqueue_if_lazy(key, sym_id);
      }
      int rc = drain_worklist(err);
      if (rc != kExitOk) {
        return rc;
      }
    }

    // Extract lazy bitcode modules providing runtime libcalls that LTO codegen
    // may generate (lld/ELF/Driver.cpp:2518, 3313-3317). Never extract lazy
    // native ELF objects here.
    std::string first_bc_triple;
    bool has_participating_bitcode = false;
    for (size_t idx = 0; idx < manifest_.inputs.size(); ++idx) {
      if (participating_bitcode_[idx]) {
        has_participating_bitcode = true;
        first_bc_triple = scanned_[idx].files[0].bc_target_triple;
        break;
      }
    }
    if (has_participating_bitcode) {
      llvm::Triple tt(manifest_.target_triple.empty()
                          ? first_bc_triple
                          : manifest_.target_triple);
      for (const char *sym_name :
           llvm::lto::LTO::getRuntimeLibcallSymbols(tt)) {
        HashedStrRef key = hash_str_ref(sym_name);
        auto lp_it = lazy_providers_.find(key);
        if (lp_it == lazy_providers_.end() ||
            lp_it->second.is_archive_member) {
          continue;
        }
        if (scanned_[lp_it->second.input_idx].files[0].kind !=
            ScannedFileKind::Bitcode) {
          continue;
        }
        auto st_it = symtab_.find(key);
        if (st_it == symtab_.end() ||
            sym_states_[st_it->second].owner_kind == OwnerKind::None) {
          worklist_.push_back({kNoSymId, lp_it->second, /*force=*/true});
          int rc = drain_worklist(err);
          if (rc != kExitOk) {
            return rc;
          }
        }
      }
    }

    return build_result(out, err);
  }

private:
  uint32_t get_or_create_sym_id(const HashedStrRef &key) {
    auto [it, inserted] =
        symtab_.try_emplace(key, static_cast<uint32_t>(sym_states_.size()));
    if (inserted) {
      sym_states_.emplace_back();
    }
    return it->second;
  }

  void seed_undefined_roots() {
    for (const std::string &u : manifest_.undefined_symbols) {
      if (!u.empty()) {
        const uint32_t sym_id = get_or_create_sym_id(hash_str_ref(u));
        SymState &st = sym_states_[sym_id];
        st.has_strong_undef = true;
        st.is_undefined_root = true;
      }
    }
  }

  void apply_definition(SymState &st,
                        OwnerKind new_kind,
                        size_t new_input_idx,
                        size_t new_sym_idx,
                        SymStrength new_strength,
                        uint64_t new_common_size,
                        bool new_is_absolute) {
    auto set_owner = [&]() {
      st.owner_kind = new_kind;
      st.owner_input_idx = new_input_idx;
      st.owner_sym_idx = new_sym_idx;
      st.strength = new_strength;
      st.owner_common_size =
          (new_strength == SymStrength::Common) ? new_common_size : 0;
      st.owner_is_absolute = new_is_absolute;
    };

    if (st.owner_kind == OwnerKind::None ||
        st.owner_kind == OwnerKind::SharedLib) {
      if (st.owner_kind == OwnerKind::SharedLib) {
        st.exported_to_dso = true;
      }
      set_owner();
      st.has_strong_undef = false;
      return;
    }

    // Both are non-DSO: Strong > Common > Weak; Common vs Common keeps largest
    // size; other ties keep first-seen.
    if (static_cast<int>(new_strength) > static_cast<int>(st.strength) ||
        (new_strength == SymStrength::Common &&
         st.strength == SymStrength::Common &&
         new_common_size > st.owner_common_size)) {
      set_owner();
    }
    st.has_strong_undef = false;
  }

  void enqueue_if_lazy(const HashedStrRef &key, uint32_t sym_id) {
    auto it = lazy_providers_.find(key);
    if (it != lazy_providers_.end()) {
      worklist_.push_back({sym_id, it->second, /*force=*/false});
    }
  }

  std::vector<bool> compute_kept_comdats(
      const std::vector<ComdatGroup> &comdat_groups) {
    std::vector<bool> kept(comdat_groups.size(), true);
    for (size_t i = 0; i < comdat_groups.size(); ++i) {
      const ComdatGroup &g = comdat_groups[i];
      if (!g.no_deduplicate) {
        kept[i] =
            seen_comdats_.insert(make_hashed_str(g.name, g.name_hash)).second;
      }
    }
    return kept;
  }

  void include_bitcode_module(size_t input_idx, const ScannedFile &f) {
    participating_bitcode_[input_idx] = true;
    bc_sym_states_[input_idx].assign(f.bc_syms.size(), kNoSymId);
    const std::vector<bool> kept_comdat = compute_kept_comdats(f.comdat_groups);

    auto record_bc_sym = [&](size_t sym_idx, const ScannedBitcodeSym &sym,
                             uint32_t sym_id) {
      bc_sym_states_[input_idx][sym_idx] = sym_id;
      SymState &st = sym_states_[sym_id];
      if (sym.is_used || sym.is_libcall || sym.ir_name_empty) {
        st.visible_outside_summary = true;
        st.bc_partition = kPartitionExternal;
      }
      if (st.bc_partition == kNoIndex) {
        st.bc_partition = input_idx;
      } else if (st.bc_partition != input_idx) {
        st.bc_partition = kPartitionExternal;
      }
    };

    // Pass 1: all defined symbols.
    for (size_t i = 0; i < f.bc_syms.size(); ++i) {
      const ScannedBitcodeSym &sym = f.bc_syms[i];
      if (sym.name.empty() || sym.is_undefined) {
        continue;
      }
      const uint32_t sym_id =
          get_or_create_sym_id(make_hashed_str(sym.name, sym.name_hash));
      record_bc_sym(i, sym, sym_id);
      SymState &st = sym_states_[sym_id];
      if (sym.ir_name_empty || sym.is_used) {
        st.referenced_by_native = true;
      }
      merge_visibility(st, bc_visibility_to_elf(sym.visibility));
      if (sym.comdat_idx >= 0 &&
          static_cast<size_t>(sym.comdat_idx) < kept_comdat.size() &&
          !kept_comdat[sym.comdat_idx]) {
        continue;
      }
      apply_definition(st, OwnerKind::Bitcode, input_idx, i,
                       sym.strength, sym.common_size,
                       /*new_is_absolute=*/false);
    }

    // Pass 2: all undefined symbols.
    for (size_t i = 0; i < f.bc_syms.size(); ++i) {
      const ScannedBitcodeSym &sym = f.bc_syms[i];
      if (sym.name.empty() || !sym.is_undefined) {
        continue;
      }
      const HashedStrRef key = make_hashed_str(sym.name, sym.name_hash);
      const uint32_t sym_id = get_or_create_sym_id(key);
      record_bc_sym(i, sym, sym_id);
      SymState &st = sym_states_[sym_id];
      if (sym.ir_name_empty) {
        st.referenced_by_native = true;
      }
      merge_visibility(st, bc_visibility_to_elf(sym.visibility));
      if (sym.strength != SymStrength::Weak &&
          st.owner_kind == OwnerKind::None) {
        st.has_strong_undef = true;
        enqueue_if_lazy(key, sym_id);
      }
    }
  }

  void include_elf_symbols(const std::vector<ScannedElfSym> &syms,
                           const std::vector<ComdatGroup> &comdat_groups,
                           size_t input_idx) {
    const std::vector<bool> kept_comdat = compute_kept_comdats(comdat_groups);

    // Pass 1: all defined symbols.
    for (size_t i = 0; i < syms.size(); ++i) {
      const ScannedElfSym &sym = syms[i];
      if (sym.name.empty() || sym.is_undefined) {
        continue;
      }
      const uint32_t sym_id =
          get_or_create_sym_id(make_hashed_str(sym.name, sym.name_hash));
      SymState &st = sym_states_[sym_id];
      st.referenced_by_native = true;
      merge_visibility(st, sym.visibility);
      if (sym.comdat_group_idx >= 0 &&
          static_cast<size_t>(sym.comdat_group_idx) < kept_comdat.size() &&
          !kept_comdat[sym.comdat_group_idx]) {
        continue;
      }
      apply_definition(st, OwnerKind::NativeObj, input_idx, i,
                       sym.strength, sym.common_size, sym.is_absolute);
    }

    // Pass 2: all undefined symbols.
    for (size_t i = 0; i < syms.size(); ++i) {
      const ScannedElfSym &sym = syms[i];
      if (sym.name.empty() || !sym.is_undefined) {
        continue;
      }
      const HashedStrRef key = make_hashed_str(sym.name, sym.name_hash);
      const uint32_t sym_id = get_or_create_sym_id(key);
      SymState &st = sym_states_[sym_id];
      st.referenced_by_native = true;
      merge_visibility(st, sym.visibility);
      if (sym.strength != SymStrength::Weak &&
          st.owner_kind == OwnerKind::None) {
        st.has_strong_undef = true;
        enqueue_if_lazy(key, sym_id);
      }
    }
  }

  void register_start_lib_member(size_t input_idx, const ScannedFile &f) {
    LazyProvider provider{false, input_idx, 0, 0};
    if (f.kind == ScannedFileKind::Bitcode) {
      for (const ScannedBitcodeSym &sym : f.bc_syms) {
        if (sym.is_undefined || sym.name.empty()) {
          continue;
        }
        const HashedStrRef key = make_hashed_str(sym.name, sym.name_hash);
        lazy_providers_.try_emplace(key, provider);
        auto it = symtab_.find(key);
        if (it != symtab_.end() &&
            sym_states_[it->second].has_strong_undef &&
            sym_states_[it->second].owner_kind == OwnerKind::None) {
          worklist_.push_back({it->second, provider, /*force=*/false});
        }
      }
    } else if (f.kind == ScannedFileKind::ElfObject) {
      for (const ScannedElfSym &sym : f.elf_syms) {
        if (sym.is_undefined || sym.name.empty()) {
          continue;
        }
        const HashedStrRef key = make_hashed_str(sym.name, sym.name_hash);
        lazy_providers_.try_emplace(key, provider);
        auto it = symtab_.find(key);
        if (it != symtab_.end() &&
            sym_states_[it->second].has_strong_undef &&
            sym_states_[it->second].owner_kind == OwnerKind::None) {
          worklist_.push_back({it->second, provider, /*force=*/false});
        }
      }
    }
  }

  void process_archive(size_t input_idx,
                       size_t file_idx,
                       const ScannedFile &f,
                       bool whole_archive) {
    if (whole_archive) {
      for (const ScannedArchiveMember &member : f.whole_archive_members) {
        include_elf_symbols(member.syms, member.comdat_groups, input_idx);
      }
      return;
    }

    for (const ArchiveSymEntry &entry : f.ar_symtab) {
      if (entry.name.empty()) {
        continue;
      }
      LazyProvider provider{true, input_idx, file_idx, entry.member_idx};
      const HashedStrRef key = make_hashed_str(entry.name, entry.name_hash);
      lazy_providers_.try_emplace(key, provider);
      auto it = symtab_.find(key);
      if (it != symtab_.end() &&
          sym_states_[it->second].has_strong_undef &&
          sym_states_[it->second].owner_kind == OwnerKind::None) {
        worklist_.push_back({it->second, provider, /*force=*/false});
      }
    }
  }

  void apply_shared_object(const ScannedFile &f) {
    for (size_t i = 0; i < f.elf_syms.size(); ++i) {
      const ScannedElfSym &sym = f.elf_syms[i];
      if (sym.name.empty()) {
        continue;
      }
      const HashedStrRef key = make_hashed_str(sym.name, sym.name_hash);
      const uint32_t sym_id = get_or_create_sym_id(key);
      SymState &st = sym_states_[sym_id];
      if (!sym.is_undefined) {
        st.exported_to_dso = true;
        if (st.merged_visibility == llvm::ELF::STV_DEFAULT) {
          lazy_providers_.erase(key);
          if (st.owner_kind == OwnerKind::None) {
            st.owner_kind = OwnerKind::SharedLib;
            st.owner_input_idx = kNoIndex;
            st.owner_sym_idx = i;
            st.strength = sym.strength;
            st.owner_common_size = 0;
            st.owner_is_absolute = false;
            st.has_strong_undef = false;
          }
        }
      } else {
        // DSO undefined symbols mark matching definitions exported without
        // setting referenced_by_native, has_strong_undef, or extracting lazy
        // archives.
        st.exported_to_dso = true;
      }
    }
  }

  int drain_worklist(std::string &err) {
    while (!worklist_.empty()) {
      WorklistItem item = std::move(worklist_.back());
      worklist_.pop_back();

      if (!item.force) {
        if (item.triggering_sym_id == kNoSymId ||
            sym_states_[item.triggering_sym_id].owner_kind != OwnerKind::None) {
          continue;
        }
      }

      const LazyProvider &prov = item.provider;
      if (prov.is_archive_member) {
        ArchiveCacheKey key{prov.input_idx, prov.file_idx, prov.member_idx};
        if (!extracted_archive_members_.insert(key).second) {
          continue;
        }
        const ScannedFile &ar = scanned_[prov.input_idx].files[prov.file_idx];
        ScannedArchiveMember &member = extracted_archive_storage_.emplace_back();
        int rc = parse_archive_member(ar.ar_unique_members[prov.member_idx],
                                      ar.path, member.syms,
                                      member.comdat_groups, err);
        if (rc != kExitOk) {
          return rc;
        }
        include_elf_symbols(member.syms, member.comdat_groups, prov.input_idx);
      } else {
        if (extracted_start_lib_[prov.input_idx]) {
          continue;
        }
        extracted_start_lib_[prov.input_idx] = true;
        const ScannedFile &f = scanned_[prov.input_idx].files[0];
        if (f.kind == ScannedFileKind::Bitcode) {
          include_bitcode_module(prov.input_idx, f);
        } else if (f.kind == ScannedFileKind::ElfObject) {
          include_elf_symbols(f.elf_syms, f.comdat_groups, prov.input_idx);
        }
      }
    }
    return kExitOk;
  }

  int build_result(ResolutionResult &out, std::string &err) {
    out = ResolutionResult{};
    llvm::StringSet<> seen_canonical_paths;

    // Collect __start_<sec> / __stop_<sec> section names referenced/defined in
    // symtab_ so symbols in matching custom sections are preserved.
    llvm::StringSet<> used_start_stop;
    for (const auto &kv : symtab_) {
      llvm::StringRef name = kv.first.str_ref();
      if (name.starts_with("__start_")) {
        llvm::StringRef sec = name.drop_front(sizeof("__start_") - 1);
        if (!sec.empty()) {
          used_start_stop.insert(sec);
        }
      } else if (name.starts_with("__stop_")) {
        llvm::StringRef sec = name.drop_front(sizeof("__stop_") - 1);
        if (!sec.empty()) {
          used_start_stop.insert(sec);
        }
      }
    }

    std::vector<size_t> part_indices;
    for (size_t idx = 0; idx < manifest_.inputs.size(); ++idx) {
      if (!participating_bitcode_[idx]) {
        continue;
      }
      const InputEntry &entry = manifest_.inputs[idx];
      if (!seen_canonical_paths.insert(entry.canonical_path).second) {
        err = "duplicate participating bitcode canonical_path '" +
              entry.canonical_path + "'";
        return kExitUnsupported;
      }
      part_indices.push_back(idx);
    }

    struct PerModGuids {
      std::vector<llvm::GlobalValue::GUID> seen;
      std::vector<llvm::GlobalValue::GUID> prevailing;
      std::vector<llvm::GlobalValue::GUID> preserved;
      std::vector<llvm::GlobalValue::GUID> exported;
    };

    out.bitcode_modules.resize(part_indices.size());
    std::vector<PerModGuids> per_mod_guids(part_indices.size());

    if (!part_indices.empty()) {
      unsigned workers = std::min<unsigned>(
          std::max(1u, num_threads_),
          static_cast<unsigned>(part_indices.size()));
      std::atomic<size_t> next_work{0};

      auto worker_fn = [&]() {
        while (true) {
          size_t pos = next_work.fetch_add(1, std::memory_order_relaxed);
          if (pos >= part_indices.size()) {
            break;
          }
          size_t idx = part_indices[pos];
          const InputEntry &entry = manifest_.inputs[idx];
          ScannedFile &f = scanned_[idx].files[0];

          ResolvedBitcodeModule &mod = out.bitcode_modules[pos];
          mod.input_index = idx;
          mod.path = entry.path;
          mod.canonical_path = entry.canonical_path;
          mod.buffer = std::move(f.bc_buffer);
          mod.cached_summary = std::move(f.cached_summary);

          PerModGuids &guids = per_mod_guids[pos];

          for (size_t sym_idx = 0; sym_idx < f.bc_syms.size(); ++sym_idx) {
            const ScannedBitcodeSym &sym = f.bc_syms[sym_idx];

            if (sym.guid != 0) {
              guids.seen.push_back(sym.guid);
            }

            if (sym.name.empty()) {
              continue;
            }

            const uint32_t sym_id = bc_sym_states_[idx][sym_idx];
            const SymState *st =
                (sym_id != kNoSymId) ? &sym_states_[sym_id] : nullptr;

            bool prevailing =
                (st != nullptr && st->owner_kind == OwnerKind::Bitcode &&
                 st->owner_input_idx == idx && st->owner_sym_idx == sym_idx);

            uint8_t merged_vis =
                st ? st->merged_visibility
                   : static_cast<uint8_t>(llvm::ELF::STV_DEFAULT);
            bool is_hidden = (merged_vis == llvm::ELF::STV_HIDDEN ||
                              merged_vis == llvm::ELF::STV_INTERNAL);
            bool is_hidden_or_protected =
                is_hidden || (merged_vis == llvm::ELF::STV_PROTECTED);

            bool version_local = version_script_.has_script &&
                                 version_script_.has_local_star &&
                                 !version_script_.export_all &&
                                 !version_script_.globals.count(sym.name);

            bool exported_to_dso = st ? st->exported_to_dso : false;
            bool is_exported_dyn =
                !is_hidden && !version_local &&
                (manifest_.is_shared || manifest_.export_dynamic ||
                 (version_script_.has_script &&
                  (version_script_.export_all ||
                   version_script_.globals.count(sym.name))) ||
                 exported_to_dso);

            bool referenced_by_native = st ? st->referenced_by_native : false;
            bool visible_outside_summary =
                st ? st->visible_outside_summary : false;
            bool in_undefined_roots = st ? st->is_undefined_root : false;

            bool visible_to_regular_obj =
                referenced_by_native || visible_outside_summary ||
                is_exported_dyn || sym.is_used || sym.is_libcall ||
                (!sym.section_name.empty() &&
                 used_start_stop.count(sym.section_name)) ||
                (!manifest_.entry_symbol.empty() &&
                 sym.name == manifest_.entry_symbol) ||
                in_undefined_roots;

            bool final_in_linkage_unit =
                st != nullptr &&
                (st->owner_kind == OwnerKind::Bitcode ||
                 st->owner_kind == OwnerKind::NativeObj) &&
                !st->owner_is_absolute &&
                (!manifest_.is_shared || is_hidden_or_protected);

            if (!sym.is_undefined && sym.guid != 0 &&
                (visible_to_regular_obj || final_in_linkage_unit)) {
              llvm::lto::SymbolResolution res;
              res.Prevailing = prevailing;
              res.VisibleToRegularObj = visible_to_regular_obj;
              res.FinalDefinitionInLinkageUnit = final_in_linkage_unit;
              res.ExportDynamic = is_exported_dyn;
              res.LinkerRedefined = false;
              mod.symbols.push_back(ResolvedBitcodeSymbol{sym.guid, res});
            }

            if (prevailing && sym.guid != 0) {
              guids.prevailing.push_back(sym.guid);
              if (visible_to_regular_obj) {
                guids.preserved.push_back(sym.guid);
              }
              if (visible_to_regular_obj ||
                  (st != nullptr && st->bc_partition == kPartitionExternal)) {
                guids.exported.push_back(sym.guid);
              }
            }
          }
        }
      };

      if (workers <= 1) {
        worker_fn();
      } else {
        std::vector<std::thread> threads;
        threads.reserve(workers);
        for (unsigned t = 0; t < workers; ++t) {
          threads.emplace_back(worker_fn);
        }
        for (std::thread &th : threads) {
          th.join();
        }
      }
    }

    size_t total_seen = 0;
    size_t total_prevailing = 0;
    size_t total_preserved = 0;
    size_t total_exported = 0;
    for (const PerModGuids &g : per_mod_guids) {
      total_seen += g.seen.size();
      total_prevailing += g.prevailing.size();
      total_preserved += g.preserved.size();
      total_exported += g.exported.size();
    }
    out.all_seen_bitcode_guids.reserve(total_seen);
    out.all_prevailing_bitcode_guids.reserve(total_prevailing);
    out.preserved_guids.reserve(total_preserved);
    out.exported_guids.reserve(total_exported);
    out.prevailing_module_by_guid.reserve(total_prevailing);

    for (size_t pos = 0; pos < part_indices.size(); ++pos) {
      const PerModGuids &g = per_mod_guids[pos];
      out.all_seen_bitcode_guids.insert(g.seen.begin(), g.seen.end());
      out.all_prevailing_bitcode_guids.insert(g.prevailing.begin(),
                                              g.prevailing.end());
      out.preserved_guids.insert(g.preserved.begin(), g.preserved.end());
      out.exported_guids.insert(g.exported.begin(), g.exported.end());

      for (llvm::GlobalValue::GUID guid : g.prevailing) {
        auto [it, inserted] = out.prevailing_module_by_guid.try_emplace(guid, pos);
        if (!inserted && it->second != pos) {
          out.prevailing_guid_collisions.emplace_back(guid, pos);
        }
      }
    }

    return kExitOk;
  }

  const ThinLinkManifest &manifest_;
  const VersionScriptInfo &version_script_;
  std::vector<ScannedInput> &scanned_;
  unsigned num_threads_ = 1;
  std::vector<bool> participating_bitcode_;
  std::vector<bool> extracted_start_lib_;
  std::vector<std::vector<uint32_t>> bc_sym_states_;
  llvm::DenseSet<ArchiveCacheKey, ArchiveCacheKeyInfo> extracted_archive_members_;
  std::deque<ScannedArchiveMember> extracted_archive_storage_;
  llvm::DenseSet<HashedStrRef, HashedStrRefInfo> seen_comdats_;
  llvm::DenseMap<HashedStrRef, uint32_t, HashedStrRefInfo> symtab_;
  std::vector<SymState> sym_states_;
  llvm::DenseMap<HashedStrRef, LazyProvider, HashedStrRefInfo> lazy_providers_;
  std::vector<WorklistItem> worklist_;
};

} // namespace

int resolve_link_inputs(const ThinLinkManifest &manifest,
                        unsigned num_threads,
                        ResolutionResult &out,
                        std::string &err,
                        const std::string &summary_cache_dir) {
  out = ResolutionResult{};
  err.clear();

  VersionScriptInfo version_script;
  int rc = parse_version_script(manifest.version_script_path, version_script,
                                err);
  if (rc != kExitOk) {
    return rc;
  }

  std::vector<size_t> file_indices;
  std::vector<bool> entry_whole_archive(manifest.inputs.size(), false);
  bool in_whole_archive = false;
  for (size_t i = 0; i < manifest.inputs.size(); ++i) {
    switch (manifest.inputs[i].kind) {
    case InputEntryKind::WholeArchive:
      in_whole_archive = true;
      break;
    case InputEntryKind::NoWholeArchive:
      in_whole_archive = false;
      break;
    case InputEntryKind::File:
      entry_whole_archive[i] = in_whole_archive;
      file_indices.push_back(i);
      break;
    default:
      break;
    }
  }

  using Clock = std::chrono::steady_clock;
  const Clock::time_point t_scan_start = Clock::now();
  std::vector<ScannedInput> scanned(manifest.inputs.size());
  std::atomic<size_t> cache_hits{0};
  std::atomic<size_t> cache_misses{0};
  if (!file_indices.empty()) {
    unsigned workers = std::min<unsigned>(
        std::max(1u, num_threads), static_cast<unsigned>(file_indices.size()));
    std::atomic<size_t> next_work{0};

    auto worker_fn = [&]() {
      while (true) {
        size_t pos = next_work.fetch_add(1, std::memory_order_relaxed);
        if (pos >= file_indices.size()) {
          break;
        }
        size_t idx = file_indices[pos];
        ScannedInput &slot = scanned[idx];
        slot.status = scan_file_recursive(
            manifest.inputs[idx].path, manifest.inputs[idx].canonical_path,
            manifest.inputs[idx].blake3_digest, manifest.target_triple,
            summary_cache_dir, entry_whole_archive[idx], /*allow_bitcode=*/true,
            /*script_depth=*/0, slot.files, &cache_hits, &cache_misses,
            slot.err);
      }
    };

    if (workers <= 1) {
      worker_fn();
    } else {
      std::vector<std::thread> threads;
      threads.reserve(workers);
      for (unsigned t = 0; t < workers; ++t) {
        threads.emplace_back(worker_fn);
      }
      for (std::thread &th : threads) {
        th.join();
      }
    }

    for (size_t idx : file_indices) {
      if (scanned[idx].status != kExitOk) {
        err = std::move(scanned[idx].err);
        return scanned[idx].status;
      }
    }
  }

  const Clock::time_point t_scan_end = Clock::now();
  int resolve_rc = kExitOk;
  {
    SymbolResolver resolver(manifest, version_script, scanned, num_threads);
    resolve_rc = resolver.run(out, err);
  }
  const Clock::time_point t_resolve_end = Clock::now();

  if (!file_indices.empty()) {
    unsigned free_workers = std::min<unsigned>(
        std::max(1u, num_threads), static_cast<unsigned>(file_indices.size()));
    if (free_workers > 1) {
      std::atomic<size_t> next_free{0};
      auto free_fn = [&]() {
        while (true) {
          size_t pos = next_free.fetch_add(1, std::memory_order_relaxed);
          if (pos >= file_indices.size()) {
            break;
          }
          scanned[file_indices[pos]].files.clear();
        }
      };
      std::vector<std::thread> threads;
      threads.reserve(free_workers);
      for (unsigned t = 0; t < free_workers; ++t) {
        threads.emplace_back(free_fn);
      }
      for (std::thread &th : threads) {
        th.join();
      }
    }
  }

  if (resolve_rc == kExitOk) {
    out.summary_cache_hits = cache_hits.load(std::memory_order_relaxed);
    out.summary_cache_misses = cache_misses.load(std::memory_order_relaxed);
    out.scan_ms =
        std::chrono::duration<double, std::milli>(t_scan_end - t_scan_start)
            .count();
    out.resolve_only_ms =
        std::chrono::duration<double, std::milli>(t_resolve_end - t_scan_end)
            .count();
  }
  return resolve_rc;
}

} // namespace shardc
