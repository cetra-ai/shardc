#include "resolver.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Analysis/TargetLibraryInfo.h"
#include "llvm/BinaryFormat/ELF.h"
#include "llvm/BinaryFormat/Magic.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/RuntimeLibcalls.h"
#include "llvm/LTO/LTO.h"
#include "llvm/Object/Archive.h"
#include "llvm/Object/ELFObjectFile.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/TargetParser/Triple.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace shardc {

namespace {

constexpr int kMaxLinkerScriptDepth = 8;
constexpr size_t kNoIndex = std::numeric_limits<size_t>::max();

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
  llvm::StringSet<> globals;
};

struct ScannedElfSym {
  std::string name;
  bool is_undefined = false;
  SymStrength strength = SymStrength::Strong;
  bool hidden_or_protected = false;
  bool is_hidden = false;
};

struct ScannedBitcodeSym {
  std::string name;
  llvm::GlobalValue::GUID guid = 0;
  bool ir_name_empty = false;
  bool is_undefined = false;
  SymStrength strength = SymStrength::Strong;
  bool is_used = false;
  bool is_libcall = false;
  llvm::GlobalValue::VisibilityTypes visibility =
      llvm::GlobalValue::DefaultVisibility;
};

struct ArchiveSymEntry {
  std::string name;
  size_t member_idx = 0;
};

struct ScannedArchiveMember {
  std::vector<ScannedElfSym> syms;
};

struct ScannedFile {
  ScannedFileKind kind = ScannedFileKind::ElfObject;
  std::string path;
  bool force_as_needed = false;

  // Used for ElfObject and ElfShared.
  std::vector<ScannedElfSym> elf_syms;

  // Used for Bitcode.
  std::unique_ptr<llvm::MemoryBuffer> bc_buffer;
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
  return kExitOk;
}

int extract_elf_symbols(const llvm::object::ELFObjectFileBase *elf_obj,
                        bool dynamic,
                        const std::string &path,
                        std::vector<ScannedElfSym> &out_syms,
                        std::string &err) {
  auto range =
      dynamic ? elf_obj->getDynamicSymbolIterators() : elf_obj->symbols();
  for (const llvm::object::ELFSymbolRef &sym : range) {
    llvm::Expected<uint32_t> flags_or_err = sym.getFlags();
    if (!flags_or_err) {
      err = "failed reading ELF symbol flags in '" + path +
            "': " + llvm::toString(flags_or_err.takeError());
      return kExitError;
    }
    uint32_t flags = *flags_or_err;
    if (!(flags & llvm::object::SymbolRef::SF_Global)) {
      continue;
    }

    llvm::Expected<llvm::StringRef> name_or_err = sym.getName();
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
    entry.is_undefined = (flags & llvm::object::SymbolRef::SF_Undefined) != 0;
    if (flags & llvm::object::SymbolRef::SF_Common) {
      entry.strength = SymStrength::Common;
    } else if ((flags & llvm::object::SymbolRef::SF_Weak) ||
               sym.getBinding() == llvm::ELF::STB_WEAK) {
      entry.strength = SymStrength::Weak;
    } else {
      entry.strength = SymStrength::Strong;
    }

    uint8_t vis = sym.getOther() & 0x3;
    entry.is_hidden =
        (vis == llvm::ELF::STV_HIDDEN || vis == llvm::ELF::STV_INTERNAL);
    entry.hidden_or_protected =
        entry.is_hidden || (vis == llvm::ELF::STV_PROTECTED);

    out_syms.push_back(std::move(entry));
  }
  return kExitOk;
}

int parse_elf_relocatable_mem(llvm::MemoryBufferRef mb,
                              const std::string &path,
                              std::vector<ScannedElfSym> &out_syms,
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

  for (const llvm::object::SectionRef &sec : elf_obj->sections()) {
    llvm::Expected<llvm::StringRef> sec_name = sec.getName();
    if (!sec_name) {
      err = "failed reading ELF section name in '" + path +
            "': " + llvm::toString(sec_name.takeError());
      return kExitError;
    }
    if (*sec_name == ".llvmbc" || *sec_name == ".llvm.lto") {
      err = "fat-LTO ELF object '" + path + "' (section '" + sec_name->str() +
            "') is unsupported";
      return kExitUnsupported;
    }
  }

  return extract_elf_symbols(elf_obj, /*dynamic=*/false, path, out_syms, err);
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

  return extract_elf_symbols(elf_obj, /*dynamic=*/true, path, out_syms, err);
}

int parse_archive_member(const llvm::object::Archive::Child &child,
                         const std::string &archive_path,
                         std::vector<ScannedElfSym> &out_syms,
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

  return parse_elf_relocatable_mem(*mb_or_err, member_label, out_syms, err);
}

int scan_file_recursive(const std::string &path,
                        const std::string &manifest_triple,
                        bool whole_archive,
                        bool force_as_needed,
                        bool allow_bitcode,
                        int script_depth,
                        std::vector<ScannedFile> &out_files,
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
                             bool force_as_needed,
                             int script_depth,
                             std::vector<ScannedFile> &out_files,
                             std::string &err) {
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
          /*force_as_needed=*/true, script_depth, out_files, err);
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

    int rc = scan_file_recursive(target_path.string(), manifest_triple,
                                 whole_archive, force_as_needed,
                                 /*allow_bitcode=*/false, script_depth + 1,
                                 out_files, err);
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
                       bool force_as_needed,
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
                                    force_as_needed, script_depth, out_files,
                                    err);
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
                        const std::string &manifest_triple,
                        bool whole_archive,
                        bool force_as_needed,
                        bool allow_bitcode,
                        int script_depth,
                        std::vector<ScannedFile> &out_files,
                        std::string &err) {
  auto buf_or_err = llvm::MemoryBuffer::getFile(path);
  if (std::error_code ec = buf_or_err.getError()) {
    err = "failed to read input file '" + path + "': " + ec.message();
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
    file.force_as_needed = force_as_needed;
    file.bc_buffer = std::move(buf);
    file.bc_syms.reserve(input->symbols().size());

    for (const llvm::lto::InputFile::Symbol &sym : input->symbols()) {
      ScannedBitcodeSym s;
      llvm::StringRef sym_name = sym.getName();
      s.name.assign(sym_name.data(), sym_name.size());
      llvm::StringRef ir_name = sym.getIRName();
      s.ir_name_empty = ir_name.empty();
      s.guid = ir_name.empty()
                   ? 0
                   : llvm::GlobalValue::getGUIDAssumingExternalLinkage(
                         llvm::GlobalValue::dropLLVMManglingEscape(ir_name));
      s.is_undefined = sym.isUndefined();
      if (sym.isCommon()) {
        s.strength = SymStrength::Common;
      } else if (sym.isWeak()) {
        s.strength = SymStrength::Weak;
      } else {
        s.strength = SymStrength::Strong;
      }
      s.is_used = sym.isUsed();
      s.is_libcall = sym.isLibcall(tli, libcalls);
      s.visibility = sym.getVisibility();
      file.bc_syms.push_back(std::move(s));
    }

    out_files.push_back(std::move(file));
    return kExitOk;
  }

  if (magic == llvm::file_magic::elf_relocatable) {
    ScannedFile file;
    file.kind = ScannedFileKind::ElfObject;
    file.path = path;
    file.force_as_needed = force_as_needed;
    int rc = parse_elf_relocatable_mem(buf->getMemBufferRef(), path,
                                       file.elf_syms, err);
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
    file.force_as_needed = force_as_needed;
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
    file.force_as_needed = force_as_needed;
    file.ar_buffer = std::move(buf);
    file.archive = std::move(arch);

    if (whole_archive) {
      llvm::Error child_err = llvm::Error::success();
      for (const llvm::object::Archive::Child &child :
           file.archive->children(child_err)) {
        ScannedArchiveMember member;
        int rc = parse_archive_member(child, path, member.syms, err);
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
                            whole_archive, force_as_needed, script_depth,
                            out_files, err);
}

struct SymState {
  OwnerKind owner_kind = OwnerKind::None;
  size_t owner_input_idx = kNoIndex;
  size_t owner_sym_idx = kNoIndex;
  bool owner_hidden_or_protected = false;
  SymStrength strength = SymStrength::None;

  bool has_strong_undef = false;
  bool referenced_by_native = false;
  bool exported_to_dso = false;
  bool defined_in_needed_dso = false;
  bool is_undefined_root = false;
};

struct LazyProvider {
  bool is_archive_member = false;
  size_t input_idx = 0;
  size_t file_idx = 0;
  size_t member_idx = 0;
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

struct AsNeededDsoRef {
  size_t input_idx = 0;
  size_t file_idx = 0;
  bool needed = false;
};

class SymbolResolver {
public:
  SymbolResolver(const ThinLinkManifest &manifest,
                 const VersionScriptInfo &version_script,
                 std::vector<ScannedInput> &scanned)
      : manifest_(manifest),
        version_script_(version_script),
        scanned_(scanned),
        participating_bitcode_(manifest.inputs.size(), false),
        extracted_start_lib_(manifest.inputs.size(), false) {}

  int run(ResolutionResult &out, std::string &err) {
    seed_roots();

    bool in_start_lib = false;
    bool in_whole_archive = false;
    bool in_as_needed = false;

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
        in_as_needed = true;
        break;
      case InputEntryKind::NoAsNeeded:
        in_as_needed = false;
        break;
      case InputEntryKind::StartGroup:
      case InputEntryKind::EndGroup:
        // Persistent lazy resolution already resolves backward references.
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
              include_elf_symbols(f.elf_syms, /*input_idx=*/idx);
              break;
            case ScannedFileKind::Archive:
              process_archive(idx, f_idx, f, in_whole_archive);
              break;
            case ScannedFileKind::ElfShared: {
              bool effective_as_needed = in_as_needed || f.force_as_needed;
              process_shared_lib(idx, f_idx, f, effective_as_needed);
              break;
            }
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

    // Re-check previously-unneeded --as-needed .so files in a fixed-point
    // loop until no new .so becomes needed and no new lazy member is extracted.
    bool progress = true;
    while (progress) {
      progress = false;
      for (AsNeededDsoRef &dso : unneeded_as_needed_dsos_) {
        if (dso.needed) {
          continue;
        }
        const ScannedFile &f = scanned_[dso.input_idx].files[dso.file_idx];
        if (dso_satisfies_strong_undef(f)) {
          dso.needed = true;
          apply_needed_dso(f);
          progress = true;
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
  void seed_roots() {
    if (!manifest_.entry_symbol.empty()) {
      SymState &st = symtab_[manifest_.entry_symbol];
      st.has_strong_undef = true;
      st.is_undefined_root = true;
    }
    for (const std::string &u : manifest_.undefined_symbols) {
      if (!u.empty()) {
        SymState &st = symtab_[u];
        st.has_strong_undef = true;
        st.is_undefined_root = true;
      }
    }
  }

  void apply_definition(llvm::StringRef name,
                        OwnerKind new_kind,
                        size_t new_input_idx,
                        size_t new_sym_idx,
                        SymStrength new_strength,
                        bool new_hidden_or_protected) {
    SymState &st = symtab_[name];
    if (new_kind == OwnerKind::SharedLib) {
      st.defined_in_needed_dso = true;
      if (st.owner_kind == OwnerKind::NativeObj ||
          st.owner_kind == OwnerKind::Bitcode) {
        st.exported_to_dso = true;
        return;
      }
      if (st.owner_kind == OwnerKind::SharedLib) {
        if (static_cast<int>(new_strength) > static_cast<int>(st.strength)) {
          st.owner_input_idx = new_input_idx;
          st.owner_sym_idx = new_sym_idx;
          st.owner_hidden_or_protected = new_hidden_or_protected;
          st.strength = new_strength;
        }
        st.has_strong_undef = false;
        return;
      }
      st.owner_kind = OwnerKind::SharedLib;
      st.owner_input_idx = new_input_idx;
      st.owner_sym_idx = new_sym_idx;
      st.owner_hidden_or_protected = new_hidden_or_protected;
      st.strength = new_strength;
      st.has_strong_undef = false;
      return;
    }

    // Non-DSO definition (NativeObj or Bitcode).
    if (st.owner_kind == OwnerKind::None ||
        st.owner_kind == OwnerKind::SharedLib) {
      if (st.owner_kind == OwnerKind::SharedLib || st.defined_in_needed_dso) {
        st.exported_to_dso = true;
      }
      st.owner_kind = new_kind;
      st.owner_input_idx = new_input_idx;
      st.owner_sym_idx = new_sym_idx;
      st.owner_hidden_or_protected = new_hidden_or_protected;
      st.strength = new_strength;
      st.has_strong_undef = false;
      return;
    }

    // Both are non-DSO: Strong > Common > Weak; ties keep first-seen.
    if (static_cast<int>(new_strength) > static_cast<int>(st.strength)) {
      st.owner_kind = new_kind;
      st.owner_input_idx = new_input_idx;
      st.owner_sym_idx = new_sym_idx;
      st.owner_hidden_or_protected = new_hidden_or_protected;
      st.strength = new_strength;
    }
    st.has_strong_undef = false;
  }

  void enqueue_if_lazy(llvm::StringRef name) {
    auto it = lazy_providers_.find(name);
    if (it != lazy_providers_.end()) {
      worklist_.push_back(it->second);
    }
  }

  void include_bitcode_module(size_t input_idx, const ScannedFile &f) {
    participating_bitcode_[input_idx] = true;
    for (size_t i = 0; i < f.bc_syms.size(); ++i) {
      const ScannedBitcodeSym &sym = f.bc_syms[i];
      if (sym.name.empty()) {
        continue;
      }
      if (sym.ir_name_empty) {
        symtab_[sym.name].referenced_by_native = true;
      }
      if (!sym.is_undefined) {
        bool hidden_or_prot =
            (sym.visibility == llvm::GlobalValue::HiddenVisibility ||
             sym.visibility == llvm::GlobalValue::ProtectedVisibility);
        apply_definition(sym.name, OwnerKind::Bitcode, input_idx, i,
                         sym.strength, hidden_or_prot);
      } else if (sym.strength != SymStrength::Weak) {
        SymState &st = symtab_[sym.name];
        if (st.owner_kind == OwnerKind::None) {
          st.has_strong_undef = true;
          enqueue_if_lazy(sym.name);
        }
      }
    }
  }

  void include_elf_symbols(const std::vector<ScannedElfSym> &syms,
                           size_t input_idx) {
    for (size_t i = 0; i < syms.size(); ++i) {
      const ScannedElfSym &sym = syms[i];
      if (sym.name.empty()) {
        continue;
      }
      if (!sym.is_undefined) {
        symtab_[sym.name].referenced_by_native = true;
        apply_definition(sym.name, OwnerKind::NativeObj, input_idx, i,
                         sym.strength, sym.hidden_or_protected);
      } else {
        SymState &st = symtab_[sym.name];
        st.referenced_by_native = true;
        if (sym.strength != SymStrength::Weak &&
            st.owner_kind == OwnerKind::None) {
          st.has_strong_undef = true;
          enqueue_if_lazy(sym.name);
        }
      }
    }
  }

  void register_start_lib_member(size_t input_idx, const ScannedFile &f) {
    LazyProvider provider{false, input_idx, 0, 0};
    bool should_enqueue = false;
    if (f.kind == ScannedFileKind::Bitcode) {
      for (const ScannedBitcodeSym &sym : f.bc_syms) {
        if (sym.is_undefined || sym.name.empty()) {
          continue;
        }
        lazy_providers_.try_emplace(sym.name, provider);
        auto it = symtab_.find(sym.name);
        if (it != symtab_.end() && it->second.has_strong_undef &&
            it->second.owner_kind == OwnerKind::None) {
          should_enqueue = true;
        }
      }
    } else if (f.kind == ScannedFileKind::ElfObject) {
      for (const ScannedElfSym &sym : f.elf_syms) {
        if (sym.is_undefined || sym.name.empty()) {
          continue;
        }
        lazy_providers_.try_emplace(sym.name, provider);
        auto it = symtab_.find(sym.name);
        if (it != symtab_.end() && it->second.has_strong_undef &&
            it->second.owner_kind == OwnerKind::None) {
          should_enqueue = true;
        }
      }
    }
    if (should_enqueue) {
      worklist_.push_back(provider);
    }
  }

  void process_archive(size_t input_idx,
                       size_t file_idx,
                       const ScannedFile &f,
                       bool whole_archive) {
    if (whole_archive) {
      for (const ScannedArchiveMember &member : f.whole_archive_members) {
        include_elf_symbols(member.syms, input_idx);
      }
      return;
    }

    for (const ArchiveSymEntry &entry : f.ar_symtab) {
      if (entry.name.empty()) {
        continue;
      }
      LazyProvider provider{true, input_idx, file_idx, entry.member_idx};
      lazy_providers_.try_emplace(entry.name, provider);
      auto it = symtab_.find(entry.name);
      if (it != symtab_.end() && it->second.has_strong_undef &&
          it->second.owner_kind == OwnerKind::None) {
        worklist_.push_back(provider);
      }
    }
  }

  bool dso_satisfies_strong_undef(const ScannedFile &f) const {
    for (const ScannedElfSym &sym : f.elf_syms) {
      if (sym.is_undefined || sym.is_hidden || sym.name.empty()) {
        continue;
      }
      auto it = symtab_.find(sym.name);
      if (it != symtab_.end() && it->second.has_strong_undef &&
          it->second.owner_kind != OwnerKind::NativeObj &&
          it->second.owner_kind != OwnerKind::Bitcode) {
        return true;
      }
    }
    return false;
  }

  void apply_needed_dso(const ScannedFile &f) {
    for (size_t i = 0; i < f.elf_syms.size(); ++i) {
      const ScannedElfSym &sym = f.elf_syms[i];
      if (sym.name.empty()) {
        continue;
      }
      if (!sym.is_undefined) {
        if (sym.is_hidden) {
          continue;
        }
        apply_definition(sym.name, OwnerKind::SharedLib, kNoIndex, i,
                         sym.strength, sym.hidden_or_protected);
      } else {
        SymState &st = symtab_[sym.name];
        st.referenced_by_native = true;
        st.exported_to_dso = true;
        if (sym.strength != SymStrength::Weak &&
            st.owner_kind == OwnerKind::None) {
          st.has_strong_undef = true;
          enqueue_if_lazy(sym.name);
        }
      }
    }
  }

  void process_shared_lib(size_t input_idx,
                          size_t file_idx,
                          const ScannedFile &f,
                          bool effective_as_needed) {
    if (!effective_as_needed || dso_satisfies_strong_undef(f)) {
      apply_needed_dso(f);
    } else {
      unneeded_as_needed_dsos_.push_back({input_idx, file_idx, false});
    }
  }

  int drain_worklist(std::string &err) {
    while (!worklist_.empty()) {
      LazyProvider item = worklist_.back();
      worklist_.pop_back();

      if (item.is_archive_member) {
        ArchiveCacheKey key{item.input_idx, item.file_idx, item.member_idx};
        if (!extracted_archive_members_.insert(key).second) {
          continue;
        }
        const ScannedFile &ar = scanned_[item.input_idx].files[item.file_idx];
        std::vector<ScannedElfSym> member_syms;
        int rc = parse_archive_member(ar.ar_unique_members[item.member_idx],
                                      ar.path, member_syms, err);
        if (rc != kExitOk) {
          return rc;
        }
        include_elf_symbols(member_syms, item.input_idx);
      } else {
        if (extracted_start_lib_[item.input_idx]) {
          continue;
        }
        extracted_start_lib_[item.input_idx] = true;
        const ScannedFile &f = scanned_[item.input_idx].files[0];
        if (f.kind == ScannedFileKind::Bitcode) {
          include_bitcode_module(item.input_idx, f);
        } else if (f.kind == ScannedFileKind::ElfObject) {
          include_elf_symbols(f.elf_syms, item.input_idx);
        }
      }
    }
    return kExitOk;
  }

  int build_result(ResolutionResult &out, std::string &err) {
    out = ResolutionResult{};
    llvm::StringSet<> seen_canonical_paths;

    for (size_t idx = 0; idx < manifest_.inputs.size(); ++idx) {
      if (!participating_bitcode_[idx]) {
        continue;
      }

      const InputEntry &entry = manifest_.inputs[idx];
      ScannedFile &f = scanned_[idx].files[0];
      if (!seen_canonical_paths.insert(entry.canonical_path).second) {
        err = "duplicate participating bitcode canonical_path '" +
              entry.canonical_path + "'";
        return kExitUnsupported;
      }

      ResolvedBitcodeModule mod;
      mod.input_index = idx;
      mod.path = entry.path;
      mod.canonical_path = entry.canonical_path;
      mod.buffer = std::move(f.bc_buffer);
      mod.symbols.resize(f.bc_syms.size());

      llvm::DenseSet<llvm::GlobalValue::GUID> &mod_prevailing =
          out.prevailing_guids_by_module[mod.canonical_path];

      for (size_t sym_idx = 0; sym_idx < f.bc_syms.size(); ++sym_idx) {
        const ScannedBitcodeSym &sym = f.bc_syms[sym_idx];
        ResolvedBitcodeSymbol &out_sym = mod.symbols[sym_idx];
        out_sym.guid = sym.guid;

        if (sym.guid != 0) {
          out.all_seen_bitcode_guids.insert(sym.guid);
        }

        if (sym.name.empty()) {
          continue;
        }

        const SymState *st = nullptr;
        if (auto it = symtab_.find(sym.name); it != symtab_.end()) {
          st = &it->second;
        }

        bool prevailing =
            (st != nullptr && st->owner_kind == OwnerKind::Bitcode &&
             st->owner_input_idx == idx && st->owner_sym_idx == sym_idx);

        bool hidden_vis =
            (sym.visibility == llvm::GlobalValue::HiddenVisibility);
        bool in_version_script_global =
            version_script_.has_script &&
            ((version_script_.export_all && !hidden_vis) ||
             version_script_.globals.count(sym.name) != 0);

        bool referenced_by_native = st ? st->referenced_by_native : false;
        bool exported_to_dso = st ? st->exported_to_dso : false;
        bool in_undefined_roots = st ? st->is_undefined_root : false;

        bool visible_to_regular_obj =
            referenced_by_native || exported_to_dso || manifest_.is_shared ||
            (manifest_.export_dynamic && !hidden_vis) ||
            in_version_script_global || sym.is_used || sym.is_libcall ||
            (!manifest_.entry_symbol.empty() &&
             sym.name == manifest_.entry_symbol) ||
            in_undefined_roots;

        bool final_in_linkage_unit =
            st != nullptr &&
            (st->owner_kind == OwnerKind::Bitcode ||
             st->owner_kind == OwnerKind::NativeObj) &&
            (!manifest_.is_shared || st->owner_hidden_or_protected);

        out_sym.res.Prevailing = prevailing;
        out_sym.res.VisibleToRegularObj = visible_to_regular_obj;
        out_sym.res.FinalDefinitionInLinkageUnit = final_in_linkage_unit;
        out_sym.res.LinkerRedefined = false;

        if (prevailing && sym.guid != 0) {
          mod_prevailing.insert(sym.guid);
          out.all_prevailing_bitcode_guids.insert(sym.guid);
          if (visible_to_regular_obj) {
            out.preserved_guids.insert(sym.guid);
          }
        }
      }

      out.bitcode_modules.push_back(std::move(mod));
    }

    return kExitOk;
  }

  const ThinLinkManifest &manifest_;
  const VersionScriptInfo &version_script_;
  std::vector<ScannedInput> &scanned_;
  std::vector<bool> participating_bitcode_;
  std::vector<bool> extracted_start_lib_;
  llvm::DenseSet<ArchiveCacheKey, ArchiveCacheKeyInfo> extracted_archive_members_;
  llvm::StringMap<SymState> symtab_;
  llvm::StringMap<LazyProvider> lazy_providers_;
  std::vector<LazyProvider> worklist_;
  std::vector<AsNeededDsoRef> unneeded_as_needed_dsos_;
};

} // namespace

int resolve_link_inputs(const ThinLinkManifest &manifest,
                        unsigned num_threads,
                        ResolutionResult &out,
                        std::string &err) {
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

  std::vector<ScannedInput> scanned(manifest.inputs.size());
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
            manifest.inputs[idx].path, manifest.target_triple,
            entry_whole_archive[idx], /*force_as_needed=*/false,
            /*allow_bitcode=*/true, /*script_depth=*/0, slot.files, slot.err);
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

  SymbolResolver resolver(manifest, version_script, scanned);
  return resolver.run(out, err);
}

} // namespace shardc
