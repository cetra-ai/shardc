#include "manifest.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <system_error>
#include <unistd.h>

namespace shardc {

namespace {

struct KindMapping {
  const char *name;
  InputEntryKind kind;
};

constexpr KindMapping kInputKinds[] = {
    {"file", InputEntryKind::File},
    {"start_lib", InputEntryKind::StartLib},
    {"end_lib", InputEntryKind::EndLib},
    {"start_group", InputEntryKind::StartGroup},
    {"end_group", InputEntryKind::EndGroup},
    {"whole_archive", InputEntryKind::WholeArchive},
    {"no_whole_archive", InputEntryKind::NoWholeArchive},
    {"as_needed", InputEntryKind::AsNeeded},
    {"no_as_needed", InputEntryKind::NoAsNeeded},
};

std::optional<InputEntryKind> parse_input_kind(llvm::StringRef kind_str) {
  for (const auto &mapping : kInputKinds) {
    if (kind_str == mapping.name) {
      return mapping.kind;
    }
  }
  return std::nullopt;
}

void strip_trailing_slashes(std::string &dir) {
  while (dir.size() > 1 && dir.back() == '/') {
    dir.pop_back();
  }
}

int parse_string_array(const llvm::json::Value &val,
                       llvm::StringRef field_name,
                       std::vector<std::string> &out,
                       std::string &err) {
  const llvm::json::Array *arr = val.getAsArray();
  if (!arr) {
    err = ("manifest field '" + field_name + "' must be a JSON array").str();
    return kExitError;
  }
  out.clear();
  out.reserve(arr->size());
  for (size_t i = 0; i < arr->size(); ++i) {
    std::optional<llvm::StringRef> s = (*arr)[i].getAsString();
    if (!s) {
      err = ("manifest field '" + field_name + "' element " +
             std::to_string(i) + " must be a string")
                .str();
      return kExitError;
    }
    out.emplace_back(s->data(), s->size());
  }
  return kExitOk;
}

int parse_input_entry(const llvm::json::Value &val,
                      size_t index,
                      InputEntry &entry,
                      std::string &err) {
  const llvm::json::Object *obj = val.getAsObject();
  if (!obj) {
    err = "manifest 'inputs' element " + std::to_string(index) +
          " must be a JSON object";
    return kExitError;
  }

  bool has_kind = false;
  for (const auto &kv : *obj) {
    llvm::StringRef key = kv.first;
    const llvm::json::Value &field_val = kv.second;

    if (key == "kind") {
      std::optional<llvm::StringRef> s = field_val.getAsString();
      if (!s) {
        err = "manifest 'inputs[" + std::to_string(index) +
              "].kind' must be a string";
        return kExitError;
      }
      auto parsed_kind = parse_input_kind(*s);
      if (!parsed_kind) {
        err = ("unsupported input kind '" + *s + "' at inputs[" +
               std::to_string(index) + "]")
                  .str();
        return kExitUnsupported;
      }
      entry.kind = *parsed_kind;
      has_kind = true;
    } else if (key == "path") {
      std::optional<llvm::StringRef> s = field_val.getAsString();
      if (!s) {
        err = "manifest 'inputs[" + std::to_string(index) +
              "].path' must be a string";
        return kExitError;
      }
      entry.path.assign(s->data(), s->size());
    } else if (key == "canonical_path") {
      std::optional<llvm::StringRef> s = field_val.getAsString();
      if (!s) {
        err = "manifest 'inputs[" + std::to_string(index) +
              "].canonical_path' must be a string";
        return kExitError;
      }
      entry.canonical_path.assign(s->data(), s->size());
    } else if (key == "blake3_digest") {
      std::optional<llvm::StringRef> s = field_val.getAsString();
      if (!s) {
        err = "manifest 'inputs[" + std::to_string(index) +
              "].blake3_digest' must be a string";
        return kExitError;
      }
      entry.blake3_digest.assign(s->data(), s->size());
    } else {
      err = ("unsupported input entry key '" + key + "' at inputs[" +
             std::to_string(index) + "]")
                .str();
      return kExitUnsupported;
    }
  }

  if (!has_kind) {
    err = "manifest 'inputs[" + std::to_string(index) +
          "]' is missing required field 'kind'";
    return kExitError;
  }
  if (entry.kind == InputEntryKind::File) {
    if (entry.path.empty()) {
      err = "manifest 'inputs[" + std::to_string(index) +
            "]' with kind 'file' requires non-empty 'path'";
      return kExitError;
    }
    if (entry.canonical_path.empty()) {
      entry.canonical_path = entry.path;
    }
  }
  return kExitOk;
}

int validate_balanced_groups(const std::vector<InputEntry> &inputs,
                             std::string &err) {
  bool in_start_lib = false;
  int group_depth = 0;

  for (size_t i = 0; i < inputs.size(); ++i) {
    switch (inputs[i].kind) {
    case InputEntryKind::StartLib:
      if (in_start_lib) {
        err = "nested 'start_lib' at inputs[" + std::to_string(i) + "]";
        return kExitError;
      }
      in_start_lib = true;
      break;
    case InputEntryKind::EndLib:
      if (!in_start_lib) {
        err = "unmatched 'end_lib' at inputs[" + std::to_string(i) + "]";
        return kExitError;
      }
      in_start_lib = false;
      break;
    case InputEntryKind::StartGroup:
      ++group_depth;
      break;
    case InputEntryKind::EndGroup:
      if (group_depth == 0) {
        err = "unmatched 'end_group' at inputs[" + std::to_string(i) + "]";
        return kExitError;
      }
      --group_depth;
      break;
    default:
      break;
    }
  }

  if (in_start_lib) {
    err = "unclosed 'start_lib' in manifest inputs";
    return kExitError;
  }
  if (group_depth != 0) {
    err = "unclosed 'start_group' in manifest inputs";
    return kExitError;
  }
  return kExitOk;
}

} // namespace

int parse_manifest_file(const std::string &path,
                        ThinLinkManifest &out,
                        std::string &err) {
  out = ThinLinkManifest{};
  err.clear();

  auto buf_or_err = llvm::MemoryBuffer::getFile(path);
  if (std::error_code ec = buf_or_err.getError()) {
    err = "failed to read manifest '" + path + "': " + ec.message();
    return kExitError;
  }

  llvm::Expected<llvm::json::Value> parsed =
      llvm::json::parse((*buf_or_err)->getBuffer());
  if (!parsed) {
    err = "failed to parse manifest JSON '" + path +
          "': " + llvm::toString(parsed.takeError());
    return kExitError;
  }

  const llvm::json::Object *obj = parsed->getAsObject();
  if (!obj) {
    err = "manifest root must be a JSON object";
    return kExitError;
  }

  bool has_common_args = false;
  bool has_emit_dir = false;
  bool has_dist_file_path = false;
  bool has_inputs = false;

  for (const auto &kv : *obj) {
    llvm::StringRef key = kv.first;
    const llvm::json::Value &val = kv.second;

    if (key == "target_triple") {
      std::optional<llvm::StringRef> s = val.getAsString();
      if (!s) {
        err = "manifest field 'target_triple' must be a string";
        return kExitError;
      }
      out.target_triple.assign(s->data(), s->size());
    } else if (key == "is_shared") {
      std::optional<bool> b = val.getAsBoolean();
      if (!b) {
        err = "manifest field 'is_shared' must be a boolean";
        return kExitError;
      }
      out.is_shared = *b;
    } else if (key == "is_pie") {
      std::optional<bool> b = val.getAsBoolean();
      if (!b) {
        err = "manifest field 'is_pie' must be a boolean";
        return kExitError;
      }
      out.is_pie = *b;
    } else if (key == "export_dynamic") {
      std::optional<bool> b = val.getAsBoolean();
      if (!b) {
        err = "manifest field 'export_dynamic' must be a boolean";
        return kExitError;
      }
      out.export_dynamic = *b;
    } else if (key == "gc_sections") {
      std::optional<bool> b = val.getAsBoolean();
      if (!b) {
        err = "manifest field 'gc_sections' must be a boolean";
        return kExitError;
      }
      out.gc_sections = *b;
    } else if (key == "entry_symbol") {
      std::optional<llvm::StringRef> s = val.getAsString();
      if (!s) {
        err = "manifest field 'entry_symbol' must be a string";
        return kExitError;
      }
      out.entry_symbol.assign(s->data(), s->size());
    } else if (key == "version_script_path") {
      std::optional<llvm::StringRef> s = val.getAsString();
      if (!s) {
        err = "manifest field 'version_script_path' must be a string";
        return kExitError;
      }
      out.version_script_path.assign(s->data(), s->size());
    } else if (key == "undefined_symbols") {
      int rc = parse_string_array(val, key, out.undefined_symbols, err);
      if (rc != kExitOk) {
        return rc;
      }
    } else if (key == "common_args") {
      int rc = parse_string_array(val, key, out.common_args, err);
      if (rc != kExitOk) {
        return rc;
      }
      has_common_args = true;
    } else if (key == "emit_dir") {
      std::optional<llvm::StringRef> s = val.getAsString();
      if (!s) {
        err = "manifest field 'emit_dir' must be a string";
        return kExitError;
      }
      out.emit_dir.assign(s->data(), s->size());
      has_emit_dir = true;
    } else if (key == "emit_canonical_dir") {
      std::optional<llvm::StringRef> s = val.getAsString();
      if (!s) {
        err = "manifest field 'emit_canonical_dir' must be a string";
        return kExitError;
      }
      out.emit_canonical_dir.assign(s->data(), s->size());
    } else if (key == "dist_file_path") {
      std::optional<llvm::StringRef> s = val.getAsString();
      if (!s) {
        err = "manifest field 'dist_file_path' must be a string";
        return kExitError;
      }
      out.dist_file_path.assign(s->data(), s->size());
      has_dist_file_path = true;
    } else if (key == "inputs") {
      const llvm::json::Array *arr = val.getAsArray();
      if (!arr) {
        err = "manifest field 'inputs' must be a JSON array";
        return kExitError;
      }
      out.inputs.clear();
      out.inputs.reserve(arr->size());
      for (size_t i = 0; i < arr->size(); ++i) {
        InputEntry entry;
        int rc = parse_input_entry((*arr)[i], i, entry, err);
        if (rc != kExitOk) {
          return rc;
        }
        out.inputs.push_back(std::move(entry));
      }
      has_inputs = true;
    } else {
      err = ("unsupported manifest field '" + key + "'").str();
      return kExitUnsupported;
    }
  }

  if (!has_common_args || out.common_args.size() < 2) {
    err = "manifest requires 'common_args' with at least 2 elements";
    return kExitError;
  }
  if (!has_emit_dir || out.emit_dir.empty()) {
    err = "manifest requires non-empty 'emit_dir'";
    return kExitError;
  }
  if (!has_dist_file_path || out.dist_file_path.empty()) {
    err = "manifest requires non-empty 'dist_file_path'";
    return kExitError;
  }
  if (!has_inputs) {
    err = "manifest requires 'inputs'";
    return kExitError;
  }

  if (out.emit_canonical_dir.empty()) {
    out.emit_canonical_dir = out.emit_dir;
  }
  strip_trailing_slashes(out.emit_dir);
  strip_trailing_slashes(out.emit_canonical_dir);

  if (out.is_shared) {
    out.is_pie = false;
  }

  return validate_balanced_groups(out.inputs, err);
}

int write_dist_file_json(const ThinLinkManifest &manifest,
                         const std::vector<DistJob> &jobs,
                         std::string &err) {
  err.clear();
  if (manifest.dist_file_path.empty()) {
    err = "dist_file_path must not be empty";
    return kExitError;
  }

  std::filesystem::path dist_path(manifest.dist_file_path);
  std::filesystem::path parent = dist_path.parent_path();
  if (!parent.empty()) {
    std::error_code dir_ec;
    std::filesystem::create_directories(parent, dir_ec);
    if (dir_ec) {
      err = "failed to create directory '" + parent.string() +
            "': " + dir_ec.message();
      return kExitError;
    }
  }

  std::string tmp_path = manifest.dist_file_path + ".tmp." +
                         std::to_string(static_cast<long>(getpid()));

  {
    std::error_code ec;
    llvm::raw_fd_ostream OS(tmp_path, ec, llvm::sys::fs::OF_Text);
    if (ec) {
      err = "failed to open temp dist-file '" + tmp_path +
            "': " + ec.message();
      return kExitError;
    }

    llvm::json::OStream J(OS);
    J.object([&] {
      J.attributeObject("common", [&] {
        J.attributeArray("args", [&] {
          for (const auto &arg : manifest.common_args) {
            J.value(arg);
          }
        });
        J.attributeArray("inputs", [] {});
      });
      J.attributeArray("jobs", [&] {
        for (const auto &job : jobs) {
          J.object([&] {
            J.attributeArray("args", [&] {
              J.value(job.primary_bc_canonical);
              J.value("-fthinlto-index=" + job.index_bc_canonical);
              J.value("-o");
              J.value(job.output_obj_canonical);
            });
            J.attributeArray("inputs", [&] {
              J.value(job.primary_bc_canonical);
              J.value(job.index_bc_canonical);
              for (const auto &imp : job.import_bc_canonicals) {
                J.value(imp);
              }
            });
            J.attributeArray("outputs", [&] {
              J.value(job.output_obj_canonical);
            });
          });
        }
      });
    });

    OS.flush();
    OS.close();
    if (OS.has_error()) {
      err = "failed writing temp dist-file '" + tmp_path +
            "': " + OS.error().message();
      OS.clear_error();
      llvm::sys::fs::remove(tmp_path);
      return kExitError;
    }
  }

  if (std::error_code rename_ec =
          llvm::sys::fs::rename(tmp_path, manifest.dist_file_path)) {
    err = "failed renaming '" + tmp_path + "' to '" +
          manifest.dist_file_path + "': " + rename_ec.message();
    llvm::sys::fs::remove(tmp_path);
    return kExitError;
  }

  return kExitOk;
}

} // namespace shardc
