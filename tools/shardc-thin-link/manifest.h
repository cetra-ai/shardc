#pragma once

#include <string>
#include <vector>

namespace shardc {

constexpr int kExitOk = 0;
constexpr int kExitError = 1;
constexpr int kExitUnsupported = 2;

enum class InputEntryKind {
  File,            // regular .o, .bc, .a, .so path
  StartLib,        // --start-lib
  EndLib,          // --end-lib
  StartGroup,      // --start-group
  EndGroup,        // --end-group
  WholeArchive,    // --whole-archive
  NoWholeArchive,  // --no-whole-archive
  AsNeeded,        // --as-needed
  NoAsNeeded,      // --no-as-needed
};

struct InputEntry {
  InputEntryKind kind = InputEntryKind::File;
  std::string path;            // host/sandbox filesystem path (for kind == File)
  std::string canonical_path;  // path written into dist-file.json (defaults to path if empty)
  std::string blake3_digest;   // optional (unused in M1, reserved for M3 summary cache)
};

struct ThinLinkManifest {
  std::string target_triple;          // e.g. "x86_64-unknown-linux-gnu"
  bool is_shared = false;             // -shared
  bool is_pie = true;                 // -pie (false if -no-pie / -shared)
  bool export_dynamic = false;        // --export-dynamic / -E
  bool gc_sections = true;            // --gc-sections
  std::string entry_symbol = "_start";
  std::string version_script_path;    // optional path to simple rustc version script
  std::vector<std::string> undefined_symbols; // -u <sym>
  std::vector<std::string> common_args;       // echoed verbatim as dist-file.json common.args
  std::string emit_dir;               // filesystem directory for *.thinlto.bc and outputs
  std::string emit_canonical_dir;     // prefix for paths in dist-file.json (defaults to emit_dir)
  std::string dist_file_path;         // filesystem path to write dist-file.json
  std::vector<InputEntry> inputs;
};

struct DistJob {
  std::string primary_bc_canonical;   // e.g. "/__shardc__/dtlto/abc.bc"
  std::string index_bc_canonical;     // e.g. "/__shardc__/emit/tl/000000.thinlto.bc"
  std::string output_obj_canonical;   // e.g. "/__shardc__/emit/tl/000000.o"
  std::vector<std::string> import_bc_canonicals; // sorted, deduplicated
};

// Returns kExitOk on success, kExitUnsupported (2) on unknown/unsupported schema fields,
// or kExitError (1) on I/O or malformed JSON.
int parse_manifest_file(const std::string &path, ThinLinkManifest &out, std::string &err);

// Writes dist-file.json atomically (temp file + rename) matching shardc's DistFileJson:
// {
//   "common": { "args": [...], "inputs": [] },
//   "jobs": [
//     {
//       "args": [primary, "-fthinlto-index=<index>", "-o", output],
//       "inputs": [primary, index, ...imports],
//       "outputs": [output]
//     }
//   ]
// }
int write_dist_file_json(const ThinLinkManifest &manifest,
                         const std::vector<DistJob> &jobs,
                         std::string &err);

} // namespace shardc
