#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARDC_THIN_LINK="${SHARDC_THIN_LINK:-$SCRIPT_DIR/../shardc-thin-link}"
CLANG="${CLANG:-clang-23}"
CXX="${CXX:-clang++-23}"
LLD="${LLD:-ld.lld-23}"
MOLD="${MOLD:-mold}"
AR="${AR:-ar}"
LLVM_BCANALYZER="${LLVM_BCANALYZER:-llvm-bcanalyzer-23}"

require_tool() {
  local tool="$1"
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: required tool '$tool' not found in PATH" >&2
    exit 1
  fi
}

if [[ ! -x "$SHARDC_THIN_LINK" ]]; then
  echo "error: SHARDC_THIN_LINK '$SHARDC_THIN_LINK' is not executable" >&2
  exit 1
fi
require_tool "$CLANG"
require_tool "$CXX"
require_tool "$LLD"
require_tool "$AR"
require_tool python3

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

mkdir -p "$WORKDIR/src" "$WORKDIR/bc" "$WORKDIR/native" "$WORKDIR/lld" "$WORKDIR/shardc_emit" "$WORKDIR/neg"

cat >"$WORKDIR/src/hot_math.c" <<'EOF'
int hot_add(int a, int b) {
  return a + b;
}

int hot_mul_add(int a, int b, int c) {
  return a * b + c;
}

__attribute__((weak)) int weak_hook(void) {
  return 10;
}
EOF

cat >"$WORKDIR/src/cpp_mod.cpp" <<'EOF'
extern "C" int hot_mul_add(int a, int b, int c);

namespace math_ns {
int compute_series(int n) {
  int acc = 0;
  for (int i = 1; i <= n; ++i) {
    acc = hot_mul_add(acc, 2, i);
  }
  return acc;
}
} // namespace math_ns

extern "C" int cpp_compute(int x) {
  return math_ns::compute_series(x);
}

extern "C" int native_called_from_obj(int x) {
  return x * 3 + 1;
}

extern "C" int archive_called_fn(int x) {
  return x * 5 + 2;
}

extern "C" int weak_hook(void) {
  return 42;
}

extern "C" __attribute__((visibility("default"))) int vs_exported_fn(int x) {
  return x + 77;
}
EOF

cat >"$WORKDIR/src/lib_used.c" <<'EOF'
int hot_add(int a, int b);

int startlib_used_fn(int x) {
  return hot_add(x, 100);
}
EOF

cat >"$WORKDIR/src/lib_unused.c" <<'EOF'
int startlib_unused_fn(int x) {
  return x + 999999;
}
EOF

cat >"$WORKDIR/src/native_obj.c" <<'EOF'
extern int native_called_from_obj(int x);

int native_entry_helper(int v) {
  return native_called_from_obj(v) + 7;
}
EOF

cat >"$WORKDIR/src/ar_used.c" <<'EOF'
extern int archive_called_fn(int x);

int ar_entry_helper(int v) {
  return archive_called_fn(v) + 9;
}
EOF

cat >"$WORKDIR/src/ar_unused.c" <<'EOF'
extern int startlib_unused_fn(int x);

int ar_unused_helper(int v) {
  return startlib_unused_fn(v);
}
EOF

cat >"$WORKDIR/src/main.cpp" <<'EOF'
#include <cstdio>

extern "C" {
int hot_add(int a, int b);
int hot_mul_add(int a, int b, int c);
int cpp_compute(int x);
int startlib_used_fn(int x);
int native_entry_helper(int v);
int ar_entry_helper(int v);
int weak_hook(void);
}

int main() {
  int a = hot_add(3, 4);
  int b = hot_mul_add(5, 6, 7);
  int c = cpp_compute(4);
  int d = startlib_used_fn(11);
  int e = native_entry_helper(5);
  int f = ar_entry_helper(6);
  int w = weak_hook();
  std::printf("res=%d,%d,%d,%d,%d,%d,%d\n", a, b, c, d, e, f, w);
  return 0;
}
EOF

cat >"$WORKDIR/simple.ver" <<'EOF'
/* rustc-style anonymous version script */
{
  global:
    main;
    vs_exported_fn;
  local: *;
};
EOF

echo "[1/5] Compiling ThinLTO bitcode + native objects + static archive..."
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/hot_math.c" -o "$WORKDIR/bc/hot_math.bc"
"$CXX" -O2 -fPIC -flto=thin -c "$WORKDIR/src/cpp_mod.cpp" -o "$WORKDIR/bc/cpp_mod.bc"
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/lib_used.c" -o "$WORKDIR/bc/lib_used.bc"
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/lib_unused.c" -o "$WORKDIR/bc/lib_unused.bc"
"$CXX" -O2 -fPIC -flto=thin -c "$WORKDIR/src/main.cpp" -o "$WORKDIR/bc/main.bc"

"$CLANG" -O2 -fPIC -c "$WORKDIR/src/native_obj.c" -o "$WORKDIR/native/native_obj.o"
"$CLANG" -O2 -fPIC -c "$WORKDIR/src/ar_used.c" -o "$WORKDIR/native/ar_used.o"
"$CLANG" -O2 -fPIC -c "$WORKDIR/src/ar_unused.c" -o "$WORKDIR/native/ar_unused.o"
"$AR" rcs "$WORKDIR/native/libnative.a" "$WORKDIR/native/ar_used.o" "$WORKDIR/native/ar_unused.o"

LLD_BIN="$(command -v "$LLD")"
MOLD_BIN="$(command -v "$MOLD" || true)"

echo "[2/5] Running stock $LLD ThinLTO baseline..."
"$LLD_BIN" \
  -pie \
  --thinlto-index-only="$WORKDIR/lld/objs.rsp" \
  --thinlto-emit-imports-files \
  --thinlto-prefix-replace="$WORKDIR/bc/;$WORKDIR/lld/;$WORKDIR/lld/" \
  --version-script="$WORKDIR/simple.ver" \
  --export-dynamic \
  -u main \
  "$WORKDIR/bc/main.bc" \
  "$WORKDIR/bc/hot_math.bc" \
  "$WORKDIR/bc/cpp_mod.bc" \
  --start-lib "$WORKDIR/bc/lib_used.bc" "$WORKDIR/bc/lib_unused.bc" --end-lib \
  "$WORKDIR/native/native_obj.o" \
  "$WORKDIR/native/libnative.a" \
  -o "$WORKDIR/lld/ignored_out"

LLD_OBJS=()
while IFS= read -r obj_path; do
  [[ -z "$obj_path" ]] && continue
  if [[ "$obj_path" == "$WORKDIR/lld/"* ]]; then
    rel="${obj_path#"$WORKDIR/lld/"}"
    bc_path="$WORKDIR/bc/$rel"
    idx_path="${obj_path}.thinlto.bc"
    out_obj="$WORKDIR/lld/${rel}.o"
    "$CLANG" -c -O2 -fPIC "$bc_path" -fthinlto-index="$idx_path" -o "$out_obj"
    LLD_OBJS+=("$out_obj")
  fi
done < <(python3 -c 'import shlex, sys; print("\n".join(shlex.split(open(sys.argv[1]).read())))' "$WORKDIR/lld/objs.rsp")

"$CXX" -fuse-ld="$LLD_BIN" \
  -Wl,--version-script="$WORKDIR/simple.ver" \
  -Wl,--export-dynamic \
  "${LLD_OBJS[@]}" \
  "$WORKDIR/native/native_obj.o" \
  "$WORKDIR/native/libnative.a" \
  -o "$WORKDIR/out_lld"

echo "[3/5] Running shardc-thin-link -j 4 --stats and validating dist-file.json..."
TARGET_TRIPLE="$("$CLANG" -dumpmachine)"

python3 - "$WORKDIR" "$TARGET_TRIPLE" <<'PYEOF'
import json
import os
import sys

workdir, triple = sys.argv[1], sys.argv[2]
manifest = {
    "target_triple": triple,
    "is_shared": False,
    "is_pie": True,
    "export_dynamic": True,
    "gc_sections": True,
    "entry_symbol": "_start",
    "version_script_path": os.path.join(workdir, "simple.ver"),
    "undefined_symbols": ["main"],
    "common_args": ["/__shardc__/dtlto-clang", "-c", "-O2", "-fPIC"],
    "emit_dir": os.path.join(workdir, "shardc_emit"),
    "emit_canonical_dir": os.path.join(workdir, "shardc_emit"),
    "dist_file_path": os.path.join(workdir, "shardc_emit", "dist-file.json"),
    "inputs": [
        {"kind": "file", "path": os.path.join(workdir, "bc", "main.bc")},
        {"kind": "file", "path": os.path.join(workdir, "bc", "hot_math.bc")},
        {"kind": "file", "path": os.path.join(workdir, "bc", "cpp_mod.bc")},
        {"kind": "start_lib"},
        {"kind": "file", "path": os.path.join(workdir, "bc", "lib_used.bc")},
        {"kind": "file", "path": os.path.join(workdir, "bc", "lib_unused.bc")},
        {"kind": "end_lib"},
        {"kind": "file", "path": os.path.join(workdir, "native", "native_obj.o")},
        {"kind": "file", "path": os.path.join(workdir, "native", "libnative.a")},
    ],
}
with open(os.path.join(workdir, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PYEOF

"$SHARDC_THIN_LINK" -j 4 --stats --manifest "$WORKDIR/manifest.json" 2>"$WORKDIR/stats.stderr"
cat "$WORKDIR/stats.stderr"

for key in scan_ms= resolve_ms= summary_ms= analyze_ms= emit_ms=; do
  if ! grep -q "$key" "$WORKDIR/stats.stderr"; then
    echo "error: --stats output missing '$key'" >&2
    exit 1
  fi
done

python3 - "$WORKDIR" <<'PYEOF'
import json
import os
import sys

workdir = sys.argv[1]
dist_path = os.path.join(workdir, "shardc_emit", "dist-file.json")
with open(dist_path, "r", encoding="utf-8") as f:
    dist = json.load(f)

assert set(dist.keys()) == {"common", "jobs"}, f"unexpected top keys: {dist.keys()}"
assert dist["common"]["args"] == ["/__shardc__/dtlto-clang", "-c", "-O2", "-fPIC"]
assert dist["common"]["inputs"] == []
jobs = dist["jobs"]
assert len(jobs) == 4, f"expected 4 participating bitcode jobs (excluding lib_unused.bc), got {len(jobs)}"

primaries = []
has_import = False
for i, job in enumerate(jobs):
    assert set(job.keys()) == {"args", "inputs", "outputs"}
    args = job["args"]
    assert len(args) == 4 and args[2] == "-o", f"bad job args: {args}"
    assert args[1].startswith("-fthinlto-index="), f"bad index arg: {args[1]}"
    primary = args[0]
    index_bc = args[1][len("-fthinlto-index="):]
    output_o = args[3]
    assert job["outputs"] == [output_o]
    assert len(job["inputs"]) >= 2
    assert job["inputs"][0] == primary
    assert job["inputs"][1] == index_bc
    imports = job["inputs"][2:]
    assert imports == sorted(set(imports)), f"imports not sorted/unique: {imports}"
    assert primary not in imports, f"self-import in {primary}"
    if imports:
        has_import = True
    assert os.path.isfile(index_bc), f"missing index file: {index_bc}"
    with open(index_bc, "rb") as bf:
        magic = bf.read(4)
        assert magic == b"BC\xc0\xde", f"invalid bitcode magic in {index_bc}: {magic!r}"
    primaries.append(os.path.basename(primary))

assert sorted(primaries) == ["cpp_mod.bc", "hot_math.bc", "lib_used.bc", "main.bc"], primaries
assert "lib_unused.bc" not in primaries
assert has_import, "expected at least one cross-module ThinLTO import"
print("dist-file.json schema & import assertions passed:", primaries)
PYEOF

if command -v "$LLVM_BCANALYZER" >/dev/null 2>&1; then
  for idx_bc in "$WORKDIR"/shardc_emit/*.thinlto.bc; do
    "$LLVM_BCANALYZER" "$idx_bc" >/dev/null
  done
fi

echo "[4/5] Compiling dist-file.json backend jobs and comparing outputs..."
SHARDC_OBJS=()
while IFS= read -r line; do
  IFS=$'\t' read -r -a parts <<<"$line"
  "$CLANG" -c -O2 -fPIC "${parts[@]}"
  SHARDC_OBJS+=("${parts[3]}")
done < <(python3 - "$WORKDIR/shardc_emit/dist-file.json" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    dist = json.load(f)
for job in dist["jobs"]:
    print("\t".join(job["args"]))
PYEOF
)

"$CXX" -fuse-ld="$LLD_BIN" \
  -Wl,--version-script="$WORKDIR/simple.ver" \
  -Wl,--export-dynamic \
  "${SHARDC_OBJS[@]}" \
  "$WORKDIR/native/native_obj.o" \
  "$WORKDIR/native/libnative.a" \
  -o "$WORKDIR/out_shardc_lld"

OUT_LLD="$("$WORKDIR/out_lld")"
OUT_SHARDC_LLD="$("$WORKDIR/out_shardc_lld")"
echo "  out_lld:        $OUT_LLD"
echo "  out_shardc_lld: $OUT_SHARDC_LLD"
if [[ "$OUT_LLD" != "$OUT_SHARDC_LLD" ]]; then
  echo "error: stdout mismatch between ld.lld-23 and shardc-thin-link + ld.lld-23" >&2
  exit 1
fi

if ! nm -D "$WORKDIR/out_shardc_lld" | grep -q " vs_exported_fn$"; then
  echo "error: version-script exported symbol vs_exported_fn missing from dynamic symbol table" >&2
  exit 1
fi

if [[ -n "$MOLD_BIN" ]]; then
  "$CXX" -fuse-ld="$MOLD_BIN" \
    -Wl,--version-script="$WORKDIR/simple.ver" \
    -Wl,--export-dynamic \
    "${SHARDC_OBJS[@]}" \
    "$WORKDIR/native/native_obj.o" \
    "$WORKDIR/native/libnative.a" \
    -o "$WORKDIR/out_shardc_mold"
  OUT_SHARDC_MOLD="$("$WORKDIR/out_shardc_mold")"
  echo "  out_shardc_mold:$OUT_SHARDC_MOLD"
  if [[ "$OUT_LLD" != "$OUT_SHARDC_MOLD" ]]; then
    echo "error: stdout mismatch with mold" >&2
    exit 1
  fi
fi

echo "[5/5] Running negative fail-open tests (expect exit code 2)..."
expect_exit_2() {
  local label="$1"
  local manifest_path="$2"
  set +e
  "$SHARDC_THIN_LINK" --manifest "$manifest_path" >"$WORKDIR/neg/out" 2>"$WORKDIR/neg/err"
  local rc=$?
  set -e
  if [[ "$rc" -ne 2 ]]; then
    echo "error: negative test '$label' expected exit 2, got $rc" >&2
    cat "$WORKDIR/neg/err" >&2
    exit 1
  fi
  echo "  PASS ($label): exit 2 ($(tr '\n' ' ' <"$WORKDIR/neg/err"))"
}

# 5a: Regular (non-ThinLTO / full LTO) bitcode
"$CLANG" -O2 -flto=full -c "$WORKDIR/src/hot_math.c" -o "$WORKDIR/neg/full_lto.bc"
python3 - "$WORKDIR" <<'PYEOF'
import json, os, sys
w = sys.argv[1]
def write_m(name, inputs, ver=""):
    m = {
        "common_args": ["/__shardc__/dtlto-clang", "-c", "-O2"],
        "emit_dir": os.path.join(w, "neg", "emit_" + name),
        "dist_file_path": os.path.join(w, "neg", "dist_" + name + ".json"),
        "version_script_path": ver,
        "undefined_symbols": ["main"],
        "inputs": inputs,
    }
    with open(os.path.join(w, "neg", name + ".json"), "w") as f:
        json.dump(m, f)

write_m("full_lto", [{"kind": "file", "path": os.path.join(w, "neg", "full_lto.bc")}])
write_m("fat_lto", [{"kind": "file", "path": os.path.join(w, "neg", "fat_lto.o")}])
write_m("complex_vs", [{"kind": "file", "path": os.path.join(w, "bc", "main.bc")}], os.path.join(w, "neg", "complex.ver"))
write_m("empty_bc", [{"kind": "file", "path": os.path.join(w, "native", "native_obj.o")}])
PYEOF

# 5b: Fat-LTO .o
"$CLANG" -O2 -flto=thin -ffat-lto-objects -c "$WORKDIR/src/hot_math.c" -o "$WORKDIR/neg/fat_lto.o"

# 5c: Complex version script
cat >"$WORKDIR/neg/complex.ver" <<'EOF'
VER_1.0 {
  global: main;
  local: *;
};
EOF

expect_exit_2 "regular_full_lto_bc" "$WORKDIR/neg/full_lto.json"
expect_exit_2 "fat_lto_object" "$WORKDIR/neg/fat_lto.json"
expect_exit_2 "complex_version_script" "$WORKDIR/neg/complex_vs.json"
expect_exit_2 "no_participating_bitcode" "$WORKDIR/neg/empty_bc.json"

echo "ALL M1-3 DIFFERENTIAL & NEGATIVE TESTS PASSED!"
