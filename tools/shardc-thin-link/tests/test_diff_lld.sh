#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARDC_THIN_LINK="${SHARDC_THIN_LINK:-$SCRIPT_DIR/../shardc-thin-link}"
CLANG="${CLANG:-clang-23}"
CXX="${CXX:-clang++-23}"
LLD="${LLD:-ld.lld-23}"
MOLD="${MOLD:-mold}"
AR="${AR:-ar}"
GXX="${GXX:-g++}"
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

mkdir -p "$WORKDIR/src" "$WORKDIR/bc" "$WORKDIR/native" "$WORKDIR/lld" "$WORKDIR/shardc_emit" \
         "$WORKDIR/e1/src" "$WORKDIR/e1/bc" "$WORKDIR/e1/lld" "$WORKDIR/e1/shardc_emit" "$WORKDIR/neg"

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

/* S1: cross-CGU non-imported function and mutable global (not in native .o or version script) */
int cross_cgu_counter = 10;

__attribute__((noinline)) int cross_cgu_noinline(int x) {
  cross_cgu_counter += x;
  return cross_cgu_counter;
}

/* S3: __start_my_reg / __stop_my_reg with both used and non-used globals */
__attribute__((section("my_reg"), used)) const int my_reg_used = 17;
__attribute__((section("my_reg"))) const int my_reg_plain = 29;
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

/* S5: C++ template COMDAT function shared with native archive member */
template <typename T>
__attribute__((noinline)) inline T comdat_pair_fn(T x) {
  return x * 11 + 3;
}

/* S6: C++ inline function with static local (STB_GNU_UNIQUE in native .o) */
__attribute__((noinline)) inline int gnu_unique_fn(int delta) {
  static int shared_state = 50;
  shared_state += delta;
  return shared_state;
}

extern "C" int cpp_compute(int x) {
  return math_ns::compute_series(x) + comdat_pair_fn<int>(x);
}

extern "C" int bc_unique_bump(int d) {
  return gnu_unique_fn(d);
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
extern int cross_cgu_counter;
int cross_cgu_noinline(int x);

int startlib_used_fn(int x) {
  cross_cgu_counter += 1;
  return hot_add(x, 100) + cross_cgu_noinline(x);
}

int startlib_used_fn_alias(int x) __attribute__((alias("startlib_used_fn")));
EOF

cat >"$WORKDIR/src/lib_unused.c" <<'EOF'
int startlib_unused_fn(int x) {
  return x + 999999;
}
EOF

# S2: lazy --start-lib runtime libcall extracted via LTO::getRuntimeLibcallSymbols
cat >"$WORKDIR/src/lib_rt.c" <<'EOF'
__attribute__((noinline))
unsigned __int128 __udivti3(unsigned __int128 n, unsigned __int128 d) {
  if (d == 0) {
    return 0;
  }
  unsigned __int128 q = 0;
  unsigned __int128 r = 0;
  for (int i = 127; i >= 0; --i) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) {
      r -= d;
      q |= ((unsigned __int128)1 << i);
    }
  }
  return q;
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

cat >"$WORKDIR/src/ar_comdat.cpp" <<'EOF'
template <typename T>
__attribute__((noinline)) inline T comdat_pair_fn(T x) {
  return x * 11 + 3;
}

extern "C" int ar_comdat_entry(int v) {
  return comdat_pair_fn<int>(v) + 1;
}
EOF

cat >"$WORKDIR/src/native_unique.cpp" <<'EOF'
__attribute__((noinline)) inline int gnu_unique_fn(int delta) {
  static int shared_state = 50;
  shared_state += delta;
  return shared_state;
}

extern "C" int native_unique_bump(int d) {
  return gnu_unique_fn(d);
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
int ar_comdat_entry(int v);
int native_unique_bump(int d);
int bc_unique_bump(int d);
int weak_hook(void);
extern const int __start_my_reg[];
extern const int __stop_my_reg[];
}

int main() {
  int a = hot_add(3, 4);
  int b = hot_mul_add(5, 6, 7);
  int c = cpp_compute(4);
  int d = startlib_used_fn(11);
  int e = native_entry_helper(5);
  int f = ar_entry_helper(6);
  int g = ar_comdat_entry(8);
  int u1 = native_unique_bump(4);
  int u2 = bc_unique_bump(6);
  int w = weak_hook();

  volatile unsigned long long u128_hi = 1;
  volatile unsigned long long u128_lo = 100;
  volatile unsigned long long u128_div = 7;
  unsigned __int128 numer = ((unsigned __int128)u128_hi << 64) | u128_lo;
  unsigned long long q_lo =
      static_cast<unsigned long long>(numer / static_cast<unsigned __int128>(u128_div));

  int reg_sum = 0;
  for (const int *p = __start_my_reg; p < __stop_my_reg; ++p) {
    reg_sum += *p;
  }

  std::printf("res=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,q=%llu,reg=%d\n",
              a, b, c, d, e, f, g, u1, u2, w, q_lo, reg_sum);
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

echo "[1/7] Compiling ThinLTO bitcode + native objects + static archive..."
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/hot_math.c" -o "$WORKDIR/bc/hot_math.bc"
"$CXX" -O2 -fPIC -flto=thin -c "$WORKDIR/src/cpp_mod.cpp" -o "$WORKDIR/bc/cpp_mod.bc"
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/lib_used.c" -o "$WORKDIR/bc/lib_used.bc"
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/lib_unused.c" -o "$WORKDIR/bc/lib_unused.bc"
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/lib_rt.c" -o "$WORKDIR/bc/lib_rt.bc"
"$CXX" -O2 -fPIC -flto=thin -c "$WORKDIR/src/main.cpp" -o "$WORKDIR/bc/main.bc"

"$CLANG" -O2 -fPIC -c "$WORKDIR/src/native_obj.c" -o "$WORKDIR/native/native_obj.o"
if "$CXX" -O2 -fPIC -fgnu-unique -c "$WORKDIR/src/native_unique.cpp" -o "$WORKDIR/native/native_unique.o" 2>/dev/null; then
  :
else
  require_tool "$GXX"
  "$GXX" -O2 -fPIC -fgnu-unique -c "$WORKDIR/src/native_unique.cpp" -o "$WORKDIR/native/native_unique.o"
fi
"$CLANG" -O2 -fPIC -c "$WORKDIR/src/ar_used.c" -o "$WORKDIR/native/ar_used.o"
"$CLANG" -O2 -fPIC -c "$WORKDIR/src/ar_unused.c" -o "$WORKDIR/native/ar_unused.o"
"$CXX" -O2 -fPIC -c "$WORKDIR/src/ar_comdat.cpp" -o "$WORKDIR/native/ar_comdat.o"
"$AR" rcs "$WORKDIR/native/libnative.a" \
  "$WORKDIR/native/ar_used.o" "$WORKDIR/native/ar_unused.o" "$WORKDIR/native/ar_comdat.o"

if command -v readelf >/dev/null 2>&1; then
  if ! readelf -Ws "$WORKDIR/native/native_unique.o" | grep -q "UNIQUE"; then
    echo "error: expected STB_GNU_UNIQUE symbol in native_unique.o" >&2
    exit 1
  fi
  if ! readelf -g "$WORKDIR/native/ar_comdat.o" | grep -q "COMDAT"; then
    echo "error: expected COMDAT group in ar_comdat.o" >&2
    exit 1
  fi
fi

LLD_BIN="$(command -v "$LLD")"
MOLD_BIN="$(command -v "$MOLD" || true)"

echo "[2/7] Running stock $LLD ThinLTO baseline..."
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
  --start-lib "$WORKDIR/bc/lib_used.bc" "$WORKDIR/bc/lib_unused.bc" "$WORKDIR/bc/lib_rt.bc" --end-lib \
  "$WORKDIR/native/native_obj.o" \
  "$WORKDIR/native/native_unique.o" \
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
  "$WORKDIR/native/native_unique.o" \
  "$WORKDIR/native/libnative.a" \
  -o "$WORKDIR/out_lld"

echo "[3/7] Running shardc-thin-link -j 4 --stats and validating dist-file.json..."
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
        {"kind": "file", "path": os.path.join(workdir, "bc", "lib_rt.bc")},
        {"kind": "end_lib"},
        {"kind": "file", "path": os.path.join(workdir, "native", "native_obj.o")},
        {"kind": "file", "path": os.path.join(workdir, "native", "native_unique.o")},
        {"kind": "file", "path": os.path.join(workdir, "native", "libnative.a")},
    ],
}
with open(os.path.join(workdir, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PYEOF

"$SHARDC_THIN_LINK" -j 4 --stats --manifest "$WORKDIR/manifest.json" 2>"$WORKDIR/stats.stderr"
cat "$WORKDIR/stats.stderr"

for key in scan_ms= resolve_ms= summary_ms= analyze_ms= dead_ms= import_ms= post_ms= emit_ms=; do
  if ! grep -q "$key" "$WORKDIR/stats.stderr"; then
    echo "error: --stats output missing '$key'" >&2
    exit 1
  fi
done

"$SHARDC_THIN_LINK" -j 4 --verify-parallel-import --manifest "$WORKDIR/manifest.json"
echo "  PASS: --verify-parallel-import (-j 4)"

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
assert len(jobs) == 5, f"expected 5 participating bitcode jobs (including lib_rt.bc, excluding lib_unused.bc), got {len(jobs)}"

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

assert sorted(primaries) == ["cpp_mod.bc", "hot_math.bc", "lib_rt.bc", "lib_used.bc", "main.bc"], primaries
assert "lib_unused.bc" not in primaries
assert has_import, "expected at least one cross-module ThinLTO import"
print("dist-file.json schema & import assertions passed:", primaries)
PYEOF

if command -v "$LLVM_BCANALYZER" >/dev/null 2>&1; then
  for idx_bc in "$WORKDIR"/shardc_emit/*.thinlto.bc; do
    "$LLVM_BCANALYZER" "$idx_bc" >/dev/null
  done
fi

echo "[4/7] Compiling dist-file.json backend jobs and comparing ld.lld-23 & mold outputs..."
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
  "$WORKDIR/native/native_unique.o" \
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
if [[ "$OUT_SHARDC_LLD" != *"reg=46"* ]]; then
  echo "error: expected reg=46 (__start_my_reg/__stop_my_reg sum of used + non-used globals), got '$OUT_SHARDC_LLD'" >&2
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
    "$WORKDIR/native/native_unique.o" \
    "$WORKDIR/native/libnative.a" \
    -o "$WORKDIR/out_shardc_mold"
  OUT_SHARDC_MOLD="$("$WORKDIR/out_shardc_mold")"
  echo "  out_shardc_mold:$OUT_SHARDC_MOLD"
  if [[ "$OUT_LLD" != "$OUT_SHARDC_MOLD" ]]; then
    echo "error: stdout mismatch with mold" >&2
    exit 1
  fi
fi

echo "[5/7] Running E1 (-shared + version script local: *;) differential test..."
cat >"$WORKDIR/e1/src/e1_helper.c" <<'EOF'
__attribute__((noinline)) int e1_cross_helper(int x) {
  return x * 3 + 5;
}
EOF

cat >"$WORKDIR/e1/src/e1_api.c" <<'EOF'
extern int e1_cross_helper(int x);

__attribute__((noinline)) int e1_local_helper(int x) {
  return x + 11;
}

int exported_api(int x) {
  return e1_cross_helper(x) + e1_local_helper(x);
}
EOF

cat >"$WORKDIR/e1/src/e1_caller.c" <<'EOF'
#include <stdio.h>
extern int exported_api(int x);
int main(void) {
  printf("e1=%d\n", exported_api(10));
  return 0;
}
EOF

cat >"$WORKDIR/e1/e1.ver" <<'EOF'
{
  global: exported_api;
  local: *;
};
EOF

"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/e1/src/e1_api.c" -o "$WORKDIR/e1/bc/e1_api.bc"
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/e1/src/e1_helper.c" -o "$WORKDIR/e1/bc/e1_helper.bc"

"$LLD_BIN" \
  -shared \
  --thinlto-index-only="$WORKDIR/e1/lld/objs.rsp" \
  --thinlto-emit-imports-files \
  --thinlto-prefix-replace="$WORKDIR/e1/bc/;$WORKDIR/e1/lld/;$WORKDIR/e1/lld/" \
  --version-script="$WORKDIR/e1/e1.ver" \
  "$WORKDIR/e1/bc/e1_api.bc" \
  "$WORKDIR/e1/bc/e1_helper.bc" \
  -o "$WORKDIR/e1/lld/ignored_out.so"

E1_LLD_OBJS=()
while IFS= read -r obj_path; do
  [[ -z "$obj_path" ]] && continue
  if [[ "$obj_path" == "$WORKDIR/e1/lld/"* ]]; then
    rel="${obj_path#"$WORKDIR/e1/lld/"}"
    bc_path="$WORKDIR/e1/bc/$rel"
    idx_path="${obj_path}.thinlto.bc"
    out_obj="$WORKDIR/e1/lld/${rel}.o"
    "$CLANG" -c -O2 -fPIC "$bc_path" -fthinlto-index="$idx_path" -o "$out_obj"
    E1_LLD_OBJS+=("$out_obj")
  fi
done < <(python3 -c 'import shlex, sys; print("\n".join(shlex.split(open(sys.argv[1]).read())))' "$WORKDIR/e1/lld/objs.rsp")

"$CLANG" -shared -fuse-ld="$LLD_BIN" \
  -Wl,--version-script="$WORKDIR/e1/e1.ver" \
  "${E1_LLD_OBJS[@]}" \
  -o "$WORKDIR/e1/lib_e1_lld.so"

python3 - "$WORKDIR" "$TARGET_TRIPLE" <<'PYEOF'
import json
import os
import sys

workdir, triple = sys.argv[1], sys.argv[2]
manifest = {
    "target_triple": triple,
    "is_shared": True,
    "is_pie": False,
    "export_dynamic": False,
    "gc_sections": True,
    "entry_symbol": "",
    "version_script_path": os.path.join(workdir, "e1", "e1.ver"),
    "undefined_symbols": [],
    "common_args": ["/__shardc__/dtlto-clang", "-c", "-O2", "-fPIC"],
    "emit_dir": os.path.join(workdir, "e1", "shardc_emit"),
    "emit_canonical_dir": os.path.join(workdir, "e1", "shardc_emit"),
    "dist_file_path": os.path.join(workdir, "e1", "shardc_emit", "dist-file.json"),
    "inputs": [
        {"kind": "file", "path": os.path.join(workdir, "e1", "bc", "e1_api.bc")},
        {"kind": "file", "path": os.path.join(workdir, "e1", "bc", "e1_helper.bc")},
    ],
}
with open(os.path.join(workdir, "e1", "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PYEOF

"$SHARDC_THIN_LINK" -j 2 --manifest "$WORKDIR/e1/manifest.json"

E1_SHARDC_OBJS=()
while IFS= read -r line; do
  IFS=$'\t' read -r -a parts <<<"$line"
  "$CLANG" -c -O2 -fPIC "${parts[@]}"
  E1_SHARDC_OBJS+=("${parts[3]}")
done < <(python3 - "$WORKDIR/e1/shardc_emit/dist-file.json" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    dist = json.load(f)
for job in dist["jobs"]:
    print("\t".join(job["args"]))
PYEOF
)

"$CLANG" -shared -fuse-ld="$LLD_BIN" \
  -Wl,--version-script="$WORKDIR/e1/e1.ver" \
  "${E1_SHARDC_OBJS[@]}" \
  -o "$WORKDIR/e1/lib_e1_shardc_lld.so"

check_e1_so() {
  local label="$1"
  local so_path="$2"
  local caller_bin="$WORKDIR/e1/caller_${label}"
  if ! nm -D "$so_path" | grep -qE '[[:space:]]exported_api$'; then
    echo "error ($label): exported_api missing from nm -D of $so_path" >&2
    nm -D "$so_path" >&2
    exit 1
  fi
  if nm -D "$so_path" | grep -qE '[[:space:]](e1_local_helper|e1_cross_helper)$'; then
    echo "error ($label): non-exported helper unexpectedly present in nm -D of $so_path" >&2
    nm -D "$so_path" >&2
    exit 1
  fi
  "$CLANG" -O2 "$WORKDIR/e1/src/e1_caller.c" "$so_path" -Wl,-rpath,"$WORKDIR/e1" -o "$caller_bin"
  local out
  out="$("$caller_bin")"
  if [[ "$out" != "e1=56" ]]; then
    echo "error ($label): expected 'e1=56', got '$out'" >&2
    exit 1
  fi
  echo "  PASS ($label): exported_api in nm -D, helpers absent, output=$out"
}

check_e1_so "lld_baseline" "$WORKDIR/e1/lib_e1_lld.so"
check_e1_so "shardc_lld" "$WORKDIR/e1/lib_e1_shardc_lld.so"

if [[ -n "$MOLD_BIN" ]]; then
  "$CLANG" -shared -fuse-ld="$MOLD_BIN" \
    -Wl,--version-script="$WORKDIR/e1/e1.ver" \
    "${E1_SHARDC_OBJS[@]}" \
    -o "$WORKDIR/e1/lib_e1_shardc_mold.so"
  check_e1_so "shardc_mold" "$WORKDIR/e1/lib_e1_shardc_mold.so"
fi

echo "[6/7] Running negative fail-open tests (expect exit code 2)..."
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

# 6a: Regular (non-ThinLTO / full LTO) bitcode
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

# 6b: Fat-LTO .o
"$CLANG" -O2 -flto=thin -ffat-lto-objects -c "$WORKDIR/src/hot_math.c" -o "$WORKDIR/neg/fat_lto.o"

# 6c: Complex version script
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

echo "[7/7] Running M3a summary cache differential tests (cold, warm 1-edit, corrupt)..."
mkdir -p "$WORKDIR/cache_test/cache" \
         "$WORKDIR/cache_test/emit_cold" \
         "$WORKDIR/cache_test/emit_warm" \
         "$WORKDIR/cache_test/emit_corrupt"

write_cache_manifest() {
  local emit_sub="$1"
  local manifest_out="$2"
  python3 - "$WORKDIR" "$TARGET_TRIPLE" "$emit_sub" "$manifest_out" <<'PYEOF'
import hashlib
import json
import os
import sys

workdir, triple, emit_sub, manifest_out = sys.argv[1:5]
emit_dir = os.path.join(workdir, "cache_test", emit_sub)

def bc_entry(name):
    p = os.path.join(workdir, "bc", name)
    with open(p, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    return {"kind": "file", "path": p, "blake3_digest": digest}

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
    "emit_dir": emit_dir,
    "emit_canonical_dir": emit_dir,
    "dist_file_path": os.path.join(emit_dir, "dist-file.json"),
    "inputs": [
        bc_entry("main.bc"),
        bc_entry("hot_math.bc"),
        bc_entry("cpp_mod.bc"),
        {"kind": "start_lib"},
        bc_entry("lib_used.bc"),
        bc_entry("lib_unused.bc"),
        bc_entry("lib_rt.bc"),
        {"kind": "end_lib"},
        {"kind": "file", "path": os.path.join(workdir, "native", "native_obj.o")},
        {"kind": "file", "path": os.path.join(workdir, "native", "native_unique.o")},
        {"kind": "file", "path": os.path.join(workdir, "native", "libnative.a")},
    ],
}
with open(manifest_out, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PYEOF
}

compile_and_link_cache_dist() {
  local dist_json="$1"
  local out_lld_bin="$2"
  local out_mold_bin="$3"
  local objs=()
  while IFS= read -r line; do
    IFS=$'\t' read -r -a parts <<<"$line"
    "$CLANG" -c -O2 -fPIC "${parts[@]}"
    objs+=("${parts[3]}")
  done < <(python3 - "$dist_json" <<'PYEOF'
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
    "${objs[@]}" \
    "$WORKDIR/native/native_obj.o" \
    "$WORKDIR/native/native_unique.o" \
    "$WORKDIR/native/libnative.a" \
    -o "$out_lld_bin"

  local got_lld
  got_lld="$("$out_lld_bin")"
  if [[ "$got_lld" != "$OUT_LLD" ]]; then
    echo "error: cache test lld stdout mismatch: expected '$OUT_LLD', got '$got_lld'" >&2
    exit 1
  fi

  if [[ -n "$out_mold_bin" && -n "$MOLD_BIN" ]]; then
    "$CXX" -fuse-ld="$MOLD_BIN" \
      -Wl,--version-script="$WORKDIR/simple.ver" \
      -Wl,--export-dynamic \
      "${objs[@]}" \
      "$WORKDIR/native/native_obj.o" \
      "$WORKDIR/native/native_unique.o" \
      "$WORKDIR/native/libnative.a" \
      -o "$out_mold_bin"
    local got_mold
    got_mold="$("$out_mold_bin")"
    if [[ "$got_mold" != "$OUT_LLD" ]]; then
      echo "error: cache test mold stdout mismatch: expected '$OUT_LLD', got '$got_mold'" >&2
      exit 1
    fi
  fi
}

# 7a: Cold run
write_cache_manifest "emit_cold" "$WORKDIR/cache_test/manifest_cold.json"
"$SHARDC_THIN_LINK" -j 4 --stats \
  --summary-cache-dir "$WORKDIR/cache_test/cache" \
  --manifest "$WORKDIR/cache_test/manifest_cold.json" \
  2>"$WORKDIR/cache_test/cold.stderr"
cat "$WORKDIR/cache_test/cold.stderr"

if ! grep -q "cache_hits=0 cache_misses=6" "$WORKDIR/cache_test/cold.stderr"; then
  echo "error: cold run expected cache_hits=0 cache_misses=6" >&2
  exit 1
fi
CACHE_FILE_COUNT="$(find "$WORKDIR/cache_test/cache" -maxdepth 1 -name '*.tlcache' | wc -l)"
if [[ "$CACHE_FILE_COUNT" -ne 6 ]]; then
  echo "error: cold run expected 6 .tlcache files, found $CACHE_FILE_COUNT" >&2
  exit 1
fi
echo "  PASS (7a cold): cache_hits=0 cache_misses=6, 6 .tlcache files created"

# 7b: Warm 1-module edit run
cat >>"$WORKDIR/src/hot_math.c" <<'EOF'

int hot_unused_cache_probe(int z) {
  return z * 13 + 7;
}
EOF
"$CLANG" -O2 -fPIC -flto=thin -c "$WORKDIR/src/hot_math.c" -o "$WORKDIR/bc/hot_math.bc"

write_cache_manifest "emit_warm" "$WORKDIR/cache_test/manifest_warm.json"
"$SHARDC_THIN_LINK" -j 4 --stats --verify-parallel-import \
  --summary-cache-dir "$WORKDIR/cache_test/cache" \
  --manifest "$WORKDIR/cache_test/manifest_warm.json" \
  2>"$WORKDIR/cache_test/warm.stderr"
cat "$WORKDIR/cache_test/warm.stderr"

if ! grep -q "cache_hits=5 cache_misses=1" "$WORKDIR/cache_test/warm.stderr"; then
  echo "error: warm 1-edit run expected cache_hits=5 cache_misses=1" >&2
  exit 1
fi
compile_and_link_cache_dist \
  "$WORKDIR/cache_test/emit_warm/dist-file.json" \
  "$WORKDIR/cache_test/out_warm_lld" \
  "$WORKDIR/cache_test/out_warm_mold"
"$SHARDC_THIN_LINK" -j 4 --stats --verify-parallel-import \
  --summary-cache-dir "$WORKDIR/cache_test/cache" \
  --manifest "$WORKDIR/cache_test/manifest_warm.json" \
  2>"$WORKDIR/cache_test/warm_all_cached.stderr"
if ! grep -q "cache_hits=6 cache_misses=0" "$WORKDIR/cache_test/warm_all_cached.stderr"; then
  echo "error: warm all-cached run expected cache_hits=6 cache_misses=0" >&2
  exit 1
fi
echo "  PASS (7b warm 1-edit): cache_hits=5 cache_misses=1 (+ 6/6 all-cached --verify-parallel-import), lld & mold outputs match baseline"

# 7c: Corrupt cache fail-open test
MAIN_DIGEST="$(sha256sum "$WORKDIR/bc/main.bc" | awk '{print $1}')"
CORRUPT_TARGET="$WORKDIR/cache_test/cache/${MAIN_DIGEST}.tlcache"
if [[ ! -f "$CORRUPT_TARGET" ]]; then
  echo "error: expected cache entry '$CORRUPT_TARGET' not found to corrupt" >&2
  exit 1
fi
printf 'CORRUPT_GARBAGE_BYTES_1234567890' >"$CORRUPT_TARGET"

write_cache_manifest "emit_corrupt" "$WORKDIR/cache_test/manifest_corrupt.json"
"$SHARDC_THIN_LINK" -j 4 --stats \
  --summary-cache-dir "$WORKDIR/cache_test/cache" \
  --manifest "$WORKDIR/cache_test/manifest_corrupt.json" \
  2>"$WORKDIR/cache_test/corrupt.stderr"
cat "$WORKDIR/cache_test/corrupt.stderr"

if ! grep -q "cache_hits=5 cache_misses=1" "$WORKDIR/cache_test/corrupt.stderr"; then
  echo "error: corrupt cache run expected cache_hits=5 cache_misses=1" >&2
  exit 1
fi
compile_and_link_cache_dist \
  "$WORKDIR/cache_test/emit_corrupt/dist-file.json" \
  "$WORKDIR/cache_test/out_corrupt_lld" \
  "$WORKDIR/cache_test/out_corrupt_mold"
echo "  PASS (7c corrupt fail-open): cache_hits=5 cache_misses=1, repopulated & output matches baseline"

echo "ALL M3a DIFFERENTIAL & CACHE TESTS PASSED!"
