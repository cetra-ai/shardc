#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

STAGE1_DIR=""
RUSTC_COMMIT=""
HOST_TRIPLE=""
METADATA_VERSION=""
CFG_VERSION=""
VIRTUAL_RUST_SRC=""
OUT=""
JEMALLOC_PATH=""
JEMALLOC_EXPLICIT=0

usage() {
    cat <<'EOF'
Usage: package_fast_rmeta_bundle.sh \
  --stage1-dir <dir> \
  --rustc-commit <40-char-hex> \
  --host-triple <triple> \
  --metadata-version <version> \
  --cfg-version <version> \
  --virtual-rust-src <path> \
  --out <output.tar.zst> \
  [--jemalloc <path>]
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --stage1-dir)
            [[ $# -ge 2 ]] || { echo "error: --stage1-dir requires an argument" >&2; exit 2; }
            STAGE1_DIR="$2"
            shift 2
            ;;
        --rustc-commit)
            [[ $# -ge 2 ]] || { echo "error: --rustc-commit requires an argument" >&2; exit 2; }
            RUSTC_COMMIT="$2"
            shift 2
            ;;
        --host-triple)
            [[ $# -ge 2 ]] || { echo "error: --host-triple requires an argument" >&2; exit 2; }
            HOST_TRIPLE="$2"
            shift 2
            ;;
        --metadata-version)
            [[ $# -ge 2 ]] || { echo "error: --metadata-version requires an argument" >&2; exit 2; }
            METADATA_VERSION="$2"
            shift 2
            ;;
        --cfg-version)
            [[ $# -ge 2 ]] || { echo "error: --cfg-version requires an argument" >&2; exit 2; }
            CFG_VERSION="$2"
            shift 2
            ;;
        --virtual-rust-src)
            [[ $# -ge 2 ]] || { echo "error: --virtual-rust-src requires an argument" >&2; exit 2; }
            VIRTUAL_RUST_SRC="$2"
            shift 2
            ;;
        --out)
            [[ $# -ge 2 ]] || { echo "error: --out requires an argument" >&2; exit 2; }
            OUT="$2"
            shift 2
            ;;
        --jemalloc)
            [[ $# -ge 2 ]] || { echo "error: --jemalloc requires an argument" >&2; exit 2; }
            JEMALLOC_PATH="$2"
            JEMALLOC_EXPLICIT=1
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

for var_name in STAGE1_DIR RUSTC_COMMIT HOST_TRIPLE METADATA_VERSION CFG_VERSION VIRTUAL_RUST_SRC OUT; do
    if [[ -z "${!var_name}" ]]; then
        echo "error: missing required flag for ${var_name}" >&2
        usage >&2
        exit 2
    fi
done

if [[ ! "$RUSTC_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
    echo "error: --rustc-commit must be a 40-character lowercase hex string, got: $RUSTC_COMMIT" >&2
    exit 2
fi

if [[ ! -f "$STAGE1_DIR/bin/rustc" ]]; then
    echo "error: missing stage1 rustc binary at $STAGE1_DIR/bin/rustc" >&2
    exit 1
fi

shopt -s nullglob
driver_sos=("$STAGE1_DIR"/lib/librustc_driver-*.so)
shopt -u nullglob
if [[ ${#driver_sos[@]} -eq 0 ]]; then
    echo "error: no librustc_driver-*.so found in $STAGE1_DIR/lib" >&2
    exit 1
fi

if [[ "$JEMALLOC_EXPLICIT" -eq 1 ]]; then
    if [[ -z "$JEMALLOC_PATH" || ! -f "$JEMALLOC_PATH" ]]; then
        echo "error: --jemalloc path does not exist or is not a regular file: $JEMALLOC_PATH" >&2
        exit 1
    fi
fi

DET_SRC="$REPO_ROOT/tools/det_getrandom.c"
if [[ ! -f "$DET_SRC" ]]; then
    echo "error: missing $DET_SRC" >&2
    exit 1
fi

STAGE="$(mktemp -d)"
cleanup() {
    rm -rf "$STAGE"
}
trap cleanup EXIT

mkdir -p "$STAGE/bin" "$STAGE/lib"
chmod 0755 "$STAGE" "$STAGE/bin" "$STAGE/lib"

cp -L "$STAGE1_DIR/bin/rustc" "$STAGE/bin/rustc"
chmod 0755 "$STAGE/bin/rustc"

shopt -s nullglob
for lib_path in "$STAGE1_DIR"/lib/*.so*; do
    if [[ -f "$lib_path" ]]; then
        base_name="$(basename "$lib_path")"
        cp -L "$lib_path" "$STAGE/lib/$base_name"
        chmod 0644 "$STAGE/lib/$base_name"
    fi
done
shopt -u nullglob

cc -shared -fPIC -O2 -Wall -Wextra -Werror -o "$STAGE/lib/libdet_getrandom.so" "$DET_SRC"
chmod 0644 "$STAGE/lib/libdet_getrandom.so"

if [[ "$JEMALLOC_EXPLICIT" -eq 1 ]]; then
    cp -L "$JEMALLOC_PATH" "$STAGE/lib/libjemalloc.so.2"
    chmod 0644 "$STAGE/lib/libjemalloc.so.2"
else
    for candidate in /usr/lib64/libjemalloc.so.2 /usr/lib/x86_64-linux-gnu/libjemalloc.so.2; do
        if [[ -f "$candidate" ]]; then
            cp -L "$candidate" "$STAGE/lib/libjemalloc.so.2"
            chmod 0644 "$STAGE/lib/libjemalloc.so.2"
            break
        fi
    done
fi

python3 -c '
import json, sys

manifest = {
    "rustc_commit_hash": sys.argv[1],
    "host_triple": sys.argv[2],
    "metadata_version": sys.argv[3],
    "cfg_version": sys.argv[4],
    "virtual_rust_source_base_dir": sys.argv[5],
}
with open(sys.argv[6], "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
' "$RUSTC_COMMIT" "$HOST_TRIPLE" "$METADATA_VERSION" "$CFG_VERSION" "$VIRTUAL_RUST_SRC" "$STAGE/manifest.json"
chmod 0644 "$STAGE/manifest.json"

out_dir="$(dirname "$OUT")"
if [[ -n "$out_dir" && "$out_dir" != "." ]]; then
    mkdir -p "$out_dir"
fi

tar --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 --numeric-owner -cf - -C "$STAGE" . \
    | zstd -19 -T0 -f -o "$OUT"

sha256sum "$OUT"
