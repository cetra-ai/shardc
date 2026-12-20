#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

SHARDC_BIN=""
ARCH=""
OUT_DIR=""
UBUNTU_BASE_IMAGE="${UBUNTU_BASE_IMAGE:-ubuntu:22.04}"
PACKER_BASE_IMAGE="${PACKER_BASE_IMAGE:-ubuntu:24.04}"
LLVM_VERSION="${LLVM_VERSION:-19}"

usage() {
    cat <<'EOF'
Usage: build-rootfs.sh --shardc-bin <path> --arch <x86_64|aarch64> --out-dir <dir>
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --shardc-bin)
            SHARDC_BIN="${2:-}"
            shift 2
            ;;
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z "${SHARDC_BIN}" || -z "${ARCH}" || -z "${OUT_DIR}" ]]; then
    echo "Error: --shardc-bin, --arch, and --out-dir are required." >&2
    usage >&2
    exit 2
fi

if [[ ! -f "${SHARDC_BIN}" || ! -s "${SHARDC_BIN}" ]]; then
    echo "Error: --shardc-bin '${SHARDC_BIN}' does not exist or is empty." >&2
    exit 2
fi

case "${ARCH}" in
    x86_64)
        DOCKER_PLATFORM="linux/amd64"
        ;;
    aarch64)
        DOCKER_PLATFORM="linux/arm64"
        ;;
    *)
        echo "Error: unsupported --arch '${ARCH}' (expected x86_64 or aarch64)." >&2
        exit 2
        ;;
esac

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd -- "${OUT_DIR}" && pwd)"
SHARDC_ABS="$(cd -- "$(dirname -- "${SHARDC_BIN}")" && pwd)/$(basename -- "${SHARDC_BIN}")"
SHARDC_SHA256="$(sha256sum "${SHARDC_ABS}" | awk '{print $1}')"

TMP_CTX="$(mktemp -d)"
CONTAINER_ID=""
cleanup() {
    if [[ -n "${CONTAINER_ID}" ]]; then
        docker rm -f "${CONTAINER_ID}" >/dev/null 2>&1 || true
    fi
    rm -rf "${TMP_CTX}"
}
trap cleanup EXIT

cp "${SCRIPT_DIR}/Dockerfile" "${TMP_CTX}/Dockerfile"
cp "${SHARDC_ABS}" "${TMP_CTX}/shardc"
chmod 0755 "${TMP_CTX}/shardc"

ROOTFS_IMAGE_TAG="shardc-guest-rootfs:${ARCH}"
PACKER_IMAGE_TAG="shardc-erofs-packer:24.04"

echo "Building Ubuntu 22.04 rootfs image (${DOCKER_PLATFORM}, LLVM ${LLVM_VERSION})..."
docker build \
    --platform "${DOCKER_PLATFORM}" \
    --target rootfs \
    --build-arg "UBUNTU_BASE_IMAGE=${UBUNTU_BASE_IMAGE}" \
    --build-arg "LLVM_VERSION=${LLVM_VERSION}" \
    -t "${ROOTFS_IMAGE_TAG}" \
    "${TMP_CTX}"

echo "Building Ubuntu 24.04 erofs-utils packer image..."
docker build \
    --target packer \
    --build-arg "PACKER_BASE_IMAGE=${PACKER_BASE_IMAGE}" \
    -t "${PACKER_IMAGE_TAG}" \
    "${TMP_CTX}"

CONTAINER_ID="$(docker create --platform "${DOCKER_PLATFORM}" "${ROOTFS_IMAGE_TAG}")"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

echo "Exporting rootfs container and packing EROFS images..."
docker export "${CONTAINER_ID}" | docker run --rm -i \
    -v "${OUT_DIR}:/out" \
    -e "TARGET_ARCH=${ARCH}" \
    -e "SHARDC_SHA256=${SHARDC_SHA256}" \
    -e "HOST_UID=${HOST_UID}" \
    -e "HOST_GID=${HOST_GID}" \
    "${PACKER_IMAGE_TAG}" \
    bash -euo pipefail -c '
        mkdir -p /work/rootfs /work/stub
        tar --numeric-owner -xpf - -C /work/rootfs

        if [[ ! -f /work/rootfs/etc/shardc-guest-versions.raw ]]; then
            echo "ERROR: missing /etc/shardc-guest-versions.raw in exported rootfs" >&2
            exit 1
        fi
        cp /work/rootfs/etc/shardc-guest-versions.raw /work/versions.raw
        rm -f /work/rootfs/etc/shardc-guest-versions.raw

        rm -f \
            /work/rootfs/.dockerenv \
            /work/rootfs/etc/resolv.conf \
            /work/rootfs/etc/hosts

        for d in /work/rootfs/proc /work/rootfs/sys /work/rootfs/dev /work/rootfs/tmp /work/rootfs/mnt/scratch; do
            if [[ -d "${d}" ]]; then
                find "${d}" -mindepth 1 -delete
            fi
        done
        for tc in tc0 tc1 tc2 tc3; do
            if [[ -d "/work/rootfs/run/shardc-tc/${tc}" ]]; then
                find "/work/rootfs/run/shardc-tc/${tc}" -mindepth 1 -delete
            fi
        done

        mkdir -p \
            /work/rootfs/proc \
            /work/rootfs/sys \
            /work/rootfs/sys/fs/cgroup \
            /work/rootfs/dev \
            /work/rootfs/tmp \
            /work/rootfs/run \
            /work/rootfs/run/shardc-tc \
            /work/rootfs/run/shardc-tc/tc0 \
            /work/rootfs/run/shardc-tc/tc1 \
            /work/rootfs/run/shardc-tc/tc2 \
            /work/rootfs/run/shardc-tc/tc3 \
            /work/rootfs/mnt/scratch
        chmod 0755 \
            /work/rootfs/proc \
            /work/rootfs/sys \
            /work/rootfs/sys/fs/cgroup \
            /work/rootfs/dev \
            /work/rootfs/run \
            /work/rootfs/run/shardc-tc \
            /work/rootfs/run/shardc-tc/tc0 \
            /work/rootfs/run/shardc-tc/tc1 \
            /work/rootfs/run/shardc-tc/tc2 \
            /work/rootfs/run/shardc-tc/tc3 \
            /work/rootfs/mnt/scratch
        chmod 1777 /work/rootfs/tmp

        find /work/rootfs -xdev ! -type l \( -perm -4000 -o -perm -2000 \) -exec chmod a-s {} +

        ROOTFS_EROFS="/work/rootfs-${TARGET_ARCH}.erofs"
        STUB_EROFS="/work/stub.erofs"

        mkfs.erofs -zlz4hc -T 0 -U 00000000-0000-0000-0000-000000000000 --all-root "${ROOTFS_EROFS}" /work/rootfs
        mkfs.erofs -zlz4hc -T 0 -U 00000000-0000-0000-0000-000000000000 --all-root "${STUB_EROFS}" /work/stub

        fsck.erofs "${ROOTFS_EROFS}"
        fsck.erofs "${STUB_EROFS}"

        python3 - "${TARGET_ARCH}" "${SHARDC_SHA256}" "${ROOTFS_EROFS}" "${STUB_EROFS}" /work/versions.raw /work/manifest.json <<'\''PY'\''
import hashlib
import json
import os
import re
import sys

arch, shardc_sha256, rootfs_path, stub_path, versions_path, out_json = sys.argv[1:]

raw = {}
with open(versions_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            raw[k] = v.strip()

def extract_ver(key, pattern):
    val = raw.get(key, "")
    m = re.search(pattern, val)
    if not m:
        raise RuntimeError(f"Failed to parse {key} version from: {val!r}")
    return m.group(1)

def sha256_and_size(path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size

rootfs_sha256, rootfs_bytes = sha256_and_size(rootfs_path)
stub_sha256, stub_bytes = sha256_and_size(stub_path)

manifest = {
    "arch": arch,
    "os": "ubuntu-22.04",
    "glibc_version": extract_ver("glibc", r"(\d+\.\d+(?:\.\d+)?)\s*$"),
    "gcc_version": extract_ver("gcc", r"(\d+\.\d+\.\d+)\s*$"),
    "clang_version": extract_ver("clang", r"version\s+(\d+\.\d+\.\d+)"),
    "clang_22_version": extract_ver("clang_22", r"version\s+(\d+\.\d+\.\d+)"),
    "clang_23_version": extract_ver("clang_23", r"version\s+(\d+\.\d+\.\d+)"),
    "lld_version": extract_ver("lld", r"LLD\s+(\d+\.\d+\.\d+)"),
    "dsymutil_version": extract_ver("dsymutil", r"version\s+(\d+\.\d+\.\d+)"),
    "llvm_ar_version": extract_ver("llvm_ar", r"version\s+(\d+\.\d+\.\d+)"),
    "bwrap_version": extract_ver("bwrap", r"(\d+\.\d+(?:\.\d+)?)"),
    "shardc_sha256": shardc_sha256,
    "rootfs_sha256": rootfs_sha256,
    "rootfs_bytes": rootfs_bytes,
    "stub_sha256": stub_sha256,
    "stub_bytes": stub_bytes,
}

with open(out_json, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=False)
    f.write("\n")
PY

        tmp_rootfs="$(mktemp "/out/.rootfs-${TARGET_ARCH}.erofs.tmp.XXXXXX")"
        cp "${ROOTFS_EROFS}" "${tmp_rootfs}"
        chmod 0444 "${tmp_rootfs}"
        chown "${HOST_UID}:${HOST_GID}" "${tmp_rootfs}"
        mv -f "${tmp_rootfs}" "/out/rootfs-${TARGET_ARCH}.erofs"

        tmp_stub="$(mktemp "/out/.stub.erofs.tmp.XXXXXX")"
        cp "${STUB_EROFS}" "${tmp_stub}"
        chmod 0444 "${tmp_stub}"
        chown "${HOST_UID}:${HOST_GID}" "${tmp_stub}"
        mv -f "${tmp_stub}" "/out/stub.erofs"

        tmp_manifest="$(mktemp "/out/.guest-manifest-${TARGET_ARCH}.json.tmp.XXXXXX")"
        cp /work/manifest.json "${tmp_manifest}"
        chmod 0644 "${tmp_manifest}"
        chown "${HOST_UID}:${HOST_GID}" "${tmp_manifest}"
        mv -f "${tmp_manifest}" "/out/guest-manifest-${TARGET_ARCH}.json"
    '

upsert_sha256sums() {
    local out_dir="$1"
    shift
    local files=("$@")
    local sums_file="${out_dir}/SHA256SUMS"
    local tmp_sums
    tmp_sums="$(mktemp "${out_dir}/.SHA256SUMS.tmp.XXXXXX")"
    trap 'rm -f "${tmp_sums:-}"' RETURN

    {
        if [[ -f "${sums_file}" ]]; then
            cat "${sums_file}"
        fi
        (
            cd "${out_dir}"
            sha256sum "${files[@]}"
        )
    } | awk '
        NF >= 2 {
            name = $2
            sub(/^\.\//, "", name)
            entries[name] = $1
        }
        END {
            for (name in entries) {
                printf "%s  %s\n", entries[name], name
            }
        }
    ' | LC_ALL=C sort -k2,2 > "${tmp_sums}"

    chmod 0644 "${tmp_sums}"
    mv -f "${tmp_sums}" "${sums_file}"
    trap - RETURN
}

EMITTED_FILES=(
    "rootfs-${ARCH}.erofs"
    "stub.erofs"
    "guest-manifest-${ARCH}.json"
)
upsert_sha256sums "${OUT_DIR}" "${EMITTED_FILES[@]}"
echo "Rootfs artifacts written to ${OUT_DIR}: ${EMITTED_FILES[*]}"
