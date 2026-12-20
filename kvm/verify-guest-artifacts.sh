#!/usr/bin/env bash
set -euo pipefail

ARCH=""
DIR=""
CHECK_KERNEL_CONFIG=0
CHECK_KERNEL_BIN=0
CHECK_ROOTFS=0
ANY_FLAG=0

usage() {
    cat <<'EOF'
Usage: verify-guest-artifacts.sh --arch <x86_64|aarch64> --dir <dir> [--check-kernel-config] [--check-kernel-bin] [--check-rootfs]
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --dir)
            DIR="${2:-}"
            shift 2
            ;;
        --check-kernel-config)
            CHECK_KERNEL_CONFIG=1
            ANY_FLAG=1
            shift
            ;;
        --check-kernel-bin)
            CHECK_KERNEL_BIN=1
            ANY_FLAG=1
            shift
            ;;
        --check-rootfs)
            CHECK_ROOTFS=1
            ANY_FLAG=1
            shift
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

if [[ -z "${ARCH}" || -z "${DIR}" ]]; then
    echo "Error: --arch and --dir are required." >&2
    usage >&2
    exit 2
fi

case "${ARCH}" in
    x86_64|aarch64) ;;
    *)
        echo "Error: unsupported --arch '${ARCH}' (expected x86_64 or aarch64)." >&2
        exit 2
        ;;
esac

if [[ ! -d "${DIR}" ]]; then
    echo "Error: --dir '${DIR}' does not exist." >&2
    exit 2
fi
DIR="$(cd -- "${DIR}" && pwd)"

if [[ "${ANY_FLAG}" -eq 0 ]]; then
    CHECK_KERNEL_CONFIG=1
    CHECK_KERNEL_BIN=1
    CHECK_ROOTFS=1
fi

EXPECTED_SUMS=()

if [[ "${CHECK_KERNEL_CONFIG}" -eq 1 ]]; then
    CFG="${DIR}/kernel-${ARCH}.config"
    if [[ ! -s "${CFG}" ]]; then
        echo "ERROR: missing or empty kernel config: ${CFG}" >&2
        exit 1
    fi
    EXPECTED_SUMS+=("kernel-${ARCH}.config")

    require_y() {
        local sym="$1"
        if ! grep -qx "${sym}=y" "${CFG}"; then
            echo "ERROR: missing mandatory ${sym}=y in ${CFG}" >&2
            grep -E "^(# )?${sym}([= ]|$)" "${CFG}" >&2 || true
            exit 1
        fi
    }
    require_val() {
        local sym="$1"
        local val="$2"
        if ! grep -qx "${sym}=${val}" "${CFG}"; then
            echo "ERROR: expected ${sym}=${val} in ${CFG}" >&2
            grep -E "^(# )?${sym}([= ]|$)" "${CFG}" >&2 || true
            exit 1
        fi
    }
    forbid_set() {
        local sym="$1"
        if grep -Eq "^${sym}=(y|m)$" "${CFG}"; then
            echo "ERROR: forbidden option ${sym} is enabled in ${CFG}" >&2
            grep -E "^${sym}=" "${CFG}" >&2 || true
            exit 1
        fi
    }

    COMMON_Y=(
        CONFIG_64BIT CONFIG_SMP CONFIG_EXPERT CONFIG_PRINTK
        CONFIG_TTY CONFIG_UNIX98_PTYS CONFIG_BINFMT_ELF CONFIG_BINFMT_SCRIPT
        CONFIG_MULTIUSER CONFIG_SYSVIPC CONFIG_PROC_SYSCTL CONFIG_FILE_LOCKING
        CONFIG_FHANDLE CONFIG_FUTEX CONFIG_EPOLL CONFIG_EVENTFD CONFIG_SIGNALFD
        CONFIG_TIMERFD CONFIG_SHMEM CONFIG_POSIX_TIMERS CONFIG_ADVISE_SYSCALLS
        CONFIG_MEMBARRIER CONFIG_AIO CONFIG_COMPACTION
        CONFIG_NAMESPACES CONFIG_UTS_NS CONFIG_IPC_NS CONFIG_USER_NS CONFIG_PID_NS
        CONFIG_NET CONFIG_INET CONFIG_NET_NS CONFIG_UNIX
        CONFIG_SECCOMP CONFIG_SECCOMP_FILTER CONFIG_BPF_JIT
        CONFIG_CGROUPS CONFIG_MEMCG CONFIG_CGROUP_PIDS CONFIG_CGROUP_SCHED
        CONFIG_FAIR_GROUP_SCHED CONFIG_CFS_BANDWIDTH CONFIG_CGROUP_FREEZER
        CONFIG_PROC_FS CONFIG_SYSFS
        CONFIG_BLOCK CONFIG_BLK_DEV CONFIG_TMPFS CONFIG_TMPFS_POSIX_ACL CONFIG_TMPFS_XATTR
        CONFIG_DEVTMPFS CONFIG_DEVTMPFS_MOUNT CONFIG_EXT4_FS CONFIG_EXT4_FS_POSIX_ACL
        CONFIG_INOTIFY_USER CONFIG_MISC_FILESYSTEMS
        CONFIG_EROFS_FS CONFIG_EROFS_FS_XATTR CONFIG_EROFS_FS_POSIX_ACL CONFIG_EROFS_FS_ZIP
        CONFIG_OVERLAY_FS
        CONFIG_VIRT_DRIVERS CONFIG_VIRTIO CONFIG_VIRTIO_MENU
        CONFIG_VIRTIO_MMIO CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES CONFIG_VIRTIO_BLK
        CONFIG_VSOCKETS CONFIG_VIRTIO_VSOCKETS
        CONFIG_VIRTIO_BALLOON CONFIG_BALLOON_COMPACTION CONFIG_PAGE_REPORTING
        CONFIG_HW_RANDOM CONFIG_HW_RANDOM_VIRTIO CONFIG_VMGENID
    )
    for sym in "${COMMON_Y[@]}"; do
        require_y "${sym}"
    done

    for sym in \
        CONFIG_BASE_SMALL CONFIG_VIRTIO_NET CONFIG_MODULES CONFIG_BLK_DEV_INITRD \
        CONFIG_IO_URING CONFIG_BPF_SYSCALL CONFIG_EROFS_FS_ZIP_LZMA
    do
        forbid_set "${sym}"
    done

    require_val CONFIG_NR_CPUS 32

    if [[ "${ARCH}" == "x86_64" ]]; then
        for sym in \
            CONFIG_HYPERVISOR_GUEST CONFIG_PARAVIRT CONFIG_KVM_GUEST CONFIG_PVH \
            CONFIG_PCI CONFIG_PM CONFIG_ACPI CONFIG_ACPI_REDUCED_HARDWARE_ONLY \
            CONFIG_SERIAL_8250 CONFIG_SERIAL_8250_CONSOLE \
            CONFIG_NO_HZ_IDLE CONFIG_HIGH_RES_TIMERS
        do
            require_y "${sym}"
        done
    else
        for sym in \
            CONFIG_ARM64 CONFIG_OF CONFIG_SERIAL_AMBA_PL011 CONFIG_SERIAL_AMBA_PL011_CONSOLE \
            CONFIG_NO_HZ_IDLE CONFIG_HIGH_RES_TIMERS CONFIG_ARM_PSCI_FW \
            CONFIG_RTC_CLASS CONFIG_RTC_DRV_PL031
        do
            require_y "${sym}"
        done
        forbid_set CONFIG_PCI
    fi

    echo "OK: kernel-${ARCH}.config verified."
fi

if [[ "${CHECK_KERNEL_BIN}" -eq 1 ]]; then
    if [[ "${ARCH}" == "x86_64" ]]; then
        KBIN="${DIR}/vmlinux-x86_64"
        if [[ ! -s "${KBIN}" ]]; then
            echo "ERROR: missing or empty kernel binary: ${KBIN}" >&2
            exit 1
        fi
        MAGIC="$(od -An -tx1 -N4 "${KBIN}" | tr -d ' \n')"
        if [[ "${MAGIC}" != "7f454c46" ]]; then
            echo "ERROR: ${KBIN} is not an ELF binary (magic=${MAGIC})" >&2
            exit 1
        fi
        EXPECTED_SUMS+=("vmlinux-x86_64")
        echo "OK: vmlinux-x86_64 ELF header verified."
    else
        KBIN="${DIR}/Image-aarch64"
        if [[ ! -s "${KBIN}" ]]; then
            echo "ERROR: missing or empty kernel binary: ${KBIN}" >&2
            exit 1
        fi
        SIZE="$(wc -c < "${KBIN}")"
        if [[ "${SIZE}" -lt 64 ]]; then
            echo "ERROR: ${KBIN} is too small (${SIZE} bytes)" >&2
            exit 1
        fi
        MAGIC="$(od -An -tx1 -j56 -N4 "${KBIN}" | tr -d ' \n')"
        if [[ "${MAGIC}" != "41524d64" ]]; then
            echo "ERROR: ${KBIN} missing ARM64 Image magic 'ARMd' at 0x38 (got ${MAGIC})" >&2
            exit 1
        fi
        EXPECTED_SUMS+=("Image-aarch64")
        echo "OK: Image-aarch64 ARM64 magic verified."
    fi
fi

if [[ "${CHECK_ROOTFS}" -eq 1 ]]; then
    ROOTFS_EROFS="${DIR}/rootfs-${ARCH}.erofs"
    STUB_EROFS="${DIR}/stub.erofs"
    MANIFEST="${DIR}/guest-manifest-${ARCH}.json"

    for f in "${ROOTFS_EROFS}" "${STUB_EROFS}" "${MANIFEST}"; do
        if [[ ! -s "${f}" ]]; then
            echo "ERROR: missing or empty rootfs artifact: ${f}" >&2
            exit 1
        fi
    done

    EXPECTED_SUMS+=("rootfs-${ARCH}.erofs" "stub.erofs" "guest-manifest-${ARCH}.json")

    host_erofs_ok() {
        command -v fsck.erofs >/dev/null 2>&1 || return 1
        command -v dump.erofs >/dev/null 2>&1 || return 1
        command -v python3 >/dev/null 2>&1 || return 1
        local ver
        ver="$({ dump.erofs --version 2>&1 || dump.erofs -V 2>&1 || true; } | grep -Eo '[0-9]+\.[0-9]+' | head -n1 || true)"
        [[ -n "${ver}" ]] || return 1
        local major minor
        major="${ver%%.*}"
        minor="${ver#*.}"
        if (( 10#${major} > 1 || (10#${major} == 1 && 10#${minor} >= 5) )); then
            return 0
        fi
        return 1
    }

    VERIFY_INNER='
        set -euo pipefail
        ARCH="$1"
        DIR="$2"
        ROOTFS="${DIR}/rootfs-${ARCH}.erofs"
        STUB="${DIR}/stub.erofs"
        MANIFEST="${DIR}/guest-manifest-${ARCH}.json"

        python3 - "${ARCH}" "${ROOTFS}" "${STUB}" "${MANIFEST}" <<'\''PY'\''
import hashlib
import json
import os
import sys

arch, rootfs_path, stub_path, manifest_path = sys.argv[1:]
with open(manifest_path, "r", encoding="utf-8") as f:
    m = json.load(f)

got_arch = m.get("arch")
assert got_arch == arch, f"unexpected arch: {got_arch}"
got_os = m.get("os")
assert got_os == "ubuntu-22.04", f"unexpected os: {got_os}"
glibc = str(m.get("glibc_version", ""))
assert glibc.startswith("2.35"), f"expected glibc 2.35, got {glibc!r}"

for key in ("clang_version", "lld_version", "dsymutil_version", "llvm_ar_version"):
    ver = str(m.get(key, ""))
    major = int(ver.split(".", 1)[0])
    assert major >= 19, f"expected {key} >= 19, got {ver!r}"

clang_major = int(str(m.get("clang_version", "")).split(".", 1)[0])
lld_major = int(str(m.get("lld_version", "")).split(".", 1)[0])
clang_v_raw = m.get("clang_version")
lld_v_raw = m.get("lld_version")
assert clang_major == lld_major and clang_major < 22, (
    f"unexpected default clang/lld drift: clang={clang_v_raw!r}, lld={lld_v_raw!r}"
)

clang_22_v = str(m.get("clang_22_version", ""))
assert clang_22_v.startswith("22."), f"expected clang_22_version 22.x, got {clang_22_v!r}"
clang_23_v = str(m.get("clang_23_version", ""))
assert clang_23_v.startswith("23."), f"expected clang_23_version 23.x, got {clang_23_v!r}"

for key in ("gcc_version", "bwrap_version", "shardc_sha256"):
    assert str(m.get(key, "")).strip(), f"missing {key} in manifest"

def sha256_and_size(path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size

r_sha, r_sz = sha256_and_size(rootfs_path)
s_sha, s_sz = sha256_and_size(stub_path)
assert m.get("rootfs_sha256") == r_sha, "manifest rootfs_sha256 mismatch"
assert m.get("rootfs_bytes") == r_sz, "manifest rootfs_bytes mismatch"
assert m.get("stub_sha256") == s_sha, "manifest stub_sha256 mismatch"
assert m.get("stub_bytes") == s_sz, "manifest stub_bytes mismatch"
clang_v = m["clang_version"]
lld_v = m["lld_version"]
gcc_v = m["gcc_version"]
bwrap_v = m["bwrap_version"]
print(f"OK: manifest verified (glibc={glibc}, clang={clang_v}, clang22={clang_22_v}, clang23={clang_23_v}, lld={lld_v}, gcc={gcc_v}, bwrap={bwrap_v})")
PY

        fsck.erofs "${ROOTFS}"
        fsck.erofs "${STUB}"

        REQUIRED_FILES=(
            /usr/local/bin/shardc
            /usr/local/bin/shardc-lld-driver
            /usr/local/bin/shardc-guest-init
            /usr/bin/bwrap
            /usr/bin/gcc
            /usr/bin/clang
            /usr/bin/clang-22
            /usr/bin/clang-23
            /usr/lib/llvm-22/bin/clang
            /usr/lib/llvm-23/bin/clang
            /usr/bin/ld.lld
            /usr/bin/ld64.lld
            /usr/bin/lld-link
            /usr/bin/dsymutil
            /usr/bin/llvm-ar
        )
        for p in "${REQUIRED_FILES[@]}"; do
            dump.erofs "--path=${p}" "${ROOTFS}" >/dev/null
        done

        REQUIRED_DIRS=(
            /run/shardc-tc/tc0
            /run/shardc-tc/tc1
            /run/shardc-tc/tc2
            /run/shardc-tc/tc3
            /mnt/scratch
            /proc
            /sys
            /sys/fs/cgroup
            /dev
            /tmp
        )
        for d in "${REQUIRED_DIRS[@]}"; do
            dump.erofs --ls "--path=${d}" "${ROOTFS}" >/dev/null
        done

        dump.erofs --ls --path=/ "${STUB}" >/dev/null
        echo "OK: rootfs-${ARCH}.erofs and stub.erofs structure verified."
    '

    if host_erofs_ok; then
        bash -c "${VERIFY_INNER}" -- "${ARCH}" "${DIR}"
    else
        TOOLS_IMAGE="${SHARDC_EROFS_TOOLS_IMAGE:-shardc-erofs-tools:24.04}"
        if ! docker image inspect "${TOOLS_IMAGE}" >/dev/null 2>&1; then
            echo "Building ${TOOLS_IMAGE} (ubuntu:24.04 + erofs-utils + python3)..."
            docker build -t "${TOOLS_IMAGE}" - <<'EOF'
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends erofs-utils python3 \
    && rm -rf /var/lib/apt/lists/*
EOF
        fi
        docker run --rm \
            -v "${DIR}:/artifacts:ro" \
            "${TOOLS_IMAGE}" \
            bash -c "${VERIFY_INNER}" -- "${ARCH}" /artifacts
    fi
fi

if [[ -f "${DIR}/SHA256SUMS" ]]; then
    (
        cd "${DIR}"
        sha256sum -c SHA256SUMS
    )
    for name in "${EXPECTED_SUMS[@]}"; do
        if ! awk -v name="${name}" '$1 ~ /^[0-9a-f]{64}$/ && $2 == name { found = 1 } END { exit !found }' "${DIR}/SHA256SUMS"; then
            echo "ERROR: ${name} is missing from ${DIR}/SHA256SUMS" >&2
            exit 1
        fi
    done
    echo "OK: SHA256SUMS verified."
fi
