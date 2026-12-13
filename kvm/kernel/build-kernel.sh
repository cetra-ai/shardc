#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="${SHARDC_KERNEL_BUILDER_IMAGE:-shardc-kernel-builder:6.12.121}"

ARCH=""
OUT_DIR=""
CONFIG_ONLY=0
if [[ -n "${KBUILD_JOBS+x}" && -n "${KBUILD_JOBS}" ]]; then
    JOBS="${KBUILD_JOBS}"
else
    JOBS="$(nproc --ignore=4 2>/dev/null || nproc)"
    if [[ -z "${JOBS}" || ! "${JOBS}" =~ ^[0-9]+$ || "${JOBS}" -lt 1 ]]; then
        JOBS=1
    fi
fi

usage() {
    cat <<'EOF'
Usage: build-kernel.sh --arch <x86_64|aarch64> --out-dir <dir> [--config-only] [--jobs <n>]
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        --config-only)
            CONFIG_ONLY=1
            shift
            ;;
        --jobs)
            JOBS="${2:-}"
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

if [[ -z "${ARCH}" || -z "${OUT_DIR}" ]]; then
    echo "Error: --arch and --out-dir are required." >&2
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

if ! [[ "${JOBS}" =~ ^[0-9]+$ ]] || [[ "${JOBS}" -lt 1 ]]; then
    echo "Error: invalid --jobs '${JOBS}'." >&2
    exit 2
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd -- "${OUT_DIR}" && pwd)"

echo "Building kernel builder Docker image ${IMAGE_TAG}..."
docker build -t "${IMAGE_TAG}" "${SCRIPT_DIR}"

echo "Building Linux 6.12.121 (${ARCH}, config_only=${CONFIG_ONLY}, jobs=${JOBS})..."
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/cfg:ro" \
    -v "${OUT_DIR}:/out" \
    -e "TARGET_ARCH=${ARCH}" \
    -e "CONFIG_ONLY=${CONFIG_ONLY}" \
    -e "JOBS=${JOBS}" \
    "${IMAGE_TAG}" \
    bash -euo pipefail -c '
        SRC_DIR="${LINUX_SRC_DIR}"
        BUILD_DIR="/tmp/kbuild"
        mkdir -p "${BUILD_DIR}"

        HOST_ARCH="$(uname -m)"
        CROSS_COMPILE=""
        case "${TARGET_ARCH}" in
            x86_64)
                KARCH="x86_64"
                KTARGET="vmlinux"
                KARTIFACT="vmlinux"
                OUT_BIN="vmlinux-x86_64"
                if [[ "${HOST_ARCH}" != "x86_64" ]]; then
                    CROSS_COMPILE="x86_64-linux-gnu-"
                fi
                ;;
            aarch64)
                KARCH="arm64"
                KTARGET="Image"
                KARTIFACT="arch/arm64/boot/Image"
                OUT_BIN="Image-aarch64"
                if [[ "${HOST_ARCH}" != "aarch64" && "${HOST_ARCH}" != "arm64" ]]; then
                    CROSS_COMPILE="aarch64-linux-gnu-"
                fi
                ;;
        esac

        MAKE_ARGS=(
            -C "${SRC_DIR}"
            "O=${BUILD_DIR}"
            "ARCH=${KARCH}"
        )
        if [[ -n "${CROSS_COMPILE}" ]]; then
            MAKE_ARGS+=("CROSS_COMPILE=${CROSS_COMPILE}")
        fi

        make "${MAKE_ARGS[@]}" allnoconfig
        (
            cd "${BUILD_DIR}"
            ARCH="${KARCH}" CROSS_COMPILE="${CROSS_COMPILE}" \
                "${SRC_DIR}/scripts/kconfig/merge_config.sh" -m -O "${BUILD_DIR}" \
                "${BUILD_DIR}/.config" \
                /cfg/config-common.fragment \
                "/cfg/config-${TARGET_ARCH}.fragment"
        )
        make "${MAKE_ARGS[@]}" olddefconfig

        CFG="${BUILD_DIR}/.config"
        require_y() {
            local sym="$1"
            if ! grep -qx "${sym}=y" "${CFG}"; then
                echo "ERROR: mandatory kernel config symbol missing or not =y after olddefconfig: ${sym}" >&2
                grep -E "^(# )?${sym}([= ]|$)" "${CFG}" >&2 || true
                return 1
            fi
        }
        require_val() {
            local sym="$1"
            local val="$2"
            if ! grep -qx "${sym}=${val}" "${CFG}"; then
                echo "ERROR: kernel config symbol ${sym} != ${val} after olddefconfig" >&2
                grep -E "^(# )?${sym}([= ]|$)" "${CFG}" >&2 || true
                return 1
            fi
        }
        forbid_set() {
            local sym="$1"
            if grep -Eq "^${sym}=(y|m)$" "${CFG}"; then
                echo "ERROR: forbidden kernel config symbol is enabled after olddefconfig: ${sym}" >&2
                grep -E "^${sym}=" "${CFG}" >&2 || true
                return 1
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

        COMMON_FORBID=(
            CONFIG_BASE_SMALL CONFIG_VIRTIO_NET CONFIG_MODULES CONFIG_BLK_DEV_INITRD
            CONFIG_IO_URING CONFIG_BPF_SYSCALL CONFIG_EROFS_FS_ZIP_LZMA
        )
        for sym in "${COMMON_FORBID[@]}"; do
            forbid_set "${sym}"
        done

        require_val CONFIG_NR_CPUS 32

        if [[ "${TARGET_ARCH}" == "x86_64" ]]; then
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

        tmp_cfg="$(mktemp "/out/.kernel-${TARGET_ARCH}.config.tmp.XXXXXX")"
        cp "${CFG}" "${tmp_cfg}"
        chmod 0644 "${tmp_cfg}"
        mv -f "${tmp_cfg}" "/out/kernel-${TARGET_ARCH}.config"

        if [[ "${CONFIG_ONLY}" -eq 0 ]]; then
            make "${MAKE_ARGS[@]}" \
                KBUILD_BUILD_TIMESTAMP="1970-01-01 00:00:00" \
                KBUILD_BUILD_USER=shardc \
                KBUILD_BUILD_HOST=shardc \
                SOURCE_DATE_EPOCH=0 \
                "-j${JOBS}" \
                "${KTARGET}"
            tmp_bin="$(mktemp "/out/.${OUT_BIN}.tmp.XXXXXX")"
            cp "${BUILD_DIR}/${KARTIFACT}" "${tmp_bin}"
            chmod 0644 "${tmp_bin}"
            mv -f "${tmp_bin}" "/out/${OUT_BIN}"
        fi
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

EMITTED_FILES=("kernel-${ARCH}.config")
if [[ "${CONFIG_ONLY}" -eq 0 ]]; then
    if [[ "${ARCH}" == "x86_64" ]]; then
        EMITTED_FILES+=("vmlinux-x86_64")
    else
        EMITTED_FILES+=("Image-aarch64")
    fi
fi

upsert_sha256sums "${OUT_DIR}" "${EMITTED_FILES[@]}"
echo "Kernel artifacts written to ${OUT_DIR}: ${EMITTED_FILES[*]}"
