#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

LLVM_REF="llvmorg-23.1.4"
TRAIN_BC_DIR=""
PREFIX="/opt/shardc-llvm-23"
WORK_DIR="/tmp/llvm23-pgo-bolt-build"
ENABLE_BOLT=0
HOST_CLANG="clang"
HOST_CLANGXX=""
HOST_PROFDATA=""
JOBS="$(nproc 2>/dev/null || echo 4)"
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: scripts/build_llvm23_pgo_bolt.sh [OPTIONS]

Build a PGO (+ optional BOLT) optimized LLVM-23 toolchain (clang-23, lld,
opt-23, llvm-split-23, libLLVM-23.so, and shardc-bc-split-23) trained on
real shardc ThinLTO .bc workloads.

Required:
  --train-bc-dir <dir>    Directory containing .bc corpus files for PGO/BOLT training

Options:
  --llvm-ref <ref>        LLVM git tag/branch/commit (default: llvmorg-23.1.4)
  --prefix <dir>          Install prefix (default: /opt/shardc-llvm-23)
  --work-dir <dir>        Build & profile working directory (default: /tmp/llvm23-pgo-bolt-build)
  --enable-bolt <0|1>     Enable Stage 3 BOLT optimization if perf LBR is available (default: 0)
  --host-clang <path>     Host Clang C compiler (default: clang)
  --host-clangxx <path>   Host Clang C++ compiler (default: derived from --host-clang)
  --host-profdata <path>  Host llvm-profdata matching --host-clang (default: derived sibling)
  --jobs <N>              Parallel build jobs (default: $(nproc))
  --dry-run               Print all stages and commands without mutating the system
  -h, --help              Show this help message and exit
EOF
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

warn() {
    echo "WARNING: $*" >&2
}

info() {
    echo "==> $*"
}

to_abs_path() {
    local p="$1"
    if [[ "${p}" == /* ]]; then
        printf '%s\n' "${p}"
    else
        printf '%s/%s\n' "$(pwd)" "${p}"
    fi
}

log_cmd() {
    printf '+'
    local arg
    for arg in "$@"; do
        printf ' %q' "${arg}"
    done
    printf '\n'
}

run_cmd() {
    log_cmd "$@"
    if (( DRY_RUN == 0 )); then
        "$@"
    fi
}

run_train_step() {
    log_cmd "$@"
    if (( DRY_RUN == 0 )); then
        "$@" >/dev/null 2>&1 || true
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --llvm-ref)
                [[ $# -ge 2 ]] || die "--llvm-ref requires a value"
                LLVM_REF="$2"
                shift 2
                ;;
            --llvm-ref=*)
                LLVM_REF="${1#*=}"
                shift
                ;;
            --train-bc-dir)
                [[ $# -ge 2 ]] || die "--train-bc-dir requires a value"
                TRAIN_BC_DIR="$2"
                shift 2
                ;;
            --train-bc-dir=*)
                TRAIN_BC_DIR="${1#*=}"
                shift
                ;;
            --prefix)
                [[ $# -ge 2 ]] || die "--prefix requires a value"
                PREFIX="$2"
                shift 2
                ;;
            --prefix=*)
                PREFIX="${1#*=}"
                shift
                ;;
            --work-dir)
                [[ $# -ge 2 ]] || die "--work-dir requires a value"
                WORK_DIR="$2"
                shift 2
                ;;
            --work-dir=*)
                WORK_DIR="${1#*=}"
                shift
                ;;
            --enable-bolt)
                [[ $# -ge 2 ]] || die "--enable-bolt requires a value (0 or 1)"
                ENABLE_BOLT="$2"
                shift 2
                ;;
            --enable-bolt=*)
                ENABLE_BOLT="${1#*=}"
                shift
                ;;
            --host-clang)
                [[ $# -ge 2 ]] || die "--host-clang requires a value"
                HOST_CLANG="$2"
                shift 2
                ;;
            --host-clang=*)
                HOST_CLANG="${1#*=}"
                shift
                ;;
            --host-clangxx)
                [[ $# -ge 2 ]] || die "--host-clangxx requires a value"
                HOST_CLANGXX="$2"
                shift 2
                ;;
            --host-clangxx=*)
                HOST_CLANGXX="${1#*=}"
                shift
                ;;
            --host-profdata)
                [[ $# -ge 2 ]] || die "--host-profdata requires a value"
                HOST_PROFDATA="$2"
                shift 2
                ;;
            --host-profdata=*)
                HOST_PROFDATA="${1#*=}"
                shift
                ;;
            --jobs)
                [[ $# -ge 2 ]] || die "--jobs requires a value"
                JOBS="$2"
                shift 2
                ;;
            --jobs=*)
                JOBS="${1#*=}"
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown argument: $1 (see --help)"
                ;;
        esac
    done
}

derive_host_tools() {
    local clang_dir=""
    local clang_base="${HOST_CLANG##*/}"
    if [[ "${HOST_CLANG}" == */* ]]; then
        clang_dir="${HOST_CLANG%/*}/"
    fi

    if [[ -z "${HOST_CLANGXX}" ]]; then
        if [[ "${clang_base}" == "clang" ]]; then
            HOST_CLANGXX="${clang_dir}clang++"
        elif [[ "${clang_base}" == clang-* ]]; then
            HOST_CLANGXX="${clang_dir}clang++-${clang_base#clang-}"
        elif [[ "${clang_base}" == *clang* ]]; then
            HOST_CLANGXX="${clang_dir}${clang_base//clang/clang++}"
        else
            HOST_CLANGXX="${clang_dir}clang++"
        fi
    fi

    if [[ -z "${HOST_PROFDATA}" ]]; then
        if [[ "${clang_base}" == "clang" ]]; then
            HOST_PROFDATA="${clang_dir}llvm-profdata"
        elif [[ "${clang_base}" == clang-* ]]; then
            HOST_PROFDATA="${clang_dir}llvm-profdata-${clang_base#clang-}"
        else
            HOST_PROFDATA="${clang_dir}llvm-profdata"
        fi
    fi

    if (( DRY_RUN == 0 )) && [[ -n "${clang_dir}" ]]; then
        if ! command -v "${HOST_CLANGXX}" >/dev/null 2>&1 && [[ -x "${clang_dir}clang++" ]]; then
            HOST_CLANGXX="${clang_dir}clang++"
        fi
        if ! command -v "${HOST_PROFDATA}" >/dev/null 2>&1 && [[ -x "${clang_dir}llvm-profdata" ]]; then
            HOST_PROFDATA="${clang_dir}llvm-profdata"
        fi
    fi
}

check_host_profile_runtime() {
    local probe_bin
    probe_bin="$(mktemp "${WORK_DIR}/profile_rt_probe.XXXXXX")"
    if ! printf 'int main(void) { return 0; }\n' | \
        "${HOST_CLANG}" -x c - -fprofile-generate -o "${probe_bin}" >/dev/null 2>&1; then
        rm -f "${probe_bin}" default_*.profraw
        die "Host Clang (${HOST_CLANG}) cannot link -fprofile-generate (missing libclang_rt.profile). Install the matching compiler-rt/clang runtime package."
    fi
    rm -f "${probe_bin}" default_*.profraw
}

check_perf_lbr() {
    if ! command -v perf >/dev/null 2>&1; then
        return 1
    fi
    local tmp_perf
    tmp_perf="$(mktemp "${WORK_DIR}/perf_lbr_probe.XXXXXX.data")"
    if perf record -e cycles:u -j any,u -o "${tmp_perf}" -- true >/dev/null 2>&1; then
        rm -f "${tmp_perf}"
        return 0
    fi
    rm -f "${tmp_perf}"
    return 1
}

write_stage2_train_script() {
    local script_path="$1"
    local train_out_dir="$2"
    local major="$3"
    cat > "${script_path}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
idx=0
for bc in "\$@"; do
    "${PREFIX}/bin/shardc-bc-split-${major}" --ways 8 --suffix "bolt_\${idx}" --out-prefix "${train_out_dir}/fused_\${idx}_p" "\${bc}" >/dev/null 2>&1 || true
    "${PREFIX}/bin/clang-${major}" -O2 -c -x ir "\${bc}" -o "${train_out_dir}/clang_\${idx}.o" >/dev/null 2>&1 || true
    "${PREFIX}/bin/clang-${major}" -O3 -gsplit-dwarf -Xclang -split-dwarf-file -Xclang "bolt_\${idx}.dwo" -Xclang -split-dwarf-output -Xclang "${train_out_dir}/clang_o3_\${idx}.dwo" -c -x ir "\${bc}" -o "${train_out_dir}/clang_o3_\${idx}.o" >/dev/null 2>&1 || true
    "${PREFIX}/bin/opt-${major}" --thinlto-bc -passes="" "\${bc}" -o "${train_out_dir}/opt_\${idx}.bc" >/dev/null 2>&1 || true
    "${PREFIX}/bin/llvm-split-${major}" -j=4 "\${bc}" -o "${train_out_dir}/split_\${idx}_" >/dev/null 2>&1 || true
    rm -f "${train_out_dir}/fused_\${idx}_p"*.bc \
          "${train_out_dir}/clang_\${idx}.o" \
          "${train_out_dir}/clang_o3_\${idx}.o" \
          "${train_out_dir}/clang_o3_\${idx}.dwo" \
          "${train_out_dir}/opt_\${idx}.bc" \
          "${train_out_dir}/split_\${idx}_"*
    idx=\$((idx + 1))
done
EOF
    chmod 0755 "${script_path}"
}

main() {
    parse_args "$@"

    [[ -n "${TRAIN_BC_DIR}" ]] || die "--train-bc-dir <dir> is required (see --help)"
    [[ "${ENABLE_BOLT}" == "0" || "${ENABLE_BOLT}" == "1" ]] || die "--enable-bolt must be 0 or 1 (got: ${ENABLE_BOLT})"
    [[ "${JOBS}" =~ ^[1-9][0-9]*$ ]] || die "--jobs must be a positive integer (got: ${JOBS})"

    PREFIX="$(to_abs_path "${PREFIX}")"
    WORK_DIR="$(to_abs_path "${WORK_DIR}")"
    TRAIN_BC_DIR="$(to_abs_path "${TRAIN_BC_DIR}")"

    derive_host_tools

    local cmake_gen="Ninja"
    local llvm_src_dir="${WORK_DIR}/llvm-project"
    local stage1_build_dir="${WORK_DIR}/stage1-build"
    local stage1_dir="${WORK_DIR}/stage1-install"
    local profraw_dir="${WORK_DIR}/profraw"
    local train_out_dir="${WORK_DIR}/train-out"
    local profdata="${WORK_DIR}/merged.profdata"
    local stage2_build_dir="${WORK_DIR}/stage2-build"
    local bolt_dir="${WORK_DIR}/bolt"
    local llvm_major="23"

    if (( DRY_RUN == 0 )); then
        command -v git >/dev/null 2>&1 || die "git not found in PATH"
        command -v cmake >/dev/null 2>&1 || die "cmake not found in PATH"
        if ! command -v ninja >/dev/null 2>&1; then
            command -v make >/dev/null 2>&1 || die "Neither ninja nor make found in PATH"
            cmake_gen="Unix Makefiles"
        fi
        command -v "${HOST_CLANG}" >/dev/null 2>&1 || die "Host C compiler not found: ${HOST_CLANG}"
        command -v "${HOST_CLANGXX}" >/dev/null 2>&1 || die "Host C++ compiler not found: ${HOST_CLANGXX}"
        command -v "${HOST_PROFDATA}" >/dev/null 2>&1 || die "Host llvm-profdata not found: ${HOST_PROFDATA}"
        [[ -d "${TRAIN_BC_DIR}" ]] || die "--train-bc-dir does not exist: ${TRAIN_BC_DIR}"

        mapfile -d '' -t TRAIN_BC_FILES < <(find "${TRAIN_BC_DIR}" -type f -name '*.bc' -print0 | LC_ALL=C sort -z)
        if (( ${#TRAIN_BC_FILES[@]} == 0 )); then
            die "No .bc files found in --train-bc-dir: ${TRAIN_BC_DIR}"
        fi

        mkdir -p "${WORK_DIR}" "${profraw_dir}" "${train_out_dir}"
        check_host_profile_runtime

        if (( ENABLE_BOLT == 1 )); then
            if ! check_perf_lbr; then
                warn "Hardware LBR via 'perf record -e cycles:u -j any,u' is unavailable; degrading cleanly to PGO-only (--enable-bolt=0)."
                ENABLE_BOLT=0
            fi
        fi
    else
        info "DRY-RUN mode enabled: printing all stages without modifying filesystem or checking host tools"
        TRAIN_BC_FILES=("${TRAIN_BC_DIR}/<sample>.bc")
    fi

    info "Configuration:"
    echo "  LLVM_REF=${LLVM_REF}"
    echo "  TRAIN_BC_DIR=${TRAIN_BC_DIR}"
    echo "  PREFIX=${PREFIX}"
    echo "  WORK_DIR=${WORK_DIR}"
    echo "  ENABLE_BOLT=${ENABLE_BOLT}"
    echo "  HOST_CLANG=${HOST_CLANG}"
    echo "  HOST_CLANGXX=${HOST_CLANGXX}"
    echo "  HOST_PROFDATA=${HOST_PROFDATA}"
    echo "  JOBS=${JOBS}"
    echo "  CMAKE_GENERATOR=${cmake_gen}"

    # ------------------------------------------------------------------
    # Stage 0: Source Checkout
    # ------------------------------------------------------------------
    info "Stage 0: Fetching LLVM source (${LLVM_REF})"
    if (( DRY_RUN == 1 )) || [[ ! -d "${llvm_src_dir}/.git" ]]; then
        run_cmd git clone --depth 1 --branch "${LLVM_REF}" https://github.com/llvm/llvm-project.git "${llvm_src_dir}"
    else
        info "Reusing existing LLVM checkout at ${llvm_src_dir}"
    fi

    # ------------------------------------------------------------------
    # Stage 1: IR-Instrumented LLVM-23
    # ------------------------------------------------------------------
    info "Stage 1: Building IR-instrumented LLVM (${LLVM_REF})"
    run_cmd cmake -S "${llvm_src_dir}/llvm" -B "${stage1_build_dir}" \
        -G "${cmake_gen}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER="${HOST_CLANG}" \
        -DCMAKE_CXX_COMPILER="${HOST_CLANGXX}" \
        -DCMAKE_INSTALL_PREFIX="${stage1_dir}" \
        -DLLVM_BUILD_INSTRUMENTED=IR \
        -DLLVM_ENABLE_PROJECTS="clang;lld" \
        -DLLVM_BUILD_LLVM_DYLIB=ON \
        -DLLVM_LINK_LLVM_DYLIB=ON \
        -DLLVM_TARGETS_TO_BUILD="X86;AArch64" \
        -DLLVM_INCLUDE_TESTS=OFF \
        -DLLVM_INCLUDE_BENCHMARKS=OFF \
        -DLLVM_INCLUDE_EXAMPLES=OFF \
        -DLLVM_ENABLE_LIBXML2=OFF
    run_cmd cmake --build "${stage1_build_dir}" -j "${JOBS}"
    run_cmd cmake --install "${stage1_build_dir}"

    # ------------------------------------------------------------------
    # Stage 1b: PGO Profile Training
    # ------------------------------------------------------------------
    info "Stage 1b: Building Stage 1 shardc-bc-split and collecting PGO profiles"
    run_cmd make -C "${REPO_ROOT}/tools/shardc-bc-split" clean all \
        CXX="${HOST_CLANGXX}" \
        LLVM_CONFIG="${stage1_dir}/bin/llvm-config" \
        RPATH_FLAGS="-Wl,-rpath,${stage1_dir}/lib"
    run_cmd cp -f "${REPO_ROOT}/tools/shardc-bc-split/shardc-bc-split" "${stage1_dir}/bin/shardc-bc-split"
    run_cmd make -C "${REPO_ROOT}/tools/shardc-bc-split" clean \
        CXX="${HOST_CLANGXX}" \
        LLVM_CONFIG="${stage1_dir}/bin/llvm-config"

    echo "+ export LLVM_PROFILE_FILE=${profraw_dir}/default_%m_%p.profraw"
    if (( DRY_RUN == 0 )); then
        export LLVM_PROFILE_FILE="${profraw_dir}/default_%m_%p.profraw"
    fi

    local train_idx=0
    local bc
    for bc in "${TRAIN_BC_FILES[@]}"; do
        run_train_step "${stage1_dir}/bin/shardc-bc-split" --ways 8 --suffix "train_${train_idx}" --out-prefix "${train_out_dir}/fused_${train_idx}_p" "${bc}"
        run_train_step "${stage1_dir}/bin/clang" -O2 -c -x ir "${bc}" -o "${train_out_dir}/clang_${train_idx}.o"
        run_train_step "${stage1_dir}/bin/clang" -O3 -gsplit-dwarf -Xclang -split-dwarf-file -Xclang "train_${train_idx}.dwo" -Xclang -split-dwarf-output -Xclang "${train_out_dir}/clang_o3_${train_idx}.dwo" -c -x ir "${bc}" -o "${train_out_dir}/clang_o3_${train_idx}.o"
        run_train_step "${stage1_dir}/bin/opt" --thinlto-bc -passes="" "${bc}" -o "${train_out_dir}/opt_${train_idx}.bc"
        run_train_step "${stage1_dir}/bin/llvm-split" -j=4 "${bc}" -o "${train_out_dir}/split_${train_idx}_"
        if (( DRY_RUN == 0 )); then
            rm -f "${train_out_dir}/fused_${train_idx}_p"*.bc \
                  "${train_out_dir}/clang_${train_idx}.o" \
                  "${train_out_dir}/clang_o3_${train_idx}.o" \
                  "${train_out_dir}/clang_o3_${train_idx}.dwo" \
                  "${train_out_dir}/opt_${train_idx}.bc" \
                  "${train_out_dir}/split_${train_idx}_"*
        fi
        train_idx=$((train_idx + 1))
    done

    echo "+ unset LLVM_PROFILE_FILE"
    if (( DRY_RUN == 0 )); then
        unset LLVM_PROFILE_FILE
        shopt -s nullglob
        local profraw_files=("${profraw_dir}"/*.profraw)
        shopt -u nullglob
        if (( ${#profraw_files[@]} == 0 )); then
            die "No .profraw files were generated in ${profraw_dir}"
        fi
        run_cmd "${HOST_PROFDATA}" merge -output="${profdata}" "${profraw_files[@]}"
    else
        run_cmd "${HOST_PROFDATA}" merge -output="${profdata}" "${profraw_dir}/*.profraw"
    fi

    # ------------------------------------------------------------------
    # Stage 2: PGO Final Build + BOLT Tools + Versioned Symlinks + shardc-bc-split-23
    # ------------------------------------------------------------------
    info "Stage 2: Building PGO-optimized LLVM (${LLVM_REF}) -> ${PREFIX}"
    local stage2_cmake_args=(
        -S "${llvm_src_dir}/llvm"
        -B "${stage2_build_dir}"
        -G "${cmake_gen}"
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_C_COMPILER="${HOST_CLANG}"
        -DCMAKE_CXX_COMPILER="${HOST_CLANGXX}"
        -DCMAKE_INSTALL_PREFIX="${PREFIX}"
        -DLLVM_ENABLE_PROJECTS="clang;lld;bolt"
        -DLLVM_PROFDATA_FILE="${profdata}"
        -DLLVM_BUILD_LLVM_DYLIB=ON
        -DLLVM_LINK_LLVM_DYLIB=ON
        -DLLVM_TARGETS_TO_BUILD="X86;AArch64"
        -DLLVM_INCLUDE_TESTS=OFF
        -DLLVM_INCLUDE_BENCHMARKS=OFF
        -DLLVM_INCLUDE_EXAMPLES=OFF
        -DLLVM_ENABLE_LIBXML2=OFF
    )
    if (( ENABLE_BOLT == 1 )); then
        stage2_cmake_args+=(
            -DCMAKE_EXE_LINKER_FLAGS="-Wl,--emit-relocs -Wl,-z,keep-text-section-prefix"
            -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--emit-relocs -Wl,-z,keep-text-section-prefix"
        )
    fi

    run_cmd cmake "${stage2_cmake_args[@]}"
    run_cmd cmake --build "${stage2_build_dir}" -j "${JOBS}"
    run_cmd cmake --install "${stage2_build_dir}"

    if (( DRY_RUN == 0 )) && [[ -x "${PREFIX}/bin/llvm-config" ]]; then
        llvm_major="$("${PREFIX}/bin/llvm-config" --version | cut -d. -f1)"
    fi

    info "Creating versioned tool symlinks in ${PREFIX}/bin (if absent)"
    local tool
    for tool in opt llvm-split clang; do
        if (( DRY_RUN == 1 )); then
            echo "+ if [[ ! -e ${PREFIX}/bin/${tool}-${llvm_major} && ! -L ${PREFIX}/bin/${tool}-${llvm_major} ]]; then ln -s ${tool} ${PREFIX}/bin/${tool}-${llvm_major}; fi"
        else
            if [[ -e "${PREFIX}/bin/${tool}" && ! -e "${PREFIX}/bin/${tool}-${llvm_major}" && ! -L "${PREFIX}/bin/${tool}-${llvm_major}" ]]; then
                run_cmd ln -s "${tool}" "${PREFIX}/bin/${tool}-${llvm_major}"
            fi
        fi
    done

    info "Building and installing shardc-bc-split-${llvm_major} against ${PREFIX}"
    run_cmd make -C "${REPO_ROOT}/tools/shardc-bc-split" clean all install \
        CXX="${PREFIX}/bin/clang++" \
        LLVM_CONFIG="${PREFIX}/bin/llvm-config" \
        PREFIX="${PREFIX}" \
        'RPATH_FLAGS=-Wl,-rpath,\$$ORIGIN/../lib'
    run_cmd make -C "${REPO_ROOT}/tools/shardc-bc-split" clean \
        CXX="${PREFIX}/bin/clang++" \
        LLVM_CONFIG="${PREFIX}/bin/llvm-config"

    info "Building and installing shardc-thin-link-${llvm_major} against ${PREFIX}"
    run_cmd make -C "${REPO_ROOT}/tools/shardc-thin-link" clean all install \
        CXX="${PREFIX}/bin/clang++" \
        LLVM_CONFIG="${PREFIX}/bin/llvm-config" \
        PREFIX="${PREFIX}" \
        'RPATH_FLAGS=-Wl,-rpath,\$$ORIGIN/../lib'
    run_cmd make -C "${REPO_ROOT}/tools/shardc-thin-link" clean \
        CXX="${PREFIX}/bin/clang++" \
        LLVM_CONFIG="${PREFIX}/bin/llvm-config"

    # ------------------------------------------------------------------
    # Stage 3: Optional BOLT Post-Link Optimization
    # ------------------------------------------------------------------
    if (( ENABLE_BOLT == 1 )); then
        info "Stage 3: Applying BOLT post-link optimization"
        local perf_data="${bolt_dir}/perf.data"
        local train_script="${bolt_dir}/train_stage2.sh"
        local bolt_train_out="${bolt_dir}/train-out"

        if (( DRY_RUN == 0 )); then
            if [[ ! -x "${PREFIX}/bin/llvm-bolt" || ! -x "${PREFIX}/bin/perf2bolt" ]]; then
                warn "llvm-bolt or perf2bolt not found in ${PREFIX}/bin; skipping Stage 3 BOLT."
            elif ! check_perf_lbr; then
                warn "perf LBR unavailable; skipping Stage 3 BOLT."
            else
                mkdir -p "${bolt_dir}" "${bolt_train_out}"
                write_stage2_train_script "${train_script}" "${bolt_train_out}" "${llvm_major}"

                local -a bolt_targets=()
                mapfile -t bolt_targets < <(
                    for cand in "${PREFIX}/lib"/libLLVM*.so* "${PREFIX}/bin/clang"; do
                        if [[ -e "${cand}" ]]; then
                            readlink -f "${cand}"
                        fi
                    done | sort -u
                )

                run_cmd perf record -e cycles:u -j any,u -o "${perf_data}" -- "${train_script}" "${TRAIN_BC_FILES[@]}"

                local target base fdata bolted
                for target in "${bolt_targets[@]}"; do
                    base="$(basename "${target}")"
                    fdata="${bolt_dir}/${base}.fdata"
                    bolted="${bolt_dir}/${base}.bolt"

                    log_cmd "${PREFIX}/bin/perf2bolt" -p "${perf_data}" -o "${fdata}" "${target}"
                    if ! "${PREFIX}/bin/perf2bolt" -p "${perf_data}" -o "${fdata}" "${target}"; then
                        warn "perf2bolt failed for ${target}; skipping BOLT for this binary."
                        continue
                    fi
                    if [[ ! -s "${fdata}" ]]; then
                        warn "Empty LBR .fdata (${fdata}) for ${target}; skipping BOLT for this binary."
                        continue
                    fi

                    run_cmd "${PREFIX}/bin/llvm-bolt" "${target}" \
                        -o "${bolted}" \
                        -data="${fdata}" \
                        -reorder-blocks=ext-tsp \
                        -reorder-functions=cdsort \
                        -split-functions \
                        -dyno-stats
                    run_cmd cp -p "${bolted}" "${target}.bolt.tmp"
                    run_cmd mv -f "${target}.bolt.tmp" "${target}"
                done
            fi
        else
            run_cmd mkdir -p "${bolt_dir}" "${bolt_train_out}"
            echo "+ write Stage 2 training wrapper -> ${train_script}"
            echo "+ resolve & deduplicate ELF targets via: readlink -f ${PREFIX}/lib/libLLVM*.so* ${PREFIX}/bin/clang | sort -u"
            run_cmd perf record -e cycles:u -j any,u -o "${perf_data}" -- "${train_script}" "${TRAIN_BC_FILES[@]}"
            local dry_target
            for dry_target in "${PREFIX}/lib/libLLVM-${llvm_major}.so" "${PREFIX}/bin/clang-${llvm_major}"; do
                local dry_base dry_fdata dry_bolted
                dry_base="$(basename "${dry_target}")"
                dry_fdata="${bolt_dir}/${dry_base}.fdata"
                dry_bolted="${bolt_dir}/${dry_base}.bolt"
                run_cmd "${PREFIX}/bin/perf2bolt" -p "${perf_data}" -o "${dry_fdata}" "${dry_target}"
                echo "+ guard: [[ -s ${dry_fdata} ]] || { warn 'empty .fdata'; continue; }"
                run_cmd "${PREFIX}/bin/llvm-bolt" "${dry_target}" \
                    -o "${dry_bolted}" \
                    -data="${dry_fdata}" \
                    -reorder-blocks=ext-tsp \
                    -reorder-functions=cdsort \
                    -split-functions \
                    -dyno-stats
                run_cmd cp -p "${dry_bolted}" "${dry_target}.bolt.tmp"
                run_cmd mv -f "${dry_target}.bolt.tmp" "${dry_target}"
            done
        fi
    else
        info "Stage 3: Skipped (--enable-bolt=0)"
    fi

    # ------------------------------------------------------------------
    # Verification Summary
    # ------------------------------------------------------------------
    info "Verification summary:"
    run_cmd "${PREFIX}/bin/clang-${llvm_major}" --version
    run_cmd "${PREFIX}/bin/opt-${llvm_major}" --version
    run_cmd "${PREFIX}/bin/llvm-split-${llvm_major}" --version
    run_cmd "${PREFIX}/bin/ld.lld" --version
    run_cmd "${PREFIX}/bin/shardc-bc-split-${llvm_major}" --version
    run_cmd "${PREFIX}/bin/shardc-thin-link-${llvm_major}" --version

    info "Done."
}

main "$@"
