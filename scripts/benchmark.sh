#!/usr/bin/env bash
set -euo pipefail

unset RUSTC_WRAPPER
unset RUSTC_WORKSPACE_WRAPPER
unset CARGO_INCREMENTAL
unset CARGO_BUILD_INCREMENTAL
unset CARGO_TARGET_DIR
unset CARGO_BUILD_TARGET_DIR
unset CARGO_BUILD_JOBS
unset MANY_RUSTS_DISABLE
unset MANY_RUSTS_NO_CACHE
unset MANY_RUSTS_CONFIG
unset MANY_RUSTS_WRAPPER_MODE
unset MANY_RUSTS_COORDINATOR
unset MANY_RUSTS_DATA_DIR
unset MANY_RUSTS_DAEMON_SOCKET
unset MANY_RUSTS_COLOCATED_WORKER
unset MANY_RUSTS_WORK_DIR
unset RUSTFLAGS
unset CARGO_ENCODED_RUSTFLAGS
unset CARGO_BUILD_RUSTFLAGS

if [[ -z "${RUSTUP_TOOLCHAIN:-}" ]] && command -v rustup >/dev/null 2>&1; then
    if rustup which --toolchain stable rustc >/dev/null 2>&1; then
        export RUSTUP_TOOLCHAIN=stable
    fi
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

MODE=""
COORDINATOR_URL=""
WORKERS=2
CORES_PER_WORKER=4
CRATES=16
BIN="$REPO_ROOT/target/release/many-rusts"
BIN_EXPLICIT=0

usage() {
    cat <<'EOF'
Usage: scripts/benchmark.sh [OPTIONS]

Run a reproducible multi-crate Rust build benchmark comparing local cargo
against a distributed many-rusts cluster (cold build and warm Action Cache).

Modes (mutually exclusive; defaults to --local):
  --local                   Launch an isolated local Coordinator + N Workers
  --coordinator <URL>       Benchmark against an existing Coordinator on the LAN

Options:
  --workers <N>             Number of local workers (--local mode, default: 2)
  --cores-per-worker <C>    Cores per worker and baseline -j (--local mode, default: 4)
  --crates <K>              Number of independent leaf crates (default: 16)
  --binary <PATH>           Path to many-rusts binary (default: target/release/many-rusts)
  -h, --help                Show this help message
EOF
}

is_pos_int() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --local)
            if [[ "$MODE" == "coordinator" ]]; then
                echo "ERROR: --local and --coordinator are mutually exclusive" >&2
                exit 1
            fi
            MODE="local"
            shift
            ;;
        --coordinator)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --coordinator requires a URL argument" >&2
                exit 1
            fi
            if [[ "$MODE" == "local" ]]; then
                echo "ERROR: --local and --coordinator are mutually exclusive" >&2
                exit 1
            fi
            MODE="coordinator"
            COORDINATOR_URL="$2"
            shift 2
            ;;
        --workers)
            if [[ $# -lt 2 ]] || ! is_pos_int "$2"; then
                echo "ERROR: --workers requires a positive integer" >&2
                exit 1
            fi
            WORKERS="$2"
            shift 2
            ;;
        --cores-per-worker)
            if [[ $# -lt 2 ]] || ! is_pos_int "$2"; then
                echo "ERROR: --cores-per-worker requires a positive integer" >&2
                exit 1
            fi
            CORES_PER_WORKER="$2"
            shift 2
            ;;
        --crates)
            if [[ $# -lt 2 ]] || ! is_pos_int "$2"; then
                echo "ERROR: --crates requires a positive integer" >&2
                exit 1
            fi
            CRATES="$2"
            shift 2
            ;;
        --binary)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --binary requires a path argument" >&2
                exit 1
            fi
            BIN="$2"
            BIN_EXPLICIT=1
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ -z "$MODE" ]]; then
    MODE="local"
fi

if [[ "$BIN_EXPLICIT" -eq 1 ]]; then
    if [[ ! -x "$BIN" ]]; then
        echo "ERROR: binary not found or not executable: $BIN" >&2
        exit 1
    fi
elif [[ ! -x "$BIN" ]]; then
    echo "Building release binary ($BIN)..."
    cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml"
fi

BENCH_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
    local pid
    if [[ ${#PIDS[@]} -gt 0 ]]; then
        for pid in "${PIDS[@]}"; do
            if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
                kill -TERM "$pid" 2>/dev/null || true
            fi
        done
        for pid in "${PIDS[@]}"; do
            if [[ -n "$pid" ]]; then
                wait "$pid" 2>/dev/null || true
            fi
        done
    fi
    rm -rf "$BENCH_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

find_free_port() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
    else
        local p
        for p in $(seq 39000 39999); do
            if ! (echo >/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
                echo "$p"
                return 0
            fi
        done
        echo "ERROR: could not find a free TCP port" >&2
        return 1
    fi
}

now_ms() {
    date +%s%3N
}

fmt_secs() {
    awk -v ms="$1" 'BEGIN { printf "%.2fs", ms / 1000.0 }'
}

calc_speedup() {
    awk -v base="$1" -v target="$2" 'BEGIN { if (target <= 0) target = 1; printf "%.2fx", base / target }'
}

mkdir -p \
    "$BENCH_DIR/client" \
    "$BENCH_DIR/cargo-home" \
    "$BENCH_DIR/xdg-config" \
    "$BENCH_DIR/logs" \
    "$BENCH_DIR/workspace"

export MANY_RUSTS_DATA_DIR="$BENCH_DIR/client"
export CARGO_HOME="$BENCH_DIR/cargo-home"
export XDG_CONFIG_HOME="$BENCH_DIR/xdg-config"
export MANY_RUSTS_DAEMON_SOCKET="$BENCH_DIR/daemon.sock"

if [[ "$MODE" == "local" ]]; then
    PORT="$(find_free_port)"
    COORDINATOR_URL="http://127.0.0.1:$PORT"
    mkdir -p "$BENCH_DIR/coordinator"

    MANY_RUSTS_COORDINATOR_QUEUE_WAIT_MS=30000 \
        "$BIN" coordinator \
        --listen "127.0.0.1:$PORT" \
        --data-dir "$BENCH_DIR/coordinator" \
        >"$BENCH_DIR/logs/coordinator.log" 2>&1 &
    PIDS+=($!)

    for i in $(seq 1 "$WORKERS"); do
        mkdir -p "$BENCH_DIR/worker-$i"
        "$BIN" worker \
            --coordinator "$COORDINATOR_URL" \
            --data-dir "$BENCH_DIR/worker-$i" \
            --worker-id "bench-worker-$i" \
            --max-jobs "$CORES_PER_WORKER" \
            --allow-root \
            >"$BENCH_DIR/logs/worker-$i.log" 2>&1 &
        PIDS+=($!)
    done
fi

export MANY_RUSTS_COORDINATOR="$COORDINATOR_URL"

MANY_RUSTS_DATA_DIR="$BENCH_DIR/client" \
    "$BIN" daemon \
    --socket "$MANY_RUSTS_DAEMON_SOCKET" \
    --idle-timeout 600 \
    >"$BENCH_DIR/logs/daemon.log" 2>&1 &
PIDS+=($!)

wait_until_ready() {
    local deadline=$((SECONDS + 30))
    while (( SECONDS < deadline )); do
        for pid in "${PIDS[@]}"; do
            if ! kill -0 "$pid" 2>/dev/null; then
                echo "ERROR: A background process (PID $pid) exited prematurely" >&2
                for log_file in "$BENCH_DIR"/logs/*.log; do
                    if [[ -f "$log_file" ]]; then
                        echo "--- $(basename "$log_file") ---" >&2
                        cat "$log_file" >&2
                    fi
                done
                return 1
            fi
        done
        if [[ -S "$MANY_RUSTS_DAEMON_SOCKET" ]]; then
            local status_out=""
            if status_out="$("$BIN" status --coordinator "$COORDINATOR_URL" 2>/dev/null)"; then
                if [[ "$MODE" == "local" ]]; then
                    if echo "$status_out" | grep -qE "^Online workers: ${WORKERS}\$"; then
                        return 0
                    fi
                else
                    if echo "$status_out" | grep -qE "^Online workers: [1-9][0-9]*\$"; then
                        return 0
                    fi
                fi
            fi
        fi
        sleep 0.1
    done

    echo "ERROR: Cluster or client daemon failed to become ready within 30s" >&2
    for log_file in "$BENCH_DIR"/logs/*.log; do
        if [[ -f "$log_file" ]]; then
            echo "--- $(basename "$log_file") ---" >&2
            cat "$log_file" >&2
        fi
    done
    return 1
}

wait_until_ready

WS_DIR="$BENCH_DIR/workspace"

generate_workspace() {
    local members=""
    local agg_deps=""
    local agg_sum=""
    local agg_chk=""

    for i in $(seq 1 "$CRATES"); do
        local name
        name=$(printf "leaf_%02d" "$i")
        if [[ -n "$members" ]]; then
            members+=", "
        fi
        members+="\"$name\""
        agg_deps+="$name = { path = \"../$name\" }"$'\n'
        if [[ -n "$agg_sum" ]]; then
            agg_sum+=" + "
        fi
        agg_sum+="$name::id()"
        agg_chk+="    acc = acc.rotate_left(7) ^ $name::compute_all(seed.wrapping_add($i));"$'\n'

        mkdir -p "$WS_DIR/$name/src"
        cat >"$WS_DIR/$name/Cargo.toml" <<EOF
[package]
name = "$name"
version = "0.1.0"
edition = "2021"
EOF

        cat >"$WS_DIR/$name/src/lib.rs" <<EOF
use std::fmt::Write as _;

pub trait MixNum: Copy {
    fn from_u64(v: u64) -> Self;
    fn to_u64(self) -> u64;
    fn step(self, other: Self, idx: usize) -> Self;
}

impl MixNum for u32 {
    #[inline(always)]
    fn from_u64(v: u64) -> Self {
        (v as u32) ^ ((v >> 32) as u32)
    }
    #[inline(always)]
    fn to_u64(self) -> u64 {
        self as u64
    }
    #[inline(always)]
    fn step(self, other: Self, idx: usize) -> Self {
        self.wrapping_mul(0x9e37_79b1)
            .rotate_left(((idx as u32) % 31) + 1)
            ^ other.wrapping_add((idx as u32).wrapping_mul(0x85eb_ca6b))
    }
}

impl MixNum for u64 {
    #[inline(always)]
    fn from_u64(v: u64) -> Self {
        v
    }
    #[inline(always)]
    fn to_u64(self) -> u64 {
        self
    }
    #[inline(always)]
    fn step(self, other: Self, idx: usize) -> Self {
        self.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(((idx as u32) % 61) + 1)
            ^ other.wrapping_add((idx as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))
    }
}

impl MixNum for i64 {
    #[inline(always)]
    fn from_u64(v: u64) -> Self {
        v as i64
    }
    #[inline(always)]
    fn to_u64(self) -> u64 {
        self as u64
    }
    #[inline(always)]
    fn step(self, other: Self, idx: usize) -> Self {
        let a = (self as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
        let b = (other as u64).rotate_right(((idx as u32) % 59) + 1);
        (a ^ b ^ ((idx as u64) << 13)) as i64
    }
}

impl MixNum for u128 {
    #[inline(always)]
    fn from_u64(v: u64) -> Self {
        ((v as u128) << 64) | (v.rotate_left(17) as u128)
    }
    #[inline(always)]
    fn to_u64(self) -> u64 {
        (self as u64) ^ ((self >> 64) as u64)
    }
    #[inline(always)]
    fn step(self, other: Self, idx: usize) -> Self {
        self.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835)
            .rotate_left(((idx as u32) % 121) + 1)
            ^ other.wrapping_add((idx as u128) * 0x517c_c1b7_2722_0a95)
    }
}

impl MixNum for f64 {
    #[inline(always)]
    fn from_u64(v: u64) -> Self {
        ((v & 0xffff_ffff) as f64) * 0.000_001 + 1.0
    }
    #[inline(always)]
    fn to_u64(self) -> u64 {
        self.to_bits()
    }
    #[inline(always)]
    fn step(self, other: Self, idx: usize) -> Self {
        let x = self * 1.000_003 + other * 0.5 + (idx as f64) * 0.125;
        if x > 1.0e12 { x * 0.25 } else { x + 0.0625 }
    }
}

impl MixNum for f32 {
    #[inline(always)]
    fn from_u64(v: u64) -> Self {
        ((v & 0x00ff_ffff) as f32) * 0.001 + 1.0
    }
    #[inline(always)]
    fn to_u64(self) -> u64 {
        self.to_bits() as u64
    }
    #[inline(always)]
    fn step(self, other: Self, idx: usize) -> Self {
        let x = self * 1.000_1 + other * 0.25 + (idx as f32) * 0.03125;
        if x > 1.0e6 { x * 0.5 } else { x + 0.125 }
    }
}

#[inline(never)]
fn kernel<A: MixNum, B: MixNum, C: MixNum, const ROUNDS: usize>(seed: u64) -> u64 {
    let mut arr_a = [A::from_u64(seed ^ ($i as u64)); 16];
    let mut arr_b = [B::from_u64(seed.rotate_left(13) ^ ($i as u64)); 16];
    let mut arr_c = [C::from_u64(seed.rotate_right(9) ^ ($i as u64)); 16];

    let mut r = 0usize;
    while r < ROUNDS {
        let mut j = 0usize;
        while j < 16 {
            let prev = (j + 15) & 15;
            let next = (j + 1) & 15;
            arr_a[j] = arr_a[j].step(arr_a[prev], r + j + $i);
            arr_b[j] = arr_b[j].step(arr_b[next], r * 3 + j + $i);
            arr_c[j] = arr_c[j].step(arr_c[prev], r * 7 + j + $i);
            if (arr_a[j].to_u64() & 3) == 1 {
                arr_b[j] = B::from_u64(arr_b[j].to_u64() ^ arr_a[j].to_u64());
            } else if (arr_b[j].to_u64() & 3) == 2 {
                arr_c[j] = C::from_u64(arr_c[j].to_u64().wrapping_add(arr_b[j].to_u64()));
            }
            j += 1;
        }
        r += 1;
    }

    let mut buf = String::with_capacity(64);
    let _ = write!(
        &mut buf,
        "{:x}:{:x}:{:x}",
        arr_a[3].to_u64(),
        arr_b[7].to_u64(),
        arr_c[11].to_u64()
    );

    let mut out = $i as u64;
    for byte in buf.as_bytes() {
        out = out.wrapping_mul(0x100_0000_01b3) ^ (*byte as u64);
    }
    for k in 0..16 {
        out = out.rotate_left(5) ^ arr_a[k].to_u64() ^ arr_b[k].to_u64() ^ arr_c[k].to_u64();
    }
    out
}

#[inline(never)]
fn matrix_suite<A: MixNum, B: MixNum>(seed: u64) -> u64 {
    let mut acc = 0u64;
    acc ^= kernel::<A, B, u32, 16>(seed.wrapping_add(1));
    acc = acc.rotate_left(3) ^ kernel::<A, B, u64, 24>(seed.wrapping_add(2));
    acc = acc.rotate_left(5) ^ kernel::<A, B, i64, 20>(seed.wrapping_add(3));
    acc = acc.rotate_left(7) ^ kernel::<A, B, u128, 12>(seed.wrapping_add(4));
    acc = acc.rotate_left(11) ^ kernel::<A, B, f64, 18>(seed.wrapping_add(5));
    acc = acc.rotate_left(13) ^ kernel::<A, B, f32, 22>(seed.wrapping_add(6));
    acc
}

pub fn id() -> u64 {
    $i
}

#[inline(never)]
pub fn compute_all(seed: u64) -> u64 {
    let mut acc = seed ^ ($i as u64);
    acc ^= matrix_suite::<u32, u64>(seed.wrapping_add(11));
    acc = acc.rotate_left(9) ^ matrix_suite::<u32, i64>(seed.wrapping_add(13));
    acc = acc.rotate_left(9) ^ matrix_suite::<u32, u128>(seed.wrapping_add(17));
    acc = acc.rotate_left(9) ^ matrix_suite::<u32, f64>(seed.wrapping_add(19));
    acc = acc.rotate_left(9) ^ matrix_suite::<u64, i64>(seed.wrapping_add(23));
    acc = acc.rotate_left(9) ^ matrix_suite::<u64, u128>(seed.wrapping_add(29));
    acc = acc.rotate_left(9) ^ matrix_suite::<u64, f64>(seed.wrapping_add(31));
    acc = acc.rotate_left(9) ^ matrix_suite::<u64, f32>(seed.wrapping_add(35));
    acc = acc.rotate_left(9) ^ matrix_suite::<i64, u128>(seed.wrapping_add(37));
    acc = acc.rotate_left(9) ^ matrix_suite::<i64, f64>(seed.wrapping_add(39));
    acc = acc.rotate_left(9) ^ matrix_suite::<i64, f32>(seed.wrapping_add(40));
    acc = acc.rotate_left(9) ^ matrix_suite::<i64, u32>(seed.wrapping_add(43));
    acc = acc.rotate_left(9) ^ matrix_suite::<u128, f64>(seed.wrapping_add(41));
    acc = acc.rotate_left(9) ^ matrix_suite::<u128, f32>(seed.wrapping_add(47));
    acc = acc.rotate_left(9) ^ matrix_suite::<u128, u32>(seed.wrapping_add(49));
    acc = acc.rotate_left(9) ^ matrix_suite::<u128, u64>(seed.wrapping_add(51));
    acc = acc.rotate_left(9) ^ matrix_suite::<f64, f32>(seed.wrapping_add(53));
    acc = acc.rotate_left(9) ^ matrix_suite::<f64, u32>(seed.wrapping_add(57));
    acc = acc.rotate_left(9) ^ matrix_suite::<f64, u64>(seed.wrapping_add(59));
    acc = acc.rotate_left(9) ^ matrix_suite::<f64, i64>(seed.wrapping_add(61));
    acc = acc.rotate_left(9) ^ matrix_suite::<f32, u32>(seed.wrapping_add(67));
    acc = acc.rotate_left(9) ^ matrix_suite::<f32, u64>(seed.wrapping_add(71));
    acc = acc.rotate_left(9) ^ matrix_suite::<f32, i64>(seed.wrapping_add(73));
    acc = acc.rotate_left(9) ^ matrix_suite::<f32, u128>(seed.wrapping_add(79));
    acc
}
EOF
    done

    mkdir -p "$WS_DIR/agg/src"
    cat >"$WS_DIR/agg/Cargo.toml" <<EOF
[package]
name = "agg"
version = "0.1.0"
edition = "2021"

[dependencies]
$agg_deps
EOF

    cat >"$WS_DIR/agg/src/lib.rs" <<EOF
pub fn expected_id_sum() -> u64 {
    $agg_sum
}

pub fn run_checksum(seed: u64) -> u64 {
    let mut acc = 0x517c_c1b7_2722_0a95u64;
$agg_chk
    acc
}
EOF

    mkdir -p "$WS_DIR/app/src"
    cat >"$WS_DIR/app/Cargo.toml" <<EOF
[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
agg = { path = "../agg" }
EOF

    cat >"$WS_DIR/app/src/main.rs" <<'EOF'
fn main() {
    let seed = std::hint::black_box(0x1234_5678_9abc_def0u64);
    let sum = agg::expected_id_sum();
    let chk = agg::run_checksum(seed);
    println!("sum:{sum} checksum:{chk:016x}");
}
EOF

    cat >"$WS_DIR/Cargo.toml" <<EOF
[workspace]
resolver = "2"
members = [$members, "agg", "app"]
EOF
}

echo "Generating synthetic workspace ($CRATES leaf crates + agg + app)..."
generate_workspace

EXPECTED_ID_SUM=$(( CRATES * (CRATES + 1) / 2 ))
APP_BIN="$WS_DIR/target/release/app"

verify_binary() {
    local label="$1"
    if [[ ! -x "$APP_BIN" ]]; then
        echo "ERROR: $label did not produce executable $APP_BIN" >&2
        exit 1
    fi
    local out
    out="$("$APP_BIN")"
    if [[ ! "$out" =~ ^sum:([0-9]+)\ checksum:([0-9a-f]{16})$ ]]; then
        echo "ERROR: $label produced unexpected output: $out" >&2
        exit 1
    fi
    if [[ "${BASH_REMATCH[1]}" != "$EXPECTED_ID_SUM" ]]; then
        echo "ERROR: $label sum mismatch: got ${BASH_REMATCH[1]}, expected $EXPECTED_ID_SUM" >&2
        exit 1
    fi
    echo "$out"
}

echo "=== Phase 1: Local Baseline Build ==="
(cd "$WS_DIR" && cargo clean >/dev/null 2>&1 || true)
t0=$(now_ms)
if [[ "$MODE" == "local" ]]; then
    (cd "$WS_DIR" && cargo build --release -j "$CORES_PER_WORKER")
else
    (cd "$WS_DIR" && cargo build --release)
fi
t1=$(now_ms)
BASELINE_MS=$((t1 - t0))
BASELINE_OUT="$(verify_binary "local baseline")"
echo "Local baseline: $(fmt_secs "$BASELINE_MS") ($BASELINE_MS ms) -> $BASELINE_OUT"

echo "=== Phase 2: Distributed Cold Build ==="
(cd "$WS_DIR" && cargo clean >/dev/null 2>&1)
t0=$(now_ms)
if [[ "$MODE" == "local" ]]; then
    (cd "$WS_DIR" && MANY_RUSTS_COLOCATED_WORKER=1 CARGO_BUILD_JOBS=$((WORKERS * CORES_PER_WORKER)) "$BIN" cargo build --release)
else
    (cd "$WS_DIR" && "$BIN" cargo build --release)
fi
t1=$(now_ms)
COLD_MS=$((t1 - t0))
COLD_OUT="$(verify_binary "distributed cold")"
if [[ "$COLD_OUT" != "$BASELINE_OUT" ]]; then
    echo "ERROR: distributed cold checksum mismatch: $COLD_OUT != $BASELINE_OUT" >&2
    exit 1
fi
echo "Distributed cold: $(fmt_secs "$COLD_MS") ($COLD_MS ms) -> $COLD_OUT"

echo "=== Phase 3: Distributed Warm Cache Build ==="
(cd "$WS_DIR" && cargo clean >/dev/null 2>&1)
t0=$(now_ms)
if [[ "$MODE" == "local" ]]; then
    (cd "$WS_DIR" && MANY_RUSTS_COLOCATED_WORKER=1 CARGO_BUILD_JOBS=$((WORKERS * CORES_PER_WORKER)) "$BIN" cargo build --release)
else
    (cd "$WS_DIR" && "$BIN" cargo build --release)
fi
t1=$(now_ms)
WARM_MS=$((t1 - t0))
WARM_OUT="$(verify_binary "distributed warm")"
if [[ "$WARM_OUT" != "$BASELINE_OUT" ]]; then
    echo "ERROR: distributed warm checksum mismatch: $WARM_OUT != $BASELINE_OUT" >&2
    exit 1
fi
echo "Distributed warm: $(fmt_secs "$WARM_MS") ($WARM_MS ms) -> $WARM_OUT"

echo ""
echo "=== Cluster Status ==="
"$BIN" status --coordinator "$COORDINATOR_URL"

COLD_SPEEDUP="$(calc_speedup "$BASELINE_MS" "$COLD_MS")"
WARM_SPEEDUP="$(calc_speedup "$BASELINE_MS" "$WARM_MS")"

echo ""
echo "=== Benchmark Summary ==="
if [[ "$MODE" == "local" ]]; then
    echo "Mode:             local (${WORKERS} workers x ${CORES_PER_WORKER} cores vs ${CORES_PER_WORKER} baseline cores)"
else
    echo "Mode:             coordinator ($COORDINATOR_URL)"
fi
echo "Workspace:        $CRATES leaf crates + agg + app"
echo "Local baseline:   $(fmt_secs "$BASELINE_MS") ($BASELINE_MS ms)"
echo "Distributed cold: $(fmt_secs "$COLD_MS") ($COLD_MS ms)  [speedup: $COLD_SPEEDUP]"
echo "Distributed warm: $(fmt_secs "$WARM_MS") ($WARM_MS ms)  [speedup: $WARM_SPEEDUP]"
