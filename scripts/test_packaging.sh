#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SERVER_PID=""
TMP_DIR="$(mktemp -d)"

cleanup() {
  if [ -n "${SERVER_PID:-}" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

echo "=== Check 1: Shell syntax ==="
sh -n scripts/install.sh
bash -n scripts/test_packaging.sh
echo "PASS: Shell syntax checks passed"

echo "=== Check 2: YAML schema & workflow completeness ==="
python3 - <<'PY'
import re
import yaml

with open(".github/workflows/release.yml", "r", encoding="utf-8") as f:
    wf = yaml.safe_load(f)

assert isinstance(wf, dict), "release.yml must parse to a mapping"

triggers = wf.get("on") if "on" in wf else wf.get(True)
assert isinstance(triggers, dict), "release.yml must define 'on' triggers"
assert "push" in triggers, "release.yml must trigger on push"
assert "workflow_dispatch" in triggers, "release.yml must trigger on workflow_dispatch"

top_perms = wf.get("permissions")
assert isinstance(top_perms, dict) and top_perms.get("contents") == "read", (
    f"release.yml top-level permissions.contents must be 'read', got {top_perms!r}"
)

jobs = wf.get("jobs", {})
assert "build-linux" in jobs and "build-macos" in jobs and "publish" in jobs, (
    f"release.yml must define build-linux, build-macos, and publish jobs; got {list(jobs.keys())}"
)

publish = jobs["publish"]
pub_perms = publish.get("permissions")
assert isinstance(pub_perms, dict) and pub_perms.get("contents") == "write", (
    f"publish.permissions.contents must be 'write', got {pub_perms!r}"
)
assert set(publish.get("needs", [])) == {"build-linux", "build-macos"}, (
    f"publish must need [build-linux, build-macos], got {publish.get('needs')!r}"
)

build_linux = jobs["build-linux"]
container = build_linux.get("container")
container_image = container.get("image") if isinstance(container, dict) else container
assert container_image == "rust:1-bookworm", (
    f"build-linux container must be rust:1-bookworm, got {container!r}"
)

matrix_include = build_linux.get("strategy", {}).get("matrix", {}).get("include", [])
linux_targets = {item.get("target") for item in matrix_include if isinstance(item, dict)}
assert {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"} <= linux_targets, (
    f"build-linux must include both Linux targets, got {linux_targets!r}"
)

macos_run_text = "\n".join(
    step.get("run", "") for step in jobs["build-macos"].get("steps", []) if "run" in step
)
assert "aarch64-apple-darwin" in macos_run_text, "build-macos must build aarch64-apple-darwin"

publish_run_text = "\n".join(
    step.get("run", "") for step in publish.get("steps", []) if "run" in step
)
assert "gh release create" in publish_run_text and "--repo" in publish_run_text, (
    "publish job must invoke 'gh release create ... --repo ...'"
)
assert re.search(r"sort\s+.*-k\s*2,2.*SHA256SUMS", publish_run_text), (
    "publish job must sort checksums with -k2,2 into SHA256SUMS"
)
assert "sha256sum -c SHA256SUMS" in publish_run_text, (
    "publish job must verify SHA256SUMS with 'sha256sum -c SHA256SUMS'"
)

with open(".github/actions/setup-shardc/action.yml", "r", encoding="utf-8") as f:
    action = yaml.safe_load(f)

assert isinstance(action, dict), "action.yml must parse to a mapping"
inputs = action.get("inputs", {})
assert "token" in inputs and inputs["token"].get("required") is True, (
    "action.yml must require input 'token'"
)
assert (
    "coordinator-url" in inputs
    and inputs["coordinator-url"].get("required") is False
    and inputs["coordinator-url"].get("default") == "https://build.shardc.dev:9876"
), "action.yml must default 'coordinator-url' to https://build.shardc.dev:9876"

outputs = action.get("outputs", {})
for req_output in ("binary-path", "config-path", "token-file"):
    assert req_output in outputs and isinstance(outputs[req_output].get("value"), str) and outputs[req_output]["value"].strip(), (
        f"action.yml output {req_output!r} must define a non-empty 'value'"
    )

runs = action.get("runs", {})
assert runs.get("using") == "composite", (
    f"action.yml runs.using must be 'composite', got {runs.get('using')!r}"
)
steps = runs.get("steps", [])
assert len(steps) >= 1, "action.yml must define steps"
for idx, step in enumerate(steps):
    if "run" in step:
        assert step.get("shell"), f"action.yml step {idx} with 'run' must declare 'shell'"
PY
echo "PASS: YAML schema & workflow completeness checks passed"

echo "=== Check 3: D16 GitHub Action & Release Workflow injection/secret invariants ==="
python3 - <<'PY'
import re
import yaml

with open(".github/actions/setup-shardc/action.yml", "r", encoding="utf-8") as f:
    action_raw = f.read()
action = yaml.safe_load(action_raw)

assert "SHARDC_AUTH_TOKEN" not in action_raw, (
    "action.yml must never reference SHARDC_AUTH_TOKEN"
)
assert "::add-mask::" in action_raw, "action.yml must mask token via ::add-mask::"
assert "--token-stdin" in action_raw, "action.yml must pass token via --token-stdin"

for idx, step in enumerate(action.get("runs", {}).get("steps", [])):
    run_script = step.get("run")
    if run_script is not None:
        assert "${{" not in run_script, (
            f"action.yml step {idx} ({step.get('id')}) must not contain '${{{{' in run: block"
        )

with open(".github/workflows/release.yml", "r", encoding="utf-8") as f:
    wf = yaml.safe_load(f)

forbidden_expr = re.compile(r"\$\{\{\s*(inputs\.|github\.event\.)")
for job_name, job in wf.get("jobs", {}).items():
    for idx, step in enumerate(job.get("steps", [])):
        run_script = step.get("run")
        if run_script is not None:
            m = forbidden_expr.search(run_script)
            assert not m, (
                f"release.yml job {job_name!r} step {idx} must not interpolate {m.group(0)!r} in run:"
            )
PY
echo "PASS: D16 secret-handling & injection checks passed"

echo "=== Check 4: Live local HTTP install.sh happy path + fail-closed negative tests ==="
unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY
unset SHARDC_NO_SHIM SHARDC_SHIM_DIR SHARDC_MODIFY_PATH SHARDC_INSTALL_DIR

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *)
        echo "Unsupported Linux architecture for smoke test: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      *)
        echo "Unsupported macOS architecture for smoke test: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "Unsupported OS for smoke test: $OS" >&2
    exit 1
    ;;
esac

PKG_DIR="$TMP_DIR/pkg"
WWW_DIR="$TMP_DIR/www"
mkdir -p "$PKG_DIR" "$WWW_DIR"

cat > "$PKG_DIR/shardc" <<'EOF'
#!/bin/sh
echo "shardc 0.1.0-smoke"
EOF
chmod 0755 "$PKG_DIR/shardc"

ARCHIVE="shardc-v0.1.0-${TARGET}.tar.gz"
tar -czf "$WWW_DIR/$ARCHIVE" -C "$PKG_DIR" shardc

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$WWW_DIR" && sha256sum "$ARCHIVE" > SHA256SUMS)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$WWW_DIR" && shasum -a 256 "$ARCHIVE" > SHA256SUMS)
else
  echo "Neither sha256sum nor shasum found on test host" >&2
  exit 1
fi
cp "$WWW_DIR/SHA256SUMS" "$TMP_DIR/SHA256SUMS.valid"

PORT_FILE="$TMP_DIR/port"
python3 - "$WWW_DIR" "$PORT_FILE" >"$TMP_DIR/http.log" 2>&1 <<'PY' &
import functools
import http.server
import os
import sys

directory = sys.argv[1]
port_file = sys.argv[2]
tmp_port_file = port_file + ".tmp"

handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)

with open(tmp_port_file, "w", encoding="utf-8") as f:
    f.write(str(httpd.server_port))
os.replace(tmp_port_file, port_file)

httpd.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
  if [ -s "$PORT_FILE" ]; then
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "Local HTTP test server exited unexpectedly:" >&2
    cat "$TMP_DIR/http.log" >&2 || true
    exit 1
  fi
  sleep 0.1
done

if [ ! -s "$PORT_FILE" ]; then
  echo "Timed out waiting for local HTTP server port file" >&2
  cat "$TMP_DIR/http.log" >&2 || true
  exit 1
fi

PORT="$(cat "$PORT_FILE")"
BASE_URL="http://127.0.0.1:${PORT}"

# 4a. Happy path (passive cargo shim + idempotent shell rc PATH setup)
HAPPY_DIR="$TMP_DIR/bin"
HAPPY_HOME="$TMP_DIR/home"
mkdir -p "$HAPPY_HOME"
HOME="$HAPPY_HOME" \
XDG_CONFIG_HOME="$HAPPY_HOME/.config" \
CI="" \
SHELL="/bin/bash" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$HAPPY_DIR" \
  sh scripts/install.sh

if [ ! -x "$HAPPY_DIR/shardc" ]; then
  echo "Expected installed binary to be executable: $HAPPY_DIR/shardc" >&2
  exit 1
fi

INSTALLED_OUT="$("$HAPPY_DIR/shardc" --version)"
if [ "$INSTALLED_OUT" != "shardc 0.1.0-smoke" ]; then
  echo "Unexpected --version output: $INSTALLED_OUT" >&2
  exit 1
fi

HAPPY_DIR_ABS="$(cd "$HAPPY_DIR" && pwd)"
SHIM_PATH="$HAPPY_HOME/.shardc/shims/cargo"
if [ ! -L "$SHIM_PATH" ]; then
  echo "Expected passive cargo shim symlink at $SHIM_PATH" >&2
  exit 1
fi
SHIM_TARGET="$(readlink "$SHIM_PATH")"
if [ "$SHIM_TARGET" != "$HAPPY_DIR_ABS/shardc" ]; then
  echo "Unexpected shim symlink target: $SHIM_TARGET (expected $HAPPY_DIR_ABS/shardc)" >&2
  exit 1
fi

BASHRC_PATH="$HAPPY_HOME/.bashrc"
if [ ! -f "$BASHRC_PATH" ]; then
  echo "Expected $BASHRC_PATH to be created" >&2
  exit 1
fi
if [ "$(grep -Fc '# shardc' "$BASHRC_PATH")" -ne 1 ]; then
  echo "Expected exactly 1 '# shardc' line in $BASHRC_PATH" >&2
  exit 1
fi
if ! grep -Fq ':$PATH" # shardc' "$BASHRC_PATH"; then
  echo "Expected literal \$PATH in $BASHRC_PATH" >&2
  cat "$BASHRC_PATH" >&2
  exit 1
fi
if [ "$OS" = "Linux" ]; then
  PROFILE_PATH="$HAPPY_HOME/.profile"
  if [ ! -f "$PROFILE_PATH" ] || [ "$(grep -Fc '# shardc' "$PROFILE_PATH")" -ne 1 ]; then
    echo "Expected exactly 1 '# shardc' line in $PROFILE_PATH on Linux" >&2
    exit 1
  fi
fi

# Re-run install.sh with the same HOME to verify idempotency
HOME="$HAPPY_HOME" \
XDG_CONFIG_HOME="$HAPPY_HOME/.config" \
CI="" \
SHELL="/bin/bash" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$HAPPY_DIR" \
  sh scripts/install.sh

if [ "$(grep -Fc '# shardc' "$BASHRC_PATH")" -ne 1 ]; then
  echo "Expected '# shardc' count in $BASHRC_PATH to remain 1 after re-run" >&2
  exit 1
fi
if [ "$OS" = "Linux" ] && [ "$(grep -Fc '# shardc' "$HAPPY_HOME/.profile")" -ne 1 ]; then
  echo "Expected '# shardc' count in $HAPPY_HOME/.profile to remain 1 after re-run" >&2
  exit 1
fi
echo "PASS: Happy-path install, passive cargo shim, and idempotent rc update succeeded"

# 4b. Tampered checksum
python3 - "$WWW_DIR/SHA256SUMS" <<'PY'
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    content = f.read()
first = "1" if content[0] != "1" else "0"
with open(path, "w", encoding="utf-8") as f:
    f.write(first + content[1:])
PY

NEG_HOME="$TMP_DIR/home-neg"
mkdir -p "$NEG_HOME"
BAD_DIR="$TMP_DIR/bin-bad"
if HOME="$NEG_HOME" \
   SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
   SHARDC_VERSION="v0.1.0" \
   SHARDC_INSTALL_DIR="$BAD_DIR" \
   sh scripts/install.sh >/dev/null 2>&1; then
  echo "ERROR: install.sh succeeded despite tampered SHA256SUMS!" >&2
  exit 1
fi
if [ -e "$BAD_DIR/shardc" ]; then
  echo "ERROR: $BAD_DIR/shardc should not exist after checksum failure!" >&2
  exit 1
fi
cp "$TMP_DIR/SHA256SUMS.valid" "$WWW_DIR/SHA256SUMS"
echo "PASS: Tampered checksum rejected fail-closed"

# 4c. Negative security tests (URL bypass, custom base URL + latest, path traversal)
NEG_DIR="$TMP_DIR/bin-neg"
run_negative_case() {
  _desc="$1"
  _url="$2"
  _ver="$3"
  if HOME="$NEG_HOME" \
     SHARDC_DOWNLOAD_BASE_URL="$_url" \
     SHARDC_VERSION="$_ver" \
     SHARDC_INSTALL_DIR="$NEG_DIR" \
     sh scripts/install.sh >/dev/null 2>&1; then
    echo "ERROR: Negative security test unexpectedly succeeded: $_desc" >&2
    exit 1
  fi
  if [ -e "$NEG_DIR/shardc" ]; then
    echo "ERROR: $NEG_DIR/shardc created during rejected case: $_desc" >&2
    exit 1
  fi
  echo "PASS: Rejected $_desc"
}

run_negative_case "non-localhost plaintext HTTP" "http://example.com" "v0.1.0"
run_negative_case "localhost prefix bypass" "http://127.0.0.1.evil.com" "v0.1.0"
run_negative_case "userinfo authority bypass" "http://localhost@evil.com" "v0.1.0"
run_negative_case "custom base URL with latest" "$BASE_URL" "latest"
run_negative_case "path traversal version" "$BASE_URL" "../v0.1.0"

# 4d. Shim opt-out (--no-shim, SHARDC_NO_SHIM=true), CI mode, and read-only rc handling
NOSHIM_CLI_DIR="$TMP_DIR/bin-noshim"
NOSHIM_CLI_HOME="$TMP_DIR/home-noshim"
mkdir -p "$NOSHIM_CLI_HOME"
HOME="$NOSHIM_CLI_HOME" \
CI="" \
SHELL="/bin/bash" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$NOSHIM_CLI_DIR" \
  sh scripts/install.sh --no-shim

if [ ! -x "$NOSHIM_CLI_DIR/shardc" ]; then
  echo "Expected shardc binary in $NOSHIM_CLI_DIR with --no-shim" >&2
  exit 1
fi
if [ -e "$NOSHIM_CLI_HOME/.shardc/shims/cargo" ] || [ -L "$NOSHIM_CLI_HOME/.shardc/shims/cargo" ]; then
  echo "ERROR: cargo shim should not exist with --no-shim" >&2
  exit 1
fi
if [ -e "$NOSHIM_CLI_HOME/.bashrc" ] || [ -e "$NOSHIM_CLI_HOME/.profile" ]; then
  echo "ERROR: rc files should not be created with --no-shim" >&2
  exit 1
fi

NOSHIM_ENV_DIR="$TMP_DIR/bin-noshim-env"
NOSHIM_ENV_HOME="$TMP_DIR/home-noshim-env"
mkdir -p "$NOSHIM_ENV_HOME"
HOME="$NOSHIM_ENV_HOME" \
CI="" \
SHELL="/bin/bash" \
SHARDC_NO_SHIM="true" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$NOSHIM_ENV_DIR" \
  sh scripts/install.sh

if [ ! -x "$NOSHIM_ENV_DIR/shardc" ]; then
  echo "Expected shardc binary in $NOSHIM_ENV_DIR with SHARDC_NO_SHIM=true" >&2
  exit 1
fi
if [ -e "$NOSHIM_ENV_HOME/.shardc/shims/cargo" ] || [ -L "$NOSHIM_ENV_HOME/.shardc/shims/cargo" ]; then
  echo "ERROR: cargo shim should not exist with SHARDC_NO_SHIM=true" >&2
  exit 1
fi
if [ -e "$NOSHIM_ENV_HOME/.bashrc" ] || [ -e "$NOSHIM_ENV_HOME/.profile" ]; then
  echo "ERROR: rc files should not be created with SHARDC_NO_SHIM=true" >&2
  exit 1
fi

CI_DIR="$TMP_DIR/bin-ci"
CI_HOME="$TMP_DIR/home-ci"
mkdir -p "$CI_HOME"
HOME="$CI_HOME" \
CI="true" \
SHELL="/bin/bash" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$CI_DIR" \
  sh scripts/install.sh

if [ ! -L "$CI_HOME/.shardc/shims/cargo" ]; then
  echo "Expected cargo shim symlink when CI=true" >&2
  exit 1
fi
if [ -e "$CI_HOME/.bashrc" ] || [ -e "$CI_HOME/.profile" ]; then
  echo "ERROR: rc files should not be created when CI=true" >&2
  exit 1
fi

RO_DIR="$TMP_DIR/bin-ro"
RO_HOME="$TMP_DIR/home-ro"
mkdir -p "$RO_HOME"
printf '# existing read-only bashrc\n' > "$RO_HOME/.bashrc"
chmod 0444 "$RO_HOME/.bashrc"
HOME="$RO_HOME" \
XDG_CONFIG_HOME="$RO_HOME/.config" \
CI="" \
SHELL="/bin/bash" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$RO_DIR" \
  sh scripts/install.sh

if [ ! -x "$RO_DIR/shardc" ] || [ ! -L "$RO_HOME/.shardc/shims/cargo" ]; then
  echo "Expected binary and shim to install even when .bashrc is read-only" >&2
  exit 1
fi
if grep -Fq '# shardc' "$RO_HOME/.bashrc"; then
  echo "ERROR: read-only .bashrc should not have been modified" >&2
  exit 1
fi

# 4e. Fish shell conf.d installation, syntax check, and idempotency
FISH_DIR="$TMP_DIR/bin-fish"
FISH_HOME="$TMP_DIR/home-fish"
mkdir -p "$FISH_HOME"
HOME="$FISH_HOME" \
XDG_CONFIG_HOME="$FISH_HOME/.config" \
CI="" \
SHELL="/usr/bin/fish" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$FISH_DIR" \
  sh scripts/install.sh

FISH_CONF="$FISH_HOME/.config/fish/conf.d/shardc.fish"
if [ ! -f "$FISH_CONF" ]; then
  echo "Expected Fish conf.d file at $FISH_CONF" >&2
  exit 1
fi
if ! grep -Fq "$FISH_HOME/.shardc/shims" "$FISH_CONF" || ! grep -Fq "$FISH_DIR" "$FISH_CONF"; then
  echo "ERROR: $FISH_CONF missing shim or install dir" >&2
  cat "$FISH_CONF" >&2
  exit 1
fi
if command -v fish >/dev/null 2>&1; then
  fish -n "$FISH_CONF"
fi
# Re-run to verify idempotency
HOME="$FISH_HOME" \
XDG_CONFIG_HOME="$FISH_HOME/.config" \
CI="" \
SHELL="/usr/bin/fish" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$FISH_DIR" \
  sh scripts/install.sh
if [ "$(grep -Fc '# shardc' "$FISH_CONF")" -ne 1 ]; then
  echo "ERROR: $FISH_CONF should remain idempotent on re-run" >&2
  exit 1
fi
echo "PASS: --no-shim, SHARDC_NO_SHIM, CI mode, read-only rc, and Fish conf.d checks passed"

echo "=== Check 5: Dockerfile, .dockerignore & docs/DEPLOY_CLOUD.md structural checks ==="
python3 - <<'PY'
import os
import re

required_files = [
    "deploy/Dockerfile.coordinator",
    "deploy/Dockerfile.worker",
    ".dockerignore",
    "docs/DEPLOY_CLOUD.md",
]
for p in required_files:
    assert os.path.isfile(p) and os.path.getsize(p) > 0, f"Missing or empty required file: {p}"

def logical_lines(path):
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    # Join Dockerfile backslash line continuations for accurate instruction inspection
    joined = re.sub(r"\\\r?\n[ \t]*", " ", raw)
    return raw, [line.strip() for line in joined.splitlines() if line.strip() and not line.strip().startswith("#")]

for df in ("deploy/Dockerfile.coordinator", "deploy/Dockerfile.worker"):
    raw, lines = logical_lines(df)
    assert any(l == "USER 1000:1000" for l in lines), f"{df} must run as USER 1000:1000"

    from_indices = [i for i, l in enumerate(lines) if l.startswith("FROM ")]
    assert len(from_indices) >= 2, f"{df} must be multi-stage (at least 2 FROM instructions)"
    builder_lines = lines[from_indices[0]:from_indices[1]]
    assert any("protobuf-compiler" in l for l in builder_lines), (
        f"{df} builder stage must install protobuf-compiler"
    )

    env_lines = [l for l in lines if l.startswith("ENV ")]
    assert any("SHARDC_DATA_DIR=/var/lib/shardc" in l for l in env_lines), (
        f"{df} must set ENV SHARDC_DATA_DIR=/var/lib/shardc"
    )

worker_raw, worker_lines = logical_lines("deploy/Dockerfile.worker")
worker_from_indices = [i for i, l in enumerate(worker_lines) if l.startswith("FROM ")]
runtime_from_idx = None
for idx in worker_from_indices:
    if "${RUNTIME_BASE_IMAGE}" in worker_lines[idx]:
        runtime_from_idx = idx
        break
assert runtime_from_idx is not None, "Dockerfile.worker must have FROM ${RUNTIME_BASE_IMAGE}"
runtime_lines = worker_lines[runtime_from_idx:]

for pkg in ("bubblewrap", "gcc", "libc6-dev", "binutils", "lld"):
    assert any(pkg in l for l in runtime_lines), (
        f"Dockerfile.worker runtime stage must install {pkg}"
    )

assert any(re.match(r"^ARG\s+RUST_TOOLCHAIN\b", l) for l in runtime_lines), (
    "Dockerfile.worker must declare ARG RUST_TOOLCHAIN AFTER FROM ${RUNTIME_BASE_IMAGE}"
)
assert any(
    re.match(r"^ARG\s+RUST_EXTRA_TARGETS\b", l) and "aarch64-apple-darwin" in l
    for l in runtime_lines
), (
    "Dockerfile.worker must declare ARG RUST_EXTRA_TARGETS including aarch64-apple-darwin AFTER FROM ${RUNTIME_BASE_IMAGE}"
)
assert any(
    l.startswith("RUN ") and "rustup target add" in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must invoke 'rustup target add'"
)
assert any(
    l.startswith("RUN ") and "rustup component add" in l and "clippy" in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must invoke 'rustup component add ... clippy'"
)
assert any(re.match(r"^ARG\s+LLVM_VERSION\b", l) for l in runtime_lines), (
    "Dockerfile.worker must declare ARG LLVM_VERSION AFTER FROM ${RUNTIME_BASE_IMAGE}"
)
assert any("apt.llvm.org/bookworm" in l for l in runtime_lines), (
    "Dockerfile.worker runtime stage must configure apt.llvm.org/bookworm"
)
assert any("clang-${LLVM_VERSION}" in l for l in runtime_lines), (
    "Dockerfile.worker runtime stage must install clang-${LLVM_VERSION}"
)
assert any("llvm-${LLVM_VERSION}" in l for l in runtime_lines), (
    "Dockerfile.worker runtime stage must install llvm-${LLVM_VERSION}"
)
assert any(
    "/usr/bin/dsymutil-${LLVM_VERSION} /usr/bin/dsymutil" in l for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must symlink /usr/bin/dsymutil"
)
assert any(
    "/usr/bin/llvm-ar-${LLVM_VERSION} /usr/bin/llvm-ar" in l for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must symlink /usr/bin/llvm-ar"
)
assert any(
    l.startswith("RUN ") and "clang --version" in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must invoke 'clang --version'"
)
assert any(
    l.startswith("RUN ") and "dsymutil --version" in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must invoke 'dsymutil --version'"
)
assert any(
    l.startswith("RUN ") and "llvm-ar --version" in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must invoke 'llvm-ar --version'"
)
assert any(
    l.startswith("RUN ") and 'clippy-driver" -V' in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must verify 'clippy-driver -V'"
)
assert any(
    l.startswith("RUN ") and 'rustdoc" -V' in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must verify 'rustdoc -V'"
)

worker_env_lines = [l for l in runtime_lines if l.startswith("ENV ")]
assert any("SHARDC_WORKER_SANDBOX_MODE=linux-ns" in l for l in worker_env_lines), (
    "Dockerfile.worker must set ENV SHARDC_WORKER_SANDBOX_MODE=linux-ns"
)

cmd_lines = [l for l in runtime_lines if l.startswith("CMD ")]
assert cmd_lines and '"--sandbox-mode"' in cmd_lines[-1] and '"linux-ns"' in cmd_lines[-1], (
    f"Dockerfile.worker CMD must default to --sandbox-mode linux-ns, got {cmd_lines!r}"
)

with open(".dockerignore", "r", encoding="utf-8") as f:
    ignore_entries = {line.strip() for line in f if line.strip() and not line.strip().startswith("#")}
for entry in ("target", ".claude", "tests", "deploy"):
    assert entry in ignore_entries, f".dockerignore must exclude {entry!r}"
PY
echo "PASS: Dockerfile, .dockerignore & docs/DEPLOY_CLOUD.md checks passed"

echo "ALL 5 PACKAGING SMOKE CHECKS PASSED"
