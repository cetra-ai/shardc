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

echo "=== Check 1: Shell syntax & install.ps1 static checks ==="
sh -n scripts/install.sh
bash -n scripts/test_packaging.sh
python3 - <<'PY'
import os
import re

ps1_path = "scripts/install.ps1"
assert os.path.isfile(ps1_path), f"Missing {ps1_path}"
raw = open(ps1_path, "rb").read()
assert not raw.startswith(b"\xef\xbb\xbf"), "scripts/install.ps1 must not have UTF-8 BOM"
assert b"\r" not in raw, "scripts/install.ps1 must use LF line endings only"
assert all(b < 128 for b in raw), "scripts/install.ps1 must be strictly 7-bit ASCII (all bytes < 128)"

text = raw.decode("ascii")
for required in (
    "Set-StrictMode",
    "Get-FileHash",
    "HttpWebRequest",
    "AllowAutoRedirect",
    "-ItemType HardLink",
    "-Value",
    ".exe",
):
    assert required in text, f"scripts/install.ps1 missing required token: {required!r}"

assert not re.search(r"-ItemType\s+HardLink[^\n]*-Target\b", text), (
    "scripts/install.ps1 must use -Value, not -Target, with -ItemType HardLink (PS 5.1 compatibility)"
)
assert "-Encoding utf8NoBOM" not in text, (
    "scripts/install.ps1 must not use -Encoding utf8NoBOM (PS 5.1 compatibility)"
)
assert not any("Invoke-WebRequest" in line and "-UseBasicParsing" not in line for line in text.splitlines()), (
    "scripts/install.ps1 must not use bare Invoke-WebRequest without -UseBasicParsing"
)
PY
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -Command '$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("scripts/install.ps1",[ref]$null,[ref]$e); if($e.Count -gt 0){$e; exit 1}'
fi
echo "PASS: Shell syntax & install.ps1 static checks passed"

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
assert "build-linux" in jobs and "build-macos" in jobs and "build-windows" in jobs and "publish" in jobs, (
    f"release.yml must define build-linux, build-macos, build-windows, and publish jobs; got {list(jobs.keys())}"
)

publish = jobs["publish"]
pub_perms = publish.get("permissions")
assert isinstance(pub_perms, dict) and pub_perms.get("contents") == "write", (
    f"publish.permissions.contents must be 'write', got {pub_perms!r}"
)
assert set(publish.get("needs", [])) == {"build-linux", "build-macos", "build-windows"}, (
    f"publish must need [build-linux, build-macos, build-windows], got {publish.get('needs')!r}"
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

build_windows = jobs["build-windows"]
assert build_windows.get("runs-on") == "windows-latest", (
    f"build-windows runs-on must be 'windows-latest', got {build_windows.get('runs-on')!r}"
)
win_checkout_steps = [
    step for step in build_windows.get("steps", []) if str(step.get("uses", "")).startswith("actions/checkout@")
]
assert win_checkout_steps and "workflow_dispatch" in str(win_checkout_steps[0].get("with", {}).get("ref", "")), (
    "build-windows checkout step must set ref handling workflow_dispatch"
)
windows_run_text = "\n".join(
    step.get("run", "") for step in build_windows.get("steps", []) if "run" in step
)
for token in ("x86_64-pc-windows-msvc", ".zip", ".sha256", "tr -d '\\r'"):
    assert token in windows_run_text, f"build-windows run script must contain {token!r}"

publish_run_text = "\n".join(
    step.get("run", "") for step in publish.get("steps", []) if "run" in step
)
assert "gh release create" in publish_run_text and "--repo" in publish_run_text, (
    "publish job must invoke 'gh release create ... --repo ...'"
)
for artifact_glob in ("dist/*.tar.gz", "dist/*.zip", "dist/SHA256SUMS"):
    assert artifact_glob in publish_run_text, (
        f"publish job must upload {artifact_glob!r} via gh release create"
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
expected_output_steps = {
    "binary-path": ("steps.install-windows", "steps.install-unix"),
    "config-path": ("steps.auth-windows", "steps.auth-unix"),
    "token-file": ("steps.auth-windows", "steps.auth-unix"),
}
for req_output, (win_ref, unix_ref) in expected_output_steps.items():
    assert req_output in outputs and isinstance(outputs[req_output].get("value"), str) and outputs[req_output]["value"].strip(), (
        f"action.yml output {req_output!r} must define a non-empty 'value'"
    )
    val = outputs[req_output]["value"]
    assert win_ref in val and unix_ref in val, (
        f"action.yml output {req_output!r} must reference {win_ref!r} and {unix_ref!r}, got {val!r}"
    )
    assert "steps.install." not in val and "steps.auth." not in val, (
        f"action.yml output {req_output!r} contains stale step reference: {val!r}"
    )

runs = action.get("runs", {})
assert runs.get("using") == "composite", (
    f"action.yml runs.using must be 'composite', got {runs.get('using')!r}"
)
steps = runs.get("steps", [])
assert len(steps) >= 6, "action.yml must define unix and windows steps"
for idx, step in enumerate(steps):
    if "run" in step:
        assert step.get("shell"), f"action.yml step {idx} with 'run' must declare 'shell'"

steps_by_id = {step.get("id"): step for step in steps if step.get("id")}
required_step_ids = (
    "install-unix",
    "install-windows",
    "auth-unix",
    "auth-windows",
    "doctor-unix",
    "doctor-windows",
)
for sid in required_step_ids:
    assert sid in steps_by_id, f"action.yml missing step id {sid!r}"

for sid in ("install-unix", "auth-unix", "doctor-unix"):
    assert steps_by_id[sid].get("shell") == "bash", f"action.yml step {sid!r} must use shell: bash"
for sid in ("install-windows", "auth-windows", "doctor-windows"):
    assert steps_by_id[sid].get("shell") == "pwsh", f"action.yml step {sid!r} must use shell: pwsh"

install_win = steps_by_id["install-windows"]
install_win_env = install_win.get("env", {})
assert "SHARDC_REPO" in install_win_env and "SHARDC_DOWNLOAD_BASE_URL" in install_win_env, (
    "install-windows must declare SHARDC_REPO and SHARDC_DOWNLOAD_BASE_URL in env"
)
install_win_run = install_win.get("run", "")
assert "..\\..\\..\\scripts\\install.ps1" in install_win_run and "$LASTEXITCODE" in install_win_run, (
    "install-windows run script must invoke ..\\..\\..\\scripts\\install.ps1 and check $LASTEXITCODE"
)

auth_unix_env = steps_by_id["auth-unix"].get("env", {})
assert "steps.install-unix" in str(auth_unix_env.get("BIN_PATH", "")), (
    "auth-unix BIN_PATH must reference steps.install-unix"
)
doctor_unix_env = steps_by_id["doctor-unix"].get("env", {})
assert "steps.install-unix" in str(doctor_unix_env.get("BIN_PATH", "")) and "steps.auth-unix" in str(doctor_unix_env.get("CONFIG_PATH", "")), (
    "doctor-unix must reference steps.install-unix and steps.auth-unix"
)
for sid in ("auth-unix", "doctor-unix"):
    env_str = " ".join(str(v) for v in steps_by_id[sid].get("env", {}).values())
    assert "steps.install." not in env_str and "steps.auth." not in env_str, (
        f"action.yml step {sid!r} env contains stale step reference: {env_str!r}"
    )

auth_win_env = steps_by_id["auth-windows"].get("env", {})
assert "steps.install-windows" in str(auth_win_env.get("BIN_PATH", "")), (
    "auth-windows BIN_PATH must reference steps.install-windows"
)
doctor_win_env = steps_by_id["doctor-windows"].get("env", {})
assert "steps.install-windows" in str(doctor_win_env.get("BIN_PATH", "")) and "steps.auth-windows" in str(doctor_win_env.get("CONFIG_PATH", "")), (
    "doctor-windows must reference steps.install-windows and steps.auth-windows"
)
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

steps_by_id = {
    step.get("id"): step
    for step in action.get("runs", {}).get("steps", [])
    if step.get("id")
}
for auth_sid in ("auth-unix", "auth-windows"):
    auth_run = steps_by_id[auth_sid].get("run", "")
    assert "::add-mask::" in auth_run, f"action.yml {auth_sid} must mask token via ::add-mask::"
    assert "--token-stdin" in auth_run, f"action.yml {auth_sid} must pass token via --token-stdin"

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
unset SHARDC_NO_SHIM SHARDC_SHIM_DIR SHARDC_MODIFY_PATH SHARDC_INSTALL_DIR \
  CARGO_HOME ZDOTDIR XDG_CONFIG_HOME SHARDC_DISABLE_OTHER_WRAPPERS \
  RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
while IFS= read -r _runner_var; do
  [ -n "$_runner_var" ] && unset "$_runner_var"
done < <(env | awk -F= '$1 ~ /^CARGO_TARGET_.*_RUNNER$/ { print $1 }')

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

# 4e. Fish shell conf.d installation (zz-shardc.fish), legacy migration, syntax check, and idempotency
FISH_DIR="$TMP_DIR/bin-fish"
FISH_HOME="$TMP_DIR/home-fish"
mkdir -p "$FISH_HOME/.config/fish/conf.d"
printf '# shardc\n# legacy fish file\n' > "$FISH_HOME/.config/fish/conf.d/shardc.fish"
HOME="$FISH_HOME" \
XDG_CONFIG_HOME="$FISH_HOME/.config" \
CI="" \
SHELL="/usr/bin/fish" \
SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
SHARDC_VERSION="v0.1.0" \
SHARDC_INSTALL_DIR="$FISH_DIR" \
  sh scripts/install.sh

FISH_CONF="$FISH_HOME/.config/fish/conf.d/zz-shardc.fish"
FISH_LEGACY="$FISH_HOME/.config/fish/conf.d/shardc.fish"
if [ ! -f "$FISH_CONF" ]; then
  echo "Expected Fish conf.d file at $FISH_CONF" >&2
  exit 1
fi
if [ -e "$FISH_LEGACY" ]; then
  echo "ERROR: legacy $FISH_LEGACY should have been removed after migrating to $FISH_CONF" >&2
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
# Re-run to verify idempotency (and cleanup of legacy shardc.fish if re-introduced)
printf '# shardc\n# leftover legacy\n' > "$FISH_LEGACY"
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
if [ -e "$FISH_LEGACY" ]; then
  echo "ERROR: legacy $FISH_LEGACY should be removed when $FISH_CONF already exists with '# shardc'" >&2
  exit 1
fi
echo "PASS: --no-shim, SHARDC_NO_SHIM, CI mode, read-only rc, and Fish conf.d checks passed"

# 4f. Wrapper conflict detection & --keep-other-wrappers / --disable-other-wrappers
WRAP_FAKE_BIN="$TMP_DIR/wrap-fake-bin"
WRAP_LOG="$TMP_DIR/wrap-daemon.log"
mkdir -p "$WRAP_FAKE_BIN"
cat > "$WRAP_FAKE_BIN/kache" <<'EOF'
#!/bin/sh
printf 'kache %s\n' "$*" >> "$WRAP_LOG"
exit 0
EOF
cat > "$WRAP_FAKE_BIN/sccache" <<'EOF'
#!/bin/sh
printf 'sccache %s\n' "$*" >> "$WRAP_LOG"
exit 0
EOF
chmod 0755 "$WRAP_FAKE_BIN/kache" "$WRAP_FAKE_BIN/sccache"

seed_wrapper_home() {
  local dir="$1"
  mkdir -p "$dir/.cargo" "$dir/.config/fish" "$dir/.local/lib/kache/shims" "$dir/.local/lib/kache/shims-host" "$dir/.run"
  cat > "$dir/.cargo/config.toml" <<EOF
[net]
git-fetch-with-cli = true

[build]
rustc-wrapper = "kache"
rustdoc = "$dir/.local/lib/kache/shims/rustdoc"

[env]
HOST_CC = "kache cc"
HOST_CXX = { value = "kache c++", force = false }
CC_KNOWN_WRAPPER_CUSTOM = "kache"

[target.'cfg(target_os = "linux")']
rustflags = ["-C", "link-arg=-fuse-ld=mold"]
EOF
  for rc in "$dir/.bashrc" "$dir/.zshrc"; do
    cat > "$rc" <<EOF
# keep-user-line
# >>> kache compiler cache >>>
export PATH="$dir/.local/lib/kache/shims:\$PATH"
# <<< kache compiler cache <<<
# >>> kache test runner >>>
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="kache test-runner"
# <<< kache test runner <<<
export RUSTC_WRAPPER=sccache
EOF
  done
  cat > "$dir/.config/fish/config.fish" <<EOF
# keep-fish-line
# >>> kache compiler cache >>>
fish_add_path "$dir/.local/lib/kache/shims"
# <<< kache compiler cache <<<
# >>> kache test runner >>>
set -gx CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER "kache test-runner"
# <<< kache test runner <<<
set -gx RUSTC_WRAPPER sccache
EOF
  printf '#!/bin/sh\nexit 0\n' > "$dir/.local/lib/kache/shims/cargo"
  printf '#!/bin/sh\nexit 0\n' > "$dir/.local/lib/kache/shims-host/cargo"
  chmod 0755 "$dir/.local/lib/kache/shims/cargo" "$dir/.local/lib/kache/shims-host/cargo"
}

# Subcase 1: --keep-other-wrappers warns without modifying files or calling daemons
WRAP_BIN_KEEP="$TMP_DIR/bin-wrap-keep"
WRAP_HOME_KEEP="$TMP_DIR/home-wrap-keep"
seed_wrapper_home "$WRAP_HOME_KEEP"
: > "$WRAP_LOG"

WRAP_KEEP_OUT="$(
  HOME="$WRAP_HOME_KEEP" \
  CARGO_HOME="$WRAP_HOME_KEEP/.cargo" \
  ZDOTDIR="$WRAP_HOME_KEEP" \
  XDG_CONFIG_HOME="$WRAP_HOME_KEEP/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_KEEP/.run" \
  CI="" \
  SHELL="/bin/bash" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  WRAP_LOG="$WRAP_LOG" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_KEEP" \
    sh scripts/install.sh --keep-other-wrappers
)"

if ! printf '%s\n' "$WRAP_KEEP_OUT" | grep -Fq 'Conflicts'; then
  echo "ERROR: expected --keep-other-wrappers output to report Conflicts" >&2
  printf '%s\n' "$WRAP_KEEP_OUT" >&2
  exit 1
fi
if grep -Fq '# disabled by shardc:' "$WRAP_HOME_KEEP/.cargo/config.toml" || ! grep -Fq 'rustc-wrapper = "kache"' "$WRAP_HOME_KEEP/.cargo/config.toml"; then
  echo "ERROR: --keep-other-wrappers modified .cargo/config.toml" >&2
  exit 1
fi
if [ -n "$(find "$WRAP_HOME_KEEP" -name '*.shardc.bak' -print -quit)" ]; then
  echo "ERROR: --keep-other-wrappers created .shardc.bak files" >&2
  exit 1
fi
for rc in "$WRAP_HOME_KEEP/.bashrc" "$WRAP_HOME_KEEP/.zshrc" "$WRAP_HOME_KEEP/.config/fish/config.fish"; do
  if ! grep -Fq '# >>> kache compiler cache >>>' "$rc" || ! grep -Fq 'RUSTC_WRAPPER' "$rc"; then
    echo "ERROR: --keep-other-wrappers modified wrapper hooks in $rc" >&2
    exit 1
  fi
done
if [ ! -d "$WRAP_HOME_KEEP/.local/lib/kache/shims" ] || [ ! -d "$WRAP_HOME_KEEP/.local/lib/kache/shims-host" ]; then
  echo "ERROR: --keep-other-wrappers moved kache shim directories" >&2
  exit 1
fi
if [ -s "$WRAP_LOG" ]; then
  echo "ERROR: --keep-other-wrappers should not invoke kache/sccache daemon commands:" >&2
  cat "$WRAP_LOG" >&2
  exit 1
fi

# Subcase 2: --disable-other-wrappers cleanly disables all 4 hooks with pristine backups + idempotency
WRAP_BIN_DISABLE="$TMP_DIR/bin-wrap-disable"
WRAP_HOME_DISABLE="$TMP_DIR/home-wrap-disable"
seed_wrapper_home "$WRAP_HOME_DISABLE"
: > "$WRAP_LOG"

WRAP_DISABLE_OUT="$(
  HOME="$WRAP_HOME_DISABLE" \
  CARGO_HOME="$WRAP_HOME_DISABLE/.cargo" \
  ZDOTDIR="$WRAP_HOME_DISABLE" \
  XDG_CONFIG_HOME="$WRAP_HOME_DISABLE/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_DISABLE/.run" \
  CI="" \
  SHELL="/bin/bash" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  WRAP_LOG="$WRAP_LOG" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_DISABLE" \
    sh scripts/install.sh --disable-other-wrappers
)"

if ! printf '%s\n' "$WRAP_DISABLE_OUT" | grep -Fq 'Disabled'; then
  echo "ERROR: expected --disable-other-wrappers output to report Disabled" >&2
  printf '%s\n' "$WRAP_DISABLE_OUT" >&2
  exit 1
fi

CFG_FILE="$WRAP_HOME_DISABLE/.cargo/config.toml"
CFG_BAK="${CFG_FILE}.shardc.bak"
if [ ! -f "$CFG_BAK" ] || ! grep -Fq 'rustc-wrapper = "kache"' "$CFG_BAK" || grep -Fq '# disabled by shardc:' "$CFG_BAK"; then
  echo "ERROR: pristine Cargo config backup missing or invalid: $CFG_BAK" >&2
  exit 1
fi
for expected_disabled in \
  '# disabled by shardc: rustc-wrapper = "kache"' \
  "# disabled by shardc: rustdoc = \"$WRAP_HOME_DISABLE/.local/lib/kache/shims/rustdoc\"" \
  '# disabled by shardc: HOST_CC = "kache cc"' \
  '# disabled by shardc: HOST_CXX = { value = "kache c++", force = false }' \
  '# disabled by shardc: CC_KNOWN_WRAPPER_CUSTOM = "kache"'; do
  if ! grep -Fq "$expected_disabled" "$CFG_FILE"; then
    echo "ERROR: expected disabled line missing in $CFG_FILE: $expected_disabled" >&2
    cat "$CFG_FILE" >&2
    exit 1
  fi
done
if ! grep -Fq 'git-fetch-with-cli = true' "$CFG_FILE" || ! grep -Fq 'rustflags = ["-C", "link-arg=-fuse-ld=mold"]' "$CFG_FILE"; then
  echo "ERROR: unrelated [net] or [target.*] settings were lost from $CFG_FILE" >&2
  cat "$CFG_FILE" >&2
  exit 1
fi

for rc in "$WRAP_HOME_DISABLE/.bashrc" "$WRAP_HOME_DISABLE/.zshrc" "$WRAP_HOME_DISABLE/.config/fish/config.fish"; do
  if [ ! -f "${rc}.shardc.bak" ]; then
    echo "ERROR: missing backup ${rc}.shardc.bak" >&2
    exit 1
  fi
  if grep -Fq '# shardc' "${rc}.shardc.bak"; then
    echo "ERROR: backup ${rc}.shardc.bak is not pristine (contains '# shardc')" >&2
    exit 1
  fi
  if grep -Fq '# >>> kache' "$rc"; then
    echo "ERROR: kache marker block still present in $rc" >&2
    cat "$rc" >&2
    exit 1
  fi
  if ! grep -Fq '# disabled by shardc:' "$rc"; then
    echo "ERROR: expected RUSTC_WRAPPER to be commented out in $rc" >&2
    cat "$rc" >&2
    exit 1
  fi
done
if ! grep -Fq '# keep-user-line' "$WRAP_HOME_DISABLE/.bashrc" || ! grep -Fq '# shardc' "$WRAP_HOME_DISABLE/.bashrc"; then
  echo "ERROR: .bashrc missing user line or '# shardc' PATH update" >&2
  exit 1
fi
if ! grep -Fq '# keep-user-line' "$WRAP_HOME_DISABLE/.zshrc" || ! grep -Fq '# shardc' "$WRAP_HOME_DISABLE/.zshrc"; then
  echo "ERROR: .zshrc missing user line or '# shardc' PATH update" >&2
  exit 1
fi
if ! grep -Fq '# keep-fish-line' "$WRAP_HOME_DISABLE/.config/fish/config.fish" || ! grep -Fq '# shardc' "$WRAP_HOME_DISABLE/.config/fish/conf.d/zz-shardc.fish"; then
  echo "ERROR: fish config missing user line or zz-shardc.fish" >&2
  exit 1
fi

if [ -e "$WRAP_HOME_DISABLE/.local/lib/kache/shims" ] || [ -e "$WRAP_HOME_DISABLE/.local/lib/kache/shims-host" ]; then
  echo "ERROR: kache shim dirs should have been moved away" >&2
  exit 1
fi
if [ ! -d "$WRAP_HOME_DISABLE/.local/lib/kache/shims.disabled-by-shardc" ] || [ ! -d "$WRAP_HOME_DISABLE/.local/lib/kache/shims-host.disabled-by-shardc" ]; then
  echo "ERROR: expected *.disabled-by-shardc directories" >&2
  exit 1
fi

for daemon_cmd in "kache daemon uninstall" "kache daemon stop" "sccache --stop-server"; do
  if ! grep -Fq "$daemon_cmd" "$WRAP_LOG"; then
    echo "ERROR: expected '$daemon_cmd' in $WRAP_LOG" >&2
    cat "$WRAP_LOG" >&2
    exit 1
  fi
done

# Re-run --disable-other-wrappers to verify idempotency and backup preservation
: > "$WRAP_LOG"
WRAP_RERUN_OUT="$(
  HOME="$WRAP_HOME_DISABLE" \
  CARGO_HOME="$WRAP_HOME_DISABLE/.cargo" \
  ZDOTDIR="$WRAP_HOME_DISABLE" \
  XDG_CONFIG_HOME="$WRAP_HOME_DISABLE/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_DISABLE/.run" \
  CI="" \
  SHELL="/bin/bash" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  WRAP_LOG="$WRAP_LOG" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_DISABLE" \
    sh scripts/install.sh --disable-other-wrappers
)"
if printf '%s\n' "$WRAP_RERUN_OUT" | grep -Fq 'Conflicts' || printf '%s\n' "$WRAP_RERUN_OUT" | grep -Fq 'Disabled'; then
  echo "ERROR: re-running --disable-other-wrappers should find zero remaining conflicts" >&2
  printf '%s\n' "$WRAP_RERUN_OUT" >&2
  exit 1
fi
if grep -Fq '# shardc' "$WRAP_HOME_DISABLE/.bashrc.shardc.bak"; then
  echo "ERROR: re-run overwrote pristine .bashrc.shardc.bak" >&2
  exit 1
fi
if [ "$(grep -Fc '# shardc' "$WRAP_HOME_DISABLE/.bashrc")" -ne 1 ] || [ "$(grep -Fc '# shardc' "$WRAP_HOME_DISABLE/.zshrc")" -ne 1 ]; then
  echo "ERROR: rc '# shardc' count changed on re-run" >&2
  exit 1
fi
if [ -s "$WRAP_LOG" ]; then
  echo "ERROR: re-run should not invoke daemon stop commands when no conflicts remain" >&2
  exit 1
fi

# Subcase 3: Edge cases (unclosed marker safety, read-only backup dir, active env hint, unset HOME + --no-shim)
WRAP_HOME_EDGE="$TMP_DIR/home-wrap-edge"
WRAP_BIN_EDGE="$TMP_DIR/bin-wrap-edge"
mkdir -p "$WRAP_HOME_EDGE/.cargo" "$WRAP_HOME_EDGE/.run"
cat > "$WRAP_HOME_EDGE/.cargo/config.toml" <<'EOF'
[build]
rustc-wrapper = "kache"
EOF
chmod 0555 "$WRAP_HOME_EDGE/.cargo"
cat > "$WRAP_HOME_EDGE/.bashrc" <<'EOF'
# >>> kache compiler cache >>>
export FOO=bar
# user lines after unclosed marker must survive
export MY_KEEP_VAR=1
EOF

WRAP_EDGE_OUT="$(
  HOME="$WRAP_HOME_EDGE" \
  CARGO_HOME="$WRAP_HOME_EDGE/.cargo" \
  ZDOTDIR="$WRAP_HOME_EDGE" \
  XDG_CONFIG_HOME="$WRAP_HOME_EDGE/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_EDGE/.run" \
  CI="" \
  SHELL="/bin/bash" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  WRAP_LOG="$WRAP_LOG" \
  RUSTC_WRAPPER="kache" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="kache test-runner" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_EDGE" \
    sh scripts/install.sh --disable-other-wrappers 2>"$TMP_DIR/wrap-edge.err"
)"
chmod 0755 "$WRAP_HOME_EDGE/.cargo"
if ! grep -Fq 'export MY_KEEP_VAR=1' "$WRAP_HOME_EDGE/.bashrc"; then
  echo "ERROR: unclosed kache marker deleted following rc lines" >&2
  cat "$WRAP_HOME_EDGE/.bashrc" >&2
  exit 1
fi
if ! grep -Fq 'warning: could not create backup' "$TMP_DIR/wrap-edge.err"; then
  echo "ERROR: expected warning when backup directory is read-only" >&2
  cat "$TMP_DIR/wrap-edge.err" >&2
  exit 1
fi
if ! printf '%s\n' "$WRAP_EDGE_OUT" | grep -Fq 'unset RUSTC_WRAPPER CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'; then
  echo "ERROR: expected active wrapper env unset hint in output" >&2
  printf '%s\n' "$WRAP_EDGE_OUT" >&2
  exit 1
fi

WRAP_BIN_NOHOME="$TMP_DIR/bin-wrap-nohome"
env -u HOME \
  CARGO_HOME="$WRAP_HOME_KEEP/.cargo" \
  CI="" \
  SHELL="" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_NOHOME" \
  SHARDC_SHIM_DIR="" \
    sh scripts/install.sh --no-shim --keep-other-wrappers >/dev/null
if [ ! -x "$WRAP_BIN_NOHOME/shardc" ]; then
  echo "ERROR: install.sh --no-shim failed when HOME is unset" >&2
  exit 1
fi

# Subcase 4: Negative false-positive checks (paths/names merely containing 'kache' must NOT be flagged/disabled)
WRAP_HOME_NEG="$TMP_DIR/home-wrap-neg"
WRAP_BIN_NEG="$TMP_DIR/bin-wrap-neg"
mkdir -p "$WRAP_HOME_NEG/.cargo" "$WRAP_HOME_NEG/.config/fish" "$WRAP_HOME_NEG/.run"
cat > "$WRAP_HOME_NEG/.cargo/config.toml" <<'EOF'
[build]
rustdoc = "/Users/kache/.rustup/toolchains/stable/bin/rustdoc"

[env]
HOST_CC = "/home/user/kache-project/bin/cc"
EOF
cat > "$WRAP_HOME_NEG/.bashrc" <<'EOF'
export RUSTC_WRAPPER="/Users/kache/bin/custom-wrapper"
EOF
: > "$WRAP_LOG"

WRAP_NEG_OUT="$(
  HOME="$WRAP_HOME_NEG" \
  CARGO_HOME="$WRAP_HOME_NEG/.cargo" \
  ZDOTDIR="$WRAP_HOME_NEG" \
  XDG_CONFIG_HOME="$WRAP_HOME_NEG/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_NEG/.run" \
  CI="" \
  SHELL="/bin/bash" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  WRAP_LOG="$WRAP_LOG" \
  RUSTC_WRAPPER="/Users/kache/bin/custom-wrapper" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="kache-my-runner" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_NEG" \
    sh scripts/install.sh --disable-other-wrappers
)"
if printf '%s\n' "$WRAP_NEG_OUT" | grep -Eq 'Conflicts|Disabled|Active env|CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER|RUSTC_WRAPPER'; then
  echo "ERROR: benign 'kache'-substring paths/names were falsely flagged:" >&2
  printf '%s\n' "$WRAP_NEG_OUT" >&2
  exit 1
fi
if grep -Fq '# disabled by shardc:' "$WRAP_HOME_NEG/.cargo/config.toml" || grep -Fq '# disabled by shardc:' "$WRAP_HOME_NEG/.bashrc"; then
  echo "ERROR: benign 'kache'-substring config/rc lines were falsely disabled" >&2
  exit 1
fi
if ! grep -Fq 'rustdoc = "/Users/kache/.rustup/toolchains/stable/bin/rustdoc"' "$WRAP_HOME_NEG/.cargo/config.toml" || ! grep -Fq 'HOST_CC = "/home/user/kache-project/bin/cc"' "$WRAP_HOME_NEG/.cargo/config.toml"; then
  echo "ERROR: benign config lines were modified" >&2
  exit 1
fi
if [ -n "$(find "$WRAP_HOME_NEG" -name '*.shardc.bak' -print -quit)" ]; then
  echo "ERROR: unexpected .shardc.bak created for benign config" >&2
  exit 1
fi

# Subcase 5: Fish long options (--export --global / --) & dotted env.* TOML keys & unreadable files
WRAP_HOME_OPT="$TMP_DIR/home-wrap-opt"
WRAP_BIN_OPT="$TMP_DIR/bin-wrap-opt"
mkdir -p "$WRAP_HOME_OPT/.cargo" "$WRAP_HOME_OPT/.config/fish" "$WRAP_HOME_OPT/.run"
cat > "$WRAP_HOME_OPT/.cargo/config.toml" <<'EOF'
env.HOST_CC = "kache cc"
env.CC_KNOWN_WRAPPER_CUSTOM = { value = "kache", force = false }
EOF
cat > "$WRAP_HOME_OPT/.config/fish/config.fish" <<'EOF'
set --export --global RUSTC_WRAPPER sccache
set -gx -- CARGO_BUILD_RUSTC_WRAPPER kache
EOF
: > "$WRAP_LOG"

WRAP_OPT_OUT="$(
  HOME="$WRAP_HOME_OPT" \
  CARGO_HOME="$WRAP_HOME_OPT/.cargo" \
  ZDOTDIR="$WRAP_HOME_OPT" \
  XDG_CONFIG_HOME="$WRAP_HOME_OPT/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_OPT/.run" \
  CI="" \
  SHELL="/usr/bin/fish" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  WRAP_LOG="$WRAP_LOG" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_OPT" \
    sh scripts/install.sh --disable-other-wrappers
)"
if ! grep -Fq '# disabled by shardc: env.HOST_CC = "kache cc"' "$WRAP_HOME_OPT/.cargo/config.toml" || \
   ! grep -Fq '# disabled by shardc: env.CC_KNOWN_WRAPPER_CUSTOM = { value = "kache", force = false }' "$WRAP_HOME_OPT/.cargo/config.toml"; then
  echo "ERROR: dotted env.* TOML keys were not disabled" >&2
  cat "$WRAP_HOME_OPT/.cargo/config.toml" >&2
  exit 1
fi
if ! grep -Fq '# disabled by shardc: set --export --global RUSTC_WRAPPER sccache' "$WRAP_HOME_OPT/.config/fish/config.fish" || \
   ! grep -Fq '# disabled by shardc: set -gx -- CARGO_BUILD_RUSTC_WRAPPER kache' "$WRAP_HOME_OPT/.config/fish/config.fish"; then
  echo "ERROR: Fish long-option set lines were not disabled" >&2
  cat "$WRAP_HOME_OPT/.config/fish/config.fish" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  WRAP_HOME_UNREAD="$TMP_DIR/home-wrap-unread"
  WRAP_BIN_UNREAD="$TMP_DIR/bin-wrap-unread"
  mkdir -p "$WRAP_HOME_UNREAD/.cargo" "$WRAP_HOME_UNREAD/.run"
  printf '[build]\nrustc-wrapper = "kache"\n' > "$WRAP_HOME_UNREAD/.cargo/config.toml"
  printf 'export RUSTC_WRAPPER=kache\n' > "$WRAP_HOME_UNREAD/.bashrc"
  chmod 000 "$WRAP_HOME_UNREAD/.cargo/config.toml" "$WRAP_HOME_UNREAD/.bashrc"
  HOME="$WRAP_HOME_UNREAD" \
  CARGO_HOME="$WRAP_HOME_UNREAD/.cargo" \
  ZDOTDIR="$WRAP_HOME_UNREAD" \
  XDG_CONFIG_HOME="$WRAP_HOME_UNREAD/.config" \
  XDG_RUNTIME_DIR="$WRAP_HOME_UNREAD/.run" \
  CI="" \
  SHELL="/bin/bash" \
  PATH="$WRAP_FAKE_BIN:$PATH" \
  SHARDC_DOWNLOAD_BASE_URL="$BASE_URL" \
  SHARDC_VERSION="v0.1.0" \
  SHARDC_INSTALL_DIR="$WRAP_BIN_UNREAD" \
    sh scripts/install.sh --keep-other-wrappers >/dev/null 2>"$TMP_DIR/wrap-unread.err"
  chmod 0644 "$WRAP_HOME_UNREAD/.cargo/config.toml" "$WRAP_HOME_UNREAD/.bashrc"
  if ! grep -Fq 'is not readable; skipping competing wrapper check' "$TMP_DIR/wrap-unread.err"; then
    echo "ERROR: expected unreadable file warning in stderr" >&2
    cat "$TMP_DIR/wrap-unread.err" >&2
    exit 1
  fi
fi

echo "PASS: Wrapper conflict detection, reversible disabling, Fish migration, and edge cases passed"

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
assert any("lld-${LLVM_VERSION}" in l for l in runtime_lines), (
    "Dockerfile.worker runtime stage must install lld-${LLVM_VERSION}"
)
assert any("llvm-${LLVM_VERSION}" in l for l in runtime_lines), (
    "Dockerfile.worker runtime stage must install llvm-${LLVM_VERSION}"
)
assert any(
    "/usr/bin/lld-link-${LLVM_VERSION} /usr/bin/lld-link" in l for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must symlink /usr/bin/lld-link"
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
    l.startswith("RUN ") and "lld-link --version" in l
    for l in runtime_lines
), (
    "Dockerfile.worker runtime stage must invoke 'lld-link --version'"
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
