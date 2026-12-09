# Plan M9e-2 — GitHub Actions, Prebuilt Release Packaging & Production Docker Images

## Summary

Milestone M9e-2 delivers production distribution and deployment artifacts for `many-rusts` (branded commercially as `shardc` / `shardc.dev`, while keeping the Rust crate and binary name `many-rusts` per `Cargo.toml`):
1. A hardened POSIX `sh` installer (`scripts/install.sh`) that detects OS/arch (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`), downloads the versioned tarball + `SHA256SUMS`, verifies SHA-256 strictly before extraction (failing closed on mismatch or missing hash tool), verifies the staged binary executes before atomic rename, and installs cleanly.
2. An automated GitHub Releases build workflow (`.github/workflows/release.yml`) producing glibc-2.36-compatible native Linux (`rust:1-bookworm` container on `ubuntu-24.04` / `ubuntu-24.04-arm`) and macOS `aarch64` (`macos-15`) release tarballs + unified filename-sorted verified `SHA256SUMS`.
3. A drop-in GitHub Actions composite action (`.github/actions/setup-many-rusts/action.yml`) that installs the verified release binary, writes credentials strictly into a `0600` file via `many-rusts login --token-stdin` inside `$RUNNER_TEMP` (never interpolating `${{ inputs.* }}` into `run:` scripts, never passing raw tokens on CLI argv, and never exporting `MANY_RUSTS_AUTH_TOKEN` to `GITHUB_ENV` — preserving D16 & M8e `build.rs` secret isolation), optionally configures Cargo (`RUSTC_WRAPPER` / `CARGO_INCREMENTAL=0`), and optionally runs `many-rusts doctor`.
4. Multi-stage production container images (`deploy/Dockerfile.coordinator`, `deploy/Dockerfile.worker`, root `.dockerignore`) with `ENV MANY_RUSTS_DATA_DIR=/var/lib/many-rusts` and `ENV MANY_RUSTS_WORKER_SANDBOX_MODE=linux-ns`, plus an operational cloud deployment guide (`docs/DEPLOY_CLOUD.md`) documenting `bwrap` unprivileged `userns` / AppArmor / seccomp container posture, TLS, 2-step multi-tenant token provisioning (offline bootstrap + live Admin RPC), and Prometheus `/metrics` scraping.
5. An automated local packaging & security smoke test (`scripts/test_packaging.sh`) validating POSIX shell syntax, YAML schema, GitHub Actions D16 secret-handling & injection static checks, end-to-end `install.sh` download + SHA-256 verification + tampered-checksum + SSRF/URL-bypass rejection against a local HTTP server, and Dockerfile structural checks.

## Prerequisites

- Base: `main` post-M9b-2, M9d, and M9e-1 (so `many-rusts login`, `doctor`, `usage`, and `--metrics-listen` exist in the binary referenced by `action.yml`, Dockerfiles, and `docs/DEPLOY_CLOUD.md`).
- Zero Rust source changes required (`Cargo.toml` and `src/` untouched).

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §3.6, §4 (D13, D16), §5 (#4), §6 (M9e-2)
- `Cargo.toml` (package/binary name `many-rusts`, `edition = "2024"`, `tonic-prost-build` requiring `protoc`, `rusqlite` `bundled`, `rustls` TLS)
- `build.rs` (`tonic_prost_build::compile_protos("proto/many_rusts.proto")`)
- `src/cli.rs` (`Command::Coordinator`, `Command::Worker`, `Command::Login`, `Command::Doctor`, `Command::Token`, `Command::Usage`)
- `src/config.rs` (`MANY_RUSTS_DATA_DIR`, `MANY_RUSTS_WORKER_SANDBOX_MODE`, lines 301–303, 563)
- `src/coordinator/auth.rs` (`TokenStore` startup preload & live RPC updates, lines 802, 885, 928)
- `src/worker/bwrap.rs` (lines 52–196, 590: base system RO mounts `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc/ld.so.*`, `/etc/alternatives`, `bwrap --unshare-all --cap-drop ALL --hostname many-rusts --die-with-parent --new-session --clearenv`)
- `src/worker/toolchain.rs` (`probe_native_linker_available` lines 638–665: requires `/usr/bin/cc` on glibc Linux)
- `src/worker/bitcode.rs` (`ar` invocation from `binutils`, line 519)

## What it is, and what it is not

**What works when done:**
- `curl -fsSL https://shardc.dev/install.sh | sh` (or local `sh scripts/install.sh`) detects supported Linux/macOS targets, downloads `many-rusts-<version>-<target>.tar.gz` + `SHA256SUMS`, verifies SHA-256 strictly before extracting, validates the staged binary executes (`--version`), atomically installs `many-rusts` (`0755`), and prints PATH guidance.
- Tagging `vX.Y.Z` triggers `.github/workflows/release.yml`, compiling `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` inside `rust:1-bookworm` (glibc 2.36 floor) and `aarch64-apple-darwin` on `macos-15`, verifying each binary, packaging `.tar.gz` + unified filename-sorted verified `SHA256SUMS`, and creating a GitHub Release via `gh release create --repo "$GITHUB_REPOSITORY"`.
- Any GitHub Actions workflow can drop in `uses: shardc/many-rusts/.github/actions/setup-many-rusts@v1` (or local `./.github/actions/setup-many-rusts`) with `coordinator-url` and `token: ${{ secrets.MANY_RUSTS_TOKEN }}` to authenticate via a `0600` temp token file without exposing secrets to `build.rs` or process argv.
- Operators can build Coordinator and `bwrap`-sandboxed Worker Docker images and follow `docs/DEPLOY_CLOUD.md` to configure `userns`/seccomp/AppArmor, TLS, multi-tenant tokens, and Prometheus metrics.

**Out of scope:**
- Homebrew tap, Debian APT repository, or Windows release targets.
- Automated publishing to Docker Hub / GHCR (can be layered onto `release.yml` later once registry org is chosen).
- Pushing tags or executing live GitHub Actions runners during local development.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D13** | Cloud workers run `bwrap` (`--sandbox-mode linux-ns`) as non-root with `bubblewrap`, `cc`, `binutils`, `lld`, and `rustup` toolchains available. |
| **D16** | CI action and `login` store bearer token strictly in a `0600` file via stdin (`--token-stdin`), never inline in config, never on CLI argv, and never exported globally (`MANY_RUSTS_AUTH_TOKEN`) into `build.rs` subprocess environments. |

## Versions

No Rust crate dependencies are added. External runtime/CI tool versions pinned in workflows & Dockerfiles:
- GitHub Actions official actions: `actions/checkout@v4`, `actions/upload-artifact@v4`, `actions/download-artifact@v4`
- GitHub-hosted runners & containers: `ubuntu-24.04` + `container: rust:1-bookworm` (`x86_64-unknown-linux-gnu`), `ubuntu-24.04-arm` + `container: rust:1-bookworm` (`aarch64-unknown-linux-gnu`), `macos-15` (`aarch64-apple-darwin`)
- Docker base images: `ARG RUST_BUILDER_IMAGE=rust:1-bookworm`, `ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim`

## Phase dependency graph

```
Phase 9e2.1 (scripts/install.sh, .github/workflows/release.yml)      ──┐
Phase 9e2.2 (.github/actions/setup-many-rusts/action.yml)            ──┼──► Phase 9e2.4 (scripts/test_packaging.sh)
Phase 9e2.3 (deploy/Dockerfile.coordinator, deploy/Dockerfile.worker,  │
             .dockerignore, docs/DEPLOY_CLOUD.md)                    ──┘
```

Phases **9e2.1**, **9e2.2**, and **9e2.3** have completely disjoint **Edit** lists and can run **in parallel**! Phase **9e2.4** runs after merging 9e2.1–9e2.3 to smoke-test all artifacts together.

---

## Phase 9e2.1 — POSIX Install Script & Release Tarballs Workflow

**Goal:** Implement the hardened SHA-256-verifying POSIX installer `scripts/install.sh` and the 3-target glibc-2.36/macOS GitHub Releases workflow `.github/workflows/release.yml`.

**Edit:**
- `scripts/install.sh` (new, mode `0755`)
- `.github/workflows/release.yml` (new)

**Contracts:**

1. **Shared release artifact naming convention (MUST match identically across `release.yml`, `install.sh`, and `action.yml`):**
   - Tag / version string: `vX.Y.Z` (validated against `^v[0-9A-Za-z._-]+$` with no `..`).
   - Supported target triples:
     - `x86_64-unknown-linux-gnu`
     - `aarch64-unknown-linux-gnu`
     - `aarch64-apple-darwin`
   - Tarball filename: `many-rusts-${VERSION}-${TARGET}.tar.gz`
     - Contains strictly `many-rusts` at archive root (NEVER `./many-rusts`), executable `0755`, no top-level subdirectory.
   - Checksums filename: `SHA256SUMS`
     - Standard GNU/coreutils format: `<64-lowercase-hex-sha256>  <tarball-filename>` (two spaces between digest and basename — NEVER a `dist/` path prefix!), one line per target tarball, sorted by filename (`LC_ALL=C sort -k2,2`).

2. **`scripts/install.sh` (strict POSIX `#!/bin/sh`, `set -eu`):**
   - Environment variable controls & strict validation (first reject any `\n`/`\r` characters in `MANY_RUSTS_REPO`, `MANY_RUSTS_VERSION`, and `MANY_RUSTS_DOWNLOAD_BASE_URL` via a tiny POSIX helper so `grep -Eq` cannot be bypassed with multiline strings!):
     - `MANY_RUSTS_REPO` (default `"shardc/many-rusts"`): validate `printf '%s\n' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'` AND reject any `..` substring!
     - `MANY_RUSTS_VERSION` (default `"latest"`): accept `"latest"` or tag matching `^v[0-9A-Za-z._-]+$` with NO `..` substring!
     - `MANY_RUSTS_DOWNLOAD_BASE_URL` (optional): if set and non-empty, strip trailing `/` and validate URL scheme & authority:
       - If starts with `https://`: require non-empty host and no whitespace (`^https://[^[:space:]/]+(/.*)?$`), uses `curl -fsSL --retry 3 --proto '=https' --tlsv1.2`.
       - Else if starts with `http://`: ONLY allowed when authority is strictly localhost (`127.0.0.1`, `localhost`, or `[::1]`, with optional `:<digits>`, immediately followed by `/` or end-of-string — MUST reject `@`, `.evil.com`, etc., verified via `printf '%s\n' "$BASE_URL" | grep -Eq '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$'` AND reject `@` anywhere in authority!). Uses `curl -fsSL --proto '=http'` (preventing redirects to `file://` or other schemes!).
       - Any other scheme/URL: fail with clear error and exit `1`.
     - `MANY_RUSTS_INSTALL_DIR`: if unset/empty, use `${XDG_BIN_HOME:-}`, else require non-empty `${HOME:-}` (`"$HOME/.local/bin"`); if both `XDG_BIN_HOME` and `HOME` are unset/empty, print a clear error instructing the caller to set `MANY_RUSTS_INSTALL_DIR` and exit `1` (never crashing with an opaque `set -u` unbound-variable error).
   - OS / architecture detection via `uname -s` and `uname -m`:
     - `Linux` + `x86_64` / `amd64` → `x86_64-unknown-linux-gnu`
     - `Linux` + `aarch64` / `arm64` → `aarch64-unknown-linux-gnu`
     - `Darwin` + `arm64` / `aarch64` → `aarch64-apple-darwin`
     - Any other OS/arch → print clear unsupported-platform message to stderr and exit `1`.
   - Version resolution:
     - If `MANY_RUSTS_DOWNLOAD_BASE_URL` is set and `VERSION = "latest"`: fail clearly instructing the caller to set `MANY_RUSTS_VERSION=vX.Y.Z` when using a custom base URL.
     - If `MANY_RUSTS_DOWNLOAD_BASE_URL` is unset and `VERSION = "latest"`: resolve latest release tag via `EFFECTIVE_URL="$(curl -fsSLI --retry 3 --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"`, strip any `?query`/`#fragment`/trailing `/`, verify it contains `/releases/tag/`, extract the segment after `/releases/tag/`, and validate it against `^v[0-9A-Za-z._-]+$` (with no `..`). Base URL becomes `https://github.com/${REPO}/releases/download/${VERSION}`.
   - **POSIX-safe temp & signal cleanup:**
     - Define `TMP_DIR=""` and `TMP_INSTALL_FILE=""` and:
       ```sh
       cleanup() {
         if [ -n "${TMP_INSTALL_FILE:-}" ]; then rm -f "$TMP_INSTALL_FILE"; fi
         if [ -n "${TMP_DIR:-}" ]; then rm -rf "$TMP_DIR"; fi
       }
       trap cleanup EXIT
       trap 'cleanup; exit 129' HUP
       trap 'cleanup; exit 130' INT
       trap 'cleanup; exit 143' TERM
       ```
     - Create `TMP_DIR="$(mktemp -d)"`.
   - **Fail-closed SHA-256 verification:**
     - Download `${ARCHIVE}` and `SHA256SUMS` into `$TMP_DIR`.
     - Extract expected digest for exact filename `${ARCHIVE}` using portable `awk` (avoiding `mawk` `{64}` interval quirks):
       ```sh
       EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ { print $1; found=1; exit } END { if (!found) exit 1 }' "$TMP_DIR/SHA256SUMS")"
       ```
     - Compute actual digest via `sha256sum "$TMP_DIR/$ARCHIVE" | awk '{print $1}'` (if `command -v sha256sum >/dev/null 2>&1`) else `shasum -a 256 "$TMP_DIR/$ARCHIVE" | awk '{print $1}'` (if `command -v shasum >/dev/null 2>&1`) else fail closed (`"neither sha256sum nor shasum found; refusing unverified install"`).
     - Lowercase both via `tr 'A-F' 'a-f'` and compare; on mismatch print expected & actual to stderr and exit `1` **before** running `tar`!
   - **Verified atomic install:**
     - `mkdir -p "$TMP_DIR/extract"`
     - `tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR/extract" many-rusts`
     - Verify `[ -f "$TMP_DIR/extract/many-rusts" ] && [ ! -L "$TMP_DIR/extract/many-rusts" ]` (reject missing file or symlink).
     - `mkdir -p "$INSTALL_DIR"`
     - `TMP_INSTALL_FILE="$(mktemp "$INSTALL_DIR/.many-rusts.tmp.XXXXXX")"` (avoiding predictable PID filenames in shared directories!)
     - Copy into `"$TMP_INSTALL_FILE"`, `chmod 0755 "$TMP_INSTALL_FILE"`, run `"$TMP_INSTALL_FILE" --version` **BEFORE** `mv -f` (so a broken/incompatible binary such as glibc on musl never clobbers an existing working binary!).
     - Atomically `mv -f "$TMP_INSTALL_FILE" "$INSTALL_DIR/many-rusts"` and clear `TMP_INSTALL_FILE=""`.
     - If `":$PATH:"` does not contain `":$INSTALL_DIR:"`, print a concise `export PATH="$INSTALL_DIR:$PATH"` tip.

3. **`.github/workflows/release.yml`:**
   - `name: Release`
   - Top-level `permissions: contents: read` (least privilege — `build` jobs NEVER get `contents: write`!).
   - `on:`
     - `push: tags: ['v*']`
     - `workflow_dispatch:` with required `tag` string input (explicitly documented as a **build-and-publish** manual release trigger for an existing git tag `vX.Y.Z`):
       - Both `build` and `publish` resolve `VERSION` via `env: INPUT_TAG: ${{ inputs.tag }}` (NEVER interpolating `${{ inputs.tag }}` inside `run:`!), using `INPUT_TAG` when `github.event_name == 'workflow_dispatch'` else `GITHUB_REF_NAME`, and validating against `^v[0-9A-Za-z._-]+$` (no `..`)!
       - `actions/checkout@v4` explicitly sets `ref: ${{ github.event_name == 'workflow_dispatch' && inputs.tag || github.ref }}` so manual dispatch checks out the exact tag commit rather than `main`!
   - Split build cleanly into two explicit jobs (**`build-linux`** and **`build-macos`**) feeding `publish: needs: [build-linux, build-macos]`:
     - **`build-linux`** (`strategy: fail-fast: false`, `matrix.include: [{ target: x86_64-unknown-linux-gnu, os: ubuntu-24.04 }, { target: aarch64-unknown-linux-gnu, os: ubuntu-24.04-arm }]`, `runs-on: ${{ matrix.os }}`, `container: rust:1-bookworm`):
       - `actions/checkout@v4` with `ref: ...`
       - `apt-get update && apt-get install -y --no-install-recommends protobuf-compiler`
       - `cargo build --release --locked --target "$TARGET"`
       - `./target/${TARGET}/release/many-rusts --version`
       - `mkdir -p dist && tar -czf "dist/${ARCHIVE}" -C "target/${TARGET}/release" many-rusts`
       - `(cd dist && sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256")`
       - `actions/upload-artifact@v4` (`name: dist-${{ matrix.target }}`, `path: dist/*`)
     - **`build-macos`** (`runs-on: macos-15`, target `aarch64-apple-darwin`):
       - `actions/checkout@v4` with `ref: ...`
       - `brew install protobuf`
       - `rustup toolchain install stable --profile minimal --no-self-update && rustup default stable && rustup target add aarch64-apple-darwin`
       - `cargo build --release --locked --target aarch64-apple-darwin`
       - `./target/aarch64-apple-darwin/release/many-rusts --version`
       - `mkdir -p dist && COPYFILE_DISABLE=1 tar -czf "dist/${ARCHIVE}" -C target/aarch64-apple-darwin/release many-rusts` *(prevents AppleDouble `._*` metadata files on macOS!)*
       - `(cd dist && shasum -a 256 "$ARCHIVE" > "${ARCHIVE}.sha256")`
       - `actions/upload-artifact@v4` (`name: dist-aarch64-apple-darwin`, `path: dist/*`)
   - Job `publish`:
     - `needs: [build-linux, build-macos]`
     - `runs-on: ubuntu-24.04`
     - `permissions: contents: write`
     - `if: startsWith(github.ref, 'refs/tags/v') || github.event_name == 'workflow_dispatch'`
     - `actions/download-artifact@v4` (`pattern: dist-*`, `merge-multiple: true`, `path: dist`)
     - Resolve & validate `VERSION` via `env: INPUT_TAG: ${{ inputs.tag }}` (same rule as build).
     - `LC_ALL=C sort -k2,2 dist/*.sha256 > dist/SHA256SUMS && rm -f dist/*.sha256`
     - `(cd dist && sha256sum -c SHA256SUMS)`
     - `gh release create "$VERSION" dist/*.tar.gz dist/SHA256SUMS --repo "$GITHUB_REPOSITORY" --generate-notes --title "$VERSION"` with `GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}`.

**Steps:**
1. Create `scripts/install.sh` (`chmod +x`).
2. Create `.github/workflows/release.yml`.

**Tests:**
- `sh -n scripts/install.sh` passes.
- `python3 -c 'import yaml; yaml.safe_load(open(".github/workflows/release.yml"))'` succeeds with all 3 targets present.

**Done when:**
- Both files exist, `scripts/install.sh` is executable and passes `sh -n`, and `.github/workflows/release.yml` parses cleanly with PyYAML.

**Commit:** `m9e2: add SHA-256 verifying install script and 3-target release workflow`

---

## Phase 9e2.2 — GitHub Actions Composite Action (`.github/actions/setup-many-rusts/action.yml`)

**Goal:** Implement the drop-in GitHub Actions composite action that installs a verified `many-rusts` binary and authenticates via a `0600` temp token file without leaking secrets to argv or `GITHUB_ENV`.

**Edit:**
- `.github/actions/setup-many-rusts/action.yml` (new)

**Contracts:**

1. **Inputs:**
   - `coordinator-url` (required: `true`): Coordinator HTTPS URL (e.g., `https://build.shardc.dev:9876`).
   - `token` (required: `true`): Tenant bearer token from `${{ secrets.MANY_RUSTS_TOKEN }}`.
   - `version` (required: `false`, default: `'latest'`): Release tag (`vX.Y.Z`) or `latest`.
   - `repository` (required: `false`, default: `'shardc/many-rusts'`): GitHub repository hosting releases.
   - `download-base-url` (required: `false`, default: `''`): Optional override for `MANY_RUSTS_DOWNLOAD_BASE_URL` (private mirror / testing).
   - `tls-ca-cert` (required: `false`, default: `''`): Optional path to custom TLS CA PEM file.
   - `allow-insecure-http-token` (required: `false`, default: `'false'`): Only for internal non-TLS test Coordinators.
   - `configure-cargo` (required: `false`, default: `'true'`): When `'true'`, writes `RUSTC_WRAPPER=many-rusts` and `CARGO_INCREMENTAL=0` to `GITHUB_ENV`.
   - `run-doctor` (required: `false`, default: `'true'`): When `'true'`, runs `many-rusts doctor` after login to fail fast on connectivity/auth issues (note: invoke `setup-many-rusts` AFTER installing the Rust toolchain on the runner, or set `run-doctor: 'false'`, since `doctor` checks local `rustc`).

2. **Outputs (with explicit `value:` mappings):**
   - `binary-path`: `value: ${{ steps.install.outputs.binary-path }}`
   - `config-path`: `value: ${{ steps.auth.outputs.config-path }}`
   - `token-file`: `value: ${{ steps.auth.outputs.token-file }}`

3. **`runs: using: composite` with 3 explicit `shell: bash` steps & strict D16 / injection-prevention rules:**
   - **NEVER** put ANY `${{ ... }}` expression inside ANY `run:` script block! Pass EVERY input/step-output strictly via the step's `env:` block and reference only quoted shell variables (`"$VAR"`).
   - **Step 1 (`id: install`, `shell: bash`):**
     - `env:`
       - `MANY_RUSTS_VERSION: ${{ inputs.version }}`
       - `MANY_RUSTS_REPO: ${{ inputs.repository }}`
       - `MANY_RUSTS_DOWNLOAD_BASE_URL: ${{ inputs.download-base-url }}`
     - `run:`
       - Sets `INSTALL_DIR="${RUNNER_TEMP}/many-rusts/bin"` and runs `MANY_RUSTS_INSTALL_DIR="$INSTALL_DIR" sh "${GITHUB_ACTION_PATH}/../../../scripts/install.sh"`.
       - Appends `"$INSTALL_DIR"` to `"$GITHUB_PATH"`.
       - Writes `"binary-path=${INSTALL_DIR}/many-rusts"` to `"$GITHUB_OUTPUT"`.
   - **Step 2 (`id: auth`, `shell: bash`):**
     - `env:`
       - `_MANY_RUSTS_INPUT_TOKEN: ${{ inputs.token }}`
       - `COORDINATOR_URL: ${{ inputs.coordinator-url }}`
       - `TLS_CA_CERT: ${{ inputs.tls-ca-cert }}`
       - `ALLOW_INSECURE: ${{ inputs.allow-insecure-http-token }}`
       - `CONFIGURE_CARGO: ${{ inputs.configure-cargo }}`
       - `BIN_PATH: ${{ steps.install.outputs.binary-path }}`
     - `run:`
       - Rejects empty `_MANY_RUSTS_INPUT_TOKEN`, and rejects tokens containing `\n` or `\r` BEFORE emitting mask (preventing workflow-command injection or partial masking!).
       - Emits `printf '::add-mask::%s\n' "$_MANY_RUSTS_INPUT_TOKEN"`.
       - Sets `umask 077` BEFORE creating a dedicated `0700` auth subdirectory `AUTH_DIR="${RUNNER_TEMP}/many-rusts/auth"` (`mkdir -p "$AUTH_DIR" && chmod 0700 "$AUTH_DIR"` — zero `0755` window!).
       - Sets `CONFIG_PATH="${AUTH_DIR}/config.toml"` and `TOKEN_PATH="${AUTH_DIR}/token"`.
       - Builds bash argv array `args=(--config "$CONFIG_PATH" login --coordinator "$COORDINATOR_URL" --token-out "$TOKEN_PATH" --token-stdin)` appending `--tls-ca-cert "$TLS_CA_CERT"` if non-empty and `--allow-insecure-http-token` if `"$ALLOW_INSECURE" = "true"`.
       - Pipes token strictly over stdin: `printf '%s\n' "$_MANY_RUSTS_INPUT_TOKEN" | "$BIN_PATH" "${args[@]}"`.
       - Writes `MANY_RUSTS_CONFIG=${CONFIG_PATH}` to `"$GITHUB_ENV"` (NEVER `MANY_RUSTS_AUTH_TOKEN`!).
       - If `"$CONFIGURE_CARGO" = "true"`, writes `RUSTC_WRAPPER=many-rusts` and `CARGO_INCREMENTAL=0` to `"$GITHUB_ENV"`.
       - Writes `config-path=${CONFIG_PATH}` and `token-file=${TOKEN_PATH}` to `"$GITHUB_OUTPUT"`.
   - **Step 3 (`id: doctor`, `if: inputs.run-doctor == 'true'`, `shell: bash`):**
     - `env:`
       - `BIN_PATH: ${{ steps.install.outputs.binary-path }}`
       - `CONFIG_PATH: ${{ steps.auth.outputs.config-path }}`
     - `run:`
       - `"$BIN_PATH" --config "$CONFIG_PATH" doctor`

**Steps:**
1. Create `.github/actions/setup-many-rusts/action.yml`.

**Tests:**
- YAML parses cleanly via PyYAML and passes D16 static security checks (verified in Phase 9e2.4).

**Done when:**
- `.github/actions/setup-many-rusts/action.yml` exists, parses cleanly via PyYAML, defines `runs.using: composite` + `shell: bash` on every step + `value:` on every output, and contains ZERO `${{` inside `run:` blocks and ZERO `MANY_RUSTS_AUTH_TOKEN` references.

**Commit:** `m9e2: add setup-many-rusts GitHub Actions composite action`

---

## Phase 9e2.3 — Production Coordinator & `bwrap`-Worker Dockerfiles + Cloud Deployment Guide

**Goal:** Add multi-stage Dockerfiles for the Coordinator and `bwrap`-sandboxed Worker, root `.dockerignore`, and `docs/DEPLOY_CLOUD.md` documenting container `userns` posture, TLS, 2-step token lifecycle, and Prometheus `/metrics`.

**Edit:**
- `.dockerignore` (new)
- `deploy/Dockerfile.coordinator` (new)
- `deploy/Dockerfile.worker` (new)
- `docs/DEPLOY_CLOUD.md` (new)

**Contracts:**

1. **`.dockerignore`:**
   - Excludes `.git`, `.claude`, `target`, `tests`, `deploy`, `website`, `docs`, `scripts`, `.github`, `*.md` (keeps `Cargo.toml`, `Cargo.lock`, `build.rs`, `proto/`, `src/`).

2. **`deploy/Dockerfile.coordinator`:**
   - Global stage args before first `FROM`:
     - `ARG RUST_BUILDER_IMAGE=rust:1-bookworm`
     - `ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim`
   - Stage `builder` (`FROM ${RUST_BUILDER_IMAGE} AS builder`):
     - Installs `protobuf-compiler`, copies `Cargo.toml`, `Cargo.lock`, `build.rs`, `proto/`, `src/`, runs `cargo build --release --locked --bin many-rusts`.
   - Stage `runtime` (`FROM ${RUNTIME_BASE_IMAGE} AS runtime`):
     - Installs `ca-certificates` (`--no-install-recommends`), cleans `/var/lib/apt/lists/*`.
     - Creates non-root user `coordinator` (`UID 1000`, `GID 1000`) and `/var/lib/many-rusts` owned by `1000:1000` with mode `0700`.
     - Copies `/usr/local/bin/many-rusts` owned by `root:root` (`--chmod=0755`) BEFORE switching to `USER 1000:1000` (so the non-root process cannot overwrite its own binary!).
     - Sets `ENV MANY_RUSTS_DATA_DIR=/var/lib/many-rusts` (so `CMD` overrides and `docker exec ... many-rusts token ...` always target `/var/lib/many-rusts`!).
     - Sets `USER 1000:1000`, `WORKDIR /var/lib/many-rusts`, `VOLUME ["/var/lib/many-rusts"]`, `EXPOSE 9876 9090`, `ENTRYPOINT ["/usr/local/bin/many-rusts", "coordinator"]`, `CMD ["--listen", "0.0.0.0:9876", "--data-dir", "/var/lib/many-rusts", "--multi-tenant"]`.

3. **`deploy/Dockerfile.worker`:**
   - Global stage args before first `FROM`:
     - `ARG RUST_BUILDER_IMAGE=rust:1-bookworm`
     - `ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim`
   - Stage `builder` (`FROM ${RUST_BUILDER_IMAGE} AS builder`): identical build of `many-rusts`.
   - Stage `runtime` (`FROM ${RUNTIME_BASE_IMAGE} AS runtime`):
     - **MUST declare `ARG RUST_TOOLCHAIN=stable` INSIDE the `runtime` stage** (after `FROM ${RUNTIME_BASE_IMAGE} AS runtime` so it stays in scope for `RUN`!).
     - Installs strictly required packages (`--no-install-recommends`): `bubblewrap`, `ca-certificates`, `curl`, `gcc`, `libc6-dev`, `binutils`, `lld`, `pkg-config`, and cleans `/var/lib/apt/lists/*`.
     - Creates non-root user `worker` (`UID 1000`, `GID 1000`), `/var/lib/many-rusts` (`0700`, `1000:1000`), and `/opt/rustup`, `/opt/cargo` (`0755`, `1000:1000`).
     - Copies `/usr/local/bin/many-rusts` owned by `root:root` (`--chmod=0755`) BEFORE switching to `USER 1000:1000`.
     - Sets:
       - `ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`
       - `ENV MANY_RUSTS_DATA_DIR=/var/lib/many-rusts`
       - `ENV MANY_RUSTS_WORKER_SANDBOX_MODE=linux-ns` *(so overriding `CMD` with `--coordinator ...` NEVER silently reverts `sandbox_mode` to `"none"`!)*
     - Switches to `USER 1000:1000`, installs `rustup` + `${RUST_TOOLCHAIN}` (`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "${RUST_TOOLCHAIN}" --profile minimal --no-modify-path`), verifies `bwrap --version`, `rustc -vV`, and `/usr/bin/cc --version`.
     - Sets `WORKDIR /var/lib/many-rusts`, `VOLUME ["/var/lib/many-rusts"]`, `ENTRYPOINT ["/usr/local/bin/many-rusts", "worker"]`, `CMD ["--data-dir", "/var/lib/many-rusts", "--sandbox-mode", "linux-ns"]`.

4. **`docs/DEPLOY_CLOUD.md`:**
   - Concise, accurate operator runbook covering:
     - Architecture overview (Coordinator + `bwrap`-sandboxed Workers + TLS + multi-tenant SQLite token store).
     - Building Coordinator & Worker Docker images (`docker build -f deploy/Dockerfile.coordinator .`, `docker build -f deploy/Dockerfile.worker --build-arg RUST_TOOLCHAIN=stable .`).
     - **Worker `bwrap` (`linux-ns`) Container & Host Kernel Requirements (CRITICAL):**
       - Explains exact `bwrap` flags invoked by `src/worker/bwrap.rs` (`--unshare-all --cap-drop ALL --hostname many-rusts --die-with-parent --new-session --clearenv`) and why unprivileged user namespaces are needed inside the container.
       - Concrete Docker run flags (`--security-opt seccomp=unconfined --security-opt apparmor=unconfined` OR extending Docker's default seccomp profile to additionally permit namespace/mount/session syscalls including `unshare`, `clone`, `clone3`, `mount`, `umount2`, `pivot_root`, `chroot`, `sethostname`, `setsid`, `setns`, `setuid`, `setgid`, `capset`, `prctl`, `setrlimit`) — explicitly warning NOT to pass `--privileged`!
       - Ubuntu 24.04+ host sysctl note (`kernel.apparmor_restrict_unprivileged_userns=1` requires an AppArmor profile permitting `userns` for `bwrap`, or running workers directly on dedicated Linux VMs via systemd — recommended gold standard for production cloud fleets).
       - Kubernetes `Pod` `securityContext` notes (non-root `runAsUser: 1000`, `seccompProfile: Unconfined` or custom seccomp allowing unprivileged `userns`).
     - **2-Step Multi-Tenant Token Provisioning (matching `TokenStore` in-memory cache):**
       1. Bootstrap the initial `admin` token offline against `--auth-db` BEFORE starting the Coordinator (`many-rusts token create --role admin --auth-db /var/lib/many-rusts/coordinator/auth.db` — noting that via one-shot `docker run` against the Coordinator image, `--entrypoint /usr/local/bin/many-rusts` is required since `ENTRYPOINT` appends `coordinator`), saving it to a `0600` admin token file.
       2. Start the Coordinator (`--multi-tenant --tls-cert ... --tls-key ...`), then create/rotate/revoke worker (`--role worker --pool default --worker-id-prefix worker-`) and tenant (`--role tenant --tenant-id acme --plan starter|pro`) tokens **live via Coordinator Admin RPC** (`--coordinator https://... --auth-token-file /path/to/admin.token`) — explicitly warning that editing `auth.db` directly while Coordinator is running will NOT take effect until restart!
     - **Prometheus `/metrics` Scraping:**
       - Host/VM/sidecar deployment: `--metrics-listen 127.0.0.1:9090`
       - Standalone Docker container with port publishing: `--metrics-listen 0.0.0.0:9090` paired with `-p 127.0.0.1:9090:9090` (still gated on `Authorization: Bearer <admin-token>` in multi-tenant mode!).
     - Client & CI onboarding quickstart (`many-rusts login`, `many-rusts doctor`, `.github/actions/setup-many-rusts` placed AFTER installing the Rust toolchain when `run-doctor: 'true'`).

**Steps:**
1. Create `.dockerignore`, `deploy/Dockerfile.coordinator`, `deploy/Dockerfile.worker`, and `docs/DEPLOY_CLOUD.md`.

**Tests:**
- Structural Dockerfile & docs verification in Phase 9e2.4.

**Done when:**
- All 4 files exist and pass Phase 9e2.4 lint checks (every CLI flag referenced in Dockerfiles and `docs/DEPLOY_CLOUD.md` matches `src/cli.rs`!).

**Commit:** `m9e2: add production Coordinator/Worker Dockerfiles and cloud deployment guide`

---

## Phase 9e2.4 — Automated Packaging, Checksum & Security Smoke Verification

**Goal:** Add `scripts/test_packaging.sh` and verify end-to-end installer download, SHA-256 verification, tampered-checksum & URL-bypass rejection, GitHub Actions D16 secret-handling & injection checks, and Dockerfile lint checks.

**Edit:**
- `scripts/test_packaging.sh` (new, mode `0755`)

**Steps:**
1. Create `scripts/test_packaging.sh` (`#!/usr/bin/env bash`, `set -euo pipefail`) that resolves `REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"` and `cd "$REPO_ROOT"` at startup (CWD-independent), and runs 5 automated checks in a self-cleaning temp directory:
   - **Check 1 (Shell syntax):** `sh -n scripts/install.sh` and `bash -n scripts/test_packaging.sh`.
   - **Check 2 (YAML schema & workflow completeness):** Uses `python3` + `yaml.safe_load` to verify:
     - `.github/workflows/release.yml` has triggers (`wf.get("on") or wf.get(True)`), top-level `permissions.contents == "read"`, `publish.permissions.contents == "write"`, all 3 targets (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`), `container: rust:1-bookworm` on Linux builds, `gh release create` with `--repo`, and `SHA256SUMS` sorting & verification.
     - `.github/actions/setup-many-rusts/action.yml` defines `runs.using == "composite"`, required inputs (`coordinator-url`, `token`), all 3 outputs (`binary-path`, `config-path`, `token-file`) each having a `value`, and every `run:` step declaring `shell`.
   - **Check 3 (D16 GitHub Action & Release Workflow injection/secret invariants):** Uses `python3` to assert:
     - ZERO `${{` expressions inside ANY `run:` string in `.github/actions/setup-many-rusts/action.yml`!
     - ZERO `${{ inputs.` or `${{ github.event.` inside ANY `run:` string in `.github/workflows/release.yml`!
     - ZERO occurrences of `MANY_RUSTS_AUTH_TOKEN` anywhere in `.github/actions/setup-many-rusts/action.yml`!
     - Presence of `::add-mask::` and `--token-stdin` in `.github/actions/setup-many-rusts/action.yml`!
   - **Check 4 (Live local HTTP `install.sh` happy path + fail-closed negative tests):**
     - Unset `http_proxy`, `HTTP_PROXY`, `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY` so local `127.0.0.1` traffic never hits a host proxy.
     - Detects current host target (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, or `aarch64-apple-darwin`).
     - Creates a synthetic executable `many-rusts` stub script (`echo "many-rusts 0.1.0-smoke"`), packs `many-rusts-v0.1.0-<target>.tar.gz` with archive member strictly named `many-rusts`, generates valid `SHA256SUMS`, starts a local Python HTTP server on `127.0.0.1:0` that atomically writes its bound port (`port.tmp` -> `port`) and polls until readable (killed on `trap EXIT`).
     - **Happy path:** Runs `MANY_RUSTS_DOWNLOAD_BASE_URL=http://127.0.0.1:<port> MANY_RUSTS_VERSION=v0.1.0 MANY_RUSTS_INSTALL_DIR="$TMP/bin" sh scripts/install.sh` → asserts exit `0`, `"$TMP/bin/many-rusts"` is executable, and `"$TMP/bin/many-rusts" --version` outputs `many-rusts 0.1.0-smoke`.
     - **Tampered checksum:** Corrupts one hex character in `SHA256SUMS` and runs `install.sh` into `"$TMP/bin-bad"` → asserts non-zero exit AND `"$TMP/bin-bad/many-rusts"` does NOT exist!
     - **Negative security tests (all MUST fail with non-zero exit; pass `MANY_RUSTS_VERSION=v0.1.0` and `MANY_RUSTS_INSTALL_DIR="$TMP/bin-neg"` on tests 1–3 so they always exercise URL validation rather than `"latest"` rejection!):**
       1. `MANY_RUSTS_DOWNLOAD_BASE_URL=http://example.com MANY_RUSTS_VERSION=v0.1.0` (non-localhost plaintext HTTP)
       2. `MANY_RUSTS_DOWNLOAD_BASE_URL=http://127.0.0.1.evil.com MANY_RUSTS_VERSION=v0.1.0` (localhost prefix bypass)
       3. `MANY_RUSTS_DOWNLOAD_BASE_URL=http://localhost@evil.com MANY_RUSTS_VERSION=v0.1.0` (userinfo authority bypass)
       4. `MANY_RUSTS_DOWNLOAD_BASE_URL=http://127.0.0.1:<port> MANY_RUSTS_VERSION=latest` (custom base URL + `latest`)
       5. `MANY_RUSTS_DOWNLOAD_BASE_URL=http://127.0.0.1:<port> MANY_RUSTS_VERSION=../v0.1.0` (path traversal version)
   - **Check 5 (Dockerfile, `.dockerignore` & `docs/DEPLOY_CLOUD.md` structural checks):**
     - Verifies `deploy/Dockerfile.coordinator`, `deploy/Dockerfile.worker`, `.dockerignore`, and `docs/DEPLOY_CLOUD.md` exist.
     - Verifies both Dockerfiles run as non-root (`USER 1000:1000`), install `protobuf-compiler` in builder, set `ENV MANY_RUSTS_DATA_DIR=/var/lib/many-rusts`.
     - Verifies `Dockerfile.worker` installs `bubblewrap`, `gcc`, `libc6-dev`, `binutils`, `lld`, declares `ARG RUST_TOOLCHAIN` AFTER `FROM ${RUNTIME_BASE_IMAGE}`, sets `ENV MANY_RUSTS_WORKER_SANDBOX_MODE=linux-ns`, and defaults `CMD` to `--sandbox-mode`, `"linux-ns"`.
     - Verifies `.dockerignore` excludes `target`, `.claude`, `tests`, and `deploy`.
2. Run `bash scripts/test_packaging.sh` and confirm all 5 checks pass!

**Tests:**
- `bash scripts/test_packaging.sh` (all 5 checks green).

**Done when:**
- `bash scripts/test_packaging.sh` exits `0` with all 5 checks passing.

**Commit:** `m9e2: add automated packaging, checksum, and action security smoke tests`
