# Cloud Deployment Guide (`shardc` / `shardc`)

This runbook covers deploying a multi-tenant `shardc` cluster in production using the Coordinator and `bwrap`-sandboxed Worker container images (or dedicated Linux VMs), TLS, 2-step token provisioning, Prometheus `/metrics`, and client/CI onboarding.

---

## 1. Architecture Overview

A multi-tenant cloud deployment consists of:

- **Coordinator** (`deploy/Dockerfile.coordinator`):
  - Terminates gRPC over TLS (`--tls-cert`, `--tls-key`).
  - Authenticates every RPC against a SQLite hashed bearer token registry (`auth.db`, enabled by `--multi-tenant`) with strict role separation (`admin`, `worker`, `tenant`, `prewarmer`).
  - Enforces namespace-isolated Action Cache (`action-cache.db`) and Proof-of-Possession CAS visibility (`cas-visibility.db`), tenant-fair scheduling, per-tenant quotas, and optional Prometheus `/metrics`.
  - Defaults to `require_sandboxed_workers = true` in multi-tenant mode, rejecting jobs from unsandboxed workers (`sandbox_mode != "linux-ns"`).
- **Sandboxed Linux Workers** (`deploy/Dockerfile.worker`):
  - Connect outbound to the Coordinator over HTTPS/gRPC using a server-bound `worker` bearer token (`--auth-token-file`) and optional `--tenant-pool`.
  - Run as non-root (`UID 1000` / `GID 1000`) with `SHARDC_WORKER_SANDBOX_MODE=linux-ns` and execute untrusted tenant compilations and LLVM bitcode codegen inside per-job `bubblewrap` (`bwrap`) namespaces.
  - Run a fail-closed `bwrap` startup self-test probe before registering with the Coordinator.
- **Clients & CI Runners**:
  - Authenticate via `shardc login` (or `.github/actions/setup-shardc` in GitHub Actions), storing the bearer token in a `0600` file rather than plaintext config or global environment variables.

---

## 2. Building the Container Images

Run `docker build` from the repository root (`.dockerignore` excludes `.git`, `.claude`, `target`, `tests`, `deploy`, `website`, `docs`, `scripts`, `.github`, and `*.md`):

```bash
# Coordinator image (glibc 2.36 / Debian Bookworm slim)
docker build -f deploy/Dockerfile.coordinator \
  -t shardc-coordinator:latest .

# Sandboxed Worker image (installs bubblewrap, gcc, libc6-dev, binutils, lld, pkg-config, upstream LLVM clang, and rustup)
docker build -f deploy/Dockerfile.worker \
  --build-arg RUST_TOOLCHAIN=stable \
  -t shardc-worker:latest .
```

Optional build args supported by both Dockerfiles:
- `RUST_BUILDER_IMAGE` (default: `rust:1-bookworm`)
- `RUNTIME_BASE_IMAGE` (default: `debian:bookworm-slim`)
- `RUST_TOOLCHAIN` (`Dockerfile.worker` only, default: `stable`)
- `RUST_EXTRA_TARGETS` (`Dockerfile.worker` only, default: `aarch64-apple-darwin`, pre-installing the Apple Silicon cross-target stdlib for macOS clients)
- `LLVM_VERSION` (`Dockerfile.worker` only, default: `19`, installs upstream `clang-${LLVM_VERSION}` from `apt.llvm.org/bookworm` and symlinks `/usr/bin/clang` / `/usr/bin/clang++` for remote C/C++/Objective-C cross-compilation, including `aarch64-apple-darwin` and Linux targets)

Both runtime images run as `USER 1000:1000`, keep `/usr/local/bin/shardc` owned by `0:0` (`0755`), persist state under `/var/lib/shardc` (`0700`), and set `ENV SHARDC_DATA_DIR=/var/lib/shardc`.

> **Host bind-mount permissions:** Because both container images run as non-root `USER 1000:1000`, host bind-mounted private key and bearer token files (such as `/etc/shardc/certs/tls.key` and `/etc/shardc/worker.token`) should be owned by `1000:1000` with mode `0600` (`chown 1000:1000 <file> && chmod 0600 <file>`) so the container process can read them without exposing secrets to other host users.

---

## 3. Worker `bwrap` (`linux-ns`) Container & Host Kernel Requirements

When `SHARDC_WORKER_SANDBOX_MODE=linux-ns` (or `--sandbox-mode linux-ns`) is set, the worker invokes `bwrap` (see `src/worker/bwrap.rs`) with:

```text
bwrap --unshare-all --cap-drop ALL --hostname shardc --die-with-parent --new-session --clearenv ...
```

This creates unprivileged user, mount, network, PID, IPC, and UTS namespaces for every compilation job, mounts job inputs and `/usr`/`/lib`/`/lib64`/sysroot read-only, and isolates `/proc`, `/tmp`, and `/__shardc__/emit`.

At startup, the worker runs a fail-closed `bwrap` probe. If the container runtime or host kernel blocks unprivileged user namespaces or namespace/mount syscalls, the worker refuses to start rather than falling back to unsandboxed execution.

> **WARNING: NEVER pass `--privileged` to a worker container.**
> `--privileged` disables container isolation, exposes host devices, and defeats the sandbox boundary.

### Docker Run Posture

Choose one of the following non-privileged options when running `shardc-worker` in Docker:

1. **Custom Seccomp Profile (recommended for containers):**
   Extend Docker's default seccomp profile to additionally permit the namespace, mount, and session syscalls required by `bwrap` inside an unprivileged user namespace:
   `unshare`, `clone`, `clone3`, `mount`, `umount2`, `pivot_root`, `chroot`, `sethostname`, `setsid`, `setns`, `setuid`, `setgid`, `capset`, `prctl`, `setrlimit`.
   Pair this with `--security-opt apparmor=unconfined` (or a host AppArmor profile allowing `userns` and `mount` inside the container):

   ```bash
   docker run -d --name shardc-worker \
     --security-opt seccomp=/etc/shardc/seccomp-bwrap.json \
     --security-opt apparmor=unconfined \
     -v shardc-worker-data:/var/lib/shardc \
     -v /etc/shardc/certs/ca.crt:/etc/shardc/ca.crt:ro \
     -v /etc/shardc/worker.token:/etc/shardc/worker.token:ro \
     shardc-worker:latest \
     --coordinator https://build.example.com:9876 \
     --tls-ca-cert /etc/shardc/ca.crt \
     --auth-token-file /etc/shardc/worker.token \
     --worker-id worker-01 \
     --tenant-pool default \
     --sandbox-mode linux-ns
   ```

2. **Seccomp + AppArmor Unconfined (still non-root, no `--privileged`):**
   If your orchestration layer does not yet distribute a custom seccomp JSON profile:

   ```bash
   docker run -d --name shardc-worker \
     --security-opt seccomp=unconfined \
     --security-opt apparmor=unconfined \
     -v shardc-worker-data:/var/lib/shardc \
     -v /etc/shardc/worker.token:/etc/shardc/worker.token:ro \
     shardc-worker:latest \
     --coordinator https://build.example.com:9876 \
     --auth-token-file /etc/shardc/worker.token \
     --worker-id worker-01 \
     --tenant-pool default \
     --sandbox-mode linux-ns
   ```

Note that `ENV SHARDC_WORKER_SANDBOX_MODE=linux-ns` is baked into `Dockerfile.worker`, so overriding `CMD` with `--coordinator ...` never silently reverts `sandbox_mode` to `"none"`.

> **Worker ID prefix requirement:** When a worker token is minted with `--worker-id-prefix` (such as `--worker-id-prefix worker-` in Section 4), you must pass a matching `--worker-id` (or `SHARDC_WORKER_ID`, e.g., `worker-01`) on the worker. Default auto-generated worker IDs are bare UUID v4 strings and will be rejected by a prefix-restricted token.

### Ubuntu 24.04+ Host Sysctl & Dedicated VM Gold Standard

- On Ubuntu 24.04+ hosts, `kernel.apparmor_restrict_unprivileged_userns=1` is enabled by default and blocks unprivileged `bwrap` user namespaces unless an AppArmor profile permits `userns` for `bwrap` (or the container runtime). Either install an AppArmor profile granting `userns` to `bwrap` (for VM/bare-metal workers) or pass `--security-opt apparmor=unconfined` for Docker containers on hosts where the container runtime is blocked by the default `docker-default` profile.
- **Production Gold Standard — Dedicated Linux VMs via `systemd`:** For maximum kernel-boundary simplicity and bare-metal-like I/O, run workers directly on dedicated Linux VMs under a non-root `systemd` service (`shardc worker --sandbox-mode linux-ns`). This avoids nested container seccomp/AppArmor overrides while keeping full per-job `bwrap` isolation.

### Kubernetes `Pod` `securityContext`

For Kubernetes worker pods, run strictly non-root (`runAsUser: 1000`, `runAsGroup: 1000`) and supply a seccomp profile permitting the `bwrap` syscalls above (`Localhost` custom profile, or `Unconfined` on dedicated worker nodes):

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  runAsGroup: 1000
  fsGroup: 1000
  seccompProfile:
    type: Unconfined # Or type: Localhost with localhostProfile: profiles/bwrap.json
```

(If your Kubernetes nodes enforce Ubuntu 24.04+ AppArmor userns restrictions, also attach the node's unconfined/bwrap AppArmor profile via `securityContext.appArmorProfile`.)

---

## 4. 2-Step Multi-Tenant Token Provisioning

The Coordinator loads `auth.db` into an in-memory `TokenStore` lookup cache on startup and updates that cache synchronously when tokens are created, rotated, or revoked via Admin gRPC.

> **IMPORTANT:** Editing `auth.db` directly on disk (`--auth-db ...`) while the Coordinator is running will **NOT** update the running Coordinator's in-memory `TokenStore` cache until restart. Always use `--coordinator` (Admin RPC) once the Coordinator is up! (`--coordinator` and `--auth-db` are mutually exclusive.)

### Step 1 — Offline Admin Bootstrap (Before Starting Coordinator)

Create the initial `admin` token directly against `auth.db` before starting the Coordinator.

Because `deploy/Dockerfile.coordinator` sets `ENTRYPOINT ["/usr/local/bin/shardc", "coordinator"]`, one-shot `docker run` admin commands **must** override `--entrypoint /usr/local/bin/shardc`:

```bash
docker volume create shardc-coord-data

docker run --rm \
  -v shardc-coord-data:/var/lib/shardc \
  --entrypoint /usr/local/bin/shardc \
  shardc-coordinator:latest \
  token create \
    --role admin \
    --label bootstrap-admin \
    --auth-db /var/lib/shardc/coordinator/auth.db
```

Save the printed plaintext `sc_adm_...` token into a `0600` file on your operator host (for example `/etc/shardc/admin.token`, `chmod 0600`).

### Step 2 — Start Coordinator & Manage Tokens Live via Admin RPC

Start the Coordinator with TLS and `--multi-tenant`:

```bash
docker run -d --name shardc-coordinator \
  -p 9876:9876 \
  -p 127.0.0.1:9090:9090 \
  -v shardc-coord-data:/var/lib/shardc \
  -v /etc/shardc/certs:/etc/shardc/certs:ro \
  shardc-coordinator:latest \
  --listen 0.0.0.0:9876 \
  --data-dir /var/lib/shardc \
  --multi-tenant \
  --tls-cert /etc/shardc/certs/tls.crt \
  --tls-key /etc/shardc/certs/tls.key \
  --metrics-listen 0.0.0.0:9090
```

Now mint, list, rotate, and revoke worker and tenant tokens **live** via the Coordinator's Admin RPC (`--coordinator` + `--auth-token-file`):

```bash
# 1. Provision a worker token bound to pool "default" and ID prefix "worker-"
shardc token create \
  --role worker \
  --pool default \
  --worker-id-prefix worker- \
  --label pool-default-workers \
  --coordinator https://build.example.com:9876 \
  --tls-ca-cert /etc/shardc/certs/ca.crt \
  --auth-token-file /etc/shardc/admin.token

# 2. Provision a tenant token (starter or pro plan)
shardc token create \
  --role tenant \
  --tenant-id acme \
  --plan pro \
  --pool default \
  --label acme-ci \
  --coordinator https://build.example.com:9876 \
  --tls-ca-cert /etc/shardc/certs/ca.crt \
  --auth-token-file /etc/shardc/admin.token

# 3. List, rotate, or revoke tokens live (zero downtime, zero restart)
shardc token list \
  --coordinator https://build.example.com:9876 \
  --auth-token-file /etc/shardc/admin.token

shardc token rotate <token_id> \
  --expires-in-days 90 \
  --coordinator https://build.example.com:9876 \
  --auth-token-file /etc/shardc/admin.token

shardc token revoke <token_id> \
  --coordinator https://build.example.com:9876 \
  --auth-token-file /etc/shardc/admin.token
```

---

## 5. Prometheus `/metrics` Scraping

Enable the Coordinator Prometheus endpoint with `--metrics-listen <addr>`:

- **Host / VM / Kubernetes sidecar deployment:** bind strictly to loopback:
  ```text
  --metrics-listen 127.0.0.1:9090
  ```
- **Standalone Docker container with host port publishing:** bind inside the container to `0.0.0.0:9090` **paired with** `-p 127.0.0.1:9090:9090` on `docker run` so Docker's bridge forwarding works while never exposing port `9090` on public interfaces:
  ```text
  docker run ... -p 127.0.0.1:9090:9090 ... --metrics-listen 0.0.0.0:9090
  ```

In `--multi-tenant` mode, `/metrics` requires an **`Admin` bearer token** via `Authorization: Bearer <admin-token>`:

```yaml
scrape_configs:
  - job_name: shardc-coordinator
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:9090"]
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/shardc-admin.token
```

---

## 6. Client & CI Onboarding Quickstart

### Developer Workstation

1. Install the verified release binary:
   ```sh
   curl -fsSL https://shardc.dev/install.sh | sh
   ```
2. Authenticate once (stores the token in a `0600` file, updates client config, and refreshes any running local daemon):
   ```bash
   printf '%s\n' "$SHARDC_TOKEN" | shardc login \
     --coordinator https://build.example.com:9876 \
     --token-stdin
   ```
   (Pass `--tls-ca-cert /path/to/ca.crt` if using a private CA.)
3. Verify connectivity, toolchain, and cluster readiness, then build:
   ```bash
   shardc init
   shardc doctor
   shardc cargo build --release
   shardc usage
   ```

### GitHub Actions CI

Use `.github/actions/setup-shardc` **after** installing the Rust toolchain on the runner whenever `run-doctor: 'true'` (the default), since `shardc doctor` checks local `rustc`:

```yaml
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: cetra-ai/shardc/.github/actions/setup-shardc@v1
        with:
          coordinator-url: https://build.example.com:9876
          token: ${{ secrets.SHARDC_TOKEN }}
      - run: cargo build --release
```

`setup-shardc` writes the token strictly into a `0600` temp file via `--token-stdin` and configures `SHARDC_CONFIG`, `RUSTC_WRAPPER=shardc`, and `CARGO_INCREMENTAL=0` without exporting the raw token into `build.rs` subprocess environments.
