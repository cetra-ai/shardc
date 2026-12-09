# Design Doc — M10: SaaS Control Plane, Billing & Live Build Telemetry

## 1. Goals and Non-Goals

### Goals
1. **End-to-end self-serve SaaS onboarding:** A developer visits `shardc.dev`, signs in with GitHub, subscribes to Starter (\$50/mo) or Pro (\$200/mo) via Stripe Checkout, creates a tenant API token in `/dashboard`, runs `shardc login`, and immediately sees live builds, cache hit rates, quota usage, and time saved.
2. **Real build history, waterfalls, and compiler diagnostics:** Replace the dashboard's mock dataset with real per-build records (repo, branch, commit, sanitized command, laptop vs. GitHub Actions, crate waterfall spans, cache hits/misses/sharding/local fallbacks, BwoB bytes avoided, sanitized compiler `stderr` snippets, and honest `estimated_local_ms` savings) — working for BOTH `shardc cargo` AND standard `RUSTC_WRAPPER=shardc` `cargo build` (including GitHub Actions `setup-shardc`).
3. **Strict security isolation between browser and Coordinator:** Keep Coordinator `AdminService` strictly private behind the Control Plane; browsers authenticate with `HttpOnly` session cookies and can never invoke Coordinator admin RPCs directly, cross-read another tenant's data, or mint `Admin`/`Prewarmer`/`Worker` tokens.
4. **Accurate, out-of-order-safe, idempotent Stripe billing synchronization:** Plan upgrades, downgrades, payment failures, cancellations, and resubscriptions reconcile cleanly from canonical Stripe subscription state to Coordinator tenant policies without restarting the Coordinator or losing state when a tenant has 0 active tokens.
5. **Simple, self-contained single-binary operations:** Preserve `shardc`'s low-ops SQLite + Rust deployment model — zero external Postgres, Redis, or message broker required for launch.
6. **Zero regression to LAN / self-hosted users:** All new telemetry and control-plane features are strictly optional; legacy LAN clusters continue working unchanged with zero extra configuration.

### Non-Goals
- Multi-user team/organization RBAC, SAML/SSO, or per-seat billing (single GitHub account = single tenant for v1; Enterprise remains manually provisioned).
- Self-serve `Worker` token provisioning in `shardc-portal` v1 (Enterprise dedicated-pool workers remain operator-provisioned via `shardc token create`).
- Custom metered overage billing in Stripe (subscriptions remain flat-rate Option A elastic burst + fair-share tiers).
- Public pre-warmed `crates.io` cache tier (remains deferred as M9c).
- Live streaming WebSocket terminal logs mid-build (v1 records completed/failed builds on completion; live streaming is a future enhancement).

---

## 2. Architecture

```
Browser (shardc.dev / /dashboard)
   │  HTTPS + HttpOnly session cookie (SameSite=Lax) + X-CSRF-Token
   ▼
Control Plane (`shardc-portal` Rust HTTP/JSON service + SQLite `portal.db`)
   ├── GitHub OAuth 2.0 (PKCE + one-time state cookie)
   ├── Stripe API & Webhooks (Checkout, Billing Portal, canonical subscription sync)
   └── Private HTTPS gRPC (sc_adm_* Admin token)
          ▼
Coordinator (`shardc coordinator` + SQLite `auth.db`, `usage.db`, `builds.db`)
   ▲
   │  HTTPS gRPC (sc_live_* Tenant token)
   │  - CasService / ExecutionService / IdentityService / UsageService
   │  - BuildTelemetryService (rate-limited, bounded build report on completion)
   │
Developer Laptop / GitHub Actions (`shardc cargo` or `RUSTC_WRAPPER=shardc` via local daemon)
```

### 2.1 Coordinator Extensions (gRPC Contracts)

1. **Tenant-Level Policies, Lifecycle & Token Metadata (`AdminService` & `IdentityService`):**
   - **Durable tenant policy state in `auth.db`:** Add a tenant-level policy table (mirroring `auth_tokens` with an in-memory `RwLock` map in `TokenStore`) storing per-tenant canonical quotas and `suspended: bool`. Storing policy at the tenant level ensures `UpdateTenantQuotas` and `SetTenantSuspended` persist cleanly even when a tenant currently has **0 active tokens** and automatically apply to newly created or rotated tokens. On Coordinator startup, seed `CoordinatorState.tenant_cas_quotas` from `tenant_policies` (so Pro→Starter downgrades continue enforcing immediately across Coordinator restarts), and have `UsageService::GetUsage` read quotas from `tenant_policies` before falling back to active tokens.
   - **Live quota updates (`UpdateTenantQuotas`):** Atomically updates the tenant's policy AND all active (non-revoked) `Tenant` tokens for that `tenant_id`, and immediately refreshes Coordinator's in-memory `tenant_cas_quotas` map so Pro→Starter CAS quota downgrades take effect on the next eviction sweep without waiting for a new upload. Newly enqueued/dispatched jobs immediately use the updated `fair_share_weight` and `max_concurrent_jobs`.
   - **Tenant suspension & resumption (`SetTenantSuspended`):** Atomically toggles `suspended` on the tenant policy, immediately cancels queued waiters and releases active session leases for that tenant (allowing in-flight worker jobs to finish cleanly or cancel), and rejects subsequent compute/write RPCs (`CasService`, `ExecutionService`, and in M10b `BuildTelemetryService::ReportBuild`) with `PermissionDenied` (`"tenant account suspended"`).
     - `ServerBearerAuthInterceptor` continues authenticating valid tokens and attaches `suspended: bool` onto `AuthPrincipal::Tenant` (rather than blocking pre-routing), so `IdentityService::WhoAmI` succeeds and returns `suspended: true` — letting `shardc login` and `shardc doctor` surface an actionable billing message instead of an opaque "invalid token" error!
     - `Admin` principals always retain read access to `UsageService`, `AdminService`, and `BuildTelemetryService` for suspended tenants so canceled users can still view past builds and invoices in `/dashboard`.
   - **Token activity & display hint:**
     - Persist a non-secret `token_hint` (e.g., first 12 chars + `••••` + last 4 chars of plaintext at creation/rotation, such as `sc_live_8f3a••••9c12`) on `auth_tokens` and `TokenRecordProto` so the dashboard can render recognizable masked tokens without storing plaintext.
     - Record throttled per-token `last_used_unix_secs` in memory on authenticated requests, flushed on the Coordinator's 5-second background reaper AND on graceful `Drop` shutdown (matching `UsageStore`), exposed on `TokenRecordProto`.
   - **C-object Action Cache misses (`c_ac_misses`):** Add `c_ac_misses` alongside `c_ac_hits` in `UsageStore` and `UsageBucketProto` (incremented when C-object lookup misses) so `/api/v1/usage` computes an accurate `c_ac_hit_rate`.

2. **Honest `estimated_local_ms` Plumbing (`ActionResult`):**
   - Persist `orig_compile_ms` (single-core equivalent compile duration in ms) and `orig_worker_speed_score` on `ActionResult` across **all three** Action Cache write paths: unsharded remote execution, nightly CGU sharded execution (using summed shard CPU time rather than sharded wall time), and bitcode sharded execution (using summed shard-0 + peer CGU CPU time).
   - On both remote misses and cache hits (private or public), the client computes per-crate estimated local duration $t_i$ from `orig_compile_ms` (optionally scaled by a safely clamped ratio of `orig_worker_speed_score / local_speed_score`, falling back to `1.0` whenever either score is `<= 0.0` or non-finite) and computes per-build estimated local wall time conservatively as:
     $$\text{estimated\_local\_ms} = \max\left(\max_i t_i,\ \frac{\sum_i t_i}{N_{\text{local}}}\right)$$
     where $N_{\text{local}}$ is the client's local CPU count (`available_parallelism()`). Time saved is $\max(0,\ \text{estimated\_local\_ms} - \text{wall\_ms})$.

3. **Build Telemetry Ingestion & Client Aggregation (`BuildTelemetryService`):**
   - **Why on Coordinator:** Clients already hold an authenticated HTTPS gRPC connection (`sc_live_*`) to the Coordinator, avoiding a second client URL, TLS trust store, or credential while keeping LAN/self-hosted deployments self-contained.
   - **Cross-process build aggregation via local daemon (supports BOTH `shardc cargo` AND bare `RUSTC_WRAPPER=shardc`):**
     - Each `shardc` wrapper invocation already sends its compile request to the local client daemon (and for local fallbacks / compile errors, sends a lightweight local-span completion notice to the daemon, teeing bounded `stderr` on non-zero exit so compiler errors are captured for both remote and local failures).
     - **`shardc cargo` mode:** Registers an explicit build session with the daemon before spawning `cargo`, passes an opaque non-secret `SHARDC_BUILD_ID` env var (stripped before remote execution) to child `rustc` wrapper processes, and signals build completion on exit so the daemon flushes `ReportBuild` immediately with exact repo/branch/command/wall-time metadata.
     - **Bare `RUSTC_WRAPPER=shardc` mode (including GitHub Actions `setup-shardc` running `cargo build`):** When no `SHARDC_BUILD_ID` is present, the daemon groups incoming crate spans by workspace/working directory and flushes `ReportBuild` automatically after a short compile-idle window (e.g., 5 seconds with zero in-flight wraps) or on daemon shutdown. *(Note: idle-window flushing is reliable on laptops and multi-step CI jobs, and best-effort on single-step ephemeral GitHub Actions runners that tear down detached daemons immediately after `cargo` exits — therefore `docs/DEPLOY_CLOUD.md` and `dashboard.astro` recommend `shardc cargo build --release`, or an explicit post-build flush, for deterministic CI build telemetry + full BwoB!)*
     - Opt-out via `client.upload_build_telemetry = false` or `SHARDC_TELEMETRY=0`; telemetry submission uses a short async timeout (2s) and NEVER fails or noticeably delays a build; automatically disabled if Coordinator returns `Unimplemented` or in unauthenticated LAN mode unless explicitly enabled.
   - **Privacy, Secret Scrubbing & Coordinator DoS Hardening:**
     - **Client-side + server-side scrubbing:** Never transmit raw `rustc` args, env vars, or file contents. Strip home/workspace directory prefixes from `stderr_snippet`. Redact secret patterns (`sc_live_*`, `sc_wrk_*`, `sc_pw_*`, `sc_adm_*`, `Bearer ...`, `ghp_*`, `gho_*`, `ghs_*`, `github_pat_*`, `sk_live_*`, `rk_live_*`, `whsec_*`, `AKIA*`, basic-auth URLs `https://user:pass@host`) from `stderr_snippet` and `command`. Build `command` strictly from an allowlist of Cargo subcommand + safe flags (dropping everything after `--` and stripping path values of `--config`, `--manifest-path`, `--target-dir`).
     - **Server-side bounds & rate limiting:** Enforce a tight `max_decoding_message_size` (512 KiB) on `BuildTelemetryServiceServer` (NOT the global 64 MiB CAS limit), a per-tenant token-bucket rate limit on `ReportBuild`, strict field caps (max 512 crate spans, max 4 KiB per `stderr_snippet`, clamped numeric fields with `wall_ms >= 1`), server-generated `build_id`, and rolling retention in `builds.db` (`0600`, newest 500 builds or 30 days per tenant, enforced by both high-watermark pruning and the background reaper).
   - **Read RPCs (`ListBuilds`, `GetBuild`):**
     - `ListBuilds` returns lightweight paginated/filtered build summaries (without heavy `spans`) plus rolling period aggregates (`total_builds`, `total_wall_ms`, `total_estimated_local_ms`, `total_bwob_bytes_skipped`, `peak_burst_cores`) so `/api/v1/usage` does not scan full span payloads. Server-side `q=` search matches build metadata (`repo`, `branch`, `commit_sha`, `command`) and a lightweight indexed crate-name summary stored alongside each build row (so searching by crate name keeps working without loading full span JSON).
     - `GetBuild` ALWAYS scopes lookups strictly by `(tenant_id, build_id)` (even for `Admin` callers, preventing cross-tenant IDOR if a user probes another tenant's `build_id` through `shardc-portal`) and returns full `spans` + `stderr_snippet`.

### 2.2 Control Plane HTTP Service (`shardc-portal`)

A dedicated Rust HTTP/JSON service in a Cargo workspace (root package `shardc` + member `portal` with `default-members = ["."]`, updating Coordinator/Worker Dockerfiles and `release.yml` `--bin shardc` so client release builds stay minimal and unchanged). Backed by SQLite (`portal.db`, WAL mode, `0600`) and talking to Coordinator over private HTTPS gRPC using an `Admin` bearer token (`sc_adm_*`).

1. **Data Model (`portal.db`):**
   - `users`: internal `user_id`, `github_user_id` (unique, immutable auth key — never link accounts by email!), `github_login`, `email` (nullable, since GitHub `/user` returns `null` under email privacy; refreshed alongside `github_login`/`avatar_url` on each login), `avatar_url`, timestamps.
   - `tenants`: `tenant_id` (opaque ID `ten_<id>`, 1:1 with `owner_user_id` in v1), `plan_tier` (`none` | `starter` | `pro` | `enterprise`), `subscription_status` (`inactive` | `active` | `trialing` | `past_due` | `canceled`), `cancel_at_period_end: bool`, `stripe_customer_id`, `stripe_subscription_id`, `current_period_end_unix_secs`, `allowed_pools` (defaults to `["default"]`), timestamps.
   - `sessions`: SHA-256 hash of opaque 256-bit session cookie, `user_id`, `csrf_token`, `created_at`, `expires_at`, `last_seen_at` (expired rows pruned periodically).
   - `stripe_events`: `event_id` (primary key), `processed_at` (inserted atomically only after Coordinator sync + `tenants` update succeed; per-tenant serialization prevents concurrent interleaving).

2. **Authentication, CSRF & Abuse Hardening:**
   - **GitHub OAuth 2.0:** Authorization Code flow with PKCE (`S256`) and a short-lived (`10m`) `HttpOnly; Secure; SameSite=Lax` signed/server-stored one-time OAuth `state` cookie (deleted on callback to prevent replay). **Never** accept arbitrary `return_to` redirect URLs (preventing open redirects): bind only a strict optional `plan` enum (`starter | pro`) inside OAuth state! Rotate any existing session ID on login to prevent session fixation.
   - **Session cookie:** `HttpOnly; Secure; SameSite=Lax; Path=/` (`__Host-shardc_session` under Option A same-origin hosting), stored only as SHA-256 hash in `portal.db`.
   - **CSRF defense:** Every state-changing endpoint (`POST`/`PUT`/`DELETE`, excluding Stripe webhook) validates BOTH the `Origin` header against the configured frontend origin allowlist AND the session-bound `X-CSRF-Token` header returned by `GET /api/v1/me`.
   - **Tenant scoping & anti-OOM limits:**
     - Every authenticated endpoint derives `tenant_id` strictly from the verified session.
     - `POST /api/v1/tokens` strictly creates `AuthRole::Tenant` tokens in v1, enforces `requested_pools ⊆ tenant.allowed_pools` (never trusting hardcoded frontend pools), enforces a per-tenant active-token cap (e.g., 25 active tokens) to protect Coordinator RAM (`TokenStore`), and is fail-closed gated on eligible billing status (`subscription_status` in `active | trialing | past_due` or `plan_tier == enterprise`) from day one (M10c onwards).
     - `rotate` / `revoke` verify the target `token_id` appears in `ListTokens(tenant_id = caller.tenant_id)` before forwarding to Coordinator `AdminService`.
     - Per-IP / per-session rate limits protect `/api/v1/auth/*`, `/api/v1/tokens/*`, and `/api/v1/billing/*`.

3. **Stripe Billing & Canonical Reconciliation:**
   - **Checkout (`POST /api/v1/billing/checkout`):** Authenticated user selects `"starter"` or `"pro"`. Acquires an in-memory per-tenant async mutex (shared with webhook reconciliation) to serialize customer/session creation and prevent duplicate subscriptions: rejects Checkout if tenant already has `subscription_status` in `active | trialing | past_due` (directing them to Billing Portal instead) or `plan_tier == enterprise`. Ensures a Stripe Customer exists for `tenant_id`, creates a Stripe Checkout Session for the configured Price ID (`client_reference_id = tenant_id`, subscription metadata `{ tenant_id }` strictly for tenant lookup — NEVER deriving plan tier from metadata!), and returns `{ checkout_url }`.
   - **Billing Portal (`POST /api/v1/billing/portal`):** Returns `{ portal_url }` for Stripe's hosted customer portal (card updates, invoices, Starter ↔ Pro upgrades/downgrades, cancellation).
   - **Out-of-order-safe, Serialized Canonical Webhook Reconciliation (`POST /api/v1/webhooks/stripe`):**
     - Verifies `Stripe-Signature` HMAC-SHA256 (constant-time compare, timestamp skew `<= 300s`).
     - Handles `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.payment_failed`, and `invoice.paid`.
     - **Complete Stripe status mapping:**
       - `active` / `trialing` → `subscription_status = active | trialing` (unsuspended, quotas active, token creation allowed).
       - `past_due` → `subscription_status = past_due` (unsuspended during Stripe Smart Retries with warning banner in dashboard; token creation remains allowed until Stripe transitions to `canceled`/`unpaid`).
       - `canceled` / `unpaid` / `incomplete_expired` / `paused` → `subscription_status = canceled` (suspended on Coordinator if no other active subscription exists for that customer).
       - `incomplete` → leave `inactive` / suspended until payment completes.
     - **No SQLite transactions held across async I/O, immune to out-of-order delivery AND concurrent event races:**
       1. Short DB check: if `stripe_events` already has `event_id`, return `200 OK` immediately.
       2. Look up the tenant (never modifying `plan_tier == enterprise` tenants!).
       3. **Acquire per-tenant async mutex** (same mutex used by Checkout), preventing concurrent Stripe events (`checkout.session.completed` + `customer.subscription.created` + `customer.subscription.updated` firing milliseconds apart) from interleaving and overwriting newer quotas with stale state!
       4. **Canonical state fetch:** Fetch the customer's live Subscription(s) directly from the Stripe API, selecting the canonical active/trialing/past_due subscription if any (ignoring stale deleted `sub_A` events if a newer active `sub_B` exists!). Derive `plan_tier` **strictly from the live Subscription's canonical Stripe Price ID** (`items.data[0].price.id` matched against configured `STRIPE_PRICE_STARTER` / `STRIPE_PRICE_PRO`, failing closed with `500`/alert on unknown Price IDs — ensuring Stripe Billing Portal Starter ↔ Pro switches ALWAYS reconcile accurately!).
       5. Reconcile Coordinator FIRST via idempotent RPCs (`UpdateTenantQuotas` + `SetTenantSuspended(false)` when `active | trialing | past_due`; `SetTenantSuspended(true)` when `canceled`). If Coordinator gRPC fails transiently, release mutex and return `500` WITHOUT marking `event_id` processed so Stripe retries automatically!
       6. Commit updated tenant billing state (`plan_tier`, `subscription_status`, `cancel_at_period_end`, `stripe_subscription_id`, `current_period_end_unix_secs`) AND insert `stripe_events(event_id, processed_at)` atomically in one short local SQLite write transaction, then release the per-tenant mutex.

4. **Public HTTP/JSON API Contract (`/api/v1/*`):**
   - **Auth:** `GET /api/v1/auth/github`, `GET /api/v1/auth/github/callback`, `POST /api/v1/auth/logout`, `GET /api/v1/me` (returns user, tenant, `plan_tier`, `subscription_status`, `cancel_at_period_end`, `allowed_pools`, `csrf_token`).
   - **Billing:** `POST /api/v1/billing/checkout`, `POST /api/v1/billing/portal`, `POST /api/v1/webhooks/stripe`.
   - **Usage:** `GET /api/v1/usage?days=30` — combines Coordinator `UsageService::GetUsage` (hit rates including `c_ac_misses`, CAS bytes, quotas — falling back to `portal.db` plan quotas when the tenant has 0 active tokens) + `BuildTelemetryService::ListBuilds` aggregates (`total_builds`, `remote_wall_secs`, `estimated_local_secs`, `time_saved_secs`, `bwob_bytes_skipped`, `peak_burst_cores`).
   - **Builds:** `GET /api/v1/builds?limit=50&status=&source=&q=` (paginated `BuildSummary[]` without heavy spans) and `GET /api/v1/builds/:build_id` (lazy full `BuildRecord` with `spans` & `stderr_snippet`).
   - **Tokens:** `GET /api/v1/tokens`, `POST /api/v1/tokens`, `POST /api/v1/tokens/:token_id/rotate`, `DELETE /api/v1/tokens/:token_id`.

### 2.3 Website & Live Dashboard Integration (`website/`)

- Extend `DashboardClient` in `website/src/lib/api.ts` with `getMe()`, `getBuild(id)` (lazy waterfall fetch on row selection instead of loading all spans upfront), server-side `listBuilds(filters)`, `startCheckout(plan)`, `openBillingPortal()`, `logout()`, and `PlanTier = "none" | "starter" | "pro" | "enterprise"`.
- Implement `createLiveClient(apiBaseUrl)` using `credentials: "include"` and `X-CSRF-Token` on mutating requests, while keeping `createDemoClient()` cleanly available via `?demo=1` (zero backend required for interactive preview).
- Add zero-guards across all dashboard percentage/speedup divisions (`wall_ms`, `total_crates`, `max_concurrent_jobs`, `private_cas_quota_bytes`), populate token pool options dynamically from `GET /api/v1/me` (`allowed_pools`), fix the dashboard's GitHub Actions copy-paste snippet to include `coordinator-url`, wire pricing CTAs to GitHub Sign-In → Stripe Checkout, and add an `estimated_local_ms` methodology tooltip.

---

## 3. Decisions and Trade-Offs

| ID | Decision | Alternatives Rejected | Why |
|---|---|---|---|
| **D18** | **Separate Rust Control Plane service (`shardc-portal`, Axum + SQLite + Tonic gRPC) in a Cargo workspace with `default-members = ["."]`** | (a) Embedding HTTP/OAuth/Stripe inside `shardc coordinator`; (b) Cloudflare Workers + D1 | Keeps security-critical compilation Coordinator minimal and decoupled from web restarts, shares `proto/shardc.proto` natively without adding an HTTP admin bridge, keeps client release builds unchanged (`default-members = ["."]`), and needs zero external database. |
| **D19** | **Route client build telemetry through Coordinator gRPC (`BuildTelemetryService` + `builds.db`) with local daemon aggregation for both `shardc cargo` and bare `RUSTC_WRAPPER=shardc`** | (a) Direct client-to-portal HTTP `POST`; (b) Only reporting from `shardc cargo` | Avoids second client URL/auth config, works automatically in GitHub Actions (`setup-shardc` + `cargo build`) as well as `shardc cargo`, and enforces tenant isolation and payload/rate caps at one boundary. |
| **D20** | **Store single-core equivalent `orig_compile_ms` on `ActionResult` across all 3 AC write paths and compute conservative `estimated_local_ms = max(max_i t_i, sum(t_i) / local_cores)` on the client** | (a) Fixed speedup multiplier; (b) Storing sharded wall time as `orig_compile_ms` | Fixed multipliers destroy trust; sharded wall time undercounts local compile work. Recording real single-core equivalent durations and dividing by local core count gives an honest lower-bound time-saved metric across CI and laptops. |
| **D21** | **Tenant-level durable policy (`tenant_policies` in `auth.db`) + live `UpdateTenantQuotas` / `SetTenantSuspended` (with `WhoAmI.suspended`)** | (a) Updating only existing `auth_tokens` rows; (b) Revoking tokens on Starter ↔ Pro upgrade | Storing policy per-tenant works even with 0 active tokens and applies to new/rotated tokens; live quota updates avoid forcing secret rotations on upgrade; exposing `suspended` on `WhoAmI` gives clear billing diagnostics in `shardc doctor`/`login`. |
| **D22** | **Canonical Stripe subscription reconciliation (fetch live Stripe state → idempotent Coordinator RPC → atomic local SQLite commit)** | (a) Applying raw webhook payload order blindly; (b) Holding SQLite tx across async gRPC | Immune to out-of-order webhook delivery, stale canceled-subscription races on resubscribe, and SQLite locking across async network calls; transient Coordinator failures safely return `500` for Stripe retry. |
| **D23** | **Single-user tenant (`users` separated from `tenants`) and `Tenant`-only tokens in `shardc-portal` v1** | (a) Full multi-seat org RBAC in v1; (b) Self-serve `Worker` tokens in `shardc-portal` | Separating `users` and `tenants` allows future team RBAC without migrating `tenant_id`s, while restricting self-serve tokens to `Tenant` aligns with `TokenStore` (`Worker` tokens have no `tenant_id`) and prevents shared-pool worker injection. |
| **D24** | **Client + server secret scrubbing, allowlisted command summary, tight 512 KiB gRPC limit & per-tenant rate cap on `ReportBuild`** | Uploading raw `rustc` args/env or reusing the 64 MiB CAS message limit | Protects user secrets/paths from leaking into build telemetry and prevents a single tenant from saturating Coordinator disk I/O or `spawn_blocking` workers. |

---

## 4. User Decisions (Resolved)

1. **Domain & Cookie Topology — Option A (Same-origin reverse proxy):** Route `https://shardc.dev/api/*` to `shardc-portal` alongside the static site using `__Host-shardc_session` (`HttpOnly; Secure; SameSite=Lax; Path=/`) cookies with zero CORS preflight complexity.
2. **Unsubscribed State after GitHub Sign-In — Option A (Paid-only cluster access):** After GitHub login, unsubscribed users see a Starter (\$50/mo) / Pro (\$200/mo) Stripe Checkout prompt in `/dashboard` and cannot mint a cluster token until subscription activation completes.
3. **Build Telemetry Default — Option A (On by default, opt-out):** `client.upload_build_telemetry = true` by default for multi-tenant cloud builds (opt-out via config or `SHARDC_TELEMETRY=0`), with client-side + server-side host-path stripping and secret scrubbing.

---

## 5. Milestones (Ordered)

Each milestone is sized to one cohesive 3–6 phase plan:

1. **M10a — Coordinator Tenant Policies, Token Metadata, `c_ac_misses` & `orig_compile_ms` Plumbing**
   - *Delivers:* Durable tenant-level policy state (`tenant_policies` in `auth.db`) with live `UpdateTenantQuotas` (updating active tokens + in-memory `tenant_cas_quotas`) and `SetTenantSuspended` (canceling queued waiters, releasing session leases, rejecting `CasService`/`ExecutionService` compute RPCs while surfacing `suspended` on `WhoAmIResponse` and preserving `Admin` read access); non-secret `token_hint` and debounced `last_used_unix_secs` (5s reaper + `Drop` flush) on `TokenRecordProto`; `c_ac_misses` counter in `UsageStore` / `UsageBucketProto`; single-core equivalent `orig_compile_ms` & `orig_worker_speed_score` stored on `ActionResult` across all 3 AC write paths; admin CLI support and E2E tests.
   - *Depends on:* `main` (`973e5c6`, post-M9e-2).
   - *Leaves out:* Build telemetry storage/reporting (M10b), HTTP Control Plane (M10c), Stripe billing (M10d), frontend integration (M10e).

2. **M10b — Build Telemetry Ingestion & Client Aggregation (`BuildTelemetryService` + `builds.db`)**
   - *Delivers:* Coordinator `BuildTelemetryService` (`ReportBuild`, `ListBuilds` with period aggregates, `(tenant_id, build_id)`-scoped `GetBuild`) with tight 512 KiB message limit, per-tenant token-bucket rate limit, suspension check on `ReportBuild`, and bounded rolling retention in `builds.db` (`0600`); client daemon build aggregation supporting BOTH `shardc cargo` (explicit `SHARDC_BUILD_ID` flush) and bare `RUSTC_WRAPPER=shardc` `cargo build` (idle-window flush), teeing bounded `stderr` on compile errors, stripping paths & scrubbing secrets, computing calibrated `estimated_local_ms`, and respecting opt-out (`upload_build_telemetry = false` / `SHARDC_TELEMETRY=0`); E2E tests.
   - *Depends on:* M10a (for `orig_compile_ms` on cache hits and tenant suspension).
   - *Leaves out:* HTTP Control Plane (M10c), Stripe billing (M10d), frontend changes (M10e).

3. **M10c — Control Plane Core, GitHub OAuth Sessions & Live Dashboard/Token Proxy API**
   - *Delivers:* Cargo workspace setup (`default-members = ["."]`, updating `Dockerfile.coordinator`, `Dockerfile.worker`, and `release.yml`) and new `shardc-portal` Rust binary (Axum + SQLite `portal.db` + Tonic gRPC Admin client) implementing GitHub OAuth 2.0 (PKCE + one-time `state` cookie with strict plan enum, session rotation, nullable email), hashed `HttpOnly` sessions with pruning, `Origin` + `X-CSRF-Token` protection, endpoint rate limits, `/api/v1/me`, `/api/v1/usage` (with 0-token quota fallback), `/api/v1/builds` & `/api/v1/builds/:id`, and strictly tenant-scoped `Tenant`-only token CRUD (fail-closed subscription gate, pool subset check, active-token cap); integration tests against live Coordinator + mock GitHub OAuth.
   - *Depends on:* M10a, M10b.
   - *Leaves out:* Stripe Checkout/Portal/Webhooks (M10d), website frontend wiring (M10e).

4. **M10d — Stripe Subscriptions, Canonical Webhooks & Plan Enforcement**
   - *Delivers:* Stripe Checkout session creation (`POST /api/v1/billing/checkout` for Starter \$50 / Pro \$200 with duplicate-subscription & Enterprise guards), Stripe Billing Portal (`POST /api/v1/billing/portal`), HMAC-verified canonical webhook reconciliation (`POST /api/v1/webhooks/stripe` immune to out-of-order delivery, stale subscription races, and async DB locks, driving Coordinator `UpdateTenantQuotas` / `SetTenantSuspended`); full unit + integration tests covering signature checks, replay/idempotency, out-of-order events, transient Coordinator retry, upgrades/downgrades, and cancellation suspension.
   - *Depends on:* M10c.
   - *Leaves out:* Frontend UI wiring (M10e), metered overage billing.

5. **M10e — Live Website & Dashboard Integration (`website/`) + Deployment Docs**
   - *Delivers:* Extended `DashboardClient` + `createLiveClient()` in `website/src/lib/api.ts` (session cookies, CSRF header, lazy `getBuild(id)`, server-side filters, auth/billing calls, `?demo=1` interactive demo mode), GitHub Sign-In / Sign-Out UI, subscription gate & real Starter/Pro Stripe Checkout + Manage Billing flows, zero-guarded live `/dashboard` metrics/waterfalls/error logs/tokens (dynamic `allowed_pools`, fixed GitHub Actions snippet with `coordinator-url`, `estimated_local_ms` tooltip), `deploy/Dockerfile.portal` + reverse-proxy & `portal.db` backup runbook in `docs/DEPLOY_CLOUD.md`, and automated typecheck/build + live local `shardc-portal` smoke verification.
   - *Depends on:* M10c, M10d.
   - *Leaves out:* Multi-seat team RBAC, WebSocket live build log streaming.
