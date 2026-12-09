/**
 * Typed API contract & realistic demo provider for the Build Insights &
 * Token Management Dashboard.
 *
 * Mirrors the TraceSession, AdminService, and M9d tenant usage schemas so
 * swapping `createDemoClient()` for a live HTTP Coordinator client in M9f
 * is a single drop-in replacement.
 */

export type PlanTier = "starter" | "pro";
export type BuildSource = "laptop" | "github_actions";
export type BuildStatus = "passed" | "failed";
export type CrateKind = "lib" | "bin" | "test" | "proc_macro";
export type CrateOutcome =
  | "remote_hit"
  | "remote_miss"
  | "sharded"
  | "local_fallback"
  | "compile_error";

export interface UsageSummary {
  period_label: string;
  time_saved_secs: number;
  estimated_local_secs: number;
  remote_wall_secs: number;
  total_builds: number;
  rust_ac_hit_rate: number;
  c_ac_hit_rate: number;
  bwob_bytes_skipped: number;
  private_cas_used_bytes: number;
  private_cas_quota_bytes: number;
  peak_burst_cores: number;
  max_concurrent_jobs: number;
  plan: PlanTier;
}

export interface CrateSpan {
  crate_name: string;
  kind: CrateKind;
  outcome: CrateOutcome;
  start_ms: number;
  duration_ms: number;
  estimated_local_ms: number;
  fallback_reason?: string;
  stderr_snippet?: string;
  fix_hint?: string;
}

export interface BuildRecord {
  id: string;
  repo: string;
  branch: string;
  commit_sha: string;
  command: string;
  source: BuildSource;
  status: BuildStatus;
  started_at_rel: string;
  wall_ms: number;
  estimated_local_ms: number;
  cache_hits: number;
  total_crates: number;
  bwob_bytes_skipped: number;
  peak_cores: number;
  spans: CrateSpan[];
}

export interface ApiTokenRecord {
  token_id: string;
  label: string;
  role: "tenant" | "worker";
  pools: string[];
  created_at: string;
  last_used: string;
  revoked: boolean;
  masked_prefix: string;
}

export interface CreateTokenInput {
  label: string;
  role: "tenant" | "worker";
  pools: string[];
}

export interface CreatedTokenResult {
  token: ApiTokenRecord;
  plaintext_secret: string;
}

export interface DashboardClient {
  getUsage(plan: PlanTier): Promise<UsageSummary>;
  listBuilds(): Promise<BuildRecord[]>;
  listTokens(): Promise<ApiTokenRecord[]>;
  createToken(input: CreateTokenInput): Promise<CreatedTokenResult>;
  rotateToken(tokenId: string): Promise<CreatedTokenResult>;
  revokeToken(tokenId: string): Promise<ApiTokenRecord>;
}

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

export const DEMO_USAGE_PRO: UsageSummary = {
  period_label: "Last 30 days",
  time_saved_secs: Math.round(42.6 * 3600),
  estimated_local_secs: Math.round(48.2 * 3600),
  remote_wall_secs: Math.round(5.6 * 3600),
  total_builds: 412,
  rust_ac_hit_rate: 89.4,
  c_ac_hit_rate: 94.1,
  bwob_bytes_skipped: Math.round(38.4 * GIB),
  private_cas_used_bytes: Math.round(18.4 * GIB),
  private_cas_quota_bytes: 100 * GIB,
  peak_burst_cores: 94,
  max_concurrent_jobs: 128,
  plan: "pro",
};

export const DEMO_USAGE_STARTER: UsageSummary = {
  period_label: "Last 30 days",
  time_saved_secs: Math.round(14.3 * 3600),
  estimated_local_secs: Math.round(17.5 * 3600),
  remote_wall_secs: Math.round(3.2 * 3600),
  total_builds: 138,
  rust_ac_hit_rate: 84.7,
  c_ac_hit_rate: 91.2,
  bwob_bytes_skipped: Math.round(12.6 * GIB),
  private_cas_used_bytes: Math.round(16.2 * GIB),
  private_cas_quota_bytes: 20 * GIB,
  peak_burst_cores: 32,
  max_concurrent_jobs: 32,
  plan: "starter",
};

export const DEMO_BUILDS: BuildRecord[] = [
  {
    id: "bld_01JEV8Q7UV92K",
    repo: "astral-sh/uv",
    branch: "main",
    commit_sha: "c94f1a2",
    command: "cargo build --release",
    source: "github_actions",
    status: "passed",
    started_at_rel: "4m ago",
    wall_ms: 45100,
    estimated_local_ms: 577600,
    cache_hits: 596,
    total_crates: 601,
    bwob_bytes_skipped: Math.round(1.23 * GIB),
    peak_cores: 94,
    spans: [
      {
        crate_name: "serde_derive",
        kind: "proc_macro",
        outcome: "remote_hit",
        start_ms: 210,
        duration_ms: 480,
        estimated_local_ms: 14200,
      },
      {
        crate_name: "zstd-sys",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 340,
        duration_ms: 390,
        estimated_local_ms: 28400,
      },
      {
        crate_name: "ring",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 420,
        duration_ms: 510,
        estimated_local_ms: 36800,
      },
      {
        crate_name: "bzip2-sys",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 560,
        duration_ms: 260,
        estimated_local_ms: 11200,
      },
      {
        crate_name: "serde",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 820,
        duration_ms: 310,
        estimated_local_ms: 18600,
      },
      {
        crate_name: "tokio",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 1180,
        duration_ms: 640,
        estimated_local_ms: 41500,
      },
      {
        crate_name: "pubgrub",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 1920,
        duration_ms: 380,
        estimated_local_ms: 19200,
      },
      {
        crate_name: "reqwest",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 2450,
        duration_ms: 540,
        estimated_local_ms: 33700,
      },
      {
        crate_name: "uv-cache",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 3180,
        duration_ms: 290,
        estimated_local_ms: 16400,
      },
      {
        crate_name: "uv-client",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 3640,
        duration_ms: 430,
        estimated_local_ms: 24900,
      },
      {
        crate_name: "uv-workspace",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 4250,
        duration_ms: 8900,
        estimated_local_ms: 29100,
      },
      {
        crate_name: "uv-distribution",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 13200,
        duration_ms: 11400,
        estimated_local_ms: 42800,
      },
      {
        crate_name: "uv-resolver",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 14800,
        duration_ms: 15900,
        estimated_local_ms: 54200,
      },
      {
        crate_name: "uv",
        kind: "bin",
        outcome: "remote_miss",
        start_ms: 31100,
        duration_ms: 14000,
        estimated_local_ms: 48600,
      },
    ],
  },
  {
    id: "bld_01JEV7N9NU88Q",
    repo: "nushell/nushell",
    branch: "feat/polars-upgrade",
    commit_sha: "7e2b88d",
    command: "cargo build --release",
    source: "laptop",
    status: "passed",
    started_at_rel: "22m ago",
    wall_ms: 86400,
    estimated_local_ms: 290200,
    cache_hits: 620,
    total_crates: 626,
    bwob_bytes_skipped: Math.round(1.78 * GIB),
    peak_cores: 88,
    spans: [
      {
        crate_name: "nu-derive-value",
        kind: "proc_macro",
        outcome: "remote_hit",
        start_ms: 300,
        duration_ms: 420,
        estimated_local_ms: 13800,
      },
      {
        crate_name: "polars-core",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 900,
        duration_ms: 1150,
        estimated_local_ms: 68400,
      },
      {
        crate_name: "polars-plan",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 2200,
        duration_ms: 880,
        estimated_local_ms: 47200,
      },
      {
        crate_name: "nu-protocol",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 3250,
        duration_ms: 460,
        estimated_local_ms: 21500,
      },
      {
        crate_name: "nu-parser",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 4100,
        duration_ms: 12600,
        estimated_local_ms: 32400,
      },
      {
        crate_name: "nu-engine",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 16900,
        duration_ms: 14800,
        estimated_local_ms: 38900,
      },
      {
        crate_name: "nu-command",
        kind: "lib",
        outcome: "sharded",
        start_ms: 32100,
        duration_ms: 29400,
        estimated_local_ms: 128400,
      },
      {
        crate_name: "nu-cli",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 61800,
        duration_ms: 11200,
        estimated_local_ms: 27800,
      },
      {
        crate_name: "nu",
        kind: "bin",
        outcome: "remote_miss",
        start_ms: 73400,
        duration_ms: 13000,
        estimated_local_ms: 41900,
      },
    ],
  },
  {
    id: "bld_01JEV6K2PM482",
    repo: "acme/payments-api",
    branch: "pr/482",
    commit_sha: "3a91c04",
    command: "cargo test --no-run",
    source: "github_actions",
    status: "failed",
    started_at_rel: "1h ago",
    wall_ms: 19400,
    estimated_local_ms: 142000,
    cache_hits: 318,
    total_crates: 325,
    bwob_bytes_skipped: 520 * MIB,
    peak_cores: 64,
    spans: [
      {
        crate_name: "openssl-sys",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 180,
        duration_ms: 290,
        estimated_local_ms: 24500,
      },
      {
        crate_name: "sqlx-macros",
        kind: "proc_macro",
        outcome: "remote_hit",
        start_ms: 540,
        duration_ms: 410,
        estimated_local_ms: 19800,
      },
      {
        crate_name: "payments-proto",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 1050,
        duration_ms: 240,
        estimated_local_ms: 11400,
      },
      {
        crate_name: "payments-ledger",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 1450,
        duration_ms: 5400,
        estimated_local_ms: 18200,
      },
      {
        crate_name: "payments-core",
        kind: "lib",
        outcome: "compile_error",
        start_ms: 7050,
        duration_ms: 4100,
        estimated_local_ms: 16500,
        stderr_snippet: [
          "error[E0502]: cannot borrow `*settlement` as mutable because it is also borrowed as immutable",
          "  --> crates/payments-core/src/capture.rs:148:9",
          "   |",
          "145 |     let ledger_ref = settlement.pending_entries();",
          "   |                      ---------- immutable borrow occurs here",
          "...",
          "148 |     settlement.mark_reconciled(tx_id, amount_cents);",
          "   |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ mutable borrow occurs here",
          "149 |     audit_log.record_batch(ledger_ref);",
          "   |                            ---------- immutable borrow later used here",
          "",
          "For more information about this error, try `rustc --explain E0502`.",
        ].join("\n"),
      },
      {
        crate_name: "api-integration",
        kind: "test",
        outcome: "local_fallback",
        start_ms: 7200,
        duration_ms: 12200,
        estimated_local_ms: 12200,
        fallback_reason: "materialize_env_dep_mismatch",
        fix_hint:
          'Compile-time env!("DATABASE_URL") detected by sqlx macro, but DATABASE_URL is blocked by default secret scrubbing and not forwarded to remote workers. Add `client.forward_env = ["DATABASE_URL"]` to `.shardc.toml` (or pass `--forward-env DATABASE_URL`) to enable remote compilation & caching for this target.',
      },
    ],
  },
  {
    id: "bld_01JEV4D4RG74A",
    repo: "BurntSushi/ripgrep",
    branch: "main",
    commit_sha: "e110d5f",
    command: "cargo build --release",
    source: "laptop",
    status: "passed",
    started_at_rel: "3h ago",
    wall_ms: 7400,
    estimated_local_ms: 64000,
    cache_hits: 72,
    total_crates: 74,
    bwob_bytes_skipped: 148 * MIB,
    peak_cores: 24,
    spans: [
      {
        crate_name: "memchr",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 90,
        duration_ms: 101,
        estimated_local_ms: 4200,
      },
      {
        crate_name: "regex-automata",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 210,
        duration_ms: 165,
        estimated_local_ms: 14900,
      },
      {
        crate_name: "grep-regex",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 410,
        duration_ms: 112,
        estimated_local_ms: 8400,
      },
      {
        crate_name: "grep-searcher",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 560,
        duration_ms: 128,
        estimated_local_ms: 9600,
      },
      {
        crate_name: "ignore",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 740,
        duration_ms: 2650,
        estimated_local_ms: 11200,
      },
      {
        crate_name: "ripgrep",
        kind: "bin",
        outcome: "remote_miss",
        start_ms: 3480,
        duration_ms: 3920,
        estimated_local_ms: 15700,
      },
    ],
  },
  {
    id: "bld_01JEV1B8BT25R",
    repo: "sharkdp/bat",
    branch: "release/0.25",
    commit_sha: "9d44b71",
    command: "cargo build --release",
    source: "github_actions",
    status: "passed",
    started_at_rel: "6h ago",
    wall_ms: 28600,
    estimated_local_ms: 185000,
    cache_hits: 257,
    total_crates: 260,
    bwob_bytes_skipped: 680 * MIB,
    peak_cores: 48,
    spans: [
      {
        crate_name: "onig_sys",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 190,
        duration_ms: 310,
        estimated_local_ms: 31200,
      },
      {
        crate_name: "libgit2-sys",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 260,
        duration_ms: 420,
        estimated_local_ms: 42600,
      },
      {
        crate_name: "syntect",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 780,
        duration_ms: 360,
        estimated_local_ms: 26900,
      },
      {
        crate_name: "git2",
        kind: "lib",
        outcome: "remote_hit",
        start_ms: 1210,
        duration_ms: 280,
        estimated_local_ms: 18400,
      },
      {
        crate_name: "bat-assets",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 1620,
        duration_ms: 8200,
        estimated_local_ms: 24100,
      },
      {
        crate_name: "bat-cli",
        kind: "lib",
        outcome: "remote_miss",
        start_ms: 9950,
        duration_ms: 7400,
        estimated_local_ms: 19500,
      },
      {
        crate_name: "bat",
        kind: "bin",
        outcome: "remote_miss",
        start_ms: 17500,
        duration_ms: 11100,
        estimated_local_ms: 22300,
      },
    ],
  },
];

export const DEMO_TOKENS: ApiTokenRecord[] = [
  {
    token_id: "tok_01JEV2A8LAPTOP",
    label: "MacBook Pro (Laptop)",
    role: "tenant",
    pools: ["default"],
    created_at: "2026-11-12",
    last_used: "22m ago",
    revoked: false,
    masked_prefix: "sc_live_8f3a••••9c12",
  },
  {
    token_id: "tok_01JEV3C1GITHUB",
    label: "GitHub Actions CI",
    role: "tenant",
    pools: ["default", "ci-burst"],
    created_at: "2026-11-18",
    last_used: "4m ago",
    revoked: false,
    masked_prefix: "sc_live_4b19••••e07d",
  },
  {
    token_id: "tok_01JDT9X4REVOKE",
    label: "Old Laptop (Revoked)",
    role: "tenant",
    pools: ["default"],
    created_at: "2026-09-04",
    last_used: "41d ago",
    revoked: true,
    masked_prefix: "sc_live_1d02••••7a44",
  },
];

function generateDemoSecret(): { secret: string; masked: string } {
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
  const bytes = new Uint8Array(24);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  let suffix = "";
  for (let i = 0; i < bytes.length; i++) {
    suffix += alphabet[bytes[i] % alphabet.length];
  }
  const secret = `sc_live_${suffix}`;
  const masked = `sc_live_${suffix.slice(0, 4)}••••${suffix.slice(-4)}`;
  return { secret, masked };
}

function generateTokenId(): string {
  const rand = Math.random().toString(36).slice(2, 10).toUpperCase();
  return `tok_01J${rand}`;
}

export function createDemoClient(): DashboardClient {
  let tokens: ApiTokenRecord[] = DEMO_TOKENS.map((t) => ({
    ...t,
    pools: [...t.pools],
  }));

  return {
    async getUsage(plan: PlanTier): Promise<UsageSummary> {
      const source = plan === "starter" ? DEMO_USAGE_STARTER : DEMO_USAGE_PRO;
      return { ...source };
    },

    async listBuilds(): Promise<BuildRecord[]> {
      return DEMO_BUILDS.map((b) => ({
        ...b,
        spans: b.spans.map((s) => ({ ...s })),
      }));
    },

    async listTokens(): Promise<ApiTokenRecord[]> {
      return tokens.map((t) => ({ ...t, pools: [...t.pools] }));
    },

    async createToken(input: CreateTokenInput): Promise<CreatedTokenResult> {
      const { secret, masked } = generateDemoSecret();
      const today = new Date().toISOString().slice(0, 10);
      const record: ApiTokenRecord = {
        token_id: generateTokenId(),
        label: input.label.trim() || "Untitled Token",
        role: input.role,
        pools: input.pools.length > 0 ? [...input.pools] : ["default"],
        created_at: today,
        last_used: "Never",
        revoked: false,
        masked_prefix: masked,
      };
      tokens = [record, ...tokens];
      return {
        token: { ...record, pools: [...record.pools] },
        plaintext_secret: secret,
      };
    },

    async rotateToken(tokenId: string): Promise<CreatedTokenResult> {
      const idx = tokens.findIndex((t) => t.token_id === tokenId);
      if (idx === -1) {
        throw new Error(`Token not found: ${tokenId}`);
      }
      const existing = tokens[idx];
      if (existing.revoked) {
        throw new Error("Cannot rotate a revoked token");
      }
      const { secret, masked } = generateDemoSecret();
      const updated: ApiTokenRecord = {
        ...existing,
        masked_prefix: masked,
        last_used: "Rotated just now",
      };
      tokens = tokens.map((t, i) => (i === idx ? updated : t));
      return {
        token: { ...updated, pools: [...updated.pools] },
        plaintext_secret: secret,
      };
    },

    async revokeToken(tokenId: string): Promise<ApiTokenRecord> {
      const idx = tokens.findIndex((t) => t.token_id === tokenId);
      if (idx === -1) {
        throw new Error(`Token not found: ${tokenId}`);
      }
      const updated: ApiTokenRecord = {
        ...tokens[idx],
        revoked: true,
      };
      tokens = tokens.map((t, i) => (i === idx ? updated : t));
      return { ...updated, pools: [...updated.pools] };
    },
  };
}
