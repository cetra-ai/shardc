#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shardc::client::classify::{DirectExtern, SearchDir};
use shardc::client::dag::{
    ArtifactKind, DagStore, DepEntry, SHADOW_TAINT_RECORD_VERSION, ShadowTaintRecord,
};
use shardc::client::hydrate::{
    LocalHydrationResult, LocalInvocationHydration, LocalInvocationKind,
    hydrate_for_local_invocation, hydrate_for_local_invocation_isolated, run_hydrate,
};
use shardc::client::wrap::run_wrap_with_env;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::stub::{StubArtifactKind, StubMetadata, read_stub_file, write_stub_atomic};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinHandle;

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    state: Arc<CoordinatorState>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl TestCoordinator {
    async fn start_http() -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: owned_dir,
            coord_url,
            state,
            coord_task: Some(coord_task),
        }
    }

    fn put_cas_blob(&self, bytes: &[u8]) -> String {
        self.state
            .cas
            .put_bytes(None, false, bytes, Duration::from_secs(60))
            .expect("put_bytes into Coordinator CAS")
    }
}

fn isolated_client_config(root: &Path, coord_url: &str) -> Config {
    let mut config = Config {
        data_dir: Some(root.join("data")),
        ..Config::default()
    };
    config.client.coordinator_url = coord_url.to_string();
    config.client.daemon_socket = Some(root.join("no-daemon.sock"));
    config
}

fn vec_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn filtered_client_env() -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "SHARDC_AUTH_TOKEN"
                    | "RUSTC_WRAPPER"
                    | "RUSTC_WORKSPACE_WRAPPER"
                    | "MAKEFLAGS"
                    | "CARGO_MAKEFLAGS"
                    | "MFLAGS"
            )
        })
        .collect();
    env.sort_by(|a, b| a.0.cmp(&b.0));
    env
}

fn run_rustc(args: &[String], cwd: &Path) -> std::process::Output {
    std::process::Command::new("rustc")
        .args(args)
        .current_dir(cwd)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .output()
        .expect("failed to spawn rustc")
}

fn proc_macro_filename(crate_name: &str) -> String {
    format!(
        "{}{crate_name}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    )
}

fn compile_proc_macro(src_path: &Path, src: &str, out_path: &Path, cwd: &Path) {
    fs::write(src_path, src).unwrap();
    let out = run_rustc(
        &vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            out_path.to_str().unwrap(),
            src_path.to_str().unwrap(),
        ]),
        cwd,
    );
    assert!(
        out.status.success(),
        "proc-macro compile ({}) failed:\n{}",
        src_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

const PM_V1_SRC: &str = r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn my_macro(_input: TokenStream) -> TokenStream {
    "41u32".parse().unwrap()
}
"#;

const PM_V2_SRC: &str = r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn my_macro(_input: TokenStream) -> TokenStream {
    "42u32".parse().unwrap()
}

#[proc_macro]
pub fn extra_marker_for_svh_diff(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
"#;

fn set_mtime(path: &Path, mtime: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(mtime))
        .unwrap();
}

fn write_stub_with_mtime(path: &Path, bytes: &[u8], mtime: SystemTime) -> StubMetadata {
    let meta = StubMetadata {
        digest: blake3::hash(bytes).to_hex().to_string(),
        size_bytes: bytes.len() as u64,
        is_executable: false,
        artifact_kind: StubArtifactKind::from_path(path),
        linked_glibc: None,
    };
    write_stub_atomic(path, &meta).unwrap();
    set_mtime(path, mtime);
    meta
}

#[allow(clippy::too_many_arguments)]
fn record_tainted_rlib_rmeta_pair(
    dag_store: &DagStore,
    crate_name: &str,
    rustc_path: &Path,
    raw_args: Vec<String>,
    cwd: &Path,
    emit_root: &Path,
    client_env: Vec<(String, String)>,
    rlib_path: &Path,
    rmeta_path: &Path,
    deps: &[DepEntry],
) -> (String, String) {
    let rlib_digest = DagStore::hash_file(rlib_path).unwrap();
    let rmeta_digest = DagStore::hash_file(rmeta_path).unwrap();
    dag_store.record(&rlib_digest, deps).unwrap();
    dag_store.record(&rmeta_digest, deps).unwrap();
    dag_store
        .record_bidirectional_pair(
            rlib_path.file_name().unwrap().to_str().unwrap(),
            &rlib_digest,
            rmeta_path.file_name().unwrap().to_str().unwrap(),
            &rmeta_digest,
        )
        .unwrap();
    let taint = ShadowTaintRecord {
        version: SHADOW_TAINT_RECORD_VERSION,
        crate_name: crate_name.to_string(),
        rustc_path: rustc_path.to_path_buf(),
        raw_args,
        cwd: cwd.to_path_buf(),
        emit_root: emit_root.to_path_buf(),
        client_env,
    };
    dag_store.record_shadow_taint(&rlib_digest, &taint).unwrap();
    dag_store
        .record_shadow_taint(&rmeta_digest, &taint)
        .unwrap();
    (rlib_digest, rmeta_digest)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13_shadow_taint_transitive_rebuild_heals_e0463_and_preserves_thin_target_and_mtime() {
    let coord = TestCoordinator::start_http().await;
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    let deps_dir = tmp.path().join("target/debug/deps");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&deps_dir).unwrap();

    let pm_path = deps_dir.join(proc_macro_filename("pm"));
    compile_proc_macro(&src_dir.join("pm_v1.rs"), PM_V1_SRC, &pm_path, tmp.path());

    // Non-tainted upstream dependency with `--emit=link` so only `.rlib` is emitted and
    // Step C `hydrated_count == 1` is deterministic.
    let pure_src = src_dir.join("pure_dep.rs");
    fs::write(&pure_src, "pub fn base_val() -> u32 { 10 }\n").unwrap();
    let pure_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "pure_dep",
        "--crate-type",
        "lib",
        "--emit=link",
        "-C",
        "extra-filename=-000",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        pure_src.to_str().unwrap(),
    ]);
    let pure_out = run_rustc(&pure_args, tmp.path());
    assert!(
        pure_out.status.success(),
        "pure_dep compile failed:\n{}",
        String::from_utf8_lossy(&pure_out.stderr)
    );
    let pure_rlib = deps_dir.join("libpure_dep-000.rlib");
    assert!(pure_rlib.is_file());
    let pure_bytes = fs::read(&pure_rlib).unwrap();
    let pure_digest = DagStore::hash_file(&pure_rlib).unwrap();

    // Tainted crate `dep_a` uses `pure_dep` and uses + re-exports `pm::my_macro`.
    let dep_a_src = src_dir.join("dep_a.rs");
    fs::write(
        &dep_a_src,
        r#"pub use pm::my_macro;

pub fn val_a() -> u32 {
    pure_dep::base_val() + pm::my_macro!()
}
"#,
    )
    .unwrap();
    let dep_a_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_a",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-111",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("pm={}", pm_path.display()),
        "--extern",
        &format!("pure_dep={}", pure_rlib.display()),
        dep_a_src.to_str().unwrap(),
    ]);
    let dep_a_out = run_rustc(&dep_a_args, tmp.path());
    assert!(
        dep_a_out.status.success(),
        "dep_a compile failed:\n{}",
        String::from_utf8_lossy(&dep_a_out.stderr)
    );
    let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
    let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");
    assert!(dep_a_rlib.is_file() && dep_a_rmeta.is_file());

    // Transitively tainted crate `dep_b` uses `dep_a` and invokes/re-exports `my_macro`.
    let dep_b_src = src_dir.join("dep_b.rs");
    fs::write(
        &dep_b_src,
        r#"pub use dep_a::my_macro;

pub fn val_b() -> u32 {
    dep_a::val_a() + dep_a::my_macro!()
}
"#,
    )
    .unwrap();
    let dep_b_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_b",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-222",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("dep_a={}", dep_a_rlib.display()),
        dep_b_src.to_str().unwrap(),
    ]);
    let dep_b_out = run_rustc(&dep_b_args, tmp.path());
    assert!(
        dep_b_out.status.success(),
        "dep_b compile failed:\n{}",
        String::from_utf8_lossy(&dep_b_out.stderr)
    );
    let dep_b_rlib = deps_dir.join("libdep_b-222.rlib");
    let dep_b_rmeta = deps_dir.join("libdep_b-222.rmeta");
    assert!(dep_b_rlib.is_file() && dep_b_rmeta.is_file());

    let config = isolated_client_config(tmp.path(), &coord.coord_url);
    let dag_store = DagStore::new(config.client_dag_dir());
    let client_env = filtered_client_env();

    dag_store.record(&pure_digest, &[]).unwrap();
    let (old_a_rlib_digest, old_a_rmeta_digest) = record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_a",
        Path::new("rustc"),
        dep_a_args,
        tmp.path(),
        &deps_dir,
        client_env.clone(),
        &dep_a_rlib,
        &dep_a_rmeta,
        &[DepEntry {
            filename: "libpure_dep-000.rlib".to_string(),
            digest: pure_digest.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }],
    );
    let (old_b_rlib_digest, old_b_rmeta_digest) = record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_b",
        Path::new("rustc"),
        dep_b_args,
        tmp.path(),
        &deps_dir,
        client_env,
        &dep_b_rlib,
        &dep_b_rmeta,
        &[DepEntry {
            filename: "libdep_a-111.rlib".to_string(),
            digest: old_a_rlib_digest.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }],
    );

    // Replace `pm` on disk with `pm` v2 (different SVH, simulating macOS vs Linux shadow `.so`).
    compile_proc_macro(&src_dir.join("pm_v2.rs"), PM_V2_SRC, &pm_path, tmp.path());

    let app_src = src_dir.join("app.rs");
    fs::write(
        &app_src,
        r#"fn main() {
    println!("{}", dep_b::val_b() + dep_b::my_macro!());
}
"#,
    )
    .unwrap();
    let app_bin = tmp.path().join("app");
    let app_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "app",
        "--crate-type",
        "bin",
        "-o",
        app_bin.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("dep_b={}", dep_b_rlib.display()),
        app_src.to_str().unwrap(),
    ]);

    // BEFORE replacing `.rlib`s with stubs, verify raw local `rustc` fails with a real SVH mismatch.
    let pre_out = run_rustc(&app_args, tmp.path());
    assert!(
        !pre_out.status.success(),
        "expected raw rustc to fail with SVH mismatch before rebuild"
    );
    let pre_stderr = String::from_utf8_lossy(&pre_out.stderr);
    assert!(
        pre_stderr.contains("error[E0460]") || pre_stderr.contains("error[E0463]"),
        "expected E0460/E0463 in pre-rebuild stderr, got:\n{pre_stderr}"
    );

    // Upload ONLY `pure_dep` to Coordinator CAS — intentionally NOT uploading `dep_a` or `dep_b`
    // so any accidental CAS hydration of tainted stubs fails immediately with `MissingStubs`.
    let cas_pure_digest = coord.put_cas_blob(&pure_bytes);
    assert_eq!(cas_pure_digest, pure_digest);

    let mtime_pure = UNIX_EPOCH + Duration::from_secs(1_700_000_050);
    let mtime_a_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    let mtime_a_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_110);
    let mtime_b_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_200);
    let mtime_b_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_210);

    let dep_a_rlib_bytes = fs::read(&dep_a_rlib).unwrap();
    let dep_a_rmeta_bytes = fs::read(&dep_a_rmeta).unwrap();
    let dep_b_rlib_bytes = fs::read(&dep_b_rlib).unwrap();
    let dep_b_rmeta_bytes = fs::read(&dep_b_rmeta).unwrap();

    write_stub_with_mtime(&pure_rlib, &pure_bytes, mtime_pure);
    write_stub_with_mtime(&dep_a_rlib, &dep_a_rlib_bytes, mtime_a_rlib);
    write_stub_with_mtime(&dep_a_rmeta, &dep_a_rmeta_bytes, mtime_a_rmeta);
    write_stub_with_mtime(&dep_b_rlib, &dep_b_rlib_bytes, mtime_b_rlib);
    write_stub_with_mtime(&dep_b_rmeta, &dep_b_rmeta_bytes, mtime_b_rmeta);

    let hyd = hydrate_for_local_invocation(
        &config,
        LocalInvocationKind::Rustc,
        &app_args,
        tmp.path(),
        &dag_store,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        hyd,
        LocalHydrationResult::Hydrated {
            hydrated_count: 1,
            hydrated_bytes: pure_bytes.len() as u64,
        }
    );

    // `pure_dep` was hydrated from Coordinator CAS with preserved mtime.
    assert!(read_stub_file(&pure_rlib).unwrap().is_none());
    assert_eq!(fs::read(&pure_rlib).unwrap(), pure_bytes);
    assert_eq!(
        fs::metadata(&pure_rlib).unwrap().modified().unwrap(),
        mtime_pure
    );

    // `dep_a` and `dep_b` were rebuilt locally bottom-up with preserved mtimes, 0o644 mode,
    // and clean untainted DAG entries.
    for (path, expected_mtime, old_digest) in [
        (&dep_a_rlib, mtime_a_rlib, &old_a_rlib_digest),
        (&dep_a_rmeta, mtime_a_rmeta, &old_a_rmeta_digest),
        (&dep_b_rlib, mtime_b_rlib, &old_b_rlib_digest),
        (&dep_b_rmeta, mtime_b_rmeta, &old_b_rmeta_digest),
    ] {
        assert!(
            read_stub_file(path).unwrap().is_none(),
            "{} must be real rebuilt artifact, not a stub",
            path.display()
        );
        let meta = fs::metadata(path).unwrap();
        assert_eq!(
            meta.modified().unwrap(),
            expected_mtime,
            "mtime mismatch for {}",
            path.display()
        );
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o644,
            "mode mismatch for {}",
            path.display()
        );
        let new_digest = DagStore::hash_file(path).unwrap();
        assert_ne!(&new_digest, old_digest);
        assert!(!dag_store.is_shadow_tainted(&new_digest));
        assert!(dag_store.load(&new_digest).unwrap().is_some());
    }

    // Local `rustc` compiles `app` cleanly and produces `pm` v2's output:
    // base_val(10) + my_macro(42) = 52; val_b = 52 + 42 = 94; main prints 94 + 42 = 136.
    let post_out = run_rustc(&app_args, tmp.path());
    assert!(
        post_out.status.success(),
        "post-rebuild rustc failed:\n{}",
        String::from_utf8_lossy(&post_out.stderr)
    );
    let run_out = std::process::Command::new(&app_bin).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "136");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13_shadow_taint_concurrent_rebuild_serialized_by_flock() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    let deps_dir = tmp.path().join("target/debug/deps");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&deps_dir).unwrap();

    let pm_path = deps_dir.join(proc_macro_filename("pm"));
    compile_proc_macro(&src_dir.join("pm_v1.rs"), PM_V1_SRC, &pm_path, tmp.path());

    let dep_a_src = src_dir.join("dep_a.rs");
    fs::write(
        &dep_a_src,
        r#"pub use pm::my_macro;

pub fn val_a() -> u32 {
    pm::my_macro!()
}
"#,
    )
    .unwrap();
    let dep_a_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_a",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-111",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("pm={}", pm_path.display()),
        dep_a_src.to_str().unwrap(),
    ]);
    let dep_a_out = run_rustc(&dep_a_args, tmp.path());
    assert!(
        dep_a_out.status.success(),
        "dep_a compile failed:\n{}",
        String::from_utf8_lossy(&dep_a_out.stderr)
    );
    let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
    let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");
    assert!(dep_a_rlib.is_file() && dep_a_rmeta.is_file());

    let counter_file = tmp.path().join("rebuild_invocations.log");
    let wrapper_script = tmp.path().join("rustc_counter_wrap.sh");
    fs::write(
        &wrapper_script,
        format!(
            "#!/bin/sh\nprintf '1\\n' >> '{}'\nsleep 0.2\nexec rustc \"$@\"\n",
            counter_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper_script, fs::Permissions::from_mode(0o755)).unwrap();

    let config = isolated_client_config(tmp.path(), "http://127.0.0.1:1");
    let dag_store = Arc::new(DagStore::new(config.client_dag_dir()));
    record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_a",
        &wrapper_script,
        dep_a_args,
        tmp.path(),
        &deps_dir,
        filtered_client_env(),
        &dep_a_rlib,
        &dep_a_rmeta,
        &[],
    );

    compile_proc_macro(&src_dir.join("pm_v2.rs"), PM_V2_SRC, &pm_path, tmp.path());

    let app1_src = src_dir.join("app1.rs");
    let app2_src = src_dir.join("app2.rs");
    fs::write(
        &app1_src,
        "fn main() { println!(\"{}\", dep_a::val_a() + dep_a::my_macro!()); }\n",
    )
    .unwrap();
    fs::write(
        &app2_src,
        "fn main() { println!(\"{}\", dep_a::val_a() + dep_a::my_macro!()); }\n",
    )
    .unwrap();

    let app1_bin = tmp.path().join("app1");
    let app2_bin = tmp.path().join("app2");
    let mk_app_args = |bin: &Path, src: &Path| {
        vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", dep_a_rlib.display()),
            src.to_str().unwrap(),
        ])
    };
    let app1_args = mk_app_args(&app1_bin, &app1_src);
    let app2_args = mk_app_args(&app2_bin, &app2_src);

    let barrier = Arc::new(Barrier::new(2));
    let cfg1 = config.clone();
    let cfg2 = config.clone();
    let dag1 = Arc::clone(&dag_store);
    let dag2 = Arc::clone(&dag_store);
    let cwd1 = tmp.path().to_path_buf();
    let cwd2 = tmp.path().to_path_buf();
    let args1 = app1_args.clone();
    let args2 = app2_args.clone();
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);

    let t1 = tokio::spawn(async move {
        b1.wait().await;
        hydrate_for_local_invocation(
            &cfg1,
            LocalInvocationKind::Rustc,
            &args1,
            &cwd1,
            &dag1,
            None,
        )
        .await
    });
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        hydrate_for_local_invocation(
            &cfg2,
            LocalInvocationKind::Rustc,
            &args2,
            &cwd2,
            &dag2,
            None,
        )
        .await
    });

    let (r1, r2) = tokio::join!(t1, t2);
    assert_eq!(
        r1.unwrap().unwrap(),
        LocalHydrationResult::Hydrated {
            hydrated_count: 0,
            hydrated_bytes: 0,
        }
    );
    assert_eq!(
        r2.unwrap().unwrap(),
        LocalHydrationResult::Hydrated {
            hydrated_count: 0,
            hydrated_bytes: 0,
        }
    );

    let invocations = fs::read_to_string(&counter_file)
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        invocations, 1,
        "concurrent rebuilds must be serialized by ShadowFileLock so rustc runs once, got {invocations}"
    );

    for p in [&dep_a_rlib, &dep_a_rmeta] {
        let digest = DagStore::hash_file(p).unwrap();
        assert!(!dag_store.is_shadow_tainted(&digest));
    }

    for (args, bin) in [(&app1_args, &app1_bin), (&app2_args, &app2_bin)] {
        let out = run_rustc(args, tmp.path());
        assert!(
            out.status.success(),
            "post-rebuild app compile failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run_out = std::process::Command::new(bin).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "84");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13_shadow_taint_run_hydrate_cli_heals_tainted_target_dir() {
    let coord = TestCoordinator::start_http().await;
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    let target_root = tmp.path().join("target");
    let debug_dir = target_root.join("debug");
    let deps_dir = debug_dir.join("deps");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&deps_dir).unwrap();

    let pm_path = deps_dir.join(proc_macro_filename("pm"));
    compile_proc_macro(&src_dir.join("pm_v1.rs"), PM_V1_SRC, &pm_path, tmp.path());

    // Non-tainted crate in `target/debug/deps` replaced with a live-CAS thin ./target stub.
    let pure_src = src_dir.join("pure_dep.rs");
    fs::write(&pure_src, "pub fn bonus() -> u32 { 7 }\n").unwrap();
    let pure_out = run_rustc(
        &vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pure_dep",
            "--crate-type",
            "lib",
            "--emit=link",
            "-C",
            "extra-filename=-000",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            pure_src.to_str().unwrap(),
        ]),
        tmp.path(),
    );
    assert!(
        pure_out.status.success(),
        "pure_dep compile failed:\n{}",
        String::from_utf8_lossy(&pure_out.stderr)
    );
    let pure_rlib = deps_dir.join("libpure_dep-000.rlib");
    let pure_bytes = fs::read(&pure_rlib).unwrap();
    let pure_digest = coord.put_cas_blob(&pure_bytes);
    let mtime_pure = UNIX_EPOCH + Duration::from_secs(1_700_000_050);
    write_stub_with_mtime(&pure_rlib, &pure_bytes, mtime_pure);

    // Real (non-stub) shadow-tainted `.rlib`/`.rmeta` pair in `target/debug/deps` plus
    // Cargo-style top-level hardlink `target/debug/libdep_a.rlib`.
    let dep_a_src = src_dir.join("dep_a.rs");
    fs::write(
        &dep_a_src,
        r#"pub use pm::my_macro;

pub fn val_a() -> u32 {
    pm::my_macro!()
}
"#,
    )
    .unwrap();
    let dep_a_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_a",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-111",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("pm={}", pm_path.display()),
        dep_a_src.to_str().unwrap(),
    ]);
    let dep_a_out = run_rustc(&dep_a_args, tmp.path());
    assert!(
        dep_a_out.status.success(),
        "dep_a compile failed:\n{}",
        String::from_utf8_lossy(&dep_a_out.stderr)
    );
    let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
    let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");
    assert!(dep_a_rlib.is_file() && dep_a_rmeta.is_file());

    let top_level_rlib = debug_dir.join("libdep_a.rlib");
    fs::hard_link(&dep_a_rlib, &top_level_rlib).unwrap();

    let mtime_a_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    let mtime_a_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_110);
    set_mtime(&dep_a_rlib, mtime_a_rlib);
    set_mtime(&dep_a_rmeta, mtime_a_rmeta);

    let config = isolated_client_config(tmp.path(), &coord.coord_url);
    let dag_store = DagStore::new(config.client_dag_dir());
    dag_store.record(&pure_digest, &[]).unwrap();
    let (old_a_rlib_digest, old_a_rmeta_digest) = record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_a",
        Path::new("rustc"),
        dep_a_args,
        tmp.path(),
        &deps_dir,
        filtered_client_env(),
        &dep_a_rlib,
        &dep_a_rmeta,
        &[],
    );

    compile_proc_macro(&src_dir.join("pm_v2.rs"), PM_V2_SRC, &pm_path, tmp.path());

    let code = run_hydrate(&config, Some(&target_root), false, false, tmp.path())
        .await
        .unwrap();
    assert_eq!(code, 0);

    // Non-tainted stub hydrated cleanly.
    assert!(read_stub_file(&pure_rlib).unwrap().is_none());
    assert_eq!(fs::read(&pure_rlib).unwrap(), pure_bytes);
    assert_eq!(
        fs::metadata(&pure_rlib).unwrap().modified().unwrap(),
        mtime_pure
    );

    // Both `deps/` pair and top-level hardlink alias rebuilt cleanly with preserved mtimes.
    let new_rlib_bytes = fs::read(&dep_a_rlib).unwrap();
    let new_rlib_digest = DagStore::hash_file(&dep_a_rlib).unwrap();
    let new_rmeta_digest = DagStore::hash_file(&dep_a_rmeta).unwrap();
    assert_ne!(new_rlib_digest, old_a_rlib_digest);
    assert_ne!(new_rmeta_digest, old_a_rmeta_digest);
    assert!(!dag_store.is_shadow_tainted(&new_rlib_digest));
    assert!(!dag_store.is_shadow_tainted(&new_rmeta_digest));
    assert_eq!(
        fs::metadata(&dep_a_rlib).unwrap().modified().unwrap(),
        mtime_a_rlib
    );
    assert_eq!(
        fs::metadata(&dep_a_rmeta).unwrap().modified().unwrap(),
        mtime_a_rmeta
    );
    assert_eq!(fs::read(&top_level_rlib).unwrap(), new_rlib_bytes);
    assert_eq!(
        fs::metadata(&top_level_rlib).unwrap().modified().unwrap(),
        mtime_a_rlib
    );

    // Plain `rustc` succeeds against `target/debug/deps` (and against top-level `libdep_a.rlib`).
    let app_src = src_dir.join("app.rs");
    fs::write(
        &app_src,
        r#"fn main() {
    println!("{}", dep_a::val_a() + dep_a::my_macro!() + pure_dep::bonus());
}
"#,
    )
    .unwrap();
    let app_bin = tmp.path().join("app");
    let app_out = run_rustc(
        &vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            app_bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", dep_a_rlib.display()),
            "--extern",
            &format!("pure_dep={}", pure_rlib.display()),
            app_src.to_str().unwrap(),
        ]),
        tmp.path(),
    );
    assert!(
        app_out.status.success(),
        "plain rustc against healed deps/ failed:\n{}",
        String::from_utf8_lossy(&app_out.stderr)
    );
    let run_out = std::process::Command::new(&app_bin).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "91");

    // Also verify the top-level alias `target/debug/libdep_a.rlib` works directly with `rustc`.
    let alias_bin = tmp.path().join("app_alias");
    let alias_out = run_rustc(
        &vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            alias_bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", top_level_rlib.display()),
            "--extern",
            &format!("pure_dep={}", pure_rlib.display()),
            app_src.to_str().unwrap(),
        ]),
        tmp.path(),
    );
    assert!(
        alias_out.status.success(),
        "plain rustc against healed top-level libdep_a.rlib failed:\n{}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    let alias_run_out = std::process::Command::new(&alias_bin).output().unwrap();
    assert!(alias_run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&alias_run_out.stdout).trim(), "91");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13_e2e_isolated_local_fallback_preserves_deps_stubs_alias_and_sibling_remote_dag() {
    let coord = TestCoordinator::start_http().await;
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    let debug_dir = tmp.path().join("target/shardc/debug");
    let deps_dir = debug_dir.join("deps");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&deps_dir).unwrap();

    let pm_path = deps_dir.join(proc_macro_filename("pm"));
    compile_proc_macro(&src_dir.join("pm_v1.rs"), PM_V1_SRC, &pm_path, tmp.path());

    // Untainted upstream dependency (`--emit=link` so only `.rlib` exists).
    let pure_src = src_dir.join("pure_dep.rs");
    fs::write(&pure_src, "pub fn base_val() -> u32 { 10 }\n").unwrap();
    let pure_out = run_rustc(
        &vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pure_dep",
            "--crate-type",
            "lib",
            "--emit=link",
            "-C",
            "extra-filename=-000",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            pure_src.to_str().unwrap(),
        ]),
        tmp.path(),
    );
    assert!(
        pure_out.status.success(),
        "pure_dep compile failed:\n{}",
        String::from_utf8_lossy(&pure_out.stderr)
    );
    let pure_rlib = deps_dir.join("libpure_dep-000.rlib");
    let pure_bytes = fs::read(&pure_rlib).unwrap();
    let pure_digest = coord.put_cas_blob(&pure_bytes);

    // Tainted crate `dep_a` uses `pure_dep` + `pm`.
    let dep_a_src = src_dir.join("dep_a.rs");
    fs::write(
        &dep_a_src,
        r#"pub use pm::my_macro;

pub fn val_a() -> u32 {
    pure_dep::base_val() + pm::my_macro!()
}
"#,
    )
    .unwrap();
    let dep_a_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_a",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-111",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("pm={}", pm_path.display()),
        "--extern",
        &format!("pure_dep={}", pure_rlib.display()),
        dep_a_src.to_str().unwrap(),
    ]);
    let dep_a_out = run_rustc(&dep_a_args, tmp.path());
    assert!(
        dep_a_out.status.success(),
        "dep_a compile failed:\n{}",
        String::from_utf8_lossy(&dep_a_out.stderr)
    );
    let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
    let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");

    // Transitively tainted crate `dep_b` uses `dep_a` + re-exports `my_macro`.
    let dep_b_src = src_dir.join("dep_b.rs");
    fs::write(
        &dep_b_src,
        r#"pub use dep_a::my_macro;

pub fn val_b() -> u32 {
    dep_a::val_a() + dep_a::my_macro!()
}
"#,
    )
    .unwrap();
    let dep_b_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_b",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-222",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("dep_a={}", dep_a_rlib.display()),
        dep_b_src.to_str().unwrap(),
    ]);
    let dep_b_out = run_rustc(&dep_b_args, tmp.path());
    assert!(
        dep_b_out.status.success(),
        "dep_b compile failed:\n{}",
        String::from_utf8_lossy(&dep_b_out.stderr)
    );
    let dep_b_rlib = deps_dir.join("libdep_b-222.rlib");
    let dep_b_rmeta = deps_dir.join("libdep_b-222.rmeta");
    let top_level_dep_b_rlib = debug_dir.join("libdep_b.rlib");

    let config = isolated_client_config(tmp.path(), &coord.coord_url);
    let dag_store = DagStore::new(config.client_dag_dir());
    let client_env = filtered_client_env();

    dag_store.record(&pure_digest, &[]).unwrap();
    let (old_a_rlib_digest, old_a_rmeta_digest) = record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_a",
        Path::new("rustc"),
        dep_a_args,
        tmp.path(),
        &deps_dir,
        client_env.clone(),
        &dep_a_rlib,
        &dep_a_rmeta,
        &[DepEntry {
            filename: "libpure_dep-000.rlib".to_string(),
            digest: pure_digest.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }],
    );
    let (old_b_rlib_digest, old_b_rmeta_digest) = record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_b",
        Path::new("rustc"),
        dep_b_args,
        tmp.path(),
        &deps_dir,
        client_env,
        &dep_b_rlib,
        &dep_b_rmeta,
        &[DepEntry {
            filename: "libdep_a-111.rlib".to_string(),
            digest: old_a_rlib_digest.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }],
    );

    // Replace `pm` on disk with `pm` v2 (new SVH).
    compile_proc_macro(&src_dir.join("pm_v2.rs"), PM_V2_SRC, &pm_path, tmp.path());

    let mtime_pure = UNIX_EPOCH + Duration::from_secs(1_700_000_050);
    let mtime_a_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    let mtime_a_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_110);
    let mtime_b_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_200);
    let mtime_b_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_210);
    let mtime_b_alias = UNIX_EPOCH + Duration::from_secs(1_700_000_220);

    let dep_a_rlib_bytes = fs::read(&dep_a_rlib).unwrap();
    let dep_a_rmeta_bytes = fs::read(&dep_a_rmeta).unwrap();
    let dep_b_rlib_bytes = fs::read(&dep_b_rlib).unwrap();
    let dep_b_rmeta_bytes = fs::read(&dep_b_rmeta).unwrap();

    // Write MRSTUB01 stubs; do NOT upload dep_a or dep_b to CAS.
    write_stub_with_mtime(&pure_rlib, &pure_bytes, mtime_pure);
    write_stub_with_mtime(&dep_a_rlib, &dep_a_rlib_bytes, mtime_a_rlib);
    write_stub_with_mtime(&dep_a_rmeta, &dep_a_rmeta_bytes, mtime_a_rmeta);
    write_stub_with_mtime(&dep_b_rlib, &dep_b_rlib_bytes, mtime_b_rlib);
    write_stub_with_mtime(&dep_b_rmeta, &dep_b_rmeta_bytes, mtime_b_rmeta);
    write_stub_with_mtime(&top_level_dep_b_rlib, &dep_b_rlib_bytes, mtime_b_alias);

    let app_src = src_dir.join("app.rs");
    fs::write(
        &app_src,
        "fn main() { println!(\"{}\", dep_b::val_b() + dep_b::my_macro!()); }\n",
    )
    .unwrap();
    let app_bin = tmp.path().join("app");
    let app_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "app",
        "--crate-type",
        "bin",
        "-o",
        app_bin.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("dep_b={}", top_level_dep_b_rlib.display()),
        app_src.to_str().unwrap(),
    ]);

    let hyd = hydrate_for_local_invocation_isolated(
        &config,
        LocalInvocationKind::Rustc,
        &app_args,
        tmp.path(),
        &dag_store,
        None,
    )
    .await
    .unwrap();

    let overlay = match hyd {
        LocalInvocationHydration::Hydrated {
            hydrated_count,
            hydrated_bytes,
            overlay,
        } => {
            assert_eq!(hydrated_count, 1);
            assert_eq!(hydrated_bytes, pure_bytes.len() as u64);
            overlay.expect("shadow-tainted closure must produce an isolated overlay")
        }
        other => panic!("expected Hydrated, got {other:?}"),
    };

    // Compiling and running local `app` with `overlay.rewritten_args` succeeds using pm v2.
    let post_out = run_rustc(&overlay.rewritten_args, tmp.path());
    assert!(
        post_out.status.success(),
        "isolated overlay rustc failed:\n{}",
        String::from_utf8_lossy(&post_out.stderr)
    );
    let run_out = std::process::Command::new(&app_bin).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "136");

    // `pure_dep` was hydrated in-place with preserved mtime.
    assert!(read_stub_file(&pure_rlib).unwrap().is_none());
    assert_eq!(fs::read(&pure_rlib).unwrap(), pure_bytes);
    assert_eq!(
        fs::metadata(&pure_rlib).unwrap().modified().unwrap(),
        mtime_pure
    );

    // `dep_a`, `dep_b` (.rlib & .rmeta), and top-level alias `libdep_b.rlib` remain untouched
    // MRSTUB01 stubs with their original digests and mtimes.
    for (path, expected_mtime, expected_digest) in [
        (&dep_a_rlib, mtime_a_rlib, &old_a_rlib_digest),
        (&dep_a_rmeta, mtime_a_rmeta, &old_a_rmeta_digest),
        (&dep_b_rlib, mtime_b_rlib, &old_b_rlib_digest),
        (&dep_b_rmeta, mtime_b_rmeta, &old_b_rmeta_digest),
        (&top_level_dep_b_rlib, mtime_b_alias, &old_b_rlib_digest),
    ] {
        let stub = read_stub_file(path)
            .unwrap()
            .unwrap_or_else(|| panic!("{} must still be an untouched MRSTUB01 stub", path.display()));
        assert_eq!(&stub.digest, expected_digest);
        assert_eq!(
            fs::metadata(path).unwrap().modified().unwrap(),
            expected_mtime,
            "mtime changed on stub {}",
            path.display()
        );
    }

    // `DagStore` entries for `dep_a` and `dep_b` are completely unchanged.
    assert!(dag_store.is_shadow_tainted(&old_a_rlib_digest));
    assert!(dag_store.is_shadow_tainted(&old_a_rmeta_digest));
    assert!(dag_store.is_shadow_tainted(&old_b_rlib_digest));
    assert!(dag_store.is_shadow_tainted(&old_b_rmeta_digest));
    assert!(dag_store.load(&old_a_rlib_digest).unwrap().is_some());
    assert!(dag_store.load(&old_b_rlib_digest).unwrap().is_some());

    // Sibling remote consumer's `DagStore::resolve_transitive_closure` still succeeds cleanly
    // with zero `dag_closure_incomplete`.
    let sibling_resolved = dag_store
        .resolve_transitive_closure(
            &[DirectExtern {
                arg_idx: 0,
                attached_eq: false,
                prefix_with_eq: "dep_b=".to_string(),
                crate_name: "dep_b".to_string(),
                path: dep_b_rlib.clone(),
            }],
            &[SearchDir {
                path: deps_dir.clone(),
                idx: 0,
            }],
        )
        .expect("sibling consumer transitive closure must remain complete");
    assert!(sibling_resolved.has_shadow_tainted_inputs);
    assert!(sibling_resolved
        .files
        .iter()
        .any(|f| f.local_path == dep_b_rlib && f.digest == old_b_rlib_digest));
    assert!(sibling_resolved
        .files
        .iter()
        .any(|f| f.local_path == dep_a_rlib && f.digest == old_a_rlib_digest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13_e2e_isolated_local_rlib_producer_records_overlay_digest_and_no_host_recipe() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    let deps_dir = tmp.path().join("target/shardc/debug/deps");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&deps_dir).unwrap();

    let pm_path = deps_dir.join(proc_macro_filename("pm"));
    compile_proc_macro(&src_dir.join("pm_v1.rs"), PM_V1_SRC, &pm_path, tmp.path());

    let dep_b_src = src_dir.join("dep_b.rs");
    fs::write(
        &dep_b_src,
        "pub use pm::my_macro;\npub fn val_b() -> u32 { pm::my_macro!() }\n",
    )
    .unwrap();
    let dep_b_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "dep_b",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-222",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("pm={}", pm_path.display()),
        dep_b_src.to_str().unwrap(),
    ]);
    let dep_b_out = run_rustc(&dep_b_args, tmp.path());
    assert!(
        dep_b_out.status.success(),
        "dep_b compile failed:\n{}",
        String::from_utf8_lossy(&dep_b_out.stderr)
    );
    let dep_b_rlib = deps_dir.join("libdep_b-222.rlib");
    let dep_b_rmeta = deps_dir.join("libdep_b-222.rmeta");

    let config = isolated_client_config(tmp.path(), "http://127.0.0.1:1");
    let dag_store = DagStore::new(config.client_dag_dir());
    let (old_b_rlib_digest, old_b_rmeta_digest) = record_tainted_rlib_rmeta_pair(
        &dag_store,
        "dep_b",
        Path::new("rustc"),
        dep_b_args,
        tmp.path(),
        &deps_dir,
        filtered_client_env(),
        &dep_b_rlib,
        &dep_b_rmeta,
        &[],
    );

    // Replace `pm` on disk with `pm` v2 so overlay rebuild produces a new SVH/digest for `dep_b`.
    compile_proc_macro(&src_dir.join("pm_v2.rs"), PM_V2_SRC, &pm_path, tmp.path());

    let mtime_b_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_200);
    let mtime_b_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_210);
    let dep_b_rlib_bytes = fs::read(&dep_b_rlib).unwrap();
    let dep_b_rmeta_bytes = fs::read(&dep_b_rmeta).unwrap();
    write_stub_with_mtime(&dep_b_rlib, &dep_b_rlib_bytes, mtime_b_rlib);
    write_stub_with_mtime(&dep_b_rmeta, &dep_b_rmeta_bytes, mtime_b_rmeta);

    let local_lib_src = src_dir.join("lib.rs");
    fs::write(
        &local_lib_src,
        "pub fn combined() -> u32 { dep_b::val_b() + dep_b::my_macro!() }\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"local_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    let mut local_lib_args = vec_args(&[
        "--edition=2021",
        "--crate-name",
        "local_lib",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "extra-filename=-333",
        "--json=artifacts",
        "--error-format=json",
        "--out-dir",
        deps_dir.to_str().unwrap(),
        "-L",
        &format!("dependency={}", deps_dir.display()),
        "--extern",
        &format!("dep_b={}", dep_b_rlib.display()),
    ]);
    #[cfg(target_os = "linux")]
    {
        // Triggers local fallback right after `host_build_recipe` is computed on Linux.
        local_lib_args.push("-C".to_string());
        local_lib_args.push("split-debuginfo=unpacked".to_string());
    }
    local_lib_args.push(local_lib_src.to_str().unwrap().to_string());

    let mut client_env: HashMap<String, String> = filtered_client_env().into_iter().collect();
    client_env.insert("SHARDC_ENABLE_SHADOW_RECIPES".to_string(), "1".to_string());
    client_env.insert(
        "CARGO_MANIFEST_DIR".to_string(),
        tmp.path().to_string_lossy().into_owned(),
    );

    let wrap_out = run_wrap_with_env(
        &config,
        Path::new("rustc"),
        &local_lib_args,
        tmp.path(),
        &client_env,
    )
    .await
    .unwrap();
    assert_eq!(
        wrap_out.exit_code,
        0,
        "run_wrap_with_env local fallback failed:\n{}",
        String::from_utf8_lossy(&wrap_out.stderr)
    );

    let local_lib_rlib = deps_dir.join("liblocal_lib-333.rlib");
    assert!(local_lib_rlib.is_file());
    let emitted_digest = DagStore::hash_file(&local_lib_rlib).unwrap();

    // Emitted `.rlib`'s DAG entry records the overlay-rebuilt `dep_b` digest, NOT the untouched
    // remote shadow-tainted stub digest.
    let recorded_entries = dag_store
        .load(&emitted_digest)
        .unwrap()
        .expect("emitted local_lib .rlib must have a recorded DAG entry");
    let dep_b_edge = recorded_entries
        .iter()
        .find(|e| e.filename == "libdep_b-222.rlib")
        .expect("DAG entry must include libdep_b-222.rlib");
    assert_ne!(
        dep_b_edge.digest, old_b_rlib_digest,
        "local_lib DAG entry must record overlay-rebuilt digest, not untouched stub digest"
    );

    // No M13a host BuildRecipe may be recorded when compiled against an isolated overlay.
    assert!(
        dag_store.load_build_recipe(&emitted_digest).unwrap().is_none(),
        "local_lib compiled against overlay must NOT record a host BuildRecipe"
    );

    // `dep_b` stubs on disk remain untouched.
    assert_eq!(
        read_stub_file(&dep_b_rlib).unwrap().unwrap().digest,
        old_b_rlib_digest
    );
    assert_eq!(
        read_stub_file(&dep_b_rmeta).unwrap().unwrap().digest,
        old_b_rmeta_digest
    );
}
