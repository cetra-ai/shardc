#![cfg(unix)]

use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::config::{Config, SANDBOX_MODE_NONE};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES, ToolchainInfo};
use shardc::worker::erofs_store::{
    ErofsGcAction, ErofsPacker, ErofsToolchainStore, STUB_EROFS_FILENAME,
    canonical_toolchain_key, compute_toolchain_erofs_hash, is_valid_erofs_hash,
};
use shardc::worker::run_worker_with_erofs_store;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains, merge_toolchain_into};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

struct CountingMockPacker {
    calls: AtomicUsize,
}

impl CountingMockPacker {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ErofsPacker for CountingMockPacker {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
        anyhow::ensure!(
            source_dir.is_dir(),
            "mock packer expected existing directory, got {}",
            source_dir.display()
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        let payload = format!("mock-erofs:{}", source_dir.display());
        fs::write(output_file, payload.as_bytes())?;
        Ok(())
    }
}

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    exec_client: ExecutionServiceClient<Channel>,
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
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        let exec_client = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _owned_dir: owned_dir,
            coord_url,
            exec_client,
            coord_task: Some(coord_task),
        }
    }

    async fn wait_for_worker_registered(&mut self, worker_id: &str) {
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            let status = self
                .exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("get_cluster_status failed")
                .into_inner();
            if status.workers.iter().any(|w| w.worker_id == worker_id) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} to register; saw {:?}",
                status
                    .workers
                    .iter()
                    .map(|w| w.worker_id.as_str())
                    .collect::<Vec<_>>()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

struct LiveErofsWorker {
    _data_dir: TempDir,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for LiveErofsWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl LiveErofsWorker {
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        discovery_cache_file: PathBuf,
        erofs_store: Arc<ErofsToolchainStore>,
    ) -> Self {
        let data_dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(data_dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.worker.coordinator_url = coord_url.to_string();
        cfg.worker.worker_id = Some(worker_id.to_string());
        cfg.worker.max_concurrent_jobs = 2;
        cfg.worker.allow_root = true;
        cfg.worker.enable_cgu_sharding = false;
        cfg.worker.auto_install_toolchains = false;
        cfg.worker.sandbox_mode = SANDBOX_MODE_NONE.to_string();
        cfg.worker.discovery_cache_file = Some(discovery_cache_file);

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_erofs_store(&cfg, shutdown_rx, erofs_store).await
        });

        Self {
            _data_dir: data_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("live worker task panicked")
                .expect("live worker exited with error");
        }
    }
}

fn assert_mode_0444(path: &Path) {
    let mode = fs::metadata(path)
        .unwrap_or_else(|e| panic!("failed to stat {}: {e}", path.display()))
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o444,
        "expected 0444 permissions on {}, got {:o}",
        path.display(),
        mode & 0o777
    );
}

fn make_synthetic_toolchain(
    sysroot: &Path,
    rustup_name: &str,
    commit_hash: &str,
    targets: &[&str],
    cranelift: bool,
    clippy: bool,
) -> DiscoveredToolchain {
    let bin_dir = sysroot.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let rustc_bin = bin_dir.join("rustc");
    if !rustc_bin.exists() {
        fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();
    }
    DiscoveredToolchain {
        info: ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: commit_hash.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.0".to_string(),
            target_triples: targets.iter().map(|s| (*s).to_string()).collect(),
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: true,
            cranelift_supported: cranelift,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: clippy,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        },
        rustc_bin,
        clippy_bin: clippy.then(|| bin_dir.join("cargo-clippy")),
        rustdoc_bin: None,
        cgu_plugin_path: None,
        lld_bin: None,
        darwin_lld_bin: None,
        msvc_lld_bin: None,
        llvm_lib_path: None,
        rustup_toolchain_name: Some(rustup_name.to_string()),
    }
}

fn make_mkfs_erofs_shim(dir: &Path, log_path: &Path) -> PathBuf {
    let shim_path = dir.join("mkfs.erofs");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "$#" -ne 8 ]; then
    echo "expected 8 args, got $#" >&2
    exit 2
fi
if [ "$1" != "-zlz4hc" ] || [ "$2" != "-T" ] || [ "$3" != "0" ] || [ "$4" != "-U" ] || [ "$5" != "00000000-0000-0000-0000-000000000000" ] || [ "$6" != "--all-root" ]; then
    echo "unexpected mkfs.erofs flags: $*" >&2
    exit 3
fi
out="$7"
src="$8"
if [ ! -d "$src" ]; then
    echo "missing source dir: $src" >&2
    exit 4
fi
printf '%s\n' "$out" >> '{}'
printf 'shim-erofs:%s\n' "$src" > "$out"
"#,
        log_path.display()
    );
    fs::write(&shim_path, script.as_bytes()).unwrap();
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
    shim_path
}

fn run_prepack_cli(
    xdg_cfg: &Path,
    xdg_cache: &Path,
    kvm_data_dir: &Path,
    mkfs_shim: &Path,
    cache_file: &Path,
) -> Output {
    let mut cmd = Command::new(SHARDC_BIN);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("SHARDC_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("XDG_CONFIG_HOME", xdg_cfg)
        .env("XDG_CACHE_HOME", xdg_cache)
        .args([
            "worker",
            "--kvm-data-dir",
            kvm_data_dir.to_str().unwrap(),
            "--mkfs-erofs-path",
            mkfs_shim.to_str().unwrap(),
            "--discovery-cache-file",
            cache_file.to_str().unwrap(),
            "--prepack-erofs-toolchains",
        ])
        .output()
        .expect("failed to execute shardc worker --prepack-erofs-toolchains")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_e2e_worker_startup_packs_and_reuses_erofs_images_with_and_without_discovery_cache() {
    let discovered = discover_toolchains();
    assert!(
        !discovered.is_empty(),
        "test host must have at least one discoverable rustc toolchain"
    );
    let expected_unique_hashes: HashSet<String> =
        discovered.iter().map(compute_toolchain_erofs_hash).collect();

    let mut coord = TestCoordinator::start_http().await;
    let tmp = TempDir::new().unwrap();
    let toolchains_dir = tmp.path().join("kvm").join("toolchains");
    let discovery_cache_file = tmp.path().join("discovery-cache.json");
    let packer = Arc::new(CountingMockPacker::new());

    // 1. Cold start: discovery cache missing -> packs every discovered toolchain once + stub.erofs.
    let store1 = Arc::new(
        ErofsToolchainStore::with_packer(toolchains_dir.clone(), packer.clone()).unwrap(),
    );
    let w1 = LiveErofsWorker::spawn(
        &coord.coord_url,
        "w-b2-cold",
        discovery_cache_file.clone(),
        Arc::clone(&store1),
    );
    coord.wait_for_worker_registered("w-b2-cold").await;

    let calls_after_cold = packer.call_count();
    assert_eq!(
        calls_after_cold,
        expected_unique_hashes.len() + 1,
        "cold startup should pack each unique toolchain once plus stub.erofs"
    );
    let stub_path = toolchains_dir.join(STUB_EROFS_FILENAME);
    assert!(stub_path.is_file());
    assert_mode_0444(&stub_path);
    assert!(
        discovery_cache_file.is_file(),
        "cold worker discovery should populate discovery cache file"
    );
    for tc in &discovered {
        let key = canonical_toolchain_key(tc);
        let expected_hash = compute_toolchain_erofs_hash(tc);
        let img = store1
            .image_for_toolchain(&key)
            .unwrap_or_else(|| panic!("missing EROFS image registration for {key}"));
        assert_eq!(img.hash, expected_hash);
        assert!(img.path.is_file());
        assert_mode_0444(&img.path);
    }
    w1.shutdown().await;

    // 2. Warm restart WITH existing discovery cache: 0 new packer calls.
    let store2 = Arc::new(
        ErofsToolchainStore::with_packer(toolchains_dir.clone(), packer.clone()).unwrap(),
    );
    let w2 = LiveErofsWorker::spawn(
        &coord.coord_url,
        "w-b2-warm-cache",
        discovery_cache_file.clone(),
        Arc::clone(&store2),
    );
    coord.wait_for_worker_registered("w-b2-warm-cache").await;
    assert_eq!(
        packer.call_count(),
        calls_after_cold,
        "warm restart with discovery cache must reuse all pre-packed EROFS images with 0 packer calls"
    );
    for tc in &discovered {
        let key = canonical_toolchain_key(tc);
        let expected_hash = compute_toolchain_erofs_hash(tc);
        let img = store2.image_for_toolchain(&key).unwrap();
        assert_eq!(img.hash, expected_hash);
        assert!(img.path.is_file());
    }
    w2.shutdown().await;

    // 3. Restart WITH deleted discovery cache: still 0 new packer calls (0ms AMI reuse).
    fs::remove_file(&discovery_cache_file).unwrap();
    let store3 = Arc::new(
        ErofsToolchainStore::with_packer(toolchains_dir.clone(), packer.clone()).unwrap(),
    );
    let w3 = LiveErofsWorker::spawn(
        &coord.coord_url,
        "w-b2-no-cache",
        discovery_cache_file.clone(),
        Arc::clone(&store3),
    );
    coord.wait_for_worker_registered("w-b2-no-cache").await;
    assert_eq!(
        packer.call_count(),
        calls_after_cold,
        "restart without discovery cache must still reuse all EROFS images on disk with 0 packer calls"
    );
    assert!(
        discovery_cache_file.is_file(),
        "discovery cache should be regenerated on miss"
    );
    for tc in &discovered {
        let key = canonical_toolchain_key(tc);
        let expected_hash = compute_toolchain_erofs_hash(tc);
        let img = store3.image_for_toolchain(&key).unwrap();
        assert_eq!(img.hash, expected_hash);
        assert!(img.path.is_file());
    }
    w3.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_e2e_in_place_target_and_clippy_update_supersedes_image_and_gcs_on_unmount() {
    let tmp = TempDir::new().unwrap();
    let toolchains_dir = tmp.path().join("kvm").join("toolchains");
    let packer = Arc::new(CountingMockPacker::new());
    let store = ErofsToolchainStore::with_packer(toolchains_dir, packer.clone()).unwrap();

    let tc_name = "nightly-2026-10-10-x86_64-unknown-linux-gnu";
    let commit = "1111111111111111111111111111111111111111";
    let sysroot = tmp.path().join("sysroot-inplace");
    let tc_v1 = make_synthetic_toolchain(
        &sysroot,
        tc_name,
        commit,
        &["x86_64-unknown-linux-gnu"],
        false,
        false,
    );

    let out1 = store.ensure_packed_toolchain(&tc_v1).unwrap();
    assert!(out1.packed);
    let h1 = out1.image.hash.clone();
    assert_mode_0444(&out1.image.path);

    let guard1 = store.acquire_mount(&h1).unwrap();
    assert_eq!(store.active_mount_count(&h1), 1);
    let mut unmount_rx = store.subscribe_gc_unmounts();

    // In-place update adds a target + clippy_supported = true via merge_toolchain_into.
    let tc_delta = make_synthetic_toolchain(
        &sysroot,
        tc_name,
        commit,
        &["wasm32-unknown-unknown"],
        false,
        true,
    );
    let mut merged = vec![tc_v1];
    merge_toolchain_into(&mut merged, tc_delta);
    let tc_v2 = merged.into_iter().next().unwrap();
    assert!(tc_v2.info.clippy_supported);
    assert!(
        tc_v2
            .info
            .target_triples
            .contains(&"wasm32-unknown-unknown".to_string())
    );

    let out2 = store.ensure_packed_toolchain(&tc_v2).unwrap();
    let h2 = out2.image.hash.clone();
    assert_ne!(h1, h2);
    assert!(out2.packed);
    assert_eq!(out2.superseded_hash.as_deref(), Some(h1.as_str()));
    assert_eq!(
        out2.superseded_gc,
        Some(ErofsGcAction::PendingUnmount {
            hash: h1.clone(),
            active_mounts: 1,
        })
    );
    assert!(out2.image.path.is_file());
    assert_mode_0444(&out2.image.path);

    let notified_hash = tokio::time::timeout(Duration::from_secs(2), unmount_rx.recv())
        .await
        .expect("timed out waiting for proactive unmount notification")
        .expect("gc unmount broadcast channel closed");
    assert_eq!(notified_hash, h1);

    // While mounted, <hash1>.erofs stays on disk, rejects new mounts, and <hash2> is active.
    assert!(out1.image.path.is_file());
    assert_eq!(store.pending_gc_hashes(), vec![h1.clone()]);
    assert!(
        store.acquire_mount(&h1).is_err(),
        "pending_gc image must reject new mounts"
    );
    assert_eq!(store.image_for_toolchain(tc_name).unwrap().hash, h2);
    let guard2 = store.acquire_mount(&h2).unwrap();

    // Dropping the last mount on <hash1> unlinks it immediately while keeping <hash2>.
    drop(guard1);
    assert_eq!(store.active_mount_count(&h1), 0);
    assert!(
        !out1.image.path.exists(),
        "superseded image must be unlinked on last guard drop"
    );
    assert!(store.pending_gc_hashes().is_empty());
    assert!(store.image_by_hash(&h1).is_none());
    assert!(out2.image.path.is_file());

    drop(guard2);
    assert!(out2.image.path.is_file());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_e2e_m11d_dynamic_eviction_defers_unlink_until_vm_unmount_and_survives_reactivation() {
    let tmp = TempDir::new().unwrap();
    let toolchains_dir = tmp.path().join("kvm").join("toolchains");
    let packer = Arc::new(CountingMockPacker::new());
    let store = ErofsToolchainStore::with_packer(toolchains_dir, packer.clone()).unwrap();
    let mut unmount_rx = store.subscribe_gc_unmounts();

    // 1. Dynamic eviction with active mounts defers unlink until last mount guard drops.
    let tc_evict_name = "nightly-2026-10-11-x86_64-unknown-linux-gnu";
    let tc_evict = make_synthetic_toolchain(
        &tmp.path().join("sysroot-evict"),
        tc_evict_name,
        "2222222222222222222222222222222222222222",
        &["x86_64-unknown-linux-gnu"],
        false,
        false,
    );
    let out_evict = store.ensure_packed_toolchain(&tc_evict).unwrap();
    let h_evict = out_evict.image.hash.clone();

    let g1 = store.acquire_mount(&h_evict).unwrap();
    let g2 = store.acquire_mount(&h_evict).unwrap();
    assert_eq!(store.active_mount_count(&h_evict), 2);

    let eviction_action = store.mark_toolchain_evicted(tc_evict_name);
    assert_eq!(
        eviction_action,
        Some(ErofsGcAction::PendingUnmount {
            hash: h_evict.clone(),
            active_mounts: 2,
        })
    );
    let notified = tokio::time::timeout(Duration::from_secs(2), unmount_rx.recv())
        .await
        .expect("timed out waiting for eviction unmount broadcast")
        .unwrap();
    assert_eq!(notified, h_evict);
    assert!(store.image_for_toolchain(tc_evict_name).is_none());
    assert_eq!(store.pending_gc_hashes(), vec![h_evict.clone()]);
    assert!(store.acquire_mount(&h_evict).is_err());
    assert!(out_evict.image.path.is_file());

    drop(g1);
    assert_eq!(store.active_mount_count(&h_evict), 1);
    assert!(
        out_evict.image.path.is_file(),
        "image must stay on disk while 1 mount remains"
    );

    drop(g2);
    assert_eq!(store.active_mount_count(&h_evict), 0);
    assert!(
        !out_evict.image.path.exists(),
        "image must be unlinked once mount refcount reaches 0"
    );
    assert!(store.pending_gc_hashes().is_empty());
    assert!(store.image_by_hash(&h_evict).is_none());
    assert_eq!(store.mark_toolchain_evicted(tc_evict_name), None);

    // 2. Re-activation before last guard drop cancels pending_gc and preserves the image.
    let tc_react_name = "nightly-2026-10-12-x86_64-unknown-linux-gnu";
    let tc_react = make_synthetic_toolchain(
        &tmp.path().join("sysroot-reactivate"),
        tc_react_name,
        "3333333333333333333333333333333333333333",
        &["x86_64-unknown-linux-gnu"],
        true,
        false,
    );
    let out_react = store.ensure_packed_toolchain(&tc_react).unwrap();
    let h_react = out_react.image.hash.clone();
    let calls_before_reactivate = packer.call_count();

    let g_react = store.acquire_mount(&h_react).unwrap();
    assert_eq!(
        store.mark_toolchain_evicted(tc_react_name),
        Some(ErofsGcAction::PendingUnmount {
            hash: h_react.clone(),
            active_mounts: 1,
        })
    );
    let notified_react = tokio::time::timeout(Duration::from_secs(2), unmount_rx.recv())
        .await
        .expect("timed out waiting for reactivation unmount broadcast")
        .unwrap();
    assert_eq!(notified_react, h_react);
    assert_eq!(store.pending_gc_hashes(), vec![h_react.clone()]);

    // Re-install / re-activate the exact same toolchain while mount is still held.
    let reactivated = store.ensure_packed_toolchain(&tc_react).unwrap();
    assert!(!reactivated.packed);
    assert_eq!(reactivated.image.hash, h_react);
    assert_eq!(packer.call_count(), calls_before_reactivate);
    assert!(store.pending_gc_hashes().is_empty());
    assert_eq!(
        store.image_for_toolchain(tc_react_name).unwrap().hash,
        h_react
    );
    assert_eq!(store.active_mount_count(&h_react), 1);

    let g_react_2 = store.acquire_mount(&h_react).unwrap();
    drop(g_react);
    drop(g_react_2);
    assert_eq!(store.active_mount_count(&h_react), 0);
    assert!(
        out_react.image.path.is_file(),
        "reactivated image must survive guard drop without being unlinked"
    );
    let g_post = store.acquire_mount(&h_react).unwrap();
    drop(g_post);
}

#[test]
fn b2_e2e_cli_prepack_erofs_toolchains_runs_and_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    let xdg_cfg = tmp.path().join("xdg-cfg");
    let xdg_cache = tmp.path().join("xdg-cache");
    let kvm_data_dir = tmp.path().join("kvm-data");
    let cache_file = tmp.path().join("discovery-cache.json");
    let shim_log = tmp.path().join("mkfs-shim.log");
    fs::create_dir_all(&xdg_cfg).unwrap();
    fs::create_dir_all(&xdg_cache).unwrap();

    let shim = make_mkfs_erofs_shim(tmp.path(), &shim_log);

    // Run 1: packs N >= 1 toolchains + stub.erofs.
    let out1 = run_prepack_cli(&xdg_cfg, &xdg_cache, &kvm_data_dir, &shim, &cache_file);
    assert!(
        out1.status.success(),
        "first --prepack-erofs-toolchains failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out1.status.code(),
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);

    let toolchains_dir = kvm_data_dir.join("toolchains");
    let stub_path = toolchains_dir.join(STUB_EROFS_FILENAME);
    assert!(stub_path.is_file(), "stub.erofs must be created");
    assert_mode_0444(&stub_path);

    let packed_hashes: Vec<PathBuf> = fs::read_dir(&toolchains_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".erofs"))
                .is_some_and(is_valid_erofs_hash)
        })
        .collect();
    let n = packed_hashes.len();
    assert!(n >= 1, "expected at least 1 packed toolchain image, stdout={stdout1}");
    for path in &packed_hashes {
        assert_mode_0444(path);
    }
    assert!(
        stdout1.contains(&format!("{n} packed, 0 reused, 0 orphans removed")),
        "unexpected stdout on run 1: {stdout1}"
    );
    let shim_lines_run1 = fs::read_to_string(&shim_log).unwrap().lines().count();
    assert_eq!(
        shim_lines_run1,
        n + 1,
        "shim should be invoked once per unique toolchain plus stub.erofs"
    );

    // Run 2: idempotent 0ms reuse -> 0 packed, N reused, 0 shim invocations.
    let out2 = run_prepack_cli(&xdg_cfg, &xdg_cache, &kvm_data_dir, &shim, &cache_file);
    assert!(
        out2.status.success(),
        "second --prepack-erofs-toolchains failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out2.status.code(),
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains(&format!("0 packed, {n} reused, 0 orphans removed")),
        "expected idempotent 0 packed, {n} reused on run 2, got: {stdout2}"
    );
    let shim_lines_run2 = fs::read_to_string(&shim_log).unwrap().lines().count();
    assert_eq!(
        shim_lines_run2, shim_lines_run1,
        "second CLI run must not invoke mkfs.erofs shim"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_e2e_orphan_and_stale_tmp_cleanup_preserves_stub_and_active_images() {
    let discovered = discover_toolchains();
    assert!(
        !discovered.is_empty(),
        "test host must have at least one discoverable rustc toolchain"
    );
    let active_hashes: HashSet<String> =
        discovered.iter().map(compute_toolchain_erofs_hash).collect();

    let mut coord = TestCoordinator::start_http().await;
    let tmp = TempDir::new().unwrap();
    let toolchains_dir = tmp.path().join("kvm").join("toolchains");
    fs::create_dir_all(&toolchains_dir).unwrap();

    let orphan_hash = if active_hashes.contains(&"f".repeat(64)) {
        "e".repeat(64)
    } else {
        "f".repeat(64)
    };
    let stale_tmp = toolchains_dir.join(".tmp.999.1.erofs");
    let orphan_path = toolchains_dir.join(format!("{orphan_hash}.erofs"));
    let stub_path = toolchains_dir.join(STUB_EROFS_FILENAME);
    let unrelated_path = toolchains_dir.join("notes.txt");

    fs::write(&stale_tmp, b"stale-temp-payload").unwrap();
    fs::write(&orphan_path, b"orphan-erofs-payload").unwrap();
    fs::set_permissions(&orphan_path, fs::Permissions::from_mode(0o444)).unwrap();
    let stub_sentinel = b"preexisting-valid-stub-erofs";
    fs::write(&stub_path, stub_sentinel).unwrap();
    fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::write(&unrelated_path, b"keep-me").unwrap();

    let packer = Arc::new(CountingMockPacker::new());
    let store = Arc::new(
        ErofsToolchainStore::with_packer(toolchains_dir.clone(), packer.clone()).unwrap(),
    );
    let worker = LiveErofsWorker::spawn(
        &coord.coord_url,
        "w-b2-cleanup",
        tmp.path().join("discovery-cache.json"),
        Arc::clone(&store),
    );
    coord.wait_for_worker_registered("w-b2-cleanup").await;

    assert!(!stale_tmp.exists(), "stale .tmp.*.erofs must be swept");
    assert!(!orphan_path.exists(), "orphan <64-hex>.erofs must be unlinked");
    assert!(stub_path.is_file(), "stub.erofs must be preserved");
    assert_eq!(
        fs::read(&stub_path).unwrap(),
        stub_sentinel,
        "existing stub.erofs must not be overwritten"
    );
    assert!(
        unrelated_path.is_file(),
        "unrelated non-erofs files must be preserved"
    );
    assert_eq!(
        packer.call_count(),
        active_hashes.len(),
        "only active toolchains should be packed; preexisting stub.erofs must be reused"
    );
    for tc in &discovered {
        let key = canonical_toolchain_key(tc);
        let expected_hash = compute_toolchain_erofs_hash(tc);
        let img = store.image_for_toolchain(&key).unwrap();
        assert_eq!(img.hash, expected_hash);
        assert!(img.path.is_file());
        assert_mode_0444(&img.path);
    }

    worker.shutdown().await;
}
