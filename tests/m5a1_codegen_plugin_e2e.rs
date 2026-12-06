use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use many_rusts::client::wrap::format_cluster_status;
use many_rusts::config::Config;
use many_rusts::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use many_rusts::proto::execution_service_client::ExecutionServiceClient;
use many_rusts::proto::{ClusterStatus, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES};
use many_rusts::worker::codegen_plugin::{
    AssembleIpcBarrier, BarrierDecision, ENV_CGU_IPC_SOCKET, ENV_CGU_MODE, ENV_CGU_SENTINEL,
    ENV_CGU_SHARD, ENV_CGU_SHARD_DIR, IMPORTED_MANIFEST_FILENAME, SHARD_MANIFEST_FILENAME,
    ShardManifest, ShardManifestModule, cached_plugin_path, ensure_plugin_built,
    format_imported_manifest, is_nightly_release, parse_shard_manifest, plugin_filename,
    read_plugin_sentinel, sysroot_has_rustc_dev,
};
use many_rusts::worker::run_worker_with_shutdown;
use many_rusts::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};

fn find_nightly_with_rustc_dev() -> Option<DiscoveredToolchain> {
    discover_toolchains().into_iter().find(|tc| {
        is_nightly_release(&tc.info.rustc_release)
            && sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
    })
}

const SIX_SUBMODULE_LIB_SRC: &str = r#"
#[inline(never)]
pub(crate) fn root_helper(x: u64) -> u64 {
    x.wrapping_mul(3).wrapping_add(1)
}

mod m1 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::root_helper(x).wrapping_add(10)
    }
}

mod m2 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m1::f(x).wrapping_add(20)
    }
}

mod m3 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m2::f(x).wrapping_add(30)
    }
}

mod m4 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m3::f(x).wrapping_add(40)
    }
}

mod m5 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m4::f(x).wrapping_add(50)
    }
}

mod m6 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m5::f(x).wrapping_add(60)
    }
}

#[inline(never)]
pub fn compute(x: u64) -> u64 {
    m1::f(x)
        .wrapping_add(m2::f(x))
        .wrapping_add(m3::f(x))
        .wrapping_add(m4::f(x))
        .wrapping_add(m5::f(x))
        .wrapping_add(m6::f(x))
}
"#;

const SIX_SUBMODULE_BIN_SRC: &str = r#"
#[inline(never)]
fn root_helper(x: u64) -> u64 {
    x.wrapping_mul(3).wrapping_add(1)
}

mod m1 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::root_helper(x).wrapping_add(10)
    }
}

mod m2 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m1::f(x).wrapping_add(20)
    }
}

mod m3 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m2::f(x).wrapping_add(30)
    }
}

mod m4 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m3::f(x).wrapping_add(40)
    }
}

mod m5 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m4::f(x).wrapping_add(50)
    }
}

mod m6 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m5::f(x).wrapping_add(60)
    }
}

fn main() {
    let total = m1::f(5)
        .wrapping_add(m2::f(5))
        .wrapping_add(m3::f(5))
        .wrapping_add(m4::f(5))
        .wrapping_add(m5::f(5))
        .wrapping_add(m6::f(5));
    println!("{total}");
}
"#;

fn codegen_backend_arg(plugin_path: &Path) -> String {
    format!("codegen-backend={}", plugin_path.display())
}

struct ShardInvocation<'a> {
    rustc_bin: &'a Path,
    plugin_path: &'a Path,
    shard_idx: usize,
    shard_total: usize,
    shard_dir: &'a Path,
    out_dir: &'a Path,
    sentinel_path: &'a Path,
    extra_args: &'a [&'a str],
}

async fn run_rustc_shard(inv: ShardInvocation<'_>) -> ShardManifest {
    fs::create_dir_all(inv.shard_dir).unwrap();
    fs::create_dir_all(inv.out_dir).unwrap();

    let output = Command::new(inv.rustc_bin)
        .args(inv.extra_args)
        .arg("-Z")
        .arg(codegen_backend_arg(inv.plugin_path))
        .arg("--out-dir")
        .arg(inv.out_dir)
        .env(ENV_CGU_MODE, "shard")
        .env(ENV_CGU_SHARD, format!("{}/{}", inv.shard_idx, inv.shard_total))
        .env(ENV_CGU_SHARD_DIR, inv.shard_dir)
        .env(ENV_CGU_SENTINEL, inv.sentinel_path)
        .output()
        .await
        .expect("failed to execute rustc in shard mode");

    assert!(
        output.status.success(),
        "rustc shard {}/{} failed (status={}):\nstderr={}\nsentinel={:?}",
        inv.shard_idx,
        inv.shard_total,
        output.status,
        String::from_utf8_lossy(&output.stderr),
        read_plugin_sentinel(inv.sentinel_path),
    );
    assert_eq!(
        read_plugin_sentinel(inv.sentinel_path),
        None,
        "unexpected plugin sentinel on successful shard {}/{}",
        inv.shard_idx,
        inv.shard_total
    );

    let manifest_path = inv.shard_dir.join(SHARD_MANIFEST_FILENAME);
    let manifest_text = fs::read_to_string(&manifest_path).unwrap_or_else(|e| {
        panic!(
            "missing shard manifest at {}: {e}",
            manifest_path.display()
        )
    });
    let manifest = parse_shard_manifest(&manifest_text).expect("shard manifest should parse");
    assert_eq!(manifest.shard_index, inv.shard_idx);
    assert_eq!(manifest.shard_total, inv.shard_total);
    manifest
}

fn stage_imported_shards(shards: &[(&Path, &ShardManifest)], assemble_shard_dir: &Path) {
    fs::create_dir_all(assemble_shard_dir).unwrap();
    let mut imported_modules: Vec<ShardManifestModule> = Vec::new();

    for (src_dir, manifest) in shards {
        for m in &manifest.modules {
            fs::copy(
                src_dir.join(&m.object_filename),
                assemble_shard_dir.join(&m.object_filename),
            )
            .expect("copying shard object file should succeed");
            if let Some(ref asm) = m.global_asm_filename {
                fs::copy(src_dir.join(asm), assemble_shard_dir.join(asm))
                    .expect("copying shard global_asm file should succeed");
            }
            if let Some(ref dwo) = m.dwarf_filename {
                fs::copy(src_dir.join(dwo), assemble_shard_dir.join(dwo))
                    .expect("copying shard dwarf file should succeed");
            }
            imported_modules.push(m.clone());
        }
    }

    let imported_manifest = format_imported_manifest(&imported_modules);
    fs::write(
        assemble_shard_dir.join(IMPORTED_MANIFEST_FILENAME),
        imported_manifest.as_bytes(),
    )
    .expect("writing imported_manifest.tsv should succeed");
}

struct AssembleInvocation<'a> {
    rustc_bin: &'a Path,
    plugin_path: &'a Path,
    shard_total: usize,
    shard_dir: &'a Path,
    out_dir: &'a Path,
    socket_path: &'a Path,
    sentinel_path: &'a Path,
    decision: BarrierDecision,
    timeout: Duration,
    extra_args: &'a [&'a str],
}

async fn run_rustc_assemble(inv: AssembleInvocation<'_>) -> Output {
    fs::create_dir_all(inv.shard_dir).unwrap();
    fs::create_dir_all(inv.out_dir).unwrap();

    let barrier = AssembleIpcBarrier::bind(inv.socket_path.to_path_buf())
        .expect("binding AssembleIpcBarrier should succeed");
    let (decision_tx, decision_rx) = oneshot::channel();
    let barrier_task = tokio::spawn(barrier.wait_and_respond(decision_rx));

    let mut cmd = Command::new(inv.rustc_bin);
    cmd.args(inv.extra_args)
        .arg("-Z")
        .arg(codegen_backend_arg(inv.plugin_path))
        .arg("--out-dir")
        .arg(inv.out_dir)
        .env(ENV_CGU_MODE, "assemble")
        .env(ENV_CGU_SHARD, format!("0/{}", inv.shard_total))
        .env(ENV_CGU_SHARD_DIR, inv.shard_dir)
        .env(ENV_CGU_IPC_SOCKET, inv.socket_path)
        .env(ENV_CGU_SENTINEL, inv.sentinel_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd.spawn().expect("failed to spawn rustc in assemble mode");
    let _ = decision_tx.send(inv.decision);

    let output = tokio::time::timeout(inv.timeout, child.wait_with_output())
        .await
        .expect("rustc assemble timed out")
        .expect("waiting on rustc assemble failed");

    barrier_task
        .await
        .expect("IPC barrier task panicked")
        .expect("IPC barrier wait_and_respond failed");

    output
}

#[tokio::test]
async fn e2e_nightly_plugin_shards_rlib_and_bin_across_different_plugin_paths_and_links_with_stock_rustc()
 {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_nightly_plugin_shards_rlib_and_bin_across_different_plugin_paths_and_links_with_stock_rustc: no nightly toolchain with rustc-dev found"
        );
        return;
    };

    let dir = TempDir::new().unwrap();
    let dir_a = dir.path().join("plugins_a");
    let dir_b = dir.path().join("plugins_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    // 1. Build embedded plugin into dir_a and verify cache hit on second call.
    let plugin_a = ensure_plugin_built(
        &dir_a,
        &tc.rustc_bin,
        &tc.info.rustc_release,
        &tc.info.commit_hash,
        &tc.info.host_triple,
    )
    .expect("ensure_plugin_built should not error")
    .expect("nightly with rustc-dev must produce a compiled plugin");
    assert!(plugin_a.is_file());

    let plugin_a_cached = ensure_plugin_built(
        &dir_a,
        &tc.rustc_bin,
        &tc.info.rustc_release,
        &tc.info.commit_hash,
        &tc.info.host_triple,
    )
    .expect("cached ensure_plugin_built should not error");
    assert_eq!(plugin_a_cached.as_ref(), Some(&plugin_a));

    // Copy plugin to a differently-named path under dir_b.
    let plugin_b = dir_b.join(format!("renamed-{}", plugin_filename()));
    fs::copy(&plugin_a, &plugin_b).expect("copying plugin to dir_b should succeed");

    // 2. 3-shard (K=3) compilation of a 6-submodule library with opt-level=3 + lto=off + embed-bitcode=no.
    let lib_src = dir.path().join("mylib.rs");
    fs::write(&lib_src, SIX_SUBMODULE_LIB_SRC).unwrap();
    let lib_src_str = lib_src.to_str().unwrap();

    let opt3_args = [
        "--edition",
        "2021",
        "--crate-name",
        "mylib_opt3",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "opt-level=3",
        "-C",
        "lto=off",
        "-C",
        "codegen-units=6",
        "-C",
        "embed-bitcode=no",
        lib_src_str,
    ];

    let shard1_dir = dir.path().join("opt3_s1");
    let shard2_dir = dir.path().join("opt3_s2");
    let shard0_dir = dir.path().join("opt3_s0");
    let out1_dir = dir.path().join("opt3_out1");
    let out2_dir = dir.path().join("opt3_out2");
    let out0_dir = dir.path().join("opt3_out0");
    let sentinel = dir.path().join("opt3.sentinel");

    // Shard 1/3 uses dir_b plugin; Shard 2/3 uses dir_a plugin.
    let m1 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_b,
        shard_idx: 1,
        shard_total: 3,
        shard_dir: &shard1_dir,
        out_dir: &out1_dir,
        sentinel_path: &sentinel,
        extra_args: &opt3_args,
    })
    .await;
    let m2 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_a,
        shard_idx: 2,
        shard_total: 3,
        shard_dir: &shard2_dir,
        out_dir: &out2_dir,
        sentinel_path: &sentinel,
        extra_args: &opt3_args,
    })
    .await;

    assert!(
        !m1.modules.is_empty(),
        "expected shard 1/3 to produce >= 1 module, got {:?}",
        m1.modules
    );
    assert!(
        !m2.modules.is_empty(),
        "expected shard 2/3 to produce >= 1 module, got {:?}",
        m2.modules
    );
    assert_eq!(m1.all_cgu_names, m2.all_cgu_names);
    assert!(
        !out1_dir.join("libmylib_opt3.rlib").exists(),
        "shard 1/3 must not run link"
    );
    assert!(
        !out2_dir.join("libmylib_opt3.rlib").exists(),
        "shard 2/3 must not run link"
    );

    stage_imported_shards(&[(&shard1_dir, &m1), (&shard2_dir, &m2)], &shard0_dir);
    let ipc_sock = dir.path().join("ipc.sock");
    let out = run_rustc_assemble(AssembleInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_a,
        shard_total: 3,
        shard_dir: &shard0_dir,
        out_dir: &out0_dir,
        socket_path: &ipc_sock,
        sentinel_path: &sentinel,
        decision: BarrierDecision::Ready,
        timeout: Duration::from_secs(60),
        extra_args: &opt3_args,
    })
    .await;
    assert!(
        out.status.success(),
        "opt-level=3 shard 0/3 assemble failed:\nstderr={}\nsentinel={:?}",
        String::from_utf8_lossy(&out.stderr),
        read_plugin_sentinel(&sentinel)
    );
    let rlib_opt3 = out0_dir.join("libmylib_opt3.rlib");
    let rmeta_opt3 = out0_dir.join("libmylib_opt3.rmeta");
    assert!(rlib_opt3.is_file(), "missing assembled {}", rlib_opt3.display());
    assert!(
        rmeta_opt3.is_file(),
        "missing assembled {}",
        rmeta_opt3.display()
    );

    // 3. Downstream consumer compiled with STOCK nightly rustc (no -Z codegen-backend).
    let consumer_src = dir.path().join("consumer.rs");
    fs::write(
        &consumer_src,
        "fn main() {\n    let v = mylib_opt3::compute(5);\n    assert_eq!(v, 656);\n    println!(\"{v}\");\n}\n",
    )
    .unwrap();

    // Check metadata compatibility against lib*.rmeta first.
    let meta_check_dir = dir.path().join("consumer_meta");
    fs::create_dir_all(&meta_check_dir).unwrap();
    let meta_check = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021", "--emit=metadata", "--crate-name", "consumer_check"])
        .arg("--extern")
        .arg(format!("mylib_opt3={}", rmeta_opt3.display()))
        .arg("--out-dir")
        .arg(&meta_check_dir)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert!(
        meta_check.status.success(),
        "stock rustc metadata check against assembled .rmeta failed:\n{}",
        String::from_utf8_lossy(&meta_check.stderr)
    );

    // Full link and execute against lib*.rlib.
    let consumer_bin = dir.path().join("consumer_opt3");
    let link_out = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021", "--crate-name", "consumer_opt3"])
        .arg("--extern")
        .arg(format!("mylib_opt3={}", rlib_opt3.display()))
        .arg("-o")
        .arg(&consumer_bin)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert!(
        link_out.status.success(),
        "stock rustc link against assembled .rlib failed:\n{}",
        String::from_utf8_lossy(&link_out.stderr)
    );
    let exec_out = Command::new(&consumer_bin).output().await.unwrap();
    assert!(exec_out.status.success());
    assert_eq!(String::from_utf8_lossy(&exec_out.stdout).trim(), "656");

    // 4. Also test opt-level=0 (without -C lto=off) on the 6-submodule library.
    let opt0_args = [
        "--edition",
        "2021",
        "--crate-name",
        "mylib_opt0",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "opt-level=0",
        "-C",
        "codegen-units=6",
        lib_src_str,
    ];
    let opt0_s1 = dir.path().join("opt0_s1");
    let opt0_s2 = dir.path().join("opt0_s2");
    let opt0_s0 = dir.path().join("opt0_s0");
    let opt0_o1 = dir.path().join("opt0_o1");
    let opt0_o2 = dir.path().join("opt0_o2");
    let opt0_o0 = dir.path().join("opt0_o0");

    let om1 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_a,
        shard_idx: 1,
        shard_total: 3,
        shard_dir: &opt0_s1,
        out_dir: &opt0_o1,
        sentinel_path: &sentinel,
        extra_args: &opt0_args,
    })
    .await;
    let om2 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_b,
        shard_idx: 2,
        shard_total: 3,
        shard_dir: &opt0_s2,
        out_dir: &opt0_o2,
        sentinel_path: &sentinel,
        extra_args: &opt0_args,
    })
    .await;
    assert!(!om1.modules.is_empty());
    assert!(!om2.modules.is_empty());
    stage_imported_shards(&[(&opt0_s1, &om1), (&opt0_s2, &om2)], &opt0_s0);
    let opt0_sock = dir.path().join("opt0.sock");
    let opt0_out = run_rustc_assemble(AssembleInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_a,
        shard_total: 3,
        shard_dir: &opt0_s0,
        out_dir: &opt0_o0,
        socket_path: &opt0_sock,
        sentinel_path: &sentinel,
        decision: BarrierDecision::Ready,
        timeout: Duration::from_secs(60),
        extra_args: &opt0_args,
    })
    .await;
    assert!(
        opt0_out.status.success(),
        "opt-level=0 shard 0/3 assemble failed:\n{}",
        String::from_utf8_lossy(&opt0_out.stderr)
    );
    let rlib_opt0 = opt0_o0.join("libmylib_opt0.rlib");
    assert!(rlib_opt0.is_file());

    let consumer0_src = dir.path().join("consumer0.rs");
    fs::write(
        &consumer0_src,
        "fn main() {\n    println!(\"{}\", mylib_opt0::compute(5));\n}\n",
    )
    .unwrap();
    let consumer0_bin = dir.path().join("consumer_opt0");
    let link0 = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021"])
        .arg("--extern")
        .arg(format!("mylib_opt0={}", rlib_opt0.display()))
        .arg("-o")
        .arg(&consumer0_bin)
        .arg(&consumer0_src)
        .output()
        .await
        .unwrap();
    assert!(link0.status.success());
    let exec0 = Command::new(&consumer0_bin).output().await.unwrap();
    assert!(exec0.status.success());
    assert_eq!(String::from_utf8_lossy(&exec0.stdout).trim(), "656");

    // 5. Also test --crate-type bin sharded execution + running the resulting binary.
    let bin_src = dir.path().join("mybin.rs");
    fs::write(&bin_src, SIX_SUBMODULE_BIN_SRC).unwrap();
    let bin_src_str = bin_src.to_str().unwrap();
    let bin_args = [
        "--edition",
        "2021",
        "--crate-name",
        "sharded_bin",
        "--crate-type",
        "bin",
        "-C",
        "opt-level=3",
        "-C",
        "lto=off",
        "-C",
        "codegen-units=6",
        "-C",
        "embed-bitcode=no",
        bin_src_str,
    ];
    let bin_s1 = dir.path().join("bin_s1");
    let bin_s2 = dir.path().join("bin_s2");
    let bin_s0 = dir.path().join("bin_s0");
    let bin_o1 = dir.path().join("bin_o1");
    let bin_o2 = dir.path().join("bin_o2");
    let bin_o0 = dir.path().join("bin_o0");

    let bm1 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_b,
        shard_idx: 1,
        shard_total: 3,
        shard_dir: &bin_s1,
        out_dir: &bin_o1,
        sentinel_path: &sentinel,
        extra_args: &bin_args,
    })
    .await;
    let bm2 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_a,
        shard_idx: 2,
        shard_total: 3,
        shard_dir: &bin_s2,
        out_dir: &bin_o2,
        sentinel_path: &sentinel,
        extra_args: &bin_args,
    })
    .await;
    assert!(!bm1.modules.is_empty());
    assert!(!bm2.modules.is_empty());
    stage_imported_shards(&[(&bin_s1, &bm1), (&bin_s2, &bm2)], &bin_s0);
    let bin_sock = dir.path().join("bin.sock");
    let bin_out = run_rustc_assemble(AssembleInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin_a,
        shard_total: 3,
        shard_dir: &bin_s0,
        out_dir: &bin_o0,
        socket_path: &bin_sock,
        sentinel_path: &sentinel,
        decision: BarrierDecision::Ready,
        timeout: Duration::from_secs(60),
        extra_args: &bin_args,
    })
    .await;
    assert!(
        bin_out.status.success(),
        "--crate-type bin shard 0/3 assemble failed:\n{}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let assembled_bin = bin_o0.join("sharded_bin");
    assert!(
        assembled_bin.is_file(),
        "missing assembled binary {}",
        assembled_bin.display()
    );
    let run_bin = Command::new(&assembled_bin).output().await.unwrap();
    assert!(run_bin.status.success());
    assert_eq!(String::from_utf8_lossy(&run_bin.stdout).trim(), "656");
}

#[tokio::test]
async fn e2e_nightly_plugin_handles_empty_shard_when_cgus_less_than_k() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_nightly_plugin_handles_empty_shard_when_cgus_less_than_k: no nightly toolchain with rustc-dev found"
        );
        return;
    };

    let dir = TempDir::new().unwrap();
    let plugins_dir = dir.path().join("plugins");
    let plugin = ensure_plugin_built(
        &plugins_dir,
        &tc.rustc_bin,
        &tc.info.rustc_release,
        &tc.info.commit_hash,
        &tc.info.host_triple,
    )
    .expect("ensure_plugin_built should not error")
    .expect("nightly with rustc-dev must produce a compiled plugin");

    let tiny_src = dir.path().join("tiny.rs");
    fs::write(&tiny_src, "pub fn tiny(x: u32) -> u32 { x.wrapping_add(1) }\n").unwrap();
    let tiny_args = [
        "--edition",
        "2021",
        "--crate-name",
        "tiny_lib",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "opt-level=0",
        "-C",
        "codegen-units=1",
        tiny_src.to_str().unwrap(),
    ];

    let s1 = dir.path().join("s1");
    let s2 = dir.path().join("s2");
    let s0 = dir.path().join("s0");
    let o1 = dir.path().join("o1");
    let o2 = dir.path().join("o2");
    let o0 = dir.path().join("o0");
    let sentinel = dir.path().join("tiny.sentinel");

    let m1 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin,
        shard_idx: 1,
        shard_total: 3,
        shard_dir: &s1,
        out_dir: &o1,
        sentinel_path: &sentinel,
        extra_args: &tiny_args,
    })
    .await;
    let m2 = run_rustc_shard(ShardInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin,
        shard_idx: 2,
        shard_total: 3,
        shard_dir: &s2,
        out_dir: &o2,
        sentinel_path: &sentinel,
        extra_args: &tiny_args,
    })
    .await;

    assert_eq!(m1.all_cgu_names.len(), 1, "expected 1 CGU for tiny lib");
    assert_eq!(m2.all_cgu_names.len(), 1, "expected 1 CGU for tiny lib");
    assert!(
        m1.modules.is_empty(),
        "shard 1/3 should be empty for 1-CGU crate, got {:?}",
        m1.modules
    );
    assert!(
        m2.modules.is_empty(),
        "shard 2/3 should be empty for 1-CGU crate, got {:?}",
        m2.modules
    );

    stage_imported_shards(&[(&s1, &m1), (&s2, &m2)], &s0);
    let sock = dir.path().join("tiny.sock");
    let assemble_out = run_rustc_assemble(AssembleInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin,
        shard_total: 3,
        shard_dir: &s0,
        out_dir: &o0,
        socket_path: &sock,
        sentinel_path: &sentinel,
        decision: BarrierDecision::Ready,
        timeout: Duration::from_secs(60),
        extra_args: &tiny_args,
    })
    .await;
    assert!(
        assemble_out.status.success(),
        "1-CGU assemble failed:\n{}",
        String::from_utf8_lossy(&assemble_out.stderr)
    );
    assert!(o0.join("libtiny_lib.rlib").is_file());
}

#[tokio::test]
async fn e2e_nightly_plugin_abort_and_cgu_mismatch_write_sentinel_and_fail_cleanly() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_nightly_plugin_abort_and_cgu_mismatch_write_sentinel_and_fail_cleanly: no nightly toolchain with rustc-dev found"
        );
        return;
    };

    let dir = TempDir::new().unwrap();
    let plugins_dir = dir.path().join("plugins");
    let plugin = ensure_plugin_built(
        &plugins_dir,
        &tc.rustc_bin,
        &tc.info.rustc_release,
        &tc.info.commit_hash,
        &tc.info.host_triple,
    )
    .expect("ensure_plugin_built should not error")
    .expect("nightly with rustc-dev must produce a compiled plugin");

    // Test A: ABORT via IPC barrier writes sentinel and fails without producing .rlib.
    let abort_src = dir.path().join("abort_lib.rs");
    fs::write(&abort_src, SIX_SUBMODULE_LIB_SRC).unwrap();
    let abort_shard_dir = dir.path().join("abort_s0");
    let abort_out_dir = dir.path().join("abort_o0");
    let abort_sentinel = dir.path().join("abort.sentinel");
    let abort_sock = dir.path().join("abort.sock");
    let abort_args = [
        "--edition",
        "2021",
        "--crate-name",
        "abort_lib",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "opt-level=0",
        "-C",
        "codegen-units=4",
        abort_src.to_str().unwrap(),
    ];

    let abort_out = run_rustc_assemble(AssembleInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin,
        shard_total: 2,
        shard_dir: &abort_shard_dir,
        out_dir: &abort_out_dir,
        socket_path: &abort_sock,
        sentinel_path: &abort_sentinel,
        decision: BarrierDecision::Abort("shard 1 disconnected".to_string()),
        timeout: Duration::from_secs(30),
        extra_args: &abort_args,
    })
    .await;

    assert!(
        !abort_out.status.success(),
        "assemble after ABORT must exit non-zero"
    );
    let sentinel_msg =
        read_plugin_sentinel(&abort_sentinel).expect("ABORT must write MANY_RUSTS_CGU_SENTINEL");
    assert!(
        sentinel_msg.contains("shard 1 disconnected"),
        "expected sentinel to contain 'shard 1 disconnected', got {sentinel_msg:?}"
    );
    assert!(
        !abort_out_dir.join("libabort_lib.rlib").exists(),
        "aborted assemble must not produce final .rlib"
    );

    // Test B: Missing CGU mismatch (4-submodule crate with -C codegen-units=4, READY + empty imported_manifest.tsv).
    let mismatch_src = dir.path().join("mismatch_lib.rs");
    fs::write(
        &mismatch_src,
        r#"
mod a {
    #[inline(never)]
    pub fn fa(x: u32) -> u32 { x.wrapping_add(1) }
}
mod b {
    #[inline(never)]
    pub fn fb(x: u32) -> u32 { super::a::fa(x).wrapping_add(2) }
}
mod c {
    #[inline(never)]
    pub fn fc(x: u32) -> u32 { super::b::fb(x).wrapping_add(3) }
}
mod d {
    #[inline(never)]
    pub fn fd(x: u32) -> u32 { super::c::fc(x).wrapping_add(4) }
}
pub fn run(x: u32) -> u32 { d::fd(x) }
"#,
    )
    .unwrap();

    let mismatch_shard_dir = dir.path().join("mismatch_s0");
    fs::create_dir_all(&mismatch_shard_dir).unwrap();
    fs::write(
        mismatch_shard_dir.join(IMPORTED_MANIFEST_FILENAME),
        format_imported_manifest(&[]).as_bytes(),
    )
    .unwrap();
    let mismatch_out_dir = dir.path().join("mismatch_o0");
    let mismatch_sentinel = dir.path().join("mismatch.sentinel");
    let mismatch_sock = dir.path().join("mismatch.sock");
    let mismatch_args = [
        "--edition",
        "2021",
        "--crate-name",
        "mismatch_lib",
        "--crate-type",
        "lib",
        "--emit=dep-info,metadata,link",
        "-C",
        "opt-level=0",
        "-C",
        "codegen-units=4",
        mismatch_src.to_str().unwrap(),
    ];

    let mismatch_out = run_rustc_assemble(AssembleInvocation {
        rustc_bin: &tc.rustc_bin,
        plugin_path: &plugin,
        shard_total: 2,
        shard_dir: &mismatch_shard_dir,
        out_dir: &mismatch_out_dir,
        socket_path: &mismatch_sock,
        sentinel_path: &mismatch_sentinel,
        decision: BarrierDecision::Ready,
        timeout: Duration::from_secs(30),
        extra_args: &mismatch_args,
    })
    .await;

    assert!(
        !mismatch_out.status.success(),
        "assemble with missing CGUs must exit non-zero"
    );
    let mismatch_msg = read_plugin_sentinel(&mismatch_sentinel)
        .expect("CGU mismatch must write MANY_RUSTS_CGU_SENTINEL");
    assert!(
        mismatch_msg.contains("CGU set mismatch"),
        "expected sentinel to report CGU set mismatch, got {mismatch_msg:?}"
    );
    assert!(
        !mismatch_out_dir.join("libmismatch_lib.rlib").exists(),
        "mismatched assemble must not produce final .rlib"
    );
}

struct TestCoordinator {
    _coord_dir: TempDir,
    _state: Arc<CoordinatorState>,
    coord_url: String,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        self.coord_task.abort();
    }
}

impl TestCoordinator {
    async fn start() -> Self {
        let coord_dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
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
            _coord_dir: coord_dir,
            _state: state,
            coord_url,
            exec_client,
            coord_task,
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }
}

#[tokio::test]
async fn e2e_worker_compiles_nightly_plugin_in_background_and_advertises_cgu_sharding_supported() {
    let Some(_tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_worker_compiles_nightly_plugin_in_background_and_advertises_cgu_sharding_supported: no nightly toolchain with rustc-dev found"
        );
        return;
    };

    let mut coord = TestCoordinator::start().await;

    let worker_dir = TempDir::new().unwrap();
    let mut worker_cfg = Config {
        data_dir: Some(worker_dir.path().to_path_buf()),
        ..Config::default()
    };
    worker_cfg.worker.coordinator_url = coord.coord_url.clone();
    worker_cfg.worker.worker_id = Some("m5a1-nightly-worker".to_string());
    worker_cfg.worker.max_concurrent_jobs = 2;
    worker_cfg.worker.allow_root = true;
    worker_cfg.worker.enable_cgu_sharding = true;
    worker_cfg.worker.auto_install_toolchains = false;

    let plugins_dir = worker_cfg.worker_codegen_plugins_dir();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let worker_task =
        tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        let st = coord.status().await;
        if let Some(worker) = st.workers.first()
            && worker.toolchains.iter().any(|tc| {
                is_nightly_release(&tc.rustc_release) && tc.cgu_sharding_supported
            })
        {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker to advertise cgu_sharding_supported=true; last status: {:?}",
            st
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let nightly_tc = status.workers[0]
        .toolchains
        .iter()
        .find(|tc| is_nightly_release(&tc.rustc_release) && tc.cgu_sharding_supported)
        .expect("expected advertised nightly toolchain with cgu_sharding_supported=true");

    let expected_plugin = cached_plugin_path(
        &plugins_dir,
        &nightly_tc.commit_hash,
        &nightly_tc.host_triple,
    );
    assert!(
        expected_plugin.is_file(),
        "expected cached plugin file at {}",
        expected_plugin.display()
    );

    let rendered = format_cluster_status(&coord.coord_url, &status);
    assert!(
        rendered.contains("cgu-shard"),
        "expected format_cluster_status to include 'cgu-shard', got:\n{rendered}"
    );

    let _ = shutdown_tx.send(());
    worker_task
        .await
        .expect("worker task panicked")
        .expect("worker task exited with error");
}
