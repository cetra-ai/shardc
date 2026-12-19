fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/shardc.proto");
    println!("cargo:rerun-if-changed=trampoline/pe_stub.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        // Match Linux/macOS 8 MiB main-thread stack reserve for ALL linked targets
        // (shardc.exe, `cargo test --lib`, `cargo test --bins`, and integration tests)
        // so unoptimized debug builds never hit Windows' 1 MiB default.
        // Note: `cargo:rustc-link-arg-tests` skips `--lib` unit tests (cargo#10937);
        // `cargo:rustc-link-arg` applies to all linked targets without affecting `.rlib`s.
        println!("cargo:rustc-link-arg=/STACK:8388608");

        if target_arch == "x86_64" {
            let target = std::env::var("TARGET")?;
            let out_dir = std::env::var("OUT_DIR")?;
            let rustc = std::env::var("RUSTC")?;
            let out_exe = std::path::PathBuf::from(out_dir).join("pe_trampoline.exe");

            let output = std::process::Command::new(&rustc)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .args([
                    "--crate-type=bin",
                    "--edition=2024",
                    "--target",
                    &target,
                    "-C",
                    "opt-level=z",
                    "-C",
                    "panic=abort",
                    "-C",
                    "debuginfo=0",
                    "-C",
                    "strip=symbols",
                    "-C",
                    "link-arg=/SUBSYSTEM:CONSOLE",
                    "-C",
                    "link-arg=/NODEFAULTLIB",
                    "-C",
                    "link-arg=/ENTRY:mainCRTStartup",
                    "-C",
                    "link-arg=/NOLOGO",
                    "-o",
                ])
                .arg(&out_exe)
                .arg("trampoline/pe_stub.rs")
                .output()?;

            if !output.status.success() {
                return Err(format!(
                    "failed to compile trampoline/pe_stub.rs (status {:?}):\nstdout: {}\nstderr: {}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }

            let bytes = std::fs::read(&out_exe)?;
            const MAX_TRAMPOLINE_BYTES: usize = 256 * 1024 - 4096 - 20;
            if bytes.len() < 64
                || !bytes.starts_with(b"MZ")
                || bytes.ends_with(b"SHARDC_PE_STUBV1")
                || bytes.len() > MAX_TRAMPOLINE_BYTES
            {
                return Err(format!(
                    "compiled pe_trampoline.exe failed validation (len={}, mz={}, ends_with_magic={})",
                    bytes.len(),
                    bytes.starts_with(b"MZ"),
                    bytes.ends_with(b"SHARDC_PE_STUBV1"),
                )
                .into());
            }
        }
    }
    tonic_prost_build::compile_protos("proto/shardc.proto")?;
    Ok(())
}
