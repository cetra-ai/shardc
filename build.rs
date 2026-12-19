fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/shardc.proto");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Match Linux/macOS 8 MiB main-thread stack reserve for ALL linked targets
        // (shardc.exe, `cargo test --lib`, `cargo test --bins`, and integration tests)
        // so unoptimized debug builds never hit Windows' 1 MiB default.
        // Note: `cargo:rustc-link-arg-tests` skips `--lib` unit tests (cargo#10937);
        // `cargo:rustc-link-arg` applies to all linked targets without affecting `.rlib`s.
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
    tonic_prost_build::compile_protos("proto/shardc.proto")?;
    Ok(())
}
