fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/many_rusts.proto");
    tonic_prost_build::compile_protos("proto/many_rusts.proto")?;
    Ok(())
}
