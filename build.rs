fn main() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    println!("cargo:rerun-if-changed=queries");
    println!("cargo:rerun-if-changed=schemas");
    plugin_toolkit_build::graphql::generate(
        manifest_dir.join("schemas"),
        manifest_dir.join("queries"),
    )
    .expect("unraid graphql codegen");
}
