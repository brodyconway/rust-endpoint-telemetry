use std::path::PathBuf;

fn main() {
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ebpf_manifest = manifest_dir
        .join("../../ebpf/endpoint-ebpf/Cargo.toml")
        .canonicalize()
        .expect("locate endpoint-ebpf manifest");

    let metadata = cargo_metadata::MetadataCommand::new()
        .manifest_path(&ebpf_manifest)
        .no_deps()
        .exec()
        .expect("read endpoint-ebpf metadata");

    let package = metadata
        .packages
        .into_iter()
        .find(|package| package.name.as_str() == "endpoint-ebpf")
        .expect("endpoint-ebpf package not found");

    let root_dir = package
        .manifest_path
        .parent()
        .expect("endpoint-ebpf manifest parent")
        .to_string();

    let package = aya_build::Package {
        name: "endpoint-ebpf",
        root_dir: &root_dir,
        ..Default::default()
    };

    aya_build::build_ebpf([package], aya_build::Toolchain::default())
        .expect("build endpoint-ebpf");

    println!("cargo:rerun-if-changed=../../ebpf/endpoint-ebpf/src");
    println!("cargo:rerun-if-changed=../../ebpf/endpoint-ebpf-common/src");
}
