fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/spacenetmon.rc");
    println!("cargo:rerun-if-changed=../../packaging/windows/spacenetmon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let resource = embed_resource::compile(
            "../../packaging/windows/spacenetmon.rc",
            embed_resource::ParamsIncludeDirs(&["../../packaging/windows"]),
        );
        let _ = resource.manifest_optional();
    }
}
