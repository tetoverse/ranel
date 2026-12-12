use std::path::PathBuf;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let p = PathBuf::from(out_dir);
            for anc in p.ancestors() {
                if matches!(
                    anc.file_name().and_then(|s| s.to_str()),
                    Some("release") | Some("debug")
                ) {
                    println!("cargo:rustc-link-search=native={}", anc.display());
                    break;
                }
            }
        }
        println!("cargo:rustc-link-arg=/ENTRY:mainCRTStartup");
        println!("cargo:rustc-link-arg=/SUBSYSTEM:CONSOLE");
        println!("cargo:rustc-link-arg=/NODEFAULTLIB");
    }
}
