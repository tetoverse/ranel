fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-arg=/DLL");
        println!("cargo:rustc-link-arg=/ENTRY:DllMain");
        println!("cargo:rustc-link-arg=/NODEFAULTLIB");
    }
}
