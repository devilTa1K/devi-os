// Optional second local console identity. No credential needs to be checked in.
fn main() {
    println!("cargo:rerun-if-changed=src/analyst_config.rs");
    println!("cargo:rustc-check-cfg=cfg(has_analyst)");
    if std::path::Path::new("src/analyst_config.rs").is_file() {
        println!("cargo:rustc-cfg=has_analyst");
    }
}
