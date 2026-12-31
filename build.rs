// Optional second local console identity. No credential needs to be checked in.
fn main() {
    native_tls();
    println!("cargo:rerun-if-changed=src/analyst_config.rs");
    println!("cargo:rustc-check-cfg=cfg(has_analyst)");
    if std::path::Path::new("src/analyst_config.rs").is_file() {
        println!("cargo:rustc-cfg=has_analyst");
    }
}

fn native_tls() {
    use std::{env,process::Command,path::PathBuf};
    println!("cargo:rerun-if-changed=tls");
    println!("cargo:rerun-if-env-changed=BEARSSL_ARCHIVE");
    println!("cargo:rerun-if-env-changed=CLANG");
    let out=PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let python=if cfg!(windows) {"python"}else{"python3"};
    let status=Command::new(python).arg("tls/build.py").arg(&out)
        .status().expect("Python required for the native TLS build");
    assert!(status.success(),"native TLS build failed");
    println!("cargo:rustc-link-arg={}",out.join("tls.o").display());
}
