//! На macOS собирает код Secure Enclave (Swift) в статическую библиотеку. На других системах ничего не делает.

use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=macos/enclave.swift");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86_64",
    };
    let min = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "12.0".into());
    let tool = |args: &[&str]| {
        let o = Command::new("xcrun").args(args).output().expect("нужны инструменты разработчика Apple (xcrun)");
        assert!(o.status.success(), "xcrun {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).expect("путь в UTF-8").trim().to_owned()
    };
    let sdk = tool(&["--sdk", "macosx", "--show-sdk-path"]);
    let swiftc = tool(&["--find", "swiftc"]);
    let lib = out.join("libarsenal_enclave.a");
    let status = Command::new(&swiftc)
        .args(["-emit-library", "-static", "-parse-as-library", "-O", "-module-name", "arsenal_enclave"])
        .args(["-target", &format!("{arch}-apple-macos{min}"), "-sdk", &sdk, "-o"])
        .arg(&lib)
        .arg("macos/enclave.swift")
        .status()
        .expect("swiftc не запустился");
    assert!(status.success(), "swiftc не собрал macos/enclave.swift");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=arsenal_enclave");
    // Библиотеки Swift: системные и те, что компилятор добавляет для старых версий macOS.
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    if let Some(toolchain) = PathBuf::from(&swiftc).parent().and_then(|p| p.parent()) {
        println!("cargo:rustc-link-search=native={}", toolchain.join("lib/swift/macosx").display());
    }
}
