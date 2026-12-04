use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "gnu" {
        let obj = out_dir.join("app_res.o");
        let windres = if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
            ["x86_64-w64-mingw32-windres", "windres"]
        } else {
            ["i686-w64-mingw32-windres", "windres"]
        };

        let mut compiled = false;
        for tool in windres {
            if let Ok(status) = Command::new(tool)
                .args(["app.rc", "-O", "coff", "-o"])
                .arg(&obj)
                .status()
            {
                if status.success() {
                    compiled = true;
                    break;
                }
            }
        }
        if compiled {
            println!("cargo:rustc-link-arg={}", obj.display());
        } else {
            println!("cargo:warning=windres not found; Windows manifest/version info omitted");
        }
    } else if target_env == "msvc" {
        let res = out_dir.join("app.res");
        let compiled = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg("app.rc")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if compiled {
            println!("cargo:rustc-link-arg=/MANIFEST:NO");
            println!("cargo:rustc-link-arg={}", res.display());
        } else {
            let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("app.manifest");
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
        }
    }
}
