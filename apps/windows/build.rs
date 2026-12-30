use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=ui/main_window.slint");
    println!("cargo:rerun-if-changed=assets/portgate.rc");
    println!("cargo:rerun-if-changed=assets/portgate-desktop.exe.manifest");
    println!("cargo:rerun-if-env-changed=WINDRES");

    let config = slint_build::CompilerConfiguration::new().with_style("fluent-light".into());
    slint_build::compile_with_config("ui/main_window.slint", config)
        .expect("failed to compile ui/main_window.slint");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            embed_windows_manifest_msvc();
        } else {
            embed_windows_manifest();
        }
    }
}

fn embed_windows_manifest_msvc() {
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"),
    );
    let manifest_path = manifest_dir
        .join("assets")
        .join("portgate-desktop.exe.manifest");
    println!("cargo:rustc-link-arg-bin=portgate-desktop=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin=portgate-desktop=/MANIFESTINPUT:{}",
        manifest_path.display()
    );
}

fn embed_windows_manifest() {
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"),
    );
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".to_owned());
    let rc_path = manifest_dir.join("assets").join("portgate.rc");
    let obj_path = out_dir.join("portgate_manifest.res.o");

    let Some(windres) = locate_windres() else {
        println!(
            "cargo:warning=windres/llvm-windres not found; building without embedded asInvoker manifest resource"
        );
        return;
    };

    let pe_target = match target_arch.as_str() {
        "x86_64" => "pe-x86-64",
        "x86" => "pe-i386",
        "aarch64" => "pe-aarch64",
        _ => "pe-x86-64",
    };

    let mut cmd = Command::new(&windres);
    cmd.current_dir(manifest_dir.join("assets"));
    cmd.arg("-O").arg("coff");
    cmd.arg("-F").arg(pe_target);
    cmd.arg("-i").arg(&rc_path);
    cmd.arg("-o").arg(&obj_path);

    let output = cmd.output();
    match output {
        Ok(out) if out.status.success() && obj_path.is_file() => {
            println!("cargo:rustc-link-arg={}", obj_path.display());
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            panic!(
                "failed to compile Windows manifest resource with '{}': {}",
                windres.display(),
                stderr.trim()
            );
        }
        Err(err) => {
            panic!(
                "failed to execute Windows resource compiler '{}': {err}",
                windres.display()
            );
        }
    }
}

fn locate_windres() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("WINDRES") {
        let path = PathBuf::from(explicit);
        if path.is_file() || command_exists(&path) {
            return Some(path);
        }
    }

    let candidates = [
        "/opt/homebrew/opt/llvm/bin/llvm-windres",
        "x86_64-w64-mingw32-windres",
        "llvm-windres",
        "windres",
    ];
    for candidate in candidates {
        let path = Path::new(candidate);
        if path.is_file() || command_exists(path) {
            return Some(path.to_path_buf());
        }
    }
    None
}

fn command_exists(bin: &Path) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
