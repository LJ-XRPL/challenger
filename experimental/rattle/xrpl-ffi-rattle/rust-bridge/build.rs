//! Chooses the backend. With the feature `rattle-native` on x86-64 Linux, links the archive that
//! `../tools/build-native.sh` wrote and sets `cfg(rattle_native)`. Otherwise it links nothing.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(rattle_native)");
    println!("cargo::rerun-if-env-changed=RATTLE_FFI_DIR");
    println!("cargo::rerun-if-changed=build.rs");

    let wanted = env::var_os("CARGO_FEATURE_RATTLE_NATIVE").is_some();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let width = env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let supported_env = matches!(target_env.as_str(), "gnu" | "musl");
    if !(wanted && arch == "x86_64" && os == "linux" && width == "64" && supported_env) {
        // aarch64, wasm32, macOS, Windows, x32, ..: the `rustc` build of the same kernels, with no FFI.
        return;
    }

    let raw_dir = match env::var_os("RATTLE_FFI_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => panic!(
            "the feature `rattle-native` needs RATTLE_FFI_DIR: the folder that \
             `tools/build-native.sh OUT_DIR` wrote (librattle_xrpl_ffi.a and its Rattle object)"
        ),
    };
    let dir = raw_dir.canonicalize().unwrap_or_else(|err| {
        panic!(
            "RATTLE_FFI_DIR ({}) could not be canonicalized: {}",
            raw_dir.display(),
            err
        )
    });
    let dir_str = dir
        .to_str()
        .unwrap_or_else(|| panic!("RATTLE_FFI_DIR ({}) must be valid UTF-8", dir.display()));
    if dir_str.contains('\n') || dir_str.contains('\r') {
        panic!("RATTLE_FFI_DIR must not contain newline characters");
    }
    let archive = dir.join("librattle_xrpl_ffi.a");
    if !archive.is_file() {
        panic!(
            "{} is missing: run `tools/build-native.sh {}`",
            archive.display(),
            dir.display()
        );
    }
    let program = dir.join("xrpl_ffi_native.program.rts");
    if !program.is_file() {
        panic!(
            "{} is missing: run `tools/build-native.sh {}`",
            program.display(),
            dir.display()
        );
    }
    println!("cargo::rerun-if-changed={}", archive.display());
    println!("cargo::rerun-if-changed={}", program.display());
    println!("cargo::rustc-link-search=native={}", dir_str);
    // The whole archive: its object also holds the constructor that starts the library.
    println!("cargo::rustc-link-lib=static:+whole-archive=rattle_xrpl_ffi");
    println!("cargo::rustc-cfg=rattle_native");
}
