use std::path::Path;
use std::process::Command;

fn git_stdout_strict(args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute git {:?}: {e}", args));
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!(
            "git {:?} failed with status {}: {}",
            args,
            out.status,
            stderr.trim()
        );
    }
    String::from_utf8(out.stdout)
        .unwrap_or_else(|e| panic!("git {:?} emitted non-UTF-8 output: {e}", args))
}

fn git_stdout_optional(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn emit_git_rerun_hints() {
    println!("cargo:rerun-if-env-changed=PERF_FACTORY_FORCE_REBUILD");
    println!("cargo:rerun-if-changed=src/bin/perf_factory_bench.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");

    if let Some(head_path) = git_stdout_optional(&["rev-parse", "--git-path", "HEAD"]) {
        if Path::new(&head_path).exists() {
            println!("cargo:rerun-if-changed={head_path}");
        }
    }
    if let Some(sym_ref) = git_stdout_optional(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(ref_path) = git_stdout_optional(&["rev-parse", "--git-path", &sym_ref]) {
            if Path::new(&ref_path).exists() {
                println!("cargo:rerun-if-changed={ref_path}");
            }
        }
    }
    if let Some(index_path) = git_stdout_optional(&["rev-parse", "--git-path", "index"]) {
        if Path::new(&index_path).exists() {
            println!("cargo:rerun-if-changed={index_path}");
        }
    }
}

fn main() {
    emit_git_rerun_hints();

    let sha = git_stdout_strict(&["rev-parse", "HEAD"]).trim().to_owned();
    assert!(
        sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
        "git rev-parse HEAD returned unexpected SHA: {sha:?}"
    );
    let status_out = git_stdout_strict(&["status", "--porcelain"]);
    let dirty = !status_out.trim().is_empty();

    println!("cargo:rustc-env=PERF_FACTORY_BUILD_GIT_SHA={sha}");
    println!("cargo:rustc-env=PERF_FACTORY_BUILD_GIT_DIRTY={dirty}");
}
