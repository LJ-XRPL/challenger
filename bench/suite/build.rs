use std::path::Path;
use std::process::Command;

fn git_stdout(args: &[&str]) -> Option<String> {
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

    if let Some(head_path) = git_stdout(&["rev-parse", "--git-path", "HEAD"]) {
        if Path::new(&head_path).exists() {
            println!("cargo:rerun-if-changed={head_path}");
        }
    }
    if let Some(sym_ref) = git_stdout(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(ref_path) = git_stdout(&["rev-parse", "--git-path", &sym_ref]) {
            if Path::new(&ref_path).exists() {
                println!("cargo:rerun-if-changed={ref_path}");
            }
        }
    }
    if let Some(index_path) = git_stdout(&["rev-parse", "--git-path", "index"]) {
        if Path::new(&index_path).exists() {
            println!("cargo:rerun-if-changed={index_path}");
        }
    }
}

fn main() {
    emit_git_rerun_hints();

    let sha = git_stdout(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
    let dirty = match Command::new("git").args(["status", "--porcelain"]).output() {
        Ok(out) if out.status.success() => !out.stdout.is_empty(),
        _ => false,
    };

    println!("cargo:rustc-env=PERF_FACTORY_BUILD_GIT_SHA={sha}");
    println!("cargo:rustc-env=PERF_FACTORY_BUILD_GIT_DIRTY={dirty}");
}
