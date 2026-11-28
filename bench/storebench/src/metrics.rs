//! Process and machine measurements. Everything here is read from the kernel
//! (`/proc`), nothing is estimated.

use std::fs;
use std::path::Path;
use std::time::Instant;

use serde_json::{json, Value};

/// `/proc/self/io` counters (whole process, all threads).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcIo {
    pub rchar: u64,
    pub wchar: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub cancelled_write_bytes: u64,
}

impl ProcIo {
    pub fn now() -> Self {
        let mut io = Self::default();
        if let Ok(s) = fs::read_to_string("/proc/self/io") {
            for line in s.lines() {
                let mut it = line.split(':');
                let (Some(k), Some(v)) = (it.next(), it.next()) else {
                    continue;
                };
                let v: u64 = v.trim().parse().unwrap_or(0);
                match k {
                    "rchar" => io.rchar = v,
                    "wchar" => io.wchar = v,
                    "read_bytes" => io.read_bytes = v,
                    "write_bytes" => io.write_bytes = v,
                    "cancelled_write_bytes" => io.cancelled_write_bytes = v,
                    _ => {}
                }
            }
        }
        io
    }
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            rchar: self.rchar - earlier.rchar,
            wchar: self.wchar - earlier.wchar,
            read_bytes: self.read_bytes - earlier.read_bytes,
            write_bytes: self.write_bytes - earlier.write_bytes,
            cancelled_write_bytes: self.cancelled_write_bytes - earlier.cancelled_write_bytes,
        }
    }
    pub fn json(&self) -> Value {
        json!({
            "device_write_bytes": self.write_bytes,
            "device_read_bytes": self.read_bytes,
            "cancelled_write_bytes": self.cancelled_write_bytes,
            "syscall_write_bytes": self.wchar,
            "syscall_read_bytes": self.rchar,
        })
    }
}

fn status_kb(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with(field)).and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

/// Peak resident set size of this process, bytes (VmHWM).
pub fn peak_rss_bytes() -> u64 {
    status_kb("VmHWM:") * 1024
}

/// Current resident set size, bytes (VmRSS).
pub fn rss_bytes() -> u64 {
    status_kb("VmRSS:") * 1024
}

/// (user, system) CPU seconds consumed by the process so far.
pub fn cpu_seconds() -> (f64, f64) {
    let Ok(s) = fs::read_to_string("/proc/self/stat") else {
        return (0.0, 0.0);
    };
    // Fields after the closing ')' of comm; utime and stime are fields 14, 15.
    let Some(rest) = s.rsplit(')').next() else {
        return (0.0, 0.0);
    };
    let f: Vec<&str> = rest.split_whitespace().collect();
    let tick = 100.0; // USER_HZ on Linux
    let ut = f.get(11).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    let st = f.get(12).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    (ut / tick, st / tick)
}

/// Sum of file sizes under `dir` (apparent) and of allocated blocks.
pub fn dir_bytes(dir: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let mut apparent = 0u64;
    let mut allocated = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                stack.push(e.path());
            } else {
                apparent += md.len();
                allocated += md.blocks() * 512;
            }
        }
    }
    (apparent, allocated)
}

pub fn dir_json(dir: &Path) -> Value {
    let (a, b) = dir_bytes(dir);
    json!({ "disk_bytes": a, "disk_allocated_bytes": b })
}

/// Snapshot taken at the start of a measured phase.
pub struct Phase {
    t0: Instant,
    io0: ProcIo,
    cpu0: (f64, f64),
}

impl Phase {
    pub fn start() -> Self {
        Self {
            t0: Instant::now(),
            io0: ProcIo::now(),
            cpu0: cpu_seconds(),
        }
    }
    pub fn secs(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }
    pub fn io(&self) -> ProcIo {
        ProcIo::now().since(&self.io0)
    }
    /// wall seconds, cpu seconds and I/O deltas since the phase started.
    pub fn json(&self) -> Value {
        let cpu = cpu_seconds();
        let mut v = self.io().json();
        v["wall_secs"] = json!(self.secs());
        v["cpu_user_secs"] = json!(cpu.0 - self.cpu0.0);
        v["cpu_sys_secs"] = json!(cpu.1 - self.cpu0.1);
        v
    }
}

/// Latency samples in nanoseconds.
#[derive(Default, Clone)]
pub struct Latencies {
    pub ns: Vec<u32>,
}

impl Latencies {
    pub fn with_capacity(n: usize) -> Self {
        Self {
            ns: Vec::with_capacity(n),
        }
    }
    #[inline]
    pub fn push(&mut self, d: std::time::Duration) {
        self.ns.push(d.as_nanos().min(u32::MAX as u128) as u32);
    }
    pub fn merge(&mut self, other: Latencies) {
        self.ns.extend(other.ns);
    }
    /// count, mean and percentiles in microseconds.
    pub fn summary(&mut self) -> Value {
        if self.ns.is_empty() {
            return json!({ "count": 0 });
        }
        self.ns.sort_unstable();
        let n = self.ns.len();
        let pct = |p: f64| -> f64 {
            let idx = ((n as f64 - 1.0) * p).round() as usize;
            self.ns[idx.min(n - 1)] as f64 / 1000.0
        };
        let sum: u64 = self.ns.iter().map(|&x| x as u64).sum();
        json!({
            "count": n,
            "mean_us": sum as f64 / n as f64 / 1000.0,
            "p50_us": pct(0.50),
            "p90_us": pct(0.90),
            "p99_us": pct(0.99),
            "p999_us": pct(0.999),
            "max_us": self.ns[n - 1] as f64 / 1000.0,
            "min_us": self.ns[0] as f64 / 1000.0,
        })
    }
}

fn first_line_with(path: &str, needle: &str) -> Option<String> {
    fs::read_to_string(path).ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with(needle))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_owned())
    })
}

fn cmd(program: &str, args: &[&str]) -> Option<String> {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

/// Machine and build description recorded with every result file.
pub fn environment(db_dir: Option<&Path>) -> Value {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    let mem_kb = first_line_with("/proc/meminfo", "MemTotal")
        .and_then(|v| {
            v.split_whitespace()
                .next()
                .and_then(|x| x.parse::<u64>().ok())
        })
        .unwrap_or(0);
    let mut v = json!({
        "cpu_model": first_line_with("/proc/cpuinfo", "model name"),
        "logical_cores": cores,
        "mem_total_bytes": mem_kb * 1024,
        "kernel": cmd("uname", &["-sr"]),
        "rustc": option_env!("STOREBENCH_RUSTC").map(str::to_owned).or_else(|| cmd("rustc", &["--version"])),
        "hostname_hash": cmd("hostname", &[]).map(|h| crate::util::hex_upper(&xrpl_crypto::sha512_half(h.as_bytes())[..4])),
        "git_commit": cmd("git", &["rev-parse", "HEAD"]),
        "git_branch": cmd("git", &["rev-parse", "--abbrev-ref", "HEAD"]),
        "loadavg": fs::read_to_string("/proc/loadavg").ok().map(|s| s.trim().to_owned()),
    });
    if let Some(d) = db_dir {
        let p = d.to_string_lossy().into_owned();
        v["filesystem"] = json!(cmd("df", &["-T", "--output=source,fstype,size,avail", &p]));
        v["block_devices"] = json!(cmd("lsblk", &["-d", "-o", "NAME,SIZE,ROTA,MODEL"]));
    }
    #[cfg(feature = "nudb")]
    {
        v["nudb_shim"] = json!(storebench_native::nudb_versions());
    }
    #[cfg(feature = "rocksdb")]
    {
        v["rocksdb"] = json!(storebench_native::rocksdb_version());
    }
    v
}

mod sys {
    use std::ffi::{c_int, c_void};
    extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: i64,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, len: usize) -> c_int;
        pub fn mincore(addr: *mut c_void, len: usize, vec: *mut u8) -> c_int;
    }
}

/// Bytes of `path` currently held in the page cache (mincore).
pub fn resident_bytes(path: &Path) -> u64 {
    use std::os::fd::AsRawFd;
    const PAGE: usize = 4096;
    let Ok(f) = fs::File::open(path) else {
        return 0;
    };
    let len = f.metadata().map(|m| m.len() as usize).unwrap_or(0);
    if len == 0 {
        return 0;
    }
    let pages = len.div_ceil(PAGE);
    let mut vec = vec![0u8; pages];
    // SAFETY: a read-only shared mapping of a file we hold open; mincore only
    // writes `pages` bytes into `vec`; the mapping is unmapped before return.
    unsafe {
        let addr = sys::mmap(std::ptr::null_mut(), len, 1, 1, f.as_raw_fd(), 0);
        if addr as isize == -1 {
            return 0;
        }
        let rc = sys::mincore(addr, len, vec.as_mut_ptr());
        sys::munmap(addr, len);
        if rc != 0 {
            return 0;
        }
    }
    vec.iter().filter(|b| **b & 1 == 1).count() as u64 * PAGE as u64
}

/// Page-cache bytes held for all files under `dir`.
pub fn dir_resident_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                stack.push(e.path());
            } else {
                total += resident_bytes(&e.path());
            }
        }
    }
    total
}

/// `sync; echo 3 | sudo tee /proc/sys/vm/drop_caches` (the one permitted sudo
/// command), then checks with mincore that the database files really left
/// the page cache, retrying up to three times. Returns what was observed.
pub fn drop_caches(db_dir: &Path) -> Value {
    let (db_bytes, _) = dir_bytes(db_dir);
    let before = dir_resident_bytes(db_dir);
    let mut ok = false;
    let mut attempts = 0;
    let mut after = before;
    while attempts < 3 {
        attempts += 1;
        ok = std::process::Command::new("sh")
            .arg("-c")
            .arg("sync; echo 3 | sudo -n tee /proc/sys/vm/drop_caches > /dev/null")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            break;
        }
        after = dir_resident_bytes(db_dir);
        if after <= (db_bytes / 1000).max(1 << 20) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    json!({
        "dropped": ok,
        "attempts": attempts,
        "db_bytes": db_bytes,
        "db_bytes_in_page_cache_before": before,
        "db_bytes_in_page_cache_after": after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_summary_percentiles() {
        let mut l = Latencies::default();
        for i in 1..=1000u32 {
            l.ns.push(i * 1000);
        }
        let s = l.summary();
        assert_eq!(s["count"], 1000);
        assert_eq!(s["max_us"], 1000.0);
        assert!((s["p50_us"].as_f64().unwrap() - 500.0).abs() <= 1.0);
        assert!((s["p99_us"].as_f64().unwrap() - 990.0).abs() <= 1.0);
    }

    #[test]
    fn proc_readers_return_live_values() {
        assert!(peak_rss_bytes() > 0);
        let io = ProcIo::now();
        let _ = io.since(&io);
        let (a, _) = dir_bytes(Path::new("/proc/self"));
        let _ = a;
    }
}
