//! Builds the C++ shims against the vendored third-party sources.
//!
//! * NuDB 2.0.9 (header-only) + Boost 1.91.0 headers + LZ4 1.10.0, and rippled's
//!   own `xrpl/nodestore/detail/codec.h` / `Varint.h` compiled verbatim from a
//!   rippled checkout (`RIPPLED_SRC`, default `vendor/rippled`, then the local
//!   archive path used on the benchmark machine).
//! * RocksDB 10.5.1 static library produced by `scripts/build_rocksdb.sh`
//!   (upstream Makefile), plus Snappy 1.1.10 compiled here.

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let vendor = manifest
        .join("../vendor")
        .canonicalize()
        .unwrap_or_else(|_| {
            panic!("bench/storebench/vendor is missing: run scripts/fetch_vendor.sh first")
        });
    let nudb = env::var("CARGO_FEATURE_NUDB").is_ok();
    let rocks = env::var("CARGO_FEATURE_ROCKSDB").is_ok();

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=cpp");
    println!("cargo:rerun-if-env-changed=RIPPLED_SRC");

    // Order matters for static linking: dependents first.
    if nudb {
        build_nudb_shim(&manifest, &vendor);
    }
    if rocks {
        build_rocks_shim(&manifest, &vendor);
        let lib = vendor.join("rocksdb/librocksdb.a");
        if !lib.exists() {
            panic!(
                "{} not found: run scripts/build_rocksdb.sh (or build with --no-default-features --features nudb)",
                lib.display()
            );
        }
        println!("cargo:rerun-if-changed={}", lib.display());
        println!(
            "cargo:rustc-link-search=native={}",
            vendor.join("rocksdb").display()
        );
        println!("cargo:rustc-link-lib=static=rocksdb");
        build_snappy(&vendor);
    }
    if nudb || rocks {
        build_lz4(&vendor);
    }
    println!("cargo:rustc-link-lib=dylib=stdc++");
    println!("cargo:rustc-link-lib=dylib=pthread");
    println!("cargo:rustc-link-lib=dylib=dl");
    println!("cargo:rustc-link-lib=dylib=rt");
}

fn rippled_src(vendor: &Path) -> PathBuf {
    if let Ok(p) = env::var("RIPPLED_SRC") {
        return PathBuf::from(p);
    }
    vendor.join("rippled")
}

fn build_nudb_shim(manifest: &Path, vendor: &Path) {
    let rippled = rippled_src(vendor);
    let codec = rippled.join("include/xrpl/nodestore/detail/codec.h");
    if !codec.exists() {
        panic!(
            "rippled's codec.h not found at {}: set RIPPLED_SRC to a rippled checkout",
            codec.display()
        );
    }
    println!("cargo:rerun-if-changed={}", codec.display());
    cc::Build::new()
        .cpp(true)
        .std("c++20")
        .opt_level(2)
        .warnings(false)
        .define("NDEBUG", None)
        .define("BOOST_ALL_NO_LIB", None)
        .define("BOOST_THREAD_BUILD_LIB", None)
        .define("BOOST_THREAD_POSIX", None)
        .define("BOOST_CHRONO_HEADER_ONLY", None)
        // nudb::basic_store uses boost::shared_mutex, whose pthread
        // implementation needs the compiled part of Boost.Thread; rippled
        // links libboost_thread, here the same two sources are compiled in.
        .file(vendor.join("boost/libs/thread/src/pthread/thread.cpp"))
        .file(vendor.join("boost/libs/thread/src/pthread/once.cpp"))
        // Stubs shadow the four heavyweight rippled headers codec.h pulls in;
        // codec.h and Varint.h themselves are the real rippled files.
        .include(manifest.join("cpp/rippled_stubs"))
        .include(rippled.join("include"))
        .include(vendor.join("nudb/include"))
        .include(vendor.join("boost"))
        .include(vendor.join("lz4/lib"))
        .file(manifest.join("cpp/nudb_shim.cpp"))
        .compile("sb_nudb_shim");
}

fn build_rocks_shim(manifest: &Path, vendor: &Path) {
    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .opt_level(2)
        .warnings(false)
        .define("NDEBUG", None)
        .define("ROCKSDB_PLATFORM_POSIX", None)
        .define("ROCKSDB_LIB_IO_POSIX", None)
        .define("OS_LINUX", None)
        .define("ROCKSDB_USE_RTTI", None)
        .include(vendor.join("rocksdb/include"))
        .file(manifest.join("cpp/rocks_shim.cpp"))
        .compile("sb_rocks_shim");
}

fn build_snappy(vendor: &Path) {
    let s = vendor.join("snappy");
    let gen = vendor.join("snappy-gen");
    if !gen.join("snappy-stubs-public.h").exists() {
        panic!("vendor/snappy-gen missing: run scripts/build_rocksdb.sh");
    }
    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .opt_level(2)
        .warnings(false)
        .define("NDEBUG", None)
        // What snappy's cmake configure detects with GCC on Linux, no -march.
        .define("HAVE_BUILTIN_EXPECT", "1")
        .define("HAVE_BUILTIN_CTZ", "1")
        .define("HAVE_ATTRIBUTE_ALWAYS_INLINE", "1")
        .define("HAVE_SYS_UIO_H", "1")
        .define("HAVE_UNISTD_H", "1")
        .define("HAVE_SYS_MMAN_H", "1")
        .include(&gen)
        .include(&s)
        .file(s.join("snappy.cc"))
        .file(s.join("snappy-sinksource.cc"))
        .file(s.join("snappy-stubs-internal.cc"))
        .file(s.join("snappy-c.cc"))
        .compile("sb_snappy");
}

fn build_lz4(vendor: &Path) {
    let l = vendor.join("lz4/lib");
    cc::Build::new()
        .opt_level(3)
        .warnings(false)
        .define("NDEBUG", None)
        .include(&l)
        .file(l.join("lz4.c"))
        .file(l.join("lz4hc.c"))
        .compile("sb_lz4");
}
