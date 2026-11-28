//! Safe wrappers over the C++ shims.
//!
//! * [`NuDb`]: the real NuDB 2.0.9 library, driven the way rippled's
//!   `NuDBBackend` drives it, values encoded by rippled's own
//!   `nodeobjectCompress` (compiled from rippled's `codec.h`).
//! * [`RocksDb`]: RocksDB 10.5.1 opened with the option handling of rippled's
//!   `RocksDBBackend`.

use std::ffi::{c_char, c_int, c_long, c_void, CStr, CString};
use std::path::Path;

type DataCb = unsafe extern "C" fn(ctx: *mut c_void, ty: u8, data: *const u8, len: usize);

unsafe extern "C" fn collect_cb(ctx: *mut c_void, ty: u8, data: *const u8, len: usize) {
    // SAFETY: ctx is the &mut (u8, Vec<u8>) passed by the caller below and
    // data/len describe a buffer valid for the duration of the callback.
    let out = unsafe { &mut *(ctx as *mut (u8, Vec<u8>)) };
    out.0 = ty;
    out.1.clear();
    out.1
        .extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
}

fn err_string(buf: &[c_char]) -> String {
    // SAFETY: the shim always NUL-terminates within the buffer.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// Result of a node-store insert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    /// Stored as a new key.
    New,
    /// The key was already present (content-addressed duplicate).
    Exists,
}

// ---------------------------------------------------------------- NuDB

#[cfg(feature = "nudb")]
mod nudb_ffi {
    use super::*;
    #[repr(C)]
    pub struct SbNudb {
        _p: [u8; 0],
    }
    extern "C" {
        pub fn sb_nudb_open(
            dir: *const c_char,
            create: c_int,
            burst_bytes: u64,
            block_size: u64,
            err: *mut c_char,
            errlen: usize,
        ) -> *mut SbNudb;
        pub fn sb_nudb_insert(
            h: *mut SbNudb,
            key: *const u8,
            ty: u8,
            data: *const u8,
            len: usize,
        ) -> c_int;
        pub fn sb_nudb_fetch(h: *mut SbNudb, key: *const u8, cb: DataCb, ctx: *mut c_void)
            -> c_int;
        pub fn sb_nudb_close(h: *mut SbNudb, err: *mut c_char, errlen: usize) -> c_int;
        pub fn sb_nudb_last_error(h: *mut SbNudb) -> *const c_char;
        pub fn sb_codec_compress(
            ty: u8,
            data: *const u8,
            len: usize,
            cb: DataCb,
            ctx: *mut c_void,
        ) -> c_int;
        pub fn sb_codec_decompress(
            data: *const u8,
            len: usize,
            cb: DataCb,
            ctx: *mut c_void,
        ) -> c_int;
        pub fn sb_nudb_versions() -> *const c_char;
    }
}

/// A NuDB database opened like rippled's `NuDBBackend`.
#[cfg(feature = "nudb")]
pub struct NuDb {
    h: *mut nudb_ffi::SbNudb,
}

// SAFETY: nudb::store is documented thread-safe for concurrent fetch/insert;
// the shim keeps no unsynchronised state except the last-error string, which
// is only written on failure paths that abort the benchmark.
#[cfg(feature = "nudb")]
unsafe impl Send for NuDb {}
#[cfg(feature = "nudb")]
unsafe impl Sync for NuDb {}

#[cfg(feature = "nudb")]
impl NuDb {
    /// Opens (optionally creating) `dir/nudb.{dat,key,log}`.
    pub fn open(
        dir: &Path,
        create: bool,
        burst_bytes: u64,
        block_size: u64,
    ) -> Result<Self, String> {
        let c = CString::new(dir.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        let mut err = [0 as c_char; 512];
        // SAFETY: all pointers are valid for the call.
        let h = unsafe {
            nudb_ffi::sb_nudb_open(
                c.as_ptr(),
                create as c_int,
                burst_bytes,
                block_size,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if h.is_null() {
            return Err(err_string(&err));
        }
        Ok(Self { h })
    }

    fn last_error(&self) -> String {
        // SAFETY: handle is live; returns a NUL-terminated string.
        unsafe { CStr::from_ptr(nudb_ffi::sb_nudb_last_error(self.h)) }
            .to_string_lossy()
            .into_owned()
    }

    /// `NuDBBackend::doInsert`: EncodedBlob -> nodeobjectCompress -> insert.
    pub fn insert(&self, key: &[u8; 32], ty: u8, data: &[u8]) -> Result<Inserted, String> {
        // SAFETY: key is 32 bytes, data/len valid.
        let rc = unsafe {
            nudb_ffi::sb_nudb_insert(self.h, key.as_ptr(), ty, data.as_ptr(), data.len())
        };
        match rc {
            0 => Ok(Inserted::New),
            1 => Ok(Inserted::Exists),
            _ => Err(self.last_error()),
        }
    }

    /// `NuDBBackend::fetch`: returns (NodeObjectType byte, payload).
    pub fn fetch(&self, key: &[u8; 32]) -> Result<Option<(u8, Vec<u8>)>, String> {
        let mut out: (u8, Vec<u8>) = (0, Vec::new());
        // SAFETY: ctx outlives the call; callback only touches ctx.
        let rc = unsafe {
            nudb_ffi::sb_nudb_fetch(
                self.h,
                key.as_ptr(),
                collect_cb,
                &mut out as *mut _ as *mut c_void,
            )
        };
        match rc {
            0 => Ok(Some(out)),
            1 => Ok(None),
            -2 => Err("nudb: corrupt node object".to_owned()),
            _ => Err(self.last_error()),
        }
    }

    /// Closes the store (NuDB commits pending inserts first).
    pub fn close(mut self) -> Result<(), String> {
        let h = std::mem::replace(&mut self.h, std::ptr::null_mut());
        let mut err = [0 as c_char; 512];
        // SAFETY: h is the live handle; it is not used again.
        let rc = unsafe { nudb_ffi::sb_nudb_close(h, err.as_mut_ptr(), err.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(err_string(&err))
        }
    }
}

#[cfg(feature = "nudb")]
impl Drop for NuDb {
    fn drop(&mut self) {
        if !self.h.is_null() {
            let mut err = [0 as c_char; 512];
            // SAFETY: h is live and dropped exactly once.
            unsafe { nudb_ffi::sb_nudb_close(self.h, err.as_mut_ptr(), err.len()) };
        }
    }
}

/// rippled's `nodeobjectCompress(EncodedBlob(type, data))`: the exact bytes
/// handed to `nudb::store::insert`.
#[cfg(feature = "nudb")]
pub fn nodeobject_compress(ty: u8, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out: (u8, Vec<u8>) = (0, Vec::new());
    // SAFETY: see NuDb::fetch.
    let rc = unsafe {
        nudb_ffi::sb_codec_compress(
            ty,
            data.as_ptr(),
            data.len(),
            collect_cb,
            &mut out as *mut _ as *mut c_void,
        )
    };
    if rc == 0 {
        Ok(out.1)
    } else {
        Err("nodeobjectCompress failed".to_owned())
    }
}

/// rippled's `nodeobjectDecompress` + `DecodedBlob`: (type byte, payload).
#[cfg(feature = "nudb")]
pub fn nodeobject_decompress(stored: &[u8]) -> Result<(u8, Vec<u8>), String> {
    let mut out: (u8, Vec<u8>) = (0, Vec::new());
    // SAFETY: see NuDb::fetch.
    let rc = unsafe {
        nudb_ffi::sb_codec_decompress(
            stored.as_ptr(),
            stored.len(),
            collect_cb,
            &mut out as *mut _ as *mut c_void,
        )
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err("nodeobjectDecompress failed".to_owned())
    }
}

/// Versions of the vendored libraries the NuDB shim was compiled against.
#[cfg(feature = "nudb")]
pub fn nudb_versions() -> String {
    // SAFETY: returns a static NUL-terminated string.
    unsafe { CStr::from_ptr(nudb_ffi::sb_nudb_versions()) }
        .to_string_lossy()
        .into_owned()
}

// ---------------------------------------------------------------- RocksDB

/// The `[node_db]` keys rippled's `RocksDBBackend` understands. A negative
/// value means the key is absent from the config section.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RocksOpts {
    pub cache_mb: i32,
    pub filter_bits: i32,
    pub filter_full: i32,
    pub open_files: i32,
    pub file_size_mb: i32,
    pub file_size_mult: i32,
    pub bg_threads: i32,
    pub high_threads: i32,
    pub hard_set: i32,
    pub universal_compaction: i32,
    pub block_size: i32,
}

impl RocksOpts {
    /// Every key absent.
    pub const fn absent() -> Self {
        Self {
            cache_mb: -1,
            filter_bits: -1,
            filter_full: -1,
            open_files: -1,
            file_size_mb: -1,
            file_size_mult: -1,
            bg_threads: -1,
            high_threads: -1,
            hard_set: -1,
            universal_compaction: -1,
            block_size: -1,
        }
    }
}

#[cfg(feature = "rocksdb")]
mod rocks_ffi {
    use super::*;
    #[repr(C)]
    pub struct SbRocks {
        _p: [u8; 0],
    }
    extern "C" {
        pub fn sb_rocks_open(
            path: *const c_char,
            create: c_int,
            o: *const RocksOpts,
            err: *mut c_char,
            errlen: usize,
        ) -> *mut SbRocks;
        pub fn sb_rocks_write_batch(
            h: *mut SbRocks,
            n: usize,
            keys: *const u8,
            types: *const u8,
            datas: *const *const u8,
            lens: *const usize,
            sync: c_int,
        ) -> c_int;
        pub fn sb_rocks_get(h: *mut SbRocks, key: *const u8, cb: DataCb, ctx: *mut c_void)
            -> c_int;
        pub fn sb_rocks_sync_wal(h: *mut SbRocks) -> c_int;
        pub fn sb_rocks_flush_and_wait(h: *mut SbRocks) -> c_int;
        pub fn sb_rocks_property(
            h: *mut SbRocks,
            name: *const c_char,
            buf: *mut c_char,
            buflen: usize,
        ) -> c_long;
        pub fn sb_rocks_options_string(h: *mut SbRocks, buf: *mut c_char, buflen: usize) -> c_long;
        pub fn sb_rocks_close(h: *mut SbRocks, err: *mut c_char, errlen: usize) -> c_int;
        pub fn sb_rocks_last_error(h: *mut SbRocks) -> *const c_char;
        pub fn sb_rocks_version() -> *const c_char;
    }
}

/// A RocksDB database opened like rippled's `RocksDBBackend`.
#[cfg(feature = "rocksdb")]
pub struct RocksDb {
    h: *mut rocks_ffi::SbRocks,
}

// SAFETY: rocksdb::DB is thread-safe; write_batch is only called from one
// thread at a time by the harness (it takes &mut self).
#[cfg(feature = "rocksdb")]
unsafe impl Send for RocksDb {}
#[cfg(feature = "rocksdb")]
unsafe impl Sync for RocksDb {}

#[cfg(feature = "rocksdb")]
impl RocksDb {
    pub fn open(path: &Path, create: bool, opts: &RocksOpts) -> Result<Self, String> {
        let c = CString::new(path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        let mut err = [0 as c_char; 512];
        // SAFETY: all pointers valid for the call.
        let h = unsafe {
            rocks_ffi::sb_rocks_open(
                c.as_ptr(),
                create as c_int,
                opts,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if h.is_null() {
            return Err(err_string(&err));
        }
        Ok(Self { h })
    }

    fn last_error(&self) -> String {
        // SAFETY: live handle.
        unsafe { CStr::from_ptr(rocks_ffi::sb_rocks_last_error(self.h)) }
            .to_string_lossy()
            .into_owned()
    }

    /// `RocksDBBackend::storeBatch`: one WriteBatch of (hash, EncodedBlob).
    pub fn write_batch(
        &mut self,
        items: &[(&[u8; 32], u8, &[u8])],
        sync: bool,
    ) -> Result<(), String> {
        let mut keys = Vec::with_capacity(items.len() * 32);
        let mut types = Vec::with_capacity(items.len());
        let mut datas = Vec::with_capacity(items.len());
        let mut lens = Vec::with_capacity(items.len());
        for (k, t, d) in items {
            keys.extend_from_slice(&k[..]);
            types.push(*t);
            datas.push(d.as_ptr());
            lens.push(d.len());
        }
        // SAFETY: the four arrays have items.len() entries and outlive the call.
        let rc = unsafe {
            rocks_ffi::sb_rocks_write_batch(
                self.h,
                items.len(),
                keys.as_ptr(),
                types.as_ptr(),
                datas.as_ptr(),
                lens.as_ptr(),
                sync as c_int,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(self.last_error())
        }
    }

    /// `RocksDBBackend::fetch`: returns (NodeObjectType byte, payload).
    pub fn get(&self, key: &[u8; 32]) -> Result<Option<(u8, Vec<u8>)>, String> {
        let mut out: (u8, Vec<u8>) = (0, Vec::new());
        // SAFETY: ctx outlives the call.
        let rc = unsafe {
            rocks_ffi::sb_rocks_get(
                self.h,
                key.as_ptr(),
                collect_cb,
                &mut out as *mut _ as *mut c_void,
            )
        };
        match rc {
            0 => Ok(Some(out)),
            1 => Ok(None),
            -2 => Err(format!(
                "rocksdb: corrupt node object: {}",
                self.last_error()
            )),
            _ => Err(self.last_error()),
        }
    }

    /// fsync the WAL.
    pub fn sync_wal(&mut self) -> Result<(), String> {
        // SAFETY: live handle.
        if unsafe { rocks_ffi::sb_rocks_sync_wal(self.h) } == 0 {
            Ok(())
        } else {
            Err(self.last_error())
        }
    }

    /// Flush memtables and wait for background compaction to go idle.
    pub fn flush_and_wait(&mut self) -> Result<(), String> {
        // SAFETY: live handle.
        if unsafe { rocks_ffi::sb_rocks_flush_and_wait(self.h) } == 0 {
            Ok(())
        } else {
            Err(self.last_error())
        }
    }

    pub fn property(&self, name: &str) -> Option<String> {
        let c = CString::new(name).ok()?;
        let mut buf = vec![0 as c_char; 64 * 1024];
        // SAFETY: buffer valid; shim NUL-terminates.
        let n = unsafe {
            rocks_ffi::sb_rocks_property(self.h, c.as_ptr(), buf.as_mut_ptr(), buf.len())
        };
        if n < 0 {
            return None;
        }
        Some(err_string(&buf))
    }

    pub fn options_string(&self) -> String {
        let mut buf = vec![0 as c_char; 64 * 1024];
        // SAFETY: buffer valid; shim NUL-terminates.
        unsafe { rocks_ffi::sb_rocks_options_string(self.h, buf.as_mut_ptr(), buf.len()) };
        err_string(&buf)
    }

    pub fn close(mut self) -> Result<(), String> {
        let h = std::mem::replace(&mut self.h, std::ptr::null_mut());
        let mut err = [0 as c_char; 512];
        // SAFETY: h is live and not used again.
        let rc = unsafe { rocks_ffi::sb_rocks_close(h, err.as_mut_ptr(), err.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(err_string(&err))
        }
    }
}

#[cfg(feature = "rocksdb")]
impl Drop for RocksDb {
    fn drop(&mut self) {
        if !self.h.is_null() {
            let mut err = [0 as c_char; 512];
            // SAFETY: h live, dropped once.
            unsafe { rocks_ffi::sb_rocks_close(self.h, err.as_mut_ptr(), err.len()) };
        }
    }
}

#[cfg(feature = "rocksdb")]
pub fn rocksdb_version() -> String {
    // SAFETY: static NUL-terminated string.
    unsafe { CStr::from_ptr(rocks_ffi::sb_rocks_version()) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sb-native-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(feature = "nudb")]
    #[test]
    fn codec_matches_rippled_formats() {
        // Inner node: MIN\0 + 16 hashes, 3 non-empty -> type 2, mask, 3 hashes.
        let mut inner = Vec::new();
        inner.extend_from_slice(b"MIN\0");
        for i in 0..16u8 {
            if i == 0 || i == 5 || i == 15 {
                inner.extend_from_slice(&[i + 1; 32]);
            } else {
                inner.extend_from_slice(&[0u8; 32]);
            }
        }
        assert_eq!(inner.len(), 516);
        let c = nodeobject_compress(3, &inner).unwrap();
        assert_eq!(c.len(), 1 + 2 + 3 * 32);
        assert_eq!(c[0], 2);
        // mask: bit 0x8000 = branch 0
        assert_eq!(u16::from_be_bytes([c[1], c[2]]), 0x8000 | (0x8000 >> 5) | 1);
        let (ty, back) = nodeobject_decompress(&c).unwrap();
        // The codec erases the type of inner nodes (NodeObjectType::Unknown).
        assert_eq!(ty, 0);
        assert_eq!(back, inner);

        // Full inner node -> type 3 + 512 bytes.
        let mut full = Vec::new();
        full.extend_from_slice(b"MIN\0");
        for i in 0..16u8 {
            full.extend_from_slice(&[i + 1; 32]);
        }
        let c = nodeobject_compress(3, &full).unwrap();
        assert_eq!(c.len(), 513);
        assert_eq!(c[0], 3);
        assert_eq!(nodeobject_decompress(&c).unwrap().1, full);

        // Leaf -> type 1 (lz4) and round-trips with its type byte.
        let mut leaf = Vec::new();
        leaf.extend_from_slice(b"MLN\0");
        leaf.extend_from_slice(&[0x11; 200]);
        leaf.extend_from_slice(&[0x42; 32]);
        let c = nodeobject_compress(3, &leaf).unwrap();
        assert_eq!(c[0], 1);
        assert!(c.len() < leaf.len());
        let (ty, back) = nodeobject_decompress(&c).unwrap();
        assert_eq!(ty, 3);
        assert_eq!(back, leaf);
    }

    #[cfg(feature = "nudb")]
    #[test]
    fn nudb_roundtrip_and_reopen() {
        let d = tmpdir("nudb");
        let db = NuDb::open(&d, true, 32 << 20, 4096).unwrap();
        let mut keys = Vec::new();
        for i in 0..2000u32 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            k[4] = 0xEE;
            let mut v = b"MLN\0".to_vec();
            v.extend_from_slice(&vec![(i % 251) as u8; 40 + (i as usize % 300)]);
            assert_eq!(db.insert(&k, 3, &v).unwrap(), Inserted::New);
            keys.push((k, v));
        }
        assert_eq!(
            db.insert(&keys[0].0, 3, &keys[0].1).unwrap(),
            Inserted::Exists
        );
        for (k, v) in &keys {
            let (ty, got) = db.fetch(k).unwrap().unwrap();
            assert_eq!(ty, 3);
            assert_eq!(&got, v);
        }
        assert!(db.fetch(&[0xFF; 32]).unwrap().is_none());
        db.close().unwrap();
        let db = NuDb::open(&d, false, 32 << 20, 4096).unwrap();
        for (k, v) in &keys {
            assert_eq!(&db.fetch(k).unwrap().unwrap().1, v);
        }
        db.close().unwrap();
        assert!(d.join("nudb.dat").exists() && d.join("nudb.key").exists());
        let _ = std::fs::remove_dir_all(&d);
        assert!(nudb_versions().contains("nudb 200009"));
    }

    #[cfg(feature = "rocksdb")]
    #[test]
    fn rocksdb_roundtrip_and_reopen() {
        let d = tmpdir("rocks");
        let mut o = RocksOpts::absent();
        o.cache_mb = 64;
        o.filter_bits = 10;
        let mut db = RocksDb::open(&d, true, &o).unwrap();
        let mut keys = Vec::new();
        for i in 0..2000u32 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            let v = vec![(i % 251) as u8; 40 + (i as usize % 300)];
            keys.push((k, v));
        }
        let items: Vec<(&[u8; 32], u8, &[u8])> =
            keys.iter().map(|(k, v)| (k, 3u8, v.as_slice())).collect();
        db.write_batch(&items, false).unwrap();
        for (k, v) in &keys {
            let (ty, got) = db.get(k).unwrap().unwrap();
            assert_eq!(ty, 3);
            assert_eq!(&got, v);
        }
        assert!(db.get(&[0xFF; 32]).unwrap().is_none());
        db.sync_wal().unwrap();
        db.flush_and_wait().unwrap();
        assert!(db.options_string().contains("kSnappyCompression"));
        db.close().unwrap();
        let db = RocksDb::open(&d, false, &o).unwrap();
        for (k, v) in &keys {
            assert_eq!(&db.get(k).unwrap().unwrap().1, v);
        }
        db.close().unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(rocksdb_version(), "10.5.1");
    }
}
