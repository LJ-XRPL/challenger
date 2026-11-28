//! Dataset access: `state.bin`, `headers.tsv`, `diffs/<seq>.bin`, plus a
//! synthetic generator and a helper that assembles a smoke-test dataset from a
//! prefix of the raw download.
//!
//! Record format everywhere: `[key 32][len u32 LE][blob]`; in a diff, `len 0`
//! means the object was deleted in that ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

use crate::util::{hex_upper, Hash, Key, Rng};

pub type Change = (Key, Option<Vec<u8>>);

/// Streaming reader of `[key][len][blob]` records.
pub struct RecordReader<R: Read> {
    r: R,
    pub records: u64,
    pub bytes: u64,
}

impl RecordReader<BufReader<File>> {
    pub fn open(path: &Path) -> io::Result<Self> {
        let f = File::open(path)?;
        Ok(Self::new(BufReader::with_capacity(8 << 20, f)))
    }
}

impl<R: Read> RecordReader<R> {
    pub fn new(r: R) -> Self {
        Self {
            r,
            records: 0,
            bytes: 0,
        }
    }

    /// Next record, `Ok(None)` at a clean end of file.
    pub fn next_record(&mut self) -> io::Result<Option<(Key, Vec<u8>)>> {
        let mut head = [0u8; 36];
        match self.r.read(&mut head[..1])? {
            0 => return Ok(None),
            _ => self.r.read_exact(&mut head[1..])?,
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&head[..32]);
        let len = u32::from_le_bytes([head[32], head[33], head[34], head[35]]) as usize;
        let mut blob = vec![0u8; len];
        self.r.read_exact(&mut blob)?;
        self.records += 1;
        self.bytes += len as u64;
        Ok(Some((key, blob)))
    }
}

impl<R: Read> Iterator for RecordReader<R> {
    type Item = (Key, Vec<u8>);
    fn next(&mut self) -> Option<Self::Item> {
        self.next_record().expect("dataset read error")
    }
}

pub fn write_record<W: Write>(w: &mut W, key: &Key, blob: &[u8]) -> io::Result<()> {
    w.write_all(key)?;
    w.write_all(&(blob.len() as u32).to_le_bytes())?;
    w.write_all(blob)
}

/// A dataset directory.
pub struct Dataset {
    pub dir: PathBuf,
    pub base_seq: u32,
    headers: BTreeMap<u32, Vec<u8>>,
}

impl Dataset {
    pub fn open(dir: &Path) -> Result<Self, String> {
        let path = dir.join("headers.tsv");
        let f = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut headers = BTreeMap::new();
        for line in BufReader::new(f).lines() {
            let line = line.map_err(|e| e.to_string())?;
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let mut it = line.split('\t');
            let (Some(seq), Some(hexs)) = (it.next(), it.next()) else {
                return Err(format!("bad headers.tsv line: {line}"));
            };
            let seq: u32 = seq.parse().map_err(|_| format!("bad seq: {seq}"))?;
            let raw = hex::decode(hexs.trim()).map_err(|e| format!("bad header hex: {e}"))?;
            let h = LedgerHeader::decode_raw(&raw, false).map_err(|e| e.to_string())?;
            if h.ledger_seq != seq {
                return Err(format!("header seq {} != line seq {seq}", h.ledger_seq));
            }
            headers.insert(seq, raw);
        }
        let base_seq = *headers.keys().next().ok_or("headers.tsv is empty")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            base_seq,
            headers,
        })
    }

    pub fn header_raw(&self, seq: u32) -> Option<&[u8]> {
        self.headers.get(&seq).map(Vec::as_slice)
    }

    pub fn header(&self, seq: u32) -> Option<LedgerHeader> {
        self.header_raw(seq)
            .and_then(|r| LedgerHeader::decode_raw(r, false).ok())
    }

    pub fn account_hash(&self, seq: u32) -> Option<Hash> {
        self.header(seq).map(|h| h.account_hash)
    }

    /// Number of consecutive headers whose `parent_hash` equals the `LWR\0`
    /// hash of the previous header, starting at the base ledger, and the
    /// first seq at which the chain breaks (if any).
    pub fn verify_header_chain(&self) -> (u32, Option<u32>) {
        let mut ok = 0;
        let mut prev: Option<LedgerHeader> = None;
        for &seq in self.headers.keys() {
            let h = self.header(seq).expect("decoded at open");
            if let Some(p) = &prev {
                if p.ledger_seq + 1 != seq || h.parent_hash != p.hash {
                    return (ok, Some(seq));
                }
                ok += 1;
            }
            prev = Some(h);
        }
        (ok, None)
    }

    pub fn state_path(&self) -> PathBuf {
        self.dir.join("state.bin")
    }

    pub fn state_reader(&self) -> io::Result<RecordReader<BufReader<File>>> {
        RecordReader::open(&self.state_path())
    }

    pub fn diff_path(&self, seq: u32) -> PathBuf {
        self.dir.join("diffs").join(format!("{seq}.bin"))
    }

    /// Consecutive ledgers after the base that have both a header and a diff.
    pub fn available_diffs(&self, max: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut seq = self.base_seq + 1;
        while (out.len() as u32) < max
            && self.headers.contains_key(&seq)
            && self.diff_path(seq).exists()
        {
            out.push(seq);
            seq += 1;
        }
        out
    }

    /// The changes of one ledger, sorted by key. `None` = deleted.
    pub fn read_diff(&self, seq: u32) -> io::Result<Vec<Change>> {
        let mut r = RecordReader::open(&self.diff_path(seq))?;
        let mut out = Vec::new();
        while let Some((k, blob)) = r.next_record()? {
            out.push((k, if blob.is_empty() { None } else { Some(blob) }));
        }
        out.sort_by_key(|a| a.0);
        Ok(out)
    }
}

/// Logical size of a change set: 32-byte key + new value per changed object.
pub fn logical_change_bytes(changes: &[Change]) -> u64 {
    changes
        .iter()
        .map(|(_, v)| 32 + v.as_ref().map_or(0, |b| b.len() as u64))
        .sum()
}

// ------------------------------------------------------------ synthetic data

/// Parameters of a synthetic dataset.
pub struct SynthSpec {
    pub objects: u64,
    pub ledgers: u32,
    pub changes_per_ledger: u32,
    pub seed: u64,
    pub base_seq: u32,
}

fn synth_blob(rng: &mut Rng) -> Vec<u8> {
    // Sizes loosely like ledger objects (mainnet mean is ~170 bytes); half the
    // bytes are compressible, as serialized ledger entries are.
    let len = 40 + rng.below(360) as usize;
    let mut v = vec![0u8; len];
    for (i, b) in v.iter_mut().enumerate() {
        *b = if i % 2 == 0 {
            rng.next_u64() as u8
        } else {
            0x11
        };
    }
    v
}

fn synth_key(rng: &mut Rng, existing: &[Key]) -> Key {
    // 30% of keys share a 24-byte prefix with an existing key, like the pages
    // of an order-book directory; this produces deep single-child chains.
    if !existing.is_empty() && rng.below(10) < 3 {
        let mut k = existing[rng.below(existing.len() as u64) as usize];
        let tail = rng.next_u64().to_be_bytes();
        k[24..].copy_from_slice(&tail);
        k
    } else {
        rng.key()
    }
}

/// Writes a synthetic dataset whose `account_hash` values come from the
/// independent reference implementation `xrpl_shamap::SHAMap`.
pub fn generate_synthetic(out: &Path, spec: &SynthSpec) -> Result<(), String> {
    let e = |x: io::Error| x.to_string();
    fs::create_dir_all(out.join("diffs")).map_err(e)?;
    let mut rng = Rng::new(spec.seed);
    let mut map = SHAMap::new(SHAMapKind::State);
    let mut keys: Vec<Key> = Vec::with_capacity(spec.objects as usize);
    let mut set: BTreeSet<Key> = BTreeSet::new();
    while (keys.len() as u64) < spec.objects {
        let k = synth_key(&mut rng, &keys);
        if set.insert(k) {
            keys.push(k);
            map.insert(k, synth_blob(&mut rng))
                .map_err(|e| e.to_string())?;
        }
    }
    {
        let mut w = BufWriter::new(File::create(out.join("state.bin")).map_err(e)?);
        for k in &set {
            write_record(&mut w, k, map.get(k).expect("present")).map_err(e)?;
        }
        w.flush().map_err(e)?;
    }
    let mut headers = BufWriter::new(File::create(out.join("headers.tsv")).map_err(e)?);
    let mut parent = [0u8; 32];
    let mut write_header =
        |seq: u32, account_hash: Hash, parent: &mut Hash| -> Result<(), String> {
            let mut h = LedgerHeader {
                ledger_seq: seq,
                drops: 99_999_999_999_000_000,
                parent_hash: *parent,
                tx_hash: [0u8; 32],
                account_hash,
                parent_close_time: 800_000_000 + seq,
                close_time: 800_000_001 + seq,
                close_time_resolution: 10,
                close_flags: 0,
                ..LedgerHeader::default()
            };
            *parent = h.update_hash();
            writeln!(headers, "{seq}\t{}", hex_upper(&h.encode_raw(false))).map_err(e)
        };
    write_header(spec.base_seq, map.root_hash(), &mut parent)?;
    for i in 1..=spec.ledgers {
        let seq = spec.base_seq + i;
        let mut changes: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
        for _ in 0..spec.changes_per_ledger {
            match rng.below(10) {
                // 60% modify, 25% create, 15% delete (mainnet diffs are a mix)
                0..=5 if !keys.is_empty() => {
                    let k = keys[rng.below(keys.len() as u64) as usize];
                    if set.contains(&k) {
                        changes.insert(k, Some(synth_blob(&mut rng)));
                    }
                }
                6..=8 => {
                    let k = synth_key(&mut rng, &keys);
                    if set.insert(k) {
                        keys.push(k);
                    }
                    changes.insert(k, Some(synth_blob(&mut rng)));
                }
                _ if !keys.is_empty() => {
                    // Only delete objects that exist in the previous ledger, as
                    // a real ledger diff would.
                    let i = rng.below(keys.len() as u64) as usize;
                    let k = keys[i];
                    if map.contains_key(&k) && !changes.contains_key(&k) && set.remove(&k) {
                        keys.swap_remove(i);
                        changes.insert(k, None);
                    }
                }
                _ => {}
            }
        }
        let mut w =
            BufWriter::new(File::create(out.join("diffs").join(format!("{seq}.bin"))).map_err(e)?);
        for (k, v) in &changes {
            match v {
                Some(b) => {
                    map.put(*k, b.clone()).map_err(|e| e.to_string())?;
                    write_record(&mut w, k, b).map_err(e)?;
                }
                None => {
                    map.delete(k);
                    write_record(&mut w, k, &[]).map_err(e)?;
                }
            }
        }
        w.flush().map_err(e)?;
        write_header(seq, map.root_hash(), &mut parent)?;
    }
    headers.flush().map_err(e)?;
    fs::write(out.join("READY"), b"synthetic\n").map_err(e)?;
    Ok(())
}

/// Assembles a smoke-test dataset from the raw download: the first `max_files`
/// completed range files become `state.bin`, the raw `.hdr`/`.bin` diffs are
/// linked in. A prefix of the state cannot reproduce any `account_hash`, so
/// such a dataset is only usable with `--no-verify`.
pub fn assemble_prefix(raw: &Path, out: &Path, max_files: usize) -> Result<(u64, u32), String> {
    let e = |x: io::Error| x.to_string();
    fs::create_dir_all(out.join("diffs")).map_err(e)?;
    let mut w = BufWriter::with_capacity(8 << 20, File::create(out.join("state.bin")).map_err(e)?);
    let mut records = 0u64;
    let mut last: Option<Key> = None;
    for i in 0..max_files {
        let bin = raw.join("ranges").join(format!("r{i:05}.bin"));
        let done = raw.join("ranges").join(format!("r{i:05}.done"));
        if !bin.exists() || !done.exists() {
            break;
        }
        let mut r = RecordReader::open(&bin).map_err(e)?;
        while let Some((k, blob)) = r.next_record().map_err(e)? {
            if let Some(l) = &last {
                if k <= *l {
                    return Err(format!(
                        "range files not strictly ascending at {}",
                        bin.display()
                    ));
                }
            }
            last = Some(k);
            write_record(&mut w, &k, &blob).map_err(e)?;
            records += 1;
        }
    }
    w.flush().map_err(e)?;
    let mut headers = BufWriter::new(File::create(out.join("headers.tsv")).map_err(e)?);
    let mut seqs: Vec<u32> = fs::read_dir(raw.join("diffs"))
        .map_err(e)?
        .flatten()
        .filter_map(|d| {
            let n = d.file_name().to_string_lossy().into_owned();
            n.strip_suffix(".hdr").and_then(|s| s.parse::<u32>().ok())
        })
        .collect();
    seqs.sort_unstable();
    let mut ledgers = 0u32;
    for seq in &seqs {
        let hexs = fs::read_to_string(raw.join("diffs").join(format!("{seq}.hdr"))).map_err(e)?;
        writeln!(headers, "{seq}\t{}", hexs.trim()).map_err(e)?;
        let src = raw.join("diffs").join(format!("{seq}.bin"));
        let dst = out.join("diffs").join(format!("{seq}.bin"));
        if src.exists() {
            let _ = fs::remove_file(&dst);
            fs::copy(&src, &dst).map_err(e)?;
            ledgers += 1;
        }
    }
    headers.flush().map_err(e)?;
    Ok((records, ledgers.saturating_sub(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_dataset_roundtrips_and_headers_chain() {
        let dir = std::env::temp_dir().join(format!("sb-data-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let spec = SynthSpec {
            objects: 500,
            ledgers: 5,
            changes_per_ledger: 40,
            seed: 3,
            base_seq: 1000,
        };
        generate_synthetic(&dir, &spec).unwrap();
        let ds = Dataset::open(&dir).unwrap();
        assert_eq!(ds.base_seq, 1000);
        assert_eq!(ds.available_diffs(1000), vec![1001, 1002, 1003, 1004, 1005]);
        assert_eq!(ds.verify_header_chain(), (5, None));
        // state.bin is strictly ascending and reproduces the base account_hash
        let mut map = SHAMap::new(SHAMapKind::State);
        let mut prev: Option<Key> = None;
        for (k, v) in ds.state_reader().unwrap() {
            assert!(prev.is_none_or(|p| p < k));
            prev = Some(k);
            map.insert(k, v).unwrap();
        }
        assert_eq!(map.len(), 500);
        assert_eq!(Some(map.root_hash()), ds.account_hash(1000));
        for seq in ds.available_diffs(1000) {
            for (k, v) in ds.read_diff(seq).unwrap() {
                match v {
                    Some(b) => {
                        map.put(k, b).unwrap();
                    }
                    None => {
                        assert!(map.delete(&k));
                    }
                }
            }
            assert_eq!(Some(map.root_hash()), ds.account_hash(seq));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
