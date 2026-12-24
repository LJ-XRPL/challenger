//! Writes differential-test cases for `xrpl-light-rattle`, and what the reference answers.
//!
//! usage: light_cases <fixtures-dir> <out-dir>   (writes light-cases.txt, light-expected.txt,
//!                                                light-summary.txt)
//!
//! Line formats are those of `xrpl-light-rattle/cli/src/main.rs`. The reference is:
//!   D  `xrpl_crypto::sha512_half`
//!   H  `xrpl_light_core::decode_header_bytes`
//!   V  the same, and a comparison with the trusted hash (as `LightVerifier::resolve_header` does)
//!   P  `xrpl_shamap::SHAMapProof::verify`, driven as `xrpl-light-core`'s `verify_shamap_path`
//!      drives it; an answer of `Ok(Some(leaf))` is an inclusion, anything else is not.
//!
//! The rustc build of the kernel is run here on every case as well, through the same adapter
//! as the Rattle CLI's, and has to give the expected line; the count of those that do not is in
//! the summary and is this program's exit status.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use xrpl_light_kernel as kernel;
use xrpl_shamap::{DecodedNode, SHAMap, SHAMapKind, SHAMapProof, SHAMapProofOutcome};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn hash(&mut self) -> [u8; 32] {
        let mut h = [0u8; 32];
        for b in &mut h {
            *b = self.next() as u8;
        }
        h
    }
}

fn hex_of(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_owned()
    } else {
        hex::encode_upper(bytes)
    }
}

/// `verify_shamap_path` of `crates/xrpl-light-core/src/lib.rs`, which is private there.
fn reference_path(root: &[u8; 32], kind: SHAMapKind, key: &[u8; 32], path: &[Vec<u8>]) -> Result<Option<Vec<u8>>, ()> {
    if *root == [0u8; 32] {
        return if path.is_empty() { Ok(None) } else { Err(()) };
    }
    let first = path.first().ok_or(())?;
    let outcome = match DecodedNode::from_wire_bytes(first).map_err(|_| ())? {
        DecodedNode::Inner { .. } => SHAMapProofOutcome::ExcludedEmptyBranch,
        DecodedNode::InnerV2 { .. } => return Err(()),
        DecodedNode::Leaf { key: found_key, .. } if found_key == *key => SHAMapProofOutcome::Included,
        DecodedNode::Leaf { key: found_key, .. } => SHAMapProofOutcome::ExcludedDivergentLeaf { found_key },
    };
    SHAMapProof { kind, key: *key, path: path.to_vec(), outcome }.verify(root).map_err(|_| ())
}

/// The rustc-built kernel on a proof in the reference's form: the adapter of the Rattle CLI.
fn kernel_path(root: &[u8; 32], state: bool, key: &[u8; 32], path: &[Vec<u8>]) -> Result<usize, &'static str> {
    let leaf_blob = path.first().ok_or("NOLEAF")?;
    if leaf_blob.len() < 33 {
        return Err("LEAFBLOB");
    }
    let data_len = leaf_blob.len() - 33;
    if leaf_blob[leaf_blob.len() - 1] != if state { 1 } else { 4 } {
        return Err("LEAFTYPE");
    }
    if leaf_blob[data_len..data_len + 32] != key[..] {
        return Err("LEAFKEY");
    }
    let mut nodes = Vec::new();
    for node in &path[1..] {
        if node.len() > 65535 {
            return Err("NODELEN");
        }
        nodes.push((node.len() / 256) as u8);
        nodes.push((node.len() % 256) as u8);
        nodes.extend_from_slice(node);
    }
    let leaf = &leaf_blob[..data_len];
    let result = if state {
        kernel::verify_state_proof(root, key, leaf, &nodes)
    } else {
        kernel::verify_tx_proof(root, key, leaf, &nodes)
    };
    result.map_err(|e| match e {
        kernel::ProofError::ZeroRoot => "ZEROROOT",
        kernel::ProofError::EmptyLeaf => "EMPTYLEAF",
        kernel::ProofError::NoInnerNodes => "NOINNER",
        kernel::ProofError::TooDeep => "DEEP",
        kernel::ProofError::MalformedFraming => "FRAMING",
        kernel::ProofError::MalformedInner => "INNER",
        kernel::ProofError::BranchMismatch => "BRANCH",
        kernel::ProofError::RootMismatch => "ROOT",
        kernel::ProofError::BadHeaderLength => "LEN",
        kernel::ProofError::HeaderHashMismatch => "HASH",
    })
}

/// An inner node's wire blob in the other of its two forms (full, compressed).
fn other_form(blob: &[u8]) -> Option<Vec<u8>> {
    let (&wire_type, body) = blob.split_last()?;
    match wire_type {
        2 if body.len() == 512 => {
            let mut out = Vec::new();
            for branch in 0..16 {
                let child = &body[branch * 32..branch * 32 + 32];
                if child.iter().any(|b| *b != 0) {
                    out.extend_from_slice(child);
                    out.push(branch as u8);
                }
            }
            out.push(3);
            Some(out)
        }
        3 if body.len() % 33 == 0 => {
            let mut out = vec![0u8; 512];
            for chunk in body.chunks(33) {
                let branch = chunk[32] as usize;
                if branch >= 16 {
                    return None;
                }
                out[branch * 32..branch * 32 + 32].copy_from_slice(&chunk[..32]);
            }
            out.push(2);
            Some(out)
        }
        _ => None,
    }
}

#[derive(Default)]
struct Out {
    cases: String,
    expected: String,
    counts: BTreeMap<&'static str, (usize, usize)>, // group -> (cases, reference accepts)
    kernel_classes: BTreeMap<&'static str, usize>,
    rustc_mismatches: usize,
    deviations_150: usize,
}

impl Out {
    fn count(&mut self, group: &'static str, accepted: bool) {
        let entry = self.counts.entry(group).or_default();
        entry.0 += 1;
        entry.1 += usize::from(accepted);
    }

    fn rustc(&mut self, case: &str, want: &str, got: &str) {
        if want != got {
            if self.rustc_mismatches < 10 {
                eprintln!("rustc kernel differs: {}\n  reference: {want}\n  kernel:    {got}", &case[..case.len().min(160)]);
            }
            self.rustc_mismatches += 1;
        }
    }

    fn proof(&mut self, group: &'static str, root: &[u8; 32], kind: SHAMapKind, key: &[u8; 32], path: &[Vec<u8>]) {
        let state = kind == SHAMapKind::State;
        let mut case = format!("P {} {} {}", if state { 'S' } else { 'T' }, hex_of(root), hex_of(key));
        for blob in path {
            let _ = write!(case, " {}", hex_of(blob));
        }
        let want = match reference_path(root, kind, key, path) {
            Ok(Some(_)) => format!("OK {}", path.len() - 1),
            _ => "ERR".to_owned(),
        };
        let got = match kernel_path(root, state, key, path) {
            Ok(depth) => format!("OK {depth}"),
            Err(class) => {
                *self.kernel_classes.entry(class).or_default() += 1;
                "ERR".to_owned()
            }
        };
        self.rustc(&case, &want, &got);
        self.count(group, want != "ERR");
        self.cases.push_str(&case);
        self.cases.push('\n');
        self.expected.push_str(&want);
        self.expected.push('\n');
    }

    fn line(&mut self, group: &'static str, case: String, want: String, got: String) {
        self.rustc(&case, &want, &got);
        self.count(group, want.starts_with("OK") || !want.starts_with("ERR"));
        self.cases.push_str(&case);
        self.cases.push('\n');
        self.expected.push_str(&want);
        self.expected.push('\n');
    }
}

/// A valid proof and its forged variants.
fn proof_cases(out: &mut Out, rng: &mut Rng, map: &SHAMap, kind: SHAMapKind, key: &[u8; 32], other: Option<&SHAMapProof>, mutants: usize) {
    let root = map.root_hash();
    let proof = map.prove(key).expect("prove");
    let path = proof.path.clone();
    let included = proof.outcome == SHAMapProofOutcome::Included;
    out.proof(if included { "valid proofs" } else { "exclusion proofs (not inclusions)" }, &root, kind, key, &path);
    if !included {
        return;
    }

    // The same proof with each inner node in its other wire form is as valid.
    let mut swapped = path.clone();
    for blob in swapped.iter_mut().skip(1) {
        if let Some(other) = other_form(blob) {
            *blob = other;
        }
    }
    out.proof("valid proofs, inner nodes re-encoded", &root, kind, key, &swapped);
    if path.len() > 2 {
        let at = 1 + rng.below(path.len() as u64 - 1) as usize;
        let mut one = path.clone();
        if let Some(other) = other_form(&one[at]) {
            one[at] = other;
        }
        out.proof("valid proofs, inner nodes re-encoded", &root, kind, key, &one);
    }

    // The other tree's domain.
    let other_kind = if kind == SHAMapKind::State { SHAMapKind::TransactionWithMeta } else { SHAMapKind::State };
    out.proof("wrong tree kind", &root, other_kind, key, &path);
    let mut retyped = path.clone();
    let last = retyped[0].len() - 1;
    retyped[0][last] = if kind == SHAMapKind::State { 4 } else { 1 };
    out.proof("wrong tree kind", &root, other_kind, key, &retyped);
    out.proof("wrong tree kind", &root, kind, key, &retyped);

    // Root and key.
    let mut bad_root = root;
    bad_root[rng.below(32) as usize] ^= 1 << rng.below(8);
    out.proof("root changed", &bad_root, kind, key, &path);
    out.proof("root changed", &[0u8; 32], kind, key, &path);
    let mut bad_key = *key;
    bad_key[rng.below(32) as usize] ^= 1 << rng.below(8);
    out.proof("key changed", &root, kind, &bad_key, &path);
    // The key changed in the leaf blob as well: only the hash chain can refuse this.
    let mut rekeyed = path.clone();
    let split = rekeyed[0].len() - 33;
    rekeyed[0][split..split + 32].copy_from_slice(&bad_key);
    out.proof("key changed in the leaf too", &root, kind, &bad_key, &rekeyed);

    // Leaf payload.
    let mut bad_leaf = path.clone();
    let at = rng.below(split as u64) as usize;
    bad_leaf[0][at] ^= 1 << rng.below(8);
    out.proof("leaf changed", &root, kind, key, &bad_leaf);
    let mut empty_leaf = path.clone();
    empty_leaf[0].drain(..split);
    out.proof("leaf changed", &root, kind, key, &empty_leaf);
    let mut longer = path.clone();
    longer[0].insert(0, 0);
    out.proof("leaf changed", &root, kind, key, &longer);

    // Structure.
    out.proof("nodes dropped or added", &root, kind, key, &path[..1]);
    out.proof("nodes dropped or added", &root, kind, key, &path[..path.len() - 1]);
    out.proof("nodes dropped or added", &root, kind, key, &path[1..]);
    if path.len() > 2 {
        let at = 1 + rng.below(path.len() as u64 - 2) as usize;
        let mut dropped = path.clone();
        dropped.remove(at);
        out.proof("nodes dropped or added", &root, kind, key, &dropped);
        let mut exchanged = path.clone();
        exchanged.swap(at, at + 1);
        out.proof("nodes dropped or added", &root, kind, key, &exchanged);
    }
    let mut doubled = path.clone();
    let at = rng.below(path.len() as u64) as usize;
    doubled.insert(at, path[at].clone());
    out.proof("nodes dropped or added", &root, kind, key, &doubled);
    let mut extra_root = path.clone();
    extra_root.push(path[path.len() - 1].clone());
    out.proof("nodes dropped or added", &root, kind, key, &extra_root);
    let mut extra_empty = path.clone();
    extra_empty.insert(1 + rng.below(path.len() as u64) as usize, Vec::new());
    out.proof("nodes dropped or added", &root, kind, key, &extra_empty);
    let mut reversed = path.clone();
    reversed[1..].reverse();
    if reversed != path {
        out.proof("nodes dropped or added", &root, kind, key, &reversed);
    }

    // Another key's proof in the same tree, and its nodes under this leaf.
    if let Some(other) = other {
        if other.outcome == SHAMapProofOutcome::Included && other.key != *key {
            out.proof("another key's proof", &root, kind, key, &other.path);
            let mut grafted = other.path.clone();
            grafted[0] = path[0].clone();
            if grafted != path {
                out.proof("another key's proof", &root, kind, key, &grafted);
            }
        }
    }

    // Bytes of inner nodes.
    for _ in 0..mutants {
        let mut bad = path.clone();
        let node = 1 + rng.below(path.len() as u64 - 1) as usize;
        let len = bad[node].len();
        match rng.below(8) {
            0 => {
                bad[node].truncate(rng.below(len as u64) as usize);
            }
            1 => {
                bad[node].push(rng.next() as u8);
            }
            2 => {
                // the type byte
                bad[node][len - 1] = rng.below(6) as u8;
            }
            3 if bad[node][len - 1] == 3 => {
                // a branch byte of a compressed node
                let entries = (len - 1) / 33;
                let entry = rng.below(entries as u64) as usize;
                bad[node][entry * 33 + 32] = rng.below(18) as u8;
            }
            4 if bad[node][len - 1] == 3 => {
                // an entry repeated, or zeroed
                let entries = (len - 1) / 33;
                let entry = rng.below(entries as u64) as usize;
                if rng.below(2) == 0 {
                    let chunk = bad[node][entry * 33..entry * 33 + 33].to_vec();
                    bad[node].splice(entry * 33..entry * 33, chunk);
                } else {
                    for b in &mut bad[node][entry * 33..entry * 33 + 32] {
                        *b = 0;
                    }
                }
            }
            5 => {
                // the child on the path zeroed, in a full node
                if let Some(full) = other_form(&bad[node]).filter(|_| bad[node][len - 1] == 3) {
                    bad[node] = full;
                }
                if bad[node].len() == 513 {
                    let branch = rng.below(16) as usize;
                    for b in &mut bad[node][branch * 32..branch * 32 + 32] {
                        *b = 0;
                    }
                }
            }
            _ => {
                let at = rng.below(len as u64) as usize;
                bad[node][at] ^= 1 << rng.below(8);
            }
        }
        if bad != path {
            out.proof("inner node bytes changed", &root, kind, key, &bad);
        }
    }
}

fn map_cases(out: &mut Out, rng: &mut Rng, map: &SHAMap, kind: SHAMapKind, keys: &[[u8; 32]], sample: usize, mutants: usize) {
    if keys.is_empty() {
        return;
    }
    for i in 0..sample.min(keys.len()) {
        let key = if sample >= keys.len() { keys[i] } else { keys[rng.below(keys.len() as u64) as usize] };
        let other = map.prove(&keys[rng.below(keys.len() as u64) as usize]).ok();
        proof_cases(out, rng, map, kind, &key, other.as_ref(), mutants);
    }
    // Keys that are not there.
    for _ in 0..(sample / 4).max(1) {
        let mut absent = keys[rng.below(keys.len() as u64) as usize];
        absent[31 - rng.below(4) as usize] ^= 1 << rng.below(8);
        if !map.contains_key(&absent) {
            proof_cases(out, rng, map, kind, &absent, None, 0);
        }
        let random = rng.hash();
        proof_cases(out, rng, map, kind, &random, None, 0);
    }
}

fn header_line(h: &xrpl_shamap::LedgerHeader) -> String {
    format!(
        "OK {} {} {} {} {} {} {} {} {} {}",
        h.ledger_seq,
        h.drops,
        hex_of(&h.parent_hash),
        hex_of(&h.tx_hash),
        hex_of(&h.account_hash),
        h.parent_close_time,
        h.close_time,
        h.close_time_resolution,
        h.close_flags,
        hex_of(&h.hash)
    )
}

fn kernel_header_line(h: &kernel::LedgerHeader) -> String {
    format!(
        "OK {} {} {} {} {} {} {} {} {} {}",
        h.ledger_seq,
        h.drops,
        hex_of(&h.parent_hash),
        hex_of(&h.tx_hash),
        hex_of(&h.account_hash),
        h.parent_close_time,
        h.close_time,
        h.close_time_resolution,
        h.close_flags,
        hex_of(&h.hash)
    )
}

fn kernel_error(e: kernel::ProofError) -> String {
    match e {
        kernel::ProofError::BadHeaderLength => "ERR LEN".to_owned(),
        kernel::ProofError::HeaderHashMismatch => "ERR HASH".to_owned(),
        other => format!("ERR {other:?}"),
    }
}

fn header_cases(out: &mut Out, rng: &mut Rng, bytes: &[u8]) {
    // H
    let want = match xrpl_light_core::decode_header_bytes(bytes) {
        Ok(h) if bytes.len() == 118 => header_line(&h),
        // The reference also takes 150 bytes (header and hash); the kernel takes 118 only.
        Ok(_) => {
            out.deviations_150 += 1;
            "ERR LEN".to_owned()
        }
        Err(_) => "ERR LEN".to_owned(),
    };
    let got = match kernel::decode_ledger_header(bytes) {
        Ok(h) => kernel_header_line(&h),
        Err(e) => kernel_error(e),
    };
    out.line("header decode", format!("H {}", hex_of(bytes)), want, got);

    // V, with the right hash and with a wrong one
    if let Ok(h) = xrpl_light_core::decode_header_bytes(bytes) {
        if bytes.len() == 118 {
            let mut wrong = h.hash;
            wrong[rng.below(32) as usize] ^= 1 << rng.below(8);
            for trusted in [h.hash, wrong, [0u8; 32]] {
                let want = if h.hash == trusted { "OK" } else { "ERR HASH" };
                let got = match kernel::verify_ledger_header(bytes, &trusted) {
                    Ok(_) => "OK".to_owned(),
                    Err(e) => kernel_error(e),
                };
                out.line("header against trusted hash", format!("V {} {}", hex_of(bytes), hex_of(&trusted)), want.to_owned(), got);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let fixtures = Path::new(&args[1]);
    let out_dir = Path::new(&args[2]);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = Out::default();

    // --- SHA-512-Half: every length across four blocks, and some long ones ---------------------
    let mut lengths: Vec<usize> = (0..=520).collect();
    lengths.extend([1000, 1023, 1024, 1025, 4096, 65_535, 65_536, 100_003]);
    for len in lengths {
        let data = rng.bytes(len);
        let want = hex_of(&xrpl_crypto::sha512_half(&data));
        let got = hex_of(&kernel::sha512_half_plain(&data));
        out.line("sha512-half", format!("D {}", hex_of(&data)), want, got);
    }
    // Prefixed and split hashing agrees with the plain hash of the concatenation (rustc build).
    for _ in 0..2000 {
        let first_len = rng.below(700) as usize;
        let first = rng.bytes(first_len);
        let second_len = rng.below(300) as usize;
        let second = rng.bytes(second_len);
        let prefix = [rng.next() as u8, rng.next() as u8, rng.next() as u8, rng.next() as u8];
        let mut whole = prefix.to_vec();
        whole.extend_from_slice(&first);
        whole.extend_from_slice(&second);
        if kernel::sha512_half(&prefix, &first, &second) != xrpl_crypto::sha512_half(&whole).as_ref() as &[u8] {
            out.rustc_mismatches += 1;
        }
    }

    // --- Ledger headers ---------------------------------------------------------------------
    for _ in 0..3000 {
        let bytes = rng.bytes(118);
        header_cases(&mut out, &mut rng, &bytes);
    }
    for len in [0usize, 1, 117, 119, 122, 149, 150, 151, 236] {
        let bytes = rng.bytes(len);
        header_cases(&mut out, &mut rng, &bytes);
    }
    // 150 bytes with the right hash appended: the reference accepts, the kernel does not.
    {
        let bytes = rng.bytes(118);
        let h = xrpl_light_core::decode_header_bytes(&bytes).expect("header");
        let mut hashed = bytes.clone();
        hashed.extend_from_slice(&h.hash);
        header_cases(&mut out, &mut rng, &hashed);
    }

    // --- State trees from the conformance fixtures' ledgers -------------------------------------
    let mut names: Vec<_> = fs::read_dir(fixtures)
        .expect("fixtures dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    names.sort();
    let mut fixture_maps = 0;
    let mut fixture_leaves = 0;
    for name in &names {
        let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(name).expect("read")).expect("json");
        for field in ["pre_state", "expected_post_state"] {
            let Some(state) = json.get(field).and_then(|v| v.as_object()) else { continue };
            let mut map = SHAMap::new(SHAMapKind::State);
            let mut keys = Vec::new();
            for (key_hex, value) in state {
                let (Ok(key), Some(Ok(data))) = (hex::decode(key_hex), value.as_str().map(hex::decode)) else { continue };
                let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else { continue };
                if data.is_empty() {
                    continue;
                }
                if map.insert(key, data).is_ok() {
                    keys.push(key);
                }
            }
            fixture_maps += 1;
            fixture_leaves += keys.len();
            let sample = keys.len();
            map_cases(&mut out, &mut rng, &map, SHAMapKind::State, &keys, sample, 4);
        }
    }

    // --- Synthetic trees of both kinds --------------------------------------------------------
    for (round, size) in [1usize, 2, 3, 16, 17, 100, 1000, 5000].into_iter().enumerate() {
        for kind in [SHAMapKind::State, SHAMapKind::TransactionWithMeta] {
            let mut map = SHAMap::new(kind);
            let mut keys: Vec<[u8; 32]> = Vec::new();
            for i in 0..size {
                let mut key = rng.hash();
                // Runs of keys that agree on a long prefix make deep paths.
                if i % 5 == 4 && round % 2 == 1 {
                    let depth_bytes = 1 + rng.below(31) as usize;
                    key[..depth_bytes].copy_from_slice(&keys[rng.below(keys.len() as u64) as usize][..depth_bytes]);
                }
                let data_len = 1 + rng.below(if i % 50 == 0 { 3000 } else { 200 }) as usize;
                let data = rng.bytes(data_len);
                if map.insert(key, data).is_ok() {
                    keys.push(key);
                }
            }
            map_cases(&mut out, &mut rng, &map, kind, &keys, 120, 6);
        }
    }
    // The deepest trees: two keys that differ in the last nibble only (64 inner nodes), and
    // neighbours at every depth.
    for kind in [SHAMapKind::State, SHAMapKind::TransactionWithMeta] {
        let mut map = SHAMap::new(kind);
        let base = rng.hash();
        let mut keys = vec![base];
        map.insert(base, rng.bytes(60)).expect("insert");
        for nibble in 0..64usize {
            let mut key = base;
            key[nibble / 2] ^= if nibble % 2 == 0 { 0x10 } else { 0x01 };
            if map.insert(key, rng.bytes(40)).is_ok() {
                keys.push(key);
            }
        }
        let sample = keys.len();
        map_cases(&mut out, &mut rng, &map, kind, &keys, sample, 6);
    }

    // --- Write ----------------------------------------------------------------------------------
    fs::create_dir_all(out_dir).expect("out dir");
    fs::write(out_dir.join("light-cases.txt"), &out.cases).expect("write cases");
    fs::write(out_dir.join("light-expected.txt"), &out.expected).expect("write expected");
    let mut summary = String::new();
    let total: usize = out.counts.values().map(|c| c.0).sum();
    let _ = writeln!(summary, "cases: {total}");
    let _ = writeln!(summary, "fixture state trees: {fixture_maps} ({fixture_leaves} leaves, a proof for each)");
    let _ = writeln!(summary, "{:44} {:>8} {:>18}", "group", "cases", "reference accepts");
    for (group, (cases, accepted)) in &out.counts {
        let _ = writeln!(summary, "{group:44} {cases:>8} {accepted:>18}");
    }
    let _ = writeln!(summary, "why the rustc-built kernel (through the adapter) refused:");
    for (class, count) in &out.kernel_classes {
        let _ = writeln!(summary, "  {class:42} {count:>8}");
    }
    let _ = writeln!(summary, "150-byte headers the reference accepts and the kernel refuses by design: {}", out.deviations_150);
    let _ = writeln!(summary, "rustc-built kernel vs reference, mismatches: {}", out.rustc_mismatches);
    fs::write(out_dir.join("light-summary.txt"), &summary).expect("write summary");
    print!("{summary}");
    std::process::exit(i32::from(out.rustc_mismatches != 0));
}
