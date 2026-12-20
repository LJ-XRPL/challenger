//! End to end: the crate's API against known answers, on whichever backend was built, and (with
//! `rattle-native`) the native library against the `rustc` build of the same source on many inputs.

use xrpl_ffi_rattle_bridge as bridge;
use xrpl_ffi_rattle_bridge::{ProofError, VlError};

/// A small deterministic generator (SplitMix64), so that the tests need no dependency.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Mostly small or extreme values, where the kernels branch.
    fn amount(&mut self) -> u64 {
        match self.next() % 6 {
            0 => self.next() % 4,
            1 => u64::MAX - self.next() % 4,
            2 => self.next() % 1_000_000,
            3 => 1 << (self.next() % 64),
            _ => self.next(),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A leaf three inner nodes below the root, as `xrpl-light-rattle`'s tests build it.
struct Sample {
    root: [u8; 32],
    key: [u8; 32],
    leaf: Vec<u8>,
    nodes: Vec<u8>,
}

fn full_node(children: &[(usize, [u8; 32])]) -> (Vec<u8>, [u8; 32]) {
    let mut body = [0u8; 512];
    for (branch, hash) in children {
        body[branch * 32..branch * 32 + 32].copy_from_slice(hash);
    }
    let hash = bridge::sha512_half(b"MIN\0", &body, &[]);
    let mut wire = body.to_vec();
    wire.push(2);
    (wire, hash)
}

fn frame(out: &mut Vec<u8>, node: &[u8]) {
    out.extend_from_slice(&(node.len() as u16).to_be_bytes());
    out.extend_from_slice(node);
}

fn sample(prefix: &[u8; 4]) -> Sample {
    let mut key = [0u8; 32];
    key[0] = 0x3C;
    key[1] = 0x90;
    let leaf = b"an account root, or a transaction with its metadata".to_vec();
    let leaf_hash = bridge::sha512_half(prefix, &leaf, &key);
    let mut compressed = leaf_hash.to_vec();
    compressed.extend_from_slice(&[9, 3]);
    let (_, low_hash) = full_node(&[(9, leaf_hash)]);
    let (mid_wire, mid_hash) = full_node(&[(0xC, low_hash), (1, [0x11; 32])]);
    let (top_wire, root) = full_node(&[(3, mid_hash), (0xF, [0x22; 32])]);
    let mut nodes = Vec::new();
    frame(&mut nodes, &compressed);
    frame(&mut nodes, &mid_wire);
    frame(&mut nodes, &top_wire);
    Sample {
        root,
        key,
        leaf,
        nodes,
    }
}

#[test]
fn backend_is_the_one_that_was_asked_for() {
    let native = cfg!(all(
        feature = "rattle-native",
        target_arch = "x86_64",
        target_os = "linux"
    ));
    assert_eq!(
        bridge::BACKEND,
        if native { "rattle-native" } else { "rustc" }
    );
}

#[test]
fn vl_known_answers() {
    assert_eq!(bridge::encode_vl(0), Some(([0, 0, 0], 1)));
    assert_eq!(bridge::encode_vl(192), Some(([192, 0, 0], 1)));
    assert_eq!(bridge::encode_vl(193), Some(([193, 0, 0], 2)));
    assert_eq!(bridge::encode_vl(12_480), Some(([240, 255, 0], 2)));
    assert_eq!(bridge::encode_vl(12_481), Some(([241, 0, 0], 3)));
    assert_eq!(bridge::encode_vl(918_744), Some(([254, 212, 23], 3)));
    assert_eq!(bridge::encode_vl(918_745), None);
    assert_eq!(bridge::encode_vl(usize::MAX), None);

    assert_eq!(bridge::decode_vl(&[9, 254, 212, 23], 1), Ok((918_744, 3)));
    assert_eq!(
        bridge::decode_vl(&[254, 212, 24], 0),
        Err(VlError::VlLengthTooLarge)
    );
    assert_eq!(
        bridge::decode_vl(&[254, 212], 0),
        Err(VlError::UnexpectedEof)
    );
    assert_eq!(bridge::decode_vl(&[255], 0), Err(VlError::InvalidVlLength));
    assert_eq!(bridge::decode_vl(&[], 0), Err(VlError::UnexpectedEof));
    assert_eq!(
        bridge::decode_vl(&[1], usize::MAX),
        Err(VlError::UnexpectedEof)
    );
}

#[test]
fn vl_round_trips_every_length() {
    for len in 0..=918_744usize {
        let (prefix, count) = bridge::encode_vl(len).expect("representable");
        assert_eq!(
            bridge::decode_vl(&prefix[..count], 0),
            Ok((len, count)),
            "len {len}"
        );
    }
}

#[test]
fn close_time_known_answers() {
    assert_eq!(bridge::round_close_time(0, 10), 0);
    assert_eq!(bridge::round_close_time(1004, 10), 1000);
    assert_eq!(bridge::round_close_time(1005, 10), 1010);
    assert_eq!(bridge::round_close_time(77, 0), 77);
    assert_eq!(bridge::round_close_time(u32::MAX, 120), 4_294_967_280);
    // 2^32 is the nearest even number, which saturates.
    assert_eq!(bridge::round_close_time(u32::MAX, 2), u32::MAX);
    assert_eq!(bridge::eff_close_time(0, 10, 500), 0);
    assert_eq!(bridge::eff_close_time(1004, 10, 1000), 1001);
    assert_eq!(bridge::eff_close_time(1004, 10, 400), 1000);
    assert_eq!(bridge::eff_close_time(5, 10, u32::MAX), u32::MAX);
}

#[test]
fn amm_known_answers() {
    assert_eq!(
        bridge::amm_swap_out(1_000_000, 1_000_000, 1_000, 0),
        Some(999)
    );
    assert_eq!(
        bridge::amm_swap_out(1_000_000, 1_000_000, 1_000, 1_000),
        Some(989)
    );
    assert_eq!(bridge::amm_swap_out(0, 1_000_000, 1_000, 0), None);
    assert_eq!(bridge::amm_swap_out(1_000_000, 0, 1_000, 0), None);
    assert_eq!(
        bridge::amm_swap_out(1_000_000, 1_000_000, 1_000, 1_001),
        None
    );
    assert_eq!(
        bridge::amm_swap_out(1, u64::MAX, u64::MAX, 0),
        Some(u64::MAX - 1)
    );
    assert_eq!(
        bridge::amm_swap_out_fold(1_000_000, 1_000_000, 0, &[1_000, 2_000]),
        999 ^ 1_996
    );
    assert_eq!(bridge::amm_swap_out_fold(1_000_000, 1_000_000, 0, &[]), 0);
    assert_eq!(bridge::amm_swap_out_fold(0, 1_000_000, 0, &[1_000]), 0);
}

#[test]
fn crossing_and_vault_known_answers() {
    assert!(bridge::offers_cross(100, 50, 50, 100, false));
    assert!(!bridge::offers_cross(100, 50, 50, 100, true));
    assert!(bridge::offers_cross(100, 50, 51, 100, true));
    assert!(!bridge::offers_cross(100, 50, 49, 100, false));
    assert!(!bridge::offers_cross(0, 50, 50, 100, false));
    assert!(bridge::offers_cross(
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        false
    ));

    assert_eq!(bridge::vault_preview_deposit(100, 0, 0), Some(100));
    assert_eq!(bridge::vault_preview_deposit(0, 0, 0), None);
    assert_eq!(bridge::vault_preview_deposit(100, 0, 7), None);
    assert_eq!(bridge::vault_preview_deposit(100, 1_000, 500), Some(50));
    assert_eq!(bridge::vault_preview_deposit(1, 1_000, 500), None);
    assert_eq!(bridge::vault_preview_deposit(u64::MAX, 1, u64::MAX), None);
}

#[test]
fn sha512_half_known_answers() {
    // The first 32 bytes of SHA-512("abcd"), as `sha512sum` gives them.
    let abcd = bridge::sha512_half(b"abcd", &[], &[]);
    assert_eq!(
        hex(&abcd),
        "d8022f2060ad6efd297ab73dcc5355c9b214054b0d1776a136a669d26a7d3b14"
    );
    // The same message, split differently between the three parts.
    assert_eq!(
        bridge::sha512_half(b"abcd", b"efgh", b"ijkl"),
        bridge::sha512_half(b"abcd", b"efghijkl", &[])
    );
    assert_eq!(
        bridge::sha512_half(b"abcd", b"efgh", b"ijkl"),
        bridge::sha512_half(b"abcd", &[], b"efghijkl")
    );
}

#[test]
fn proofs_are_accepted_and_refused() {
    let state = sample(b"MLN\0");
    assert_eq!(
        bridge::verify_state_proof(&state.root, &state.key, &state.leaf, &state.nodes),
        Ok(3)
    );
    // The trees are domain separated: a state proof is no transaction proof.
    assert_eq!(
        bridge::verify_tx_proof(&state.root, &state.key, &state.leaf, &state.nodes),
        Err(ProofError::BranchMismatch)
    );
    let tx = sample(b"SND\0");
    assert_eq!(
        bridge::verify_tx_proof(&tx.root, &tx.key, &tx.leaf, &tx.nodes),
        Ok(3)
    );

    let mut root = state.root;
    root[31] ^= 1;
    assert_eq!(
        bridge::verify_state_proof(&root, &state.key, &state.leaf, &state.nodes),
        Err(ProofError::RootMismatch)
    );
    assert_eq!(
        bridge::verify_state_proof(&[0; 32], &state.key, &state.leaf, &state.nodes),
        Err(ProofError::ZeroRoot)
    );
    assert_eq!(
        bridge::verify_state_proof(&state.root, &state.key, &[], &state.nodes),
        Err(ProofError::EmptyLeaf)
    );
    assert_eq!(
        bridge::verify_state_proof(&state.root, &state.key, &state.leaf, &[]),
        Err(ProofError::NoInnerNodes)
    );
    assert_eq!(
        bridge::verify_state_proof(
            &state.root,
            &state.key,
            &state.leaf,
            &state.nodes[..state.nodes.len() - 1]
        ),
        Err(ProofError::MalformedFraming)
    );
    // Every single-bit change to the leaf is refused.
    for bit in 0..state.leaf.len() * 8 {
        let mut leaf = state.leaf.clone();
        leaf[bit / 8] ^= 1 << (bit % 8);
        assert!(bridge::verify_state_proof(&state.root, &state.key, &leaf, &state.nodes).is_err());
    }
}

#[test]
fn nibbles_and_base58_known_answers() {
    let mut key = [0u8; 32];
    key[0] = 0x3C;
    key[1] = 0x90;
    assert_eq!(bridge::shamap_select_branch(&key, 0), 3);
    assert_eq!(bridge::shamap_select_branch(&key, 1), 0xC);
    assert_eq!(bridge::shamap_select_branch(&key, 2), 9);
    assert_eq!(bridge::shamap_select_branch(&key, 64), 0);
    let mut other = key;
    other[1] = 0x91;
    assert_eq!(bridge::shamap_shared_prefix_len(&key, &other), 3);
    assert_eq!(bridge::shamap_shared_prefix_len(&key, &key), 64);

    // ACCOUNT_ZERO: version 0, twenty zero bytes, then four checksum bytes.
    let zero = bridge::base58_decode_address(b"rrrrrrrrrrrrrrrrrrrrrhoLvTp").expect("an address");
    assert_eq!(zero[..21], [0u8; 21]);
    let (text, count) = bridge::base58_encode_address(&zero);
    assert_eq!(
        std::str::from_utf8(&text[..count]).unwrap(),
        "rrrrrrrrrrrrrrrrrrrrrhoLvTp"
    );
    assert_eq!(
        bridge::base58_decode_address(b"rrrrrrrrrrrrrrrrrrrrrhoLvT0"),
        None
    );
    assert_eq!(bridge::base58_decode_address(b""), None);
}

/// The API from several threads at once: foreign threads may call the native library freely.
#[test]
fn threads_agree() {
    let workers: Vec<_> = (0..8u64)
        .map(|seed| {
            std::thread::spawn(move || {
                let mut random = Random(seed);
                let mut acc = 0u64;
                for _ in 0..20_000 {
                    let (x, y, dx) = (random.amount(), random.amount(), random.amount());
                    acc ^= bridge::amm_swap_out(x, y, dx, 30).unwrap_or(7);
                    acc ^=
                        bridge::sha512_half(b"MLN\0", &x.to_be_bytes(), &y.to_be_bytes())[0] as u64;
                }
                acc
            })
        })
        .collect();
    let got: Vec<u64> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    let expected: Vec<u64> = (0..8u64)
        .map(|seed| {
            let mut random = Random(seed);
            let mut acc = 0u64;
            for _ in 0..20_000 {
                let (x, y, dx) = (random.amount(), random.amount(), random.amount());
                acc ^= bridge::portable::amm_swap_out(x, y, dx, 30).unwrap_or(7);
                acc ^= bridge::portable::sha512_half(b"MLN\0", &x.to_be_bytes(), &y.to_be_bytes())
                    [0] as u64;
            }
            acc
        })
        .collect();
    assert_eq!(got, expected);
}

/// Differential: the Rattle-compiled library against the `rustc` build of the same source.
#[cfg(all(feature = "rattle-native", target_arch = "x86_64", target_os = "linux"))]
mod native_against_rustc {
    use super::{Random, sample};
    use xrpl_ffi_rattle_bridge::{native, portable};

    /// Fewer than `limit` random bytes.
    fn bytes_below(random: &mut Random, limit: u64) -> Vec<u8> {
        let len = random.next() % limit;
        (0..len).map(|_| random.next() as u8).collect()
    }

    fn array<const N: usize>(random: &mut Random) -> [u8; N] {
        std::array::from_fn(|_| random.next() as u8)
    }

    #[test]
    fn scalar_kernels() {
        let mut random = Random(1);
        for _ in 0..200_000 {
            let (a, b, c, d) = (
                random.amount(),
                random.amount(),
                random.amount(),
                random.amount(),
            );
            let fee = (random.next() % 1_100) as u32;
            let flag = random.next() % 2 == 0;
            assert_eq!(
                native::amm_swap_out(a, b, c, fee),
                portable::amm_swap_out(a, b, c, fee)
            );
            assert_eq!(
                native::offers_cross(a, b, c, d, flag),
                portable::offers_cross(a, b, c, d, flag)
            );
            assert_eq!(
                native::vault_preview_deposit(a, b, c),
                portable::vault_preview_deposit(a, b, c)
            );
            let (t, r, p) = (a as u32, b as u8, c as u32);
            assert_eq!(
                native::round_close_time(t, r),
                portable::round_close_time(t, r)
            );
            assert_eq!(
                native::eff_close_time(t, r, p),
                portable::eff_close_time(t, r, p)
            );
            let len = (a % 1_000_000) as usize;
            assert_eq!(native::encode_vl(len), portable::encode_vl(len));
        }
    }

    #[test]
    fn byte_kernels() {
        let mut random = Random(2);
        for round in 0..4_000 {
            let buf = bytes_below(&mut random, 6);
            let pos = (random.next() % 7) as usize;
            assert_eq!(native::decode_vl(&buf, pos), portable::decode_vl(&buf, pos));

            let first = bytes_below(&mut random, 300);
            let second = bytes_below(&mut random, 300);
            let prefix = [round as u8, 1, 2, 3];
            assert_eq!(
                native::sha512_half(&prefix, &first, &second),
                portable::sha512_half(&prefix, &first, &second)
            );

            let a: [u8; 32] = array(&mut random);
            let mut b = a;
            let at = (random.next() % 40) as usize;
            if at < 32 {
                b[at] ^= 1 << (random.next() % 8);
            }
            let depth = (random.next() % 70) as usize;
            assert_eq!(
                native::shamap_select_branch(&a, depth),
                portable::shamap_select_branch(&a, depth)
            );
            assert_eq!(
                native::shamap_shared_prefix_len(&a, &b),
                portable::shamap_shared_prefix_len(&a, &b)
            );

            let mut address: [u8; 25] = array(&mut random);
            if round % 3 == 0 {
                address[..(round % 20) as usize].fill(0);
            }
            let (text, count) = native::base58_encode_address(&address);
            assert_eq!((text, count), portable::base58_encode_address(&address));
            assert_eq!(native::base58_decode_address(&text[..count]), Some(address));
            let noise = bytes_below(&mut random, 40);
            assert_eq!(
                native::base58_decode_address(&noise),
                portable::base58_decode_address(&noise)
            );
        }
        let inputs: Vec<u64> = (0..10_000).map(|_| random.amount()).collect();
        assert_eq!(
            native::amm_swap_out_fold(123_456_789, 987_654_321, 30, &inputs),
            portable::amm_swap_out_fold(123_456_789, 987_654_321, 30, &inputs)
        );
    }

    /// Every single-byte corruption of a valid proof gets the same answer from both.
    #[test]
    fn corrupted_proofs() {
        let good = sample(b"MLN\0");
        assert_eq!(
            native::verify_state_proof(&good.root, &good.key, &good.leaf, &good.nodes),
            Ok(3)
        );
        for at in 0..good.nodes.len() {
            let mut nodes = good.nodes.clone();
            nodes[at] ^= 0x40;
            assert_eq!(
                native::verify_state_proof(&good.root, &good.key, &good.leaf, &nodes),
                portable::verify_state_proof(&good.root, &good.key, &good.leaf, &nodes),
                "byte {at}"
            );
            assert_eq!(
                native::verify_tx_proof(&good.root, &good.key, &good.leaf, &nodes),
                portable::verify_tx_proof(&good.root, &good.key, &good.leaf, &nodes),
            );
        }
        for cut in 0..good.nodes.len() {
            assert_eq!(
                native::verify_state_proof(&good.root, &good.key, &good.leaf, &good.nodes[..cut]),
                portable::verify_state_proof(&good.root, &good.key, &good.leaf, &good.nodes[..cut]),
            );
        }
    }
}
