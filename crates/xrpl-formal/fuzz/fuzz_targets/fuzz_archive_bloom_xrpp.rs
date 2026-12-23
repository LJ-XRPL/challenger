#![no_main]

use std::cell::RefCell;

use challenger_archive::binary::{decode_binary_ledger, lookup_nft_bitmap_in_raw};
use challenger_archive::blooms::{
    bloom_contains, bloom_contains_32, bloom_insert, bloom_insert_32, BLOOM_BYTES,
};
use challenger_archive::pack::{decode_footer, read_ledger_from_pack};
use libfuzzer_sys::fuzz_target;

thread_local! {
    static BLOOM_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; BLOOM_BYTES]);
}

fuzz_target!(|data: &[u8]| {
    // 1. Bloom filter operations on arbitrary (wrong-sized) slices: must never panic.
    let mut wrong_sized = data.to_vec();
    let acct: [u8; 20] = if data.len() >= 20 {
        data[..20].try_into().unwrap()
    } else {
        let mut a = [0u8; 20];
        a[..data.len()].copy_from_slice(data);
        a
    };
    let nft_id: [u8; 32] = if data.len() >= 32 {
        data[..32].try_into().unwrap()
    } else {
        let mut n = [0u8; 32];
        n[..data.len()].copy_from_slice(data);
        n
    };

    if wrong_sized.len() != BLOOM_BYTES {
        assert!(!bloom_insert(&mut wrong_sized, &acct));
        assert!(!bloom_insert_32(&mut wrong_sized, &nft_id));
        assert!(!bloom_contains(&wrong_sized, &acct));
        assert!(!bloom_contains_32(&wrong_sized, &nft_id));
    }
    assert!(!bloom_insert(&mut [], &acct));
    assert!(!bloom_insert_32(&mut [], &nft_id));
    assert!(!bloom_contains(&[], &acct));
    assert!(!bloom_contains_32(&[], &nft_id));

    // Exact-size bloom insert + contains roundtrip invariant (deterministic)
    if data.len() >= 52 {
        let acct20: [u8; 20] = data[..20].try_into().unwrap();
        let nft32: [u8; 32] = data[20..52].try_into().unwrap();
        BLOOM_BUF.with(|cell| {
            let mut bits = cell.borrow_mut();
            bits.fill(0);
            let _ = bloom_insert(&mut bits, &acct20);
            assert!(
                bloom_contains(&bits, &acct20),
                "bloom_contains must return true immediately after bloom_insert"
            );
            let _ = bloom_insert_32(&mut bits, &nft32);
            assert!(
                bloom_contains_32(&bits, &nft32),
                "bloom_contains_32 must return true immediately after bloom_insert_32"
            );
        });
    }

    // 2. Binary ledger decoder
    let _ = decode_binary_ledger(data);

    // 3. XRPP pack footer & ledger reader
    let _ = decode_footer(data);
    if data.len() >= 4 {
        let seq = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let _ = read_ledger_from_pack(&data[4..], seq);
    }

    // 4. CHALNFT1 raw bitmap lookup (both raw slice and magic-prefixed slice)
    let _ = lookup_nft_bitmap_in_raw(data, &nft_id);
    if data.len() >= 32 {
        let _ = lookup_nft_bitmap_in_raw(&data[32..], &nft_id);
        let mut with_magic = Vec::with_capacity(8 + data.len() - 32);
        with_magic.extend_from_slice(b"CHALNFT1");
        with_magic.extend_from_slice(&data[32..]);
        let _ = lookup_nft_bitmap_in_raw(&with_magic, &nft_id);
    }
});
