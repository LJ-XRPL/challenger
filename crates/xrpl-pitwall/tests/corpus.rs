//! Offline golden corpus verification for `xrpl-pitwall`.
//!
//! Every `.json` fixture in `crates/xrpl-pitwall/fixtures/` was harvested directly from a
//! validated `rippled` ledger and is replayed byte-for-byte against `xrpl-tx-engine`.

use std::path::PathBuf;

use xrpl_pitwall::verify_dir;

#[test]
fn pitwall_golden_corpus_matches_rippled_byte_for_byte() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    if !dir.exists() {
        return;
    }
    let results = verify_dir(&dir).expect("failed to load pitwall fixtures");
    assert!(
        !results.is_empty(),
        "expected at least one harvested golden fixture in {}",
        dir.display()
    );

    let mut failures = Vec::new();
    for (path, outcome) in &results {
        if !outcome.matched {
            failures.push(format!(
                "{} ({}):\n{}",
                outcome.label,
                path.display(),
                outcome.diffs.join("\n")
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "Pitwall golden corpus regressions ({}/{} failed):\n\n{}",
        failures.len(),
        results.len(),
        failures.join("\n\n")
    );
}
