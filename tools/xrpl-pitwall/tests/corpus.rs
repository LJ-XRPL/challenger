//! Offline golden corpus, external `--exec` adapter, and N-way matrix verification for `xrpl-pitwall`.
//!
//! Every `.json` fixture in `tools/xrpl-pitwall/fixtures/` was harvested directly from a
//! validated `rippled` ledger and is replayed byte-for-byte against `xrpl-tx-engine`.

use std::path::PathBuf;

use xrpl_pitwall::{load_reproducer, run_matrix, verify_dir, ClientTarget, PITWALL_SCHEMA_ID};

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
        let repro = load_reproducer(path).expect("fixture must parse");
        assert_eq!(
            repro.schema,
            PITWALL_SCHEMA_ID,
            "fixture {} missing schema={}",
            path.display(),
            PITWALL_SCHEMA_ID
        );
        let raw_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read fixture"))
                .expect("valid json");
        assert!(
            raw_json
                .get("parent_drops")
                .and_then(|v| v.as_str())
                .is_some(),
            "fixture {} must encode parent_drops as a decimal string for JS/IEEE-754 safety",
            path.display()
        );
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

#[test]
fn pitwall_external_exec_driver_and_n_way_matrix_work() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let first_fixture = std::fs::read_dir(&dir)
        .expect("fixtures dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .expect("at least one json fixture");

    let bin = env!("CARGO_BIN_EXE_xrpl-pitwall");
    let clients = vec![
        ClientTarget::Builtin {
            name: "challenger-builtin".to_string(),
        },
        ClientTarget::External {
            name: "challenger-exec".to_string(),
            cmd: format!("'{bin}' eval"),
        },
    ];

    let report = run_matrix(&first_fixture, &clients).expect("matrix run failed");
    assert!(
        report.all_passed(),
        "expected 100% pass across builtin + external exec:\n{}",
        report.render_markdown()
    );
    let md = report.render_markdown();
    assert!(md.contains("challenger-builtin"));
    assert!(md.contains("challenger-exec"));
    assert!(md.contains("1/1 (100.0%)"));
}
