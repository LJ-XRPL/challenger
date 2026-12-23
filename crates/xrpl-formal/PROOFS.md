# Challenger Formal Verification Proof Ledger (`xrpl-formal`)

Machine-checked formal verification, property-based testing, and ASan fuzzing suite for the Challenger XRPL validator node (`xrpl-rs`), organized into breakout modules with zero impact on normal workspace/release builds (`crates/xrpl-formal` is excluded from default workspace members).

## Toolchains
- **Kani Rust Verifier 0.68.0** + **CBMC 6.11.0** (symbolic bounded model checking directly on Rust MIR)
- **TLA+ / TLC** (`tla2tools.jar`, explicit-state model checking of distributed consensus, fork safety, crash recovery, and state-machine invariants)
- **Miri 0.1.0** (`cargo +nightly miri`, Undefined Behavior & memory-aliasing verification)
- **Proptest 1.12** (randomized property-based testing for stateful `xrpl-tx-engine` invariants and `xrpl-bonneville` crash/compaction/recovery)
- **libFuzzer + ASan** (`cargo +nightly fuzz`, coverage-guided fuzzing across 7 untrusted-input targets)

---

## 1. TLA+ Distributed Consensus & Subsystem Models (`specs/`)

Run with `make tla`:

| Spec | States Explored | Distinct States | Verified Safety Invariants | Status |
|---|---|---|---|---|
| `specs/XRPLConsensus.tla` | 4,559,952 | 665,664 | `TypeOK`, `Agreement` (no conflicting honest validations), `NoHonestEquivocation` (`SeqEnforcer`), `AvalancheBounds` | **PROVEN** (0 errors) |
| `specs/PreferredBranch.tla` | 24,577 | 4,096 | `TypeOK`, `NoSplitQuorum` (conflicting forks cannot both reach 80%), `QuorumImpliesPreferred` | **PROVEN** (0 errors) |
| `specs/NegativeUNL.tla` | 19,486,171 | 905,418 | `TypeOK`, `DisabledBound` (`|Disabled| <= (N-1)/4`), `EffectiveQuorumSafety` (`2*Q_eff > N + |Byzantine|`), `AcquiringExcludesPartialAndDisabled`, `PartialAndNegativeUNLNeverPreempt` | **PROVEN** (0 errors) |
| `specs/BonnevilleCrash.tla` | 367,798 | 89,851 | `TypeOK`, `DurableMatchesCommitted`, `NoTornCommit`, `CheckpointIntegrity`, `CompactionGuardMutualExclusion`, `StaleCompactionNeverOverwritesCheckpoint`, `AtomicCompactionPrepare`, `NoLostReplacementHeader`, `CrashRecoveryPreservesCanonicalHeader` (persisted journal scan vs ghost oracle), `CheckpointAcyclicity` (explicit arena graph reachability) | **PROVEN** (0 errors) |
| `specs/LedgerSync.tla` | 82 | 40 | `TypeOK`, ledger catchup/sync convergence and validated-prefix monotonicity | **PROVEN** (0 errors) |
| `specs/PaymentSandbox.tla` | 18 | 18 | `TypeOK`, deferred-credit isolation and atomic rollback/apply semantics | **PROVEN** (0 errors) |
| `specs/TicketPool.tla` | 1,177 | 343 | `TypeOK`, non-double-spend and monotonic ticket allocation/consumption invariants | **PROVEN** (0 errors) |
| `specs/OnlineDelete.tla` | 3,378 | 688 | `TypeOK`, `OnlineDeleteNeverPrunesTip`, `OnlineDeleteNeverPrunesPinnedSnapshot`, `RetentionWindowPreserved` | **PROVEN** (0 errors) |
| `specs/ConsensusLifecycle.tla` | 9,324,748 | 523,636 | `TypeOK`, `NoDoubleSignAcrossRounds`, `AcceptedRequiresQuorumOrSolo`, `SwitchLCLResetsToOpen`, `PhaseOpenCloseParity`, `ValidationCountsConsistent` (incremental vs oracle), `TruncatedTrieSpanNonZeroPreferred` (real `ZeroHashTip` fallback), `BadSeqNeverMutatesValidatedState` (non-blocking), `OpenToEstablishRequiresShouldClose`, `AcceptRoundRequiresActiveQuorum` | **PROVEN** (0 errors) |
| `specs/ValidatorLifecycle.tla` | 19,241 | 3,752 | `TypeOK`, `SyncBeforeValidate`, `NoEquivocationAcrossCrashRestart`, `QuorumOverrideAlwaysPositive` | **PROVEN** (0 errors) |
| `specs/Txrr2Gossip.tla` | 1,123,002 | 102,904 | `TypeOK`, `NoDroppedTxOnShed`, `BoundedPullAmplification` (bounded announcements + re-announce), `BoundedEagerFanout` (dynamic low-RTT + rotated eager selection), `CompactTxSetRootIntegrity` *(prospective XLS-txrr2 spec)* | **PROVEN** (0 errors) |
| `specs/MeshProbeScheduler.tla` | 4,397,931 | 392,869 | `TypeOK`, `NoStaleHealthOverwrite`, `NoUrlTogglePriorityJump`, `NoSlowLorisStarvation` (variable admissions, timeout permit occupancy, clock stuttering) | **PROVEN** (0 errors) |
| `specs/TxQueueFeeEscalation.tla` | 4,469,803 | 249,729 | `TypeOK`, `BoundedQueueCapacity`, `FeeEscalationMonotonicUnderLoad`, `EvictionRemovesLowestFeeLevel`, `NoDuplicateTxInQueue`, `PerAccountSequenceMonotonic` | **PROVEN** (0 errors) |

---

## 2. Kani Symbolic Proofs on Live Rust Crates (`src/kani_*.rs`)

Run with `make kani-fast` (70/70 verified, 0 failures) and `make kani-extended` (2/2 verified, 0 failures; 72 total):

| Module | Harness | Property Formally Proven (All Symbolic Inputs) | Status |
|---|---|---|---|
| `src/kani_amount.rs` | `proof_xrp_amount_bounds` | `STAmount::xrp(drops)` accepts iff `drops < K_MP_TOKEN` (61-bit wire bound), never panics | **VERIFIED** |
| `src/kani_amount.rs` | `proof_xrp_wire_roundtrip` | `decode(encode(amt)) == Ok(amt)` (8-byte wire bijection for all `0..=K_MAX_NATIVE_N`) | **VERIFIED** |
| `src/kani_amount.rs` | `proof_xrp_decode_arbitrary_bytes_no_panic` | `STAmount::decode` never panics on any 8-byte XRP-tagged input & bounds `< K_MP_TOKEN` | **VERIFIED** |
| `src/kani_codec.rs` | `proof_vl_length_bijection` | `decode_vl_len(encode_vl_len(n)) == Ok(n)` for all `n <= 918_744` | **VERIFIED** |
| `src/kani_codec.rs` | `proof_vl_length_rejects_oversized` | `encode_vl_len` rejects all `n > 918_744` without panicking | **VERIFIED** |
| `src/kani_codec.rs` | `proof_vl_decode_arbitrary_no_panic` | `decode_vl_len` never panics on any `0..=3` byte slice & bounds `<= 918_744` | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_quorum_80_byzantine_intersection` | `participants_needed(n, 80)` satisfies `1 <= q <= n` and `2*q > n + f` for all `n in 1..=256`, `5*f < n` | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_avalanche_threshold_monotonic` | `Init -> Mid -> Late -> Stuck` thresholds are monotonically non-decreasing; `Stuck` is absorbing | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_eff_close_time_strictly_monotonic` | `eff_close_time` preserves `0` sentinel and strictly satisfies `eff > parent_close_time` for all `close_time > 0` | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_time_resolution_stays_in_bounds` | `get_next_ledger_time_resolution` always remains in `[10, 120]` | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_seq_enforcer_no_equivocation` | `SeqEnforcer` rejects every `seq <= largest` within expiry window and advances strictly | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_seq_enforcer_try_advance_monotonic_never_expires` | `SeqEnforcer::try_advance_monotonic` strictly rejects every `seq <= largest` forever across arbitrary wall-clock jumps | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_round_close_time_aligned_and_idempotent` | `round_close_time` is aligned to `r in {10, 20, 30, 60, 120}`, preserves `0` sentinel, and is idempotent | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_proposal_seq_bow_out_absorbing` | `Proposal` advances monotonically from `SEQ_JOIN` without wrap-around and `bow_out` (`SEQ_LEAVE`) is absorbing | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_negative_unl_quorum_prevents_byzantine_preemption` | Live `calculate_quorum(n, n - disabled)` under `disabled <= (n-1)/4` and `5*f < n` satisfies `q > f` and `2*q > n + f`, preventing `<20%` Byzantine/Negative-UNL preemption | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_validation_partial_and_negative_unl_never_preempt` | Symbolic `ValidationTracker` model (`add`, `set_negative_unl`, `expire`, `acq_preempt`): partial (`!is_full`), Negative-UNL, and `curr_seq + 1` validations never enter `acquiring` or trigger `acq_preempt` | **VERIFIED** |
| `src/kani_dispute.rs` | `proof_disputed_tx_vote_tally_no_double_count` | `DisputedTx` vote tallying never double-counts peers, preserves totals on flips, and cleanly decrements on `un_vote` | **VERIFIED** |
| `src/kani_dispute.rs` | `proof_disputed_tx_unanimous_never_flips` | Unanimous `DisputedTx` votes (`our_vote && nays == 0` or `!our_vote && yays == 0`) never flip or advance avalanche state | **VERIFIED** |
| `src/kani_dispute.rs` | `proof_disputed_tx_avalanche_flip_requires_threshold` | Proposing `DisputedTx::update_vote` flips iff `weight > required_pct` and `avalanche_state` never regresses | **VERIFIED** |
| `src/kani_shamap.rs` | `proof_shamap_node_id_wire_bijection` | `SHAMapNodeID::from_bytes(id.to_bytes()) == Ok(id)` for all `depth <= 64`, rejects `depth > 64` | **VERIFIED** |
| `src/kani_shamap.rs` | `proof_shamap_node_id_child_invariants` | `child(b)` increments depth by 1 for `depth < 64, b < 16` and preserves parent prefix | **VERIFIED** |
| `src/kani_keylet.rs` | `proof_book_quality_keylet_roundtrip` | `Keylet::get_quality(Keylet::quality(base, rate)) == rate` and preserves top 24 base bytes | **VERIFIED** |
| `src/kani_fees.rs` | `proof_load_fee_track_bounds_and_progress` | `LoadFeeTrack` clamps local/remote/cluster fees in `[LFT_NORMAL_FEE, LFT_FEE_MAX]` with strict progress | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_fee_settings_reserve_monotonic_and_overflow_free` | `FeeSettings::account_reserve` monotonicity, lower bounds, and exact mainnet/default reserve schedules | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_fee_settings_reserve_unbounded_no_panic` | `FeeSettings::account_reserve` overflow- and panic-freedom across unconstrained `u64` fees & all `u32` owner counts | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_xrp_liquid_bounds` | `xrp_liquid(balance, reserve)` bounds, zero-condition, and subtraction identity across all `u64` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_ter_classification_partition` | All 205 `TER::ALL` variants partition into 6 mutually exclusive categories; `is_applied == (tes || tec)`; round-trip `from_i32` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_ter_from_i32_soundness` | `TER::from_i32(code)` preserves exact round-trip, 6-way partition, `is_applied`, and `as_meta_u8` for all `i32` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_amm_asset_cmp_total_order` | `amm_math::asset_cmp` is a strict total order (reflexive, antisymmetric, transitive) across `Xrp`/`Iou`/`Mpt` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_amm_mantissa_scale_and_number_invariants` | `MantissaScale` bounds (`mantissa_log in {15, 18}`) and `Number` sign/negation/abs/ordering invariants | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_decode_header_rejects_truncated_no_panic` | `xrpl_light_core::decode_header_bytes` rejects truncated/corrupt headers without panicking | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_quorum_80_threshold_bft_safety` | `LightVerifier` 80% quorum `(n*4).div_ceil(5)` satisfies `2*q > n + f` for all `n in 1..=512`, `5*f < n`, and fail-closed `n == 0 => q == 0` | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_is_unl_expired_monotonic` | `LightVerifier::is_unl_expired` is fail-closed on revocation / `now == 0` and monotonic in `now` | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_format_xrp_drops_no_panic_all_i64` | `xrpl_light_core::format_xrp_drops` never panics or overflows across all `i64` (`i64::MIN..=i64::MAX`) | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_try_decode_header_arbitrary_no_panic` | `xrpl_overlay::framing::try_decode_header` never panics on arbitrary untrusted P2P frame bytes | **VERIFIED** |
| `src/kani_archive.rs` | `proof_archive_decode_footer_arbitrary_no_panic` | `challenger_archive::pack::decode_footer` never panics on arbitrary bytes | **VERIFIED** |
| `src/kani_archive.rs` | `proof_archive_read_ledger_corrupt_slot_no_panic` | `read_ledger_from_pack_with_dict` never panics or OOB-indexes on corrupt slot offsets/lengths | **VERIFIED** |
| `src/kani_archive.rs` | `proof_archive_bloom_index_in_bounds` | `CHALBLOOM` bit/byte indexing stays strictly within allocated filter bounds | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_should_close_ledger_rippled_parity` | Production `should_close_ledger` matches `XRPLF/rippled` `Consensus.cpp:47-84` across all symbolic timing/proposer inputs | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_validation_tracker_mismatched_seq_bad_seq_no_mutation` | Production `check_validation_pre_mutation` + `SeqEnforcer`: mismatched seq returns `ValStatus::BadSeq` with zero mutation and preserves subsequent valid advance | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_consensus_timing_resolution_and_timer_monotonic` | Production close-time resolution & consensus timer monotonicity | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_check_consensus_bounds_and_monotonic_convergence` | Production `check_consensus` classification (`Yes`/`MovedOn`/`Expired`/`No`), zero-proposer & solo-UNL bounds without artificial `finished <= proposers` coupling | **VERIFIED** |
| `src/kani_consensus.rs` | `proof_ledger_trie_get_preferred_no_zero_hash_on_truncated_spans` *(extended)* | Production `LedgerTrie::get_preferred` over shared positive-seq ancestor + truncated competing spans always returns `Some` non-zero tip with exact equal-support fallback | **VERIFIED** |
| `src/kani_dispute.rs` | `proof_disputed_tx_stable_under_byzantine_minority_flips` | Production `apply_peer_vote_delta` + `update_dispute_vote` stability under Byzantine minority flips | **VERIFIED** |
| `src/kani_invariants.rs` | `proof_invariant_xrp_not_created_and_fee_check_deltas` | Production `check_transaction_fee_predicate` + `check_xrp_not_created_delta` (`i128` signed drop conservation) with 4/4 `cover!` | **VERIFIED** |
| `src/kani_invariants.rs` | `proof_invariant_no_bad_offers_symbolic_deltas` | Production `check_offer_amounts_valid` across `Xrp`/`Iou`/`Mpt` with 2/2 `cover!` | **VERIFIED** |
| `src/kani_invariants.rs` | `proof_invariant_no_zero_escrow_all_asset_types` | Production `check_escrow_amount_valid` across `Xrp`/`Iou`/`Mpt` with 2/2 `cover!` | **VERIFIED** |
| `src/kani_invariants.rs` | `proof_invariant_account_roots_not_deleted_full_matrix` | Production `check_account_roots_not_deleted_rule` across tx types, `TER`, and deletion counts with 2/2 `cover!` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_cosign_proposal_owner_count_reserve_accounting` | Production `proposal_owner_count_for_tx_type` (10 for Batch, 5 otherwise) + `FeeSettings::account_reserve` monotonicity with 2/2 `cover!` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_amm_lp_rounding_and_zero_holds_reserve_check` | Production `amm_deposit_zero_holds_reserve_check` + `amm_math` rounding + `FeeSettings::account_reserve`/`xrp_liquid` with 2/2 `cover!` | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_stamount_iou_canonical_and_fee_scaling` | Production `canonicalize_iou` + `LoadFeeTrack::scale_fee_load` bounds and overflow freedom | **VERIFIED** |
| `src/kani_tx_engine.rs` | `proof_tx_engine_mptoken_key_epoch_monotonicity` | Production `next_mptoken_key_epoch` strict increment, `u32::MAX` saturation rejection (`TecInternal`), and unchanged path with 3/3 `cover!` | **VERIFIED** |
| `src/kani_shamap.rs` | `proof_shamap_node_id_select_branch_bijection` | Production `select_branch`/`try_select_branch`/`child`/`shared_prefix_len` nibble bijection & sibling disjointness | **VERIFIED** |
| `src/kani_shamap.rs` | `proof_shamap_get_node_fat_bounded_budget_and_termination` | Production `FatBudget` (`try_push`/`remaining_bytes`/`is_exhausted`) strict `max_nodes`/`max_bytes` bounds & overflow freedom | **VERIFIED** |
| `src/kani_shamap.rs` | `proof_shamap_wire_and_proof_decode_no_panic` | Production `wire_leaf_key`, `DecodedNode::from_wire_bytes_strict`, `SHAMapNodeID::from_bytes` panic-freedom + valid fixture acceptance | **VERIFIED** |
| `src/kani_keylet.rs` | `proof_keylet_ripple_state_symmetry_symbolic` | Production `Keylet::ripple_state(a, b, cur) == Keylet::ripple_state(b, a, cur)` canonical preimage ordering over all symbolic inputs | **VERIFIED** |
| `src/kani_keylet.rs` | `proof_keylet_amm_symmetry_all_issue_variants` | Production `Keylet::amm(a, b) == Keylet::amm(b, a)` across all 9 `Issue` variant pairs | **VERIFIED** |
| `src/kani_keylet.rs` | `proof_keylet_page_owner_dir_tx_proposal_uniqueness` | Production `Keylet::{page, owner_dir, tx_proposal, account}` canonical preimage uniqueness & cross-namespace domain separation | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_try_pack_proposal_wire_bounds_and_rejections` | Production `validate_proposal_wire_lengths` + `try_pack_proposal_wire` exact 1024B cap & overflow/oversize rejection | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_try_pack_proposal_wire_symbolic_payload_roundtrip` | Production `try_pack_proposal_wire` byte-for-byte preservation on symbolic payloads | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_unl_epoch_bounds_and_active_window` | Production `unl_window_is_active` & `is_unl_expired` across revocation, missing endpoints, `now == 0`, and `[eff, exp)` boundaries | **VERIFIED** |
| `src/kani_light.rs` | `proof_light_quorum_bft_safety_and_liveness_256` | Production `quorum_required(n)` BFT intersection & liveness for `n in 0..=256` | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_max_payload_len_bounds` | Production `MessageType::from_u16` bijection & per-type payload caps over all 65,536 `u16` codes | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_try_decode_header_enforces_per_type_limits` | Production `try_decode_header` uncompressed 6B per-type limit & `MtPing` framing enforcement | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_try_decode_header_compressed_limits` | Production `try_decode_header` compressed 10B LZ4 marker + compressed/uncompressed limit enforcement | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_proto_reader_varint_and_tag_no_panic` | Production `ProtoReader::{read_raw_varint, read_tag}` panic-freedom & malformed varint/wire-type rejection | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_proto_reader_read_bytes_bounds_no_panic` | Production `ProtoReader::read_bytes` `MAX_MESSAGE_SIZE` & truncation rejection | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_negotiate_protocol_version_maximal_common` | Production `negotiate_protocol_version` soundness, completeness, and maximality | **VERIFIED** |
| `src/kani_overlay.rs` | `proof_overlay_siphash_2_4_and_short_tx_id_determinism_no_panic` | Production `siphash_2_4` & `short_tx_id` symbolic panic-freedom, repeated-call determinism, equivalence, and RFC test vector | **VERIFIED** |
| `src/kani_archive.rs` | `proof_archive_parse_xrpp_directory_bounds_and_no_panic` | XRPP directory bounds + 2-segment continuity acceptance/rejection (256B bound, 2/2 `cover!`) | **VERIFIED** |
| `src/kani_archive.rs` | `proof_archive_bloom_window_and_zero_false_negative` | Production `bloom_insert`/`bloom_contains`/`bloom_set_indices`/`bloom_test_indices` fail-closed length guard, zero-false-negative & monotonicity | **VERIFIED** |
| `src/kani_archive.rs` | `proof_archive_xtc1_decode_bounded_no_panic` *(extended)* | XTC1 5-byte LEB128 varint + structured nonempty tx decoding (`tx_count >= 1`) & `RECORD_MAX`/`SECTION_MAX` rejection (3/3 `cover!`) | **VERIFIED** |

---

## 3. Miri UB & Conformance Verification (`src/conformance.rs`)

Run with `make miri` and `make test` (14/14 passed under Miri with 0 UB; 64/64 total tests passed under `make test`):

| Test | What It Verifies | Status |
|---|---|---|
| `miri_secret_key_zeroize_no_ub` | `xrpl-crypto` Secp256k1 & Ed25519 `unsafe { write_volatile }` secret-key zeroization has 0 UB | **PASSED (Miri)** |
| `miri_crypto_zeroize_buffers_no_ub` | `xrpl-crypto` `ZeroizeSha512`, `ZeroizeSha256`, `ZeroizeVec`, and `Zeroizing` drop guards across key derivation, Base58Check encode/decode, and error early-return drops have 0 UB | **PASSED (Miri)** |
| `miri_light_quorum_headers_and_directory_proofs` | `xrpl-light-core` `header_by_seq`/`header_by_hash`/`parent_linked` quorum-only isolation and `verify_directory_objects_proof_bytes` (`DirectoryNode` type, `Indexes`, forged-child rejection, `IndexNext` completeness) under Miri | **PASSED (Miri)** |
| `conformance_validation_tracker_partial_and_neg_unl_no_preempt` | Live `xrpl-consensus::ValidationTracker` under Miri: partial (`!is_full`) and Negative-UNL validations never enter `acquiring` or trigger `acq_preempt` | **PASSED (Miri)** |
| `conformance_ledger_trie_preferred_branch` | Live `xrpl-consensus::LedgerTrie` fork tie-breaking & convergence matches `PreferredBranch.tla` | **PASSED (Miri)** |
| `conformance_quorum_intersection_all_unl_sizes` | BFT quorum intersection across UNL sizes `5..=50` | **PASSED (Miri)** |
| `conformance_seq_enforcer_restart_safety` | `SeqEnforcer` restart watermark prevents double-signing | **PASSED (Miri)** |
| `conformance_shamap_proof_soundness` | SHAMap inclusion/non-inclusion proof verification & tampered-root rejection | **PASSED (Miri)** |
| `miri_codec_and_fee_track_safety` | Codec VL/XRP edge values & `LoadFeeTrack` scaling under Miri | **PASSED (Miri)** |
| `miri_crypto_secret_lifecycle_and_zeroize_on_drop` | `#[repr(transparent)]` `SecretKey`/`Seed` zeroize-on-drop memory verification, exact `[REDACTED]` `Debug` output, constant-time Base58Check checksum, Ed25519/secp256k1 sign+verify | **PASSED (Miri)** |
| `miri_shamap_try_delete_unloaded_rollback_and_fat_bounded` | `SHAMap::try_delete` atomic rollback on `Unloaded` sibling & `get_node_fat_bounded` under Miri | **PASSED (Miri)** |
| `miri_light_proposal_wire_unl_epoch_and_quorum` | `try_pack_proposal_wire` boundaries, `ingest_unl` epoch/expiry, `quorum_required` under Miri | **PASSED (Miri)** |
| `miri_overlay_header_proto_reader_and_siphash` | `try_decode_header`, `ProtoReader`/`ProtoWriter`, SipHash-2-4 vectors & `short_tx_id` under Miri | **PASSED (Miri)** |
| `miri_archive_bloom_insert_and_contains` | `bloom_insert`/`bloom_contains` (20B/32B) zero-UB & fail-closed wrong-size rejection under Miri | **PASSED (Miri)** |

---

## 4. Property-Based Testing (`src/proptests.rs`)

Run with `make test` (50/50 proptest & stateful suites in `xrpl-formal` + full `xrpl-validator` invariant tests passed; 64/64 total `xrpl-formal` tests):

| Property | Cases | What It Verifies | Status |
|---|---|---|---|
| `prop_xrp_not_created_exact_conservation` | 256 | `XRPNotCreated` accepts multi-account mutations iff exact drop conservation holds | **PASSED** |
| `prop_transaction_fee_check_bounds` | 256 | `TransactionFeeCheck` accepts iff `paid_fee <= tx_fee && paid_fee < K_MAX_NATIVE_N` | **PASSED** |
| `prop_account_roots_not_deleted_enforced` | 256 | `AccountRootsNotDeleted` rejects deleting `AccountRoot` on non-`AccountDelete` txs | **PASSED** |
| `prop_ripple_state_keylet_symmetry` | 256 | `Keylet::ripple_state(a, b, c) == Keylet::ripple_state(b, a, c)` across random accounts & currencies | **PASSED** |
| `prop_amm_keylet_symmetry` | 256 | `Keylet::amm(a, b) == Keylet::amm(b, a)` across random XRP/IOU issue pairs | **PASSED** |
| `prop_iou_amount_wire_roundtrip` | 256 | Valid IOU `STAmount` values round-trip cleanly through canonical 48-byte wire encoding | **PASSED** |
| `prop_bonneville_matches_reference_across_reopens_and_compaction` | 32 × ≤20 ops | Randomized `FlatState` ledger commits, checkpoints, compactions, and crash-reopens match an in-memory `BTreeMap` model and pass `verify_all()` | **PASSED** |
| `prop_live_payment_xrp_conservation_and_atomic_rollback` | 256 (stress: 1,000) | Live `xrpl-tx-engine` XRP `Payment`: exact drop conservation on `tesSUCCESS`, bounded fee on `tec*`, zero state diff on `tef*`/`tem*`/`ter*` | **PASSED** |
| `prop_live_ticket_create_and_owner_count_invariant` | 256 (stress: 1,000) | Live `TicketCreate`: exact XRP conservation, `OwnerCount`/`TicketCount` accounting, and atomic rollback on failure | **PASSED** |
| `prop_live_offer_create_and_cancel_invariants` | 256 (stress: 1,000) | Live `OfferCreate` + `OfferCancel`: exact XRP conservation, `OwnerCount` restoration, and zero leaked offer/directory SLEs | **PASSED** |
| `prop_live_escrow_create_finish_cancel_invariants` | 256 | Live `EscrowCreate`/`Finish`/`Cancel`: `FinishAfter`/`CancelAfter` time-locks, exact XRP conservation, `OwnerCount` restoration, zero leaks | **PASSED** |
| `prop_live_check_create_cash_cancel_invariants` | 256 | Live `CheckCreate`/`Cash`/`Cancel`: `SendMax` cap, no double-cash, exact XRP conservation, `OwnerCount` restoration, zero leaks | **PASSED** |
| `prop_live_trust_set_and_iou_payment_invariants` | 256 | Live `TrustSet` + IOU `Payment`: trustline limit enforcement, IOU net conservation (`holder + issuer == 0`), exact XRP fee conservation | **PASSED** |
| `prop_live_account_auth_set_regular_key_and_signer_list` | 256 | Live `AccountSet`/`SetRegularKey`/`SignerListSet`: `asfDisableMaster` alt-key gate, `SignerQuorum` validation, `OwnerCount` accuracy | **PASSED** |
| `prop_live_paychan_create_fund_claim_invariants` | 256 | Live `PaymentChannelCreate`/`Fund`/`Claim`/`tfClose` (real Ed25519 claims): exact XRP conservation, balance bounds, `OwnerCount` restoration | **PASSED** |
| `prop_live_nftoken_mint_and_burn_invariants` | 256 | Live `NFTokenMint`/`Burn`: exact XRP fee conservation, `MintedNFTokens`/`BurnedNFTokens` accounting, full `NFTokenPage` cleanup | **PASSED** |
| `prop_live_mptoken_issuance_create_and_destroy_invariants` | 256 | Live `MPTokenIssuanceCreate`/`Destroy`: exact XRP fee conservation, `OwnerCount` increment/restoration, zero leaked issuance SLEs | **PASSED** |
| `prop_live_amm_create_deposit_withdraw_invariants` | 256 | Live `AMMCreate`/`Vote`/`Deposit`/`Withdraw`: `TradingFee <= 1000` bps enforced, exact XRP conservation, LP & pseudo-account cleanup | **PASSED** |
| `prop_live_did_deposit_preauth_oracle_lifecycle_invariants` | 256 | Live `DIDSet`/`Delete`, `DepositPreauth`, `OracleSet`/`Delete`: exact XRP fee conservation, `OwnerCount` restoration, zero leaks | **PASSED** |
| `prop_live_account_delete_invariants` | 256 | Live `AccountDelete`: `Sequence + 255 <= ledger_seq`, `OwnerCount == 0`, exact XRP conservation, `AccountRoot` removed iff `tesSUCCESS` | **PASSED** |
| `prop_directory_insert_remove_roundtrip_and_rules_invariants` | 256 | Multi-page `directory` insert/remove round-trip (up to 96 keys, 3 pages, empty page cleanup) & `Rules` amendment algebra | **PASSED** |
| `prop_seq_enforcer_monotonic_never_regresses_across_clock_jumps` | 256 | Live `SeqEnforcer::try_advance_monotonic` & `try_advance` across randomized sequences and arbitrary clock jumps | **PASSED** |
| `prop_consensus_parms_all_cutoffs_monotonic_and_bounded` | 256 | `ConsensusParms::default()` & `rippled_modern()` cutoff monotonicity, `Stuck` absorption, `min_consensus_pct >= 80` | **PASSED** |
| `prop_consensus_engine_multi_validator_bft_agreement` | 24 | Live 5-validator BFT `ConsensusEngine` (4 honest + 1 Byzantine): all honest reach `Accepted` on identical `TxSet`/ledger hash, zero double-sign | **PASSED** |
| `prop_ledger_trie_preferred_branch_maximality_and_tiebreak` | 256 | Live `xrpl_consensus::LedgerTrie` fork trees: `get_preferred` matches uncompressed reference walk with deterministic hash tie-breaking | **PASSED** |
| `prop_disputed_tx_randomized_votes_match_reference_map` | 256 | Live `xrpl_consensus::DisputedTx`: `yays()`/`nays()` match reference `BTreeMap` across 80-op sequences and `avalanche_state` never regresses | **PASSED** |
| `prop_light_verifier_never_reaches_quorum_below_threshold` | 256 | Live signed-UNL `LightVerifier` (Ed25519+Secp256k1): `< quorum_required()` distinct sigs (plus replays) never reach quorum; rogue/tampered sigs rejected | **PASSED** |
| `prop_light_verifier_rejects_expired_unl_and_bad_headers` | 256 | Live `LightVerifier` rejects expired/not-yet-effective UNLs and truncated/tampered 150-byte ledger headers | **PASSED** |
| `proptests_bonneville` (6 stateful & deterministic tests) | 48 each | Stateful `FlatState` ledger/replacement/compaction/abort/drop-replay/`SyncMode::PerLedger`/log-rebuild model vs `BTreeMap` + `SHAMap` oracle + guaranteed 3-phase compaction & abort coverage | **PASSED** |
| `proptests_overlay_archive` (16 stateful & adversarial tests) | 64–256 | `TxDedupFilter`/`ConsensusDedupCache` shedding & small-capacity boundaries, `TMHaveShortTxs`/`TMGetShortTxs`/`TMTransaction`/`TMValidation` roundtrips & malleability, `SHAMap::try_delete` `Unloaded` rollback & `get_node_fat_bounded`, `CHALBLOOM`/`CHALPACK` fuzzing | **PASSED** |
| `xrpl-validator::tx_queue::tests` (5 tests) | — | Fee-level/escalation monotonicity & overflow freedom (`u64::MAX`/`u128::MAX`), queue capacity/eviction order, duplicate hash & TTL | **PASSED** |
| `xrpl-validator::validator_list::tests` (5 tests) | — | Manifest sequence monotonicity, permanent `u32::MAX` revocation, fail-closed wrong-publisher/expired/rollback UNL checks | **PASSED** |
| `xrpl-validator::sync::{coordinator,peer_model}::tests` (29 tests) | — | Bounded in-flight window, disjoint batches, fail-closed corrupt root/shard rejection, finite peer scores, monotonic capped cooldown | **PASSED** |
| `xrpl-validator::config::tests` (9 tests) | — | Adversarial INI panic-freedom, loopback RPC & TLS defaults, `quorum_override >= 1` clamp | **PASSED** |
| `xrpl-validator::tx_store::tests` (7 tests) | — | Batch insert/lookup round-trip, `online_delete` segment pruning bounds, corrupt tail truncation & bad-header rejection | **PASSED** |
| `xrpl-validator::ledger_store::tests` (25 tests) | — | `genesis_account_id` determinism, `online_delete` & in-memory eviction never prune validated tip / retained window | **PASSED** |
| `xrpl-validator::simulate_rpc::tests` (6 tests) | — | `simulate` zero state mutation (root hash & SLE bytes bit-identical), malformed/oversized/negative-fee rejection | **PASSED** |
| `xrpl-validator::init::tests` (3 tests) | — | Valid node/validator key generation, loopback defaults, `0600` secret file permissions | **PASSED** |
| `xrpl-tx-engine::deep_invariants` (10 tests) | — | Stateful multi-party DEX crossing (`TransferRate`, `tfFillOrKill\|tfSell`, `tfPassive`, `tfIOC`), Payment rippling/`DeliverMin`, Batch, Credentials, PermissionedDomain, Vault, LendingProtocol, 200 adversarial txs | **PASSED** |
| `xrpl-validator::adversarial_rpc_p2p` (5 probe suites) | — | Isolated `127.0.0.1:0` multi-vector live probes: 16 admin methods HTTP+WS, DNS rebinding/CSRF/CSWSH, 512-deep JSON bombs, oversized frames, 24 concurrent slowloris, 30 concurrent `simulate` isolation, XSS/CRLF/path traversal, P2P TLS slowloris | **PASSED** |

---

## 5. ASan `cargo-fuzz` Targets (`fuzz/fuzz_targets/`)

Run with `cargo +nightly fuzz run <target>` (10 targets, 11.71M+ fresh ASan runs across 8 targets in Phase 2 + 11.1M baseline, 0 crashes):

| Target | Surface Fuzzed | Verified Runs | Crashes |
|---|---|---|---|
| `fuzz_codec` | `xrpl-codec` `deserialize`/`serialize`, `decode_vl_len`, `STAmount::decode`, header decode | 1,133,523 (70.8k exec/s) | **0** |
| `fuzz_overlay` | `xrpl-overlay::framing::try_decode_header` untrusted P2P frame headers | 4,957,161 (309.8k exec/s) | **0** |
| `fuzz_overlay_proto` | `try_decode_frame`, `ProtoReader`, `TMHaveShortTxs`, `TMGetShortTxs`, `TMTransaction`, `TMValidation`, `siphash_2_4` | 823,253 (39.2k exec/s) | **0** |
| `fuzz_tx_engine` | Arbitrary `STObject` -> `preflight_tx` + `apply_transaction` (unseeded & funded, `ENFORCE_INVARIANTS`) | 797,937 (38.0k exec/s) | **0** |
| `fuzz_archive_bloom_xrpp` | `bloom_insert`/`bloom_contains` (20B/32B, wrong-sized & valid), `decode_binary_ledger`, `CHALPACK`, `CHALNFT1` | 893,255 (42.5k exec/s) | **0** |
| `fuzz_shamap` | `SHAMapNodeID::from_bytes`, `DecodedNode::from_wire_bytes` | 1,833,313 (114.6k exec/s) | **0** |
| `fuzz_archive` | `CHALPACK` footer/slot reads and `decode_binary_ledger` | — (part of 9.58M baseline) | **0** |
| `fuzz_light` | `LightVerifier` UNL JSON, manifests, proposals, validations, ledger headers, keylets | 222,242 (13.9k exec/s) | **0** |
| `fuzz_rpc` | Arbitrary JSON -> `amount_from_json` / `stobject_from_json` -> binary round-trip -> JSON | 1,258,840 (78.7k exec/s) | **0** |
| `fuzz_bonneville` | Corrupt `journal.log` / `checkpoint.bin` / `objects-000001.log` recovery via `FlatState::open` + `verify_all` | 14,744 (921 exec/s) | **0** |
