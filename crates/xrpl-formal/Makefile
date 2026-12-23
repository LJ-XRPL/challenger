TLA_JAR ?= $(HOME)/.local/share/tla/tla2tools.jar
TLC := java -XX:+UseParallelGC -cp $(TLA_JAR) tlc2.TLC -workers auto -cleanup -deadlock

.PHONY: all kani kani-fast kani-extended tla miri test

all: test miri tla kani-fast

test:
	cargo test --manifest-path Cargo.toml

miri:
	cargo +nightly miri test --manifest-path Cargo.toml

tla:
	$(TLC) -config specs/XRPLConsensus.cfg specs/XRPLConsensus.tla
	$(TLC) -config specs/PreferredBranch.cfg specs/PreferredBranch.tla
	$(TLC) -config specs/NegativeUNL.cfg specs/NegativeUNL.tla
	$(TLC) -config specs/BonnevilleCrash.cfg specs/BonnevilleCrash.tla
	$(TLC) -config specs/LedgerSync.cfg specs/LedgerSync.tla
	$(TLC) -config specs/PaymentSandbox.cfg specs/PaymentSandbox.tla
	$(TLC) -config specs/TicketPool.cfg specs/TicketPool.tla
	$(TLC) -config specs/OnlineDelete.cfg specs/OnlineDelete.tla
	$(TLC) -config specs/ConsensusLifecycle.cfg specs/ConsensusLifecycle.tla
	$(TLC) -config specs/ValidatorLifecycle.cfg specs/ValidatorLifecycle.tla
	$(TLC) -config specs/Txrr2Gossip.cfg specs/Txrr2Gossip.tla
	$(TLC) -config specs/MeshProbeScheduler.cfg specs/MeshProbeScheduler.tla
	$(TLC) -config specs/TxQueueFeeEscalation.cfg specs/TxQueueFeeEscalation.tla

kani-fast:
	for h in \
		kani_amount::proof_xrp_amount_bounds \
		kani_amount::proof_xrp_wire_roundtrip \
		kani_amount::proof_xrp_decode_arbitrary_bytes_no_panic \
		kani_codec::proof_vl_length_bijection \
		kani_codec::proof_vl_length_rejects_oversized \
		kani_codec::proof_vl_decode_arbitrary_no_panic \
		kani_consensus::proof_quorum_80_byzantine_intersection \
		kani_consensus::proof_avalanche_threshold_monotonic \
		kani_consensus::proof_eff_close_time_strictly_monotonic \
		kani_consensus::proof_time_resolution_stays_in_bounds \
		kani_consensus::proof_seq_enforcer_no_equivocation \
		kani_consensus::proof_seq_enforcer_try_advance_monotonic_never_expires \
		kani_consensus::proof_round_close_time_aligned_and_idempotent \
		kani_consensus::proof_proposal_seq_bow_out_absorbing \
		kani_consensus::proof_negative_unl_quorum_prevents_byzantine_preemption \
		kani_consensus::proof_validation_partial_and_negative_unl_never_preempt \
		kani_consensus::proof_should_close_ledger_rippled_parity \
		kani_consensus::proof_validation_tracker_mismatched_seq_bad_seq_no_mutation \
		kani_consensus::proof_consensus_timing_resolution_and_timer_monotonic \
		kani_consensus::proof_check_consensus_bounds_and_monotonic_convergence \
		kani_dispute::proof_disputed_tx_vote_tally_no_double_count \
		kani_dispute::proof_disputed_tx_unanimous_never_flips \
		kani_dispute::proof_disputed_tx_avalanche_flip_requires_threshold \
		kani_dispute::proof_disputed_tx_stable_under_byzantine_minority_flips \
		kani_invariants::proof_invariant_xrp_not_created_and_fee_check_deltas \
		kani_invariants::proof_invariant_no_bad_offers_symbolic_deltas \
		kani_invariants::proof_invariant_no_zero_escrow_all_asset_types \
		kani_invariants::proof_invariant_account_roots_not_deleted_full_matrix \
		kani_shamap::proof_shamap_node_id_wire_bijection \
		kani_shamap::proof_shamap_node_id_child_invariants \
		kani_shamap::proof_shamap_node_id_select_branch_bijection \
		kani_shamap::proof_shamap_get_node_fat_bounded_budget_and_termination \
		kani_shamap::proof_shamap_wire_and_proof_decode_no_panic \
		kani_keylet::proof_book_quality_keylet_roundtrip \
		kani_keylet::proof_keylet_ripple_state_symmetry_symbolic \
		kani_keylet::proof_keylet_amm_symmetry_all_issue_variants \
		kani_keylet::proof_keylet_page_owner_dir_tx_proposal_uniqueness \
		kani_fees::proof_load_fee_track_bounds_and_progress \
		kani_tx_engine::proof_tx_engine_fee_settings_reserve_monotonic_and_overflow_free \
		kani_tx_engine::proof_tx_engine_fee_settings_reserve_unbounded_no_panic \
		kani_tx_engine::proof_tx_engine_xrp_liquid_bounds \
		kani_tx_engine::proof_tx_engine_ter_classification_partition \
		kani_tx_engine::proof_tx_engine_ter_from_i32_soundness \
		kani_tx_engine::proof_tx_engine_amm_asset_cmp_total_order \
		kani_tx_engine::proof_tx_engine_amm_mantissa_scale_and_number_invariants \
		kani_tx_engine::proof_tx_engine_cosign_proposal_owner_count_reserve_accounting \
		kani_tx_engine::proof_tx_engine_amm_lp_rounding_and_zero_holds_reserve_check \
		kani_tx_engine::proof_tx_engine_stamount_iou_canonical_and_fee_scaling \
		kani_tx_engine::proof_tx_engine_mptoken_key_epoch_monotonicity \
		kani_light::proof_light_decode_header_rejects_truncated_no_panic \
		kani_light::proof_light_quorum_80_threshold_bft_safety \
		kani_light::proof_light_is_unl_expired_monotonic \
		kani_light::proof_light_format_xrp_drops_no_panic_all_i64 \
		kani_light::proof_light_try_pack_proposal_wire_bounds_and_rejections \
		kani_light::proof_light_try_pack_proposal_wire_symbolic_payload_roundtrip \
		kani_light::proof_light_unl_epoch_bounds_and_active_window \
		kani_light::proof_light_quorum_bft_safety_and_liveness_256 \
		kani_overlay::proof_overlay_try_decode_header_arbitrary_no_panic \
		kani_overlay::proof_overlay_max_payload_len_bounds \
		kani_overlay::proof_overlay_try_decode_header_enforces_per_type_limits \
		kani_overlay::proof_overlay_try_decode_header_compressed_limits \
		kani_overlay::proof_overlay_proto_reader_varint_and_tag_no_panic \
		kani_overlay::proof_overlay_proto_reader_read_bytes_bounds_no_panic \
		kani_overlay::proof_overlay_negotiate_protocol_version_maximal_common \
		kani_overlay::proof_overlay_siphash_2_4_and_short_tx_id_determinism_no_panic \
		kani_archive::proof_archive_decode_footer_arbitrary_no_panic \
		kani_archive::proof_archive_read_ledger_corrupt_slot_no_panic \
		kani_archive::proof_archive_bloom_index_in_bounds \
		kani_archive::proof_archive_parse_xrpp_directory_bounds_and_no_panic \
		kani_archive::proof_archive_bloom_window_and_zero_false_negative; do \
		cargo kani -Z stubbing --manifest-path Cargo.toml --harness "$$h" --output-format=terse || exit 1; \
	done

kani-extended:
	for h in \
		kani_consensus::proof_ledger_trie_get_preferred_no_zero_hash_on_truncated_spans \
		kani_archive::proof_archive_xtc1_decode_bounded_no_panic; do \
		cargo kani -Z stubbing --manifest-path Cargo.toml --harness "$$h" --output-format=terse || exit 1; \
	done

kani:
	cargo kani -Z stubbing --manifest-path Cargo.toml --jobs 4 --output-format=terse
