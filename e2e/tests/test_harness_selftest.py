"""Zero-binary self-tests verifying crypto, codec, overlay, RPC, and cluster harness primitives."""

from __future__ import annotations

import base64
import binascii
import http.server
import json
import secrets
import shutil
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from harness.cluster import (
    ClusterManager,
    LOCAL_MAINNET_FEATURES,
    ValidatorBinaryMissingError,
    allocate_free_ports,
    e2e_test,
    load_mainnet_amendments,
    release_ports,
)
from harness.codec import (
    RawFieldBytes,
    _encode_pathset,
    decode_amount,
    decode_validation,
    decode_vl_length,
    deserialize_stobject,
    encode_amount,
    encode_proposal,
    encode_raw_iou_amount,
    encode_validation,
    encode_vl_length,
    serialize_for_signing,
    serialize_tx,
    sign_tx_multisign,
    sign_tx_single,
    sign_tx_single_high_s,
    tx_hash,
    verify_validation,
)
from harness.crypto import (
    HashPrefix,
    KeyType,
    Keylet,
    LedgerHeader,
    SECP256K1_HALF_N,
    TokenType,
    account_id_from_pubkey,
    amendment_id,
    base58check_decode,
    base58check_encode,
    compute_ledger_header_hash,
    corrupt_base58check,
    decode_account_id,
    decode_der_sig,
    decode_seed,
    derive_account_keypair,
    derive_node_keypair,
    encode_account_id,
    encode_der_sig,
    encode_seed,
    malleate_secp256k1_high_s,
    point_decompress,
    secp256k1_sign_digest_high_s,
    secp256k1_verify_digest,
    seed_from_passphrase,
    sha512_half,
    sha512_half_prefixed,
    verify_prefixed,
)
from harness.overlay import (
    HandshakeConfig,
    LedgerInfoType,
    LedgerType,
    MessageType,
    MockOverlayPeer,
    NodeEvent,
    NodeStatus,
    OverlayPeerClient,
    PingType,
    ProtocolError,
    TMGetLedger,
    TMHaveTransactionSet,
    TMLedgerData,
    TMLedgerNode,
    TMPing,
    TMProposeSet,
    TMStatusChange,
    TMTransaction,
    TMValidation,
    TransactionStatus,
    TxSetStatus,
    _decode_sig_header,
    decode_frame_header,
    decode_message,
    encode_frame,
    encode_framed_message,
    encode_message,
    encode_raw_frame,
    format_upgrade_request,
)
from harness.rpc import RpcClient, RpcError, wait_until

# Canonical STValidation_test::kPayload8 from rippled (190 bytes)
K_PAYLOAD_8 = bytes.fromhex(
    "228000000126034BEA97292647311A51531F1A4EBB43196916F83EEA5C779408"
    "190B4B408CDEB87939F39D667B12CA975017210BABBC8CB7FB4549ED1E07B4FB"
    "C5F2FB672D18A6433528EBD9063EB38BC2E07321029D19FB0940E5C0D85873FA"
    "711999944A687D129DA5C33E928C2751FC1B31EB3276473045022100DD29DCAC"
    "825EF9E22D260395C2113A2A83EEA02B9F2A51BD6BF783CE4A7C522902205245"
    "B90757EFB26C69C547CAE27600FC35465D1964CECA88A12A20CF3CF9CECF"
)


class TestCryptoSelftest(unittest.TestCase):
    TIER = 0
    FEATURE_AREA = "FA-2"
    FEATURE_AREAS = ("FA-2",)

    def test_genesis_masterpassphrase_vector(self) -> None:
        # Seed_test.cpp passphrases -> seeds
        self.assertEqual(
            encode_seed(seed_from_passphrase("masterpassphrase")),
            "snoPBrXtMeMyMHUVTgbuqAfg1SUTb",
        )
        self.assertEqual(
            encode_seed(seed_from_passphrase("Non-Random Passphrase")),
            "snMKnVku798EnBwUfxeSD8953sLYA",
        )
        self.assertEqual(
            encode_seed(seed_from_passphrase("cookies excitement hand public")),
            "sspUXGrmjQhq6mgc24jiRuevZiwKT",
        )
        self.assertEqual(
            decode_seed("snoPBrXtMeMyMHUVTgbuqAfg1SUTb"),
            bytes.fromhex("dedce9ce67b451d852fd4e846fcde31c"),
        )

        # Secp256k1 Node & Account
        node_secp = derive_node_keypair("masterpassphrase", KeyType.SECP256K1)
        self.assertEqual(
            node_secp.node_public_b58,
            "n94a1u4jAz288pZLtw6yFWVbi89YamiC6JBXPVUj5zmExe5fTVg9",
        )
        self.assertEqual(
            node_secp.node_private_b58,
            "pnen77YEeUd4fFKG7iycBWcwKpTaeFRkW2WFostaATy1DSupwXe",
        )
        self.assertEqual(
            node_secp.account_id.hex().upper(),
            "7E59C17D50F5959C7B158FEC95C8F815BF653DC8",
        )

        acct_secp = derive_account_keypair("masterpassphrase", KeyType.SECP256K1, ordinal=0)
        self.assertEqual(acct_secp.classic_address, "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh")
        self.assertEqual(
            acct_secp.account_id.hex(),
            "b5f762798a53d543a014caf8b297cff8f2f937e8",
        )
        self.assertEqual(
            acct_secp.account_public_b58,
            "aBQG8RQAzjs1eTKFEAQXr2gS4utcDiEC9wmi7pfUPTi27VCahwgw",
        )
        self.assertEqual(
            acct_secp.account_secret_b58,
            "p9JfM6HHi64m6mvB6v5k7G2b1cXzGmYiCNJf6GHPKvFTWdeRVjh",
        )

        # Ed25519 Node & Account
        node_ed = derive_node_keypair("masterpassphrase", KeyType.ED25519)
        self.assertEqual(
            node_ed.node_public_b58,
            "nHUeeJCSY2dM71oxM8Cgjouf5ekTuev2mwDpc374aLMxzDLXNmjf",
        )
        self.assertEqual(
            node_ed.node_private_b58,
            "paKv46LztLqK3GaKz1rG2nQGN6M4JLyRtxFBYFTw4wAVHtGys36",
        )
        self.assertEqual(
            node_ed.account_id.hex().upper(),
            "AA066C988C712815CC37AF71472B7CBBBD4E2A0A",
        )

        acct_ed = derive_account_keypair("masterpassphrase", KeyType.ED25519)
        self.assertEqual(acct_ed.classic_address, "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf")
        self.assertEqual(
            acct_ed.account_public_b58,
            "aKGheSBjmCsKJVuLNKRAKpZXT6wpk2FCuEZAXJupXgdAxX5THCqR",
        )
        self.assertEqual(
            acct_ed.account_secret_b58,
            "pwDQjwEhbUBmPuEjFpEG75bFhv2obkCB7NxQsfFxM7xGHBMVPu9",
        )

    def test_secp256k1_rfc6979_low_s_crosscheck(self) -> None:
        kp = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
        payload = b"xrpl-e2e-rfc6979-deterministic-payload"
        sig1 = kp.sign_prefixed(HashPrefix.TX_SIGN, payload)
        sig2 = kp.sign_prefixed(HashPrefix.TX_SIGN, payload)
        self.assertEqual(sig1, sig2)

        r, s = decode_der_sig(sig1, require_fully_canonical=True)
        secp_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        self.assertTrue(1 <= s <= secp_n // 2)
        self.assertTrue(verify_prefixed(kp.public_key, HashPrefix.TX_SIGN, payload, sig1))

        # Cross-verify against cryptography.hazmat ECDSA SECP256K1
        qx, qy = point_decompress(kp.public_key)
        crypto_pub = ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP256K1()).public_key()
        digest = sha512_half_prefixed(HashPrefix.TX_SIGN, payload)
        crypto_pub.verify(sig1, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

        # Malleate to high-S -> must fail require_fully_canonical=True, pass False
        high_s_sig = encode_der_sig(r, secp_n - s)
        self.assertFalse(
            verify_prefixed(
                kp.public_key,
                HashPrefix.TX_SIGN,
                payload,
                high_s_sig,
                require_fully_canonical=True,
            )
        )
        self.assertTrue(
            verify_prefixed(
                kp.public_key,
                HashPrefix.TX_SIGN,
                payload,
                high_s_sig,
                require_fully_canonical=False,
            )
        )

        # Canonical rippled SecretKey_test.cpp low-S vs high-S DER vectors
        vec_digest = bytes.fromhex(
            "34C19028C80D21F3F48C9354895F8D5BF0D5EE7FF457647CF655F5530A3022A7"
        )
        vec_pub = bytes.fromhex(
            "025096EB12D3E924234E7162369C11D8BF877EDA238778E7A31FF0AAC5D0DBCF37"
        )
        vec_low_s = bytes.fromhex(
            "3045022100B49D07F0E934BA468C0EFC78117791408D1FB8B63A6492AD395AC2"
            "F360F246600220508739DB0A2EF81676E39F459C8BBB07A09C3E9F9BEB696294"
            "D524D479D62740"
        )
        vec_high_s = bytes.fromhex(
            "3046022100B49D07F0E934BA468C0EFC78117791408D1FB8B63A6492AD395AC2"
            "F360F24660022100AF78C624F5D107E9891C60BA637444F71A129E47135D36D9"
            "2AFD39B856601A01"
        )
        self.assertTrue(
            secp256k1_verify_digest(vec_pub, vec_digest, vec_low_s, require_fully_canonical=True)
        )
        self.assertFalse(
            secp256k1_verify_digest(vec_pub, vec_digest, vec_high_s, require_fully_canonical=True)
        )
        self.assertTrue(
            secp256k1_verify_digest(vec_pub, vec_digest, vec_high_s, require_fully_canonical=False)
        )

    def test_ed25519_0xed_signing_and_verify(self) -> None:
        kp = derive_account_keypair("ed25519-test-seed", KeyType.ED25519)
        self.assertEqual(len(kp.public_key), 33)
        self.assertEqual(kp.public_key[0], 0xED)

        msg = b"raw-ed25519-validation-body"
        sig = kp.sign_prefixed(HashPrefix.VALIDATION, msg)
        self.assertEqual(len(sig), 64)
        self.assertTrue(verify_prefixed(kp.public_key, HashPrefix.VALIDATION, msg, sig))

        # Cross-verify via cryptography Ed25519PublicKey
        pub = ed25519.Ed25519PublicKey.from_public_bytes(kp.public_key[1:])
        pub.verify(sig, bytes(HashPrefix.VALIDATION) + msg)

        tampered = msg[:-1] + bytes([msg[-1] ^ 0xFF])
        self.assertFalse(verify_prefixed(kp.public_key, HashPrefix.VALIDATION, tampered, sig))

    def test_base58check_all_6_prefixes_and_errors(self) -> None:
        samples = [
            (TokenType.ACCOUNT_ID, bytes.fromhex("b5f762798a53d543a014caf8b297cff8f2f937e8"), "r"),
            (TokenType.NODE_PUBLIC, derive_node_keypair("n1", KeyType.SECP256K1).public_key, "n9"),
            (TokenType.NODE_PRIVATE, derive_node_keypair("n1", KeyType.SECP256K1).secret_key, "p"),
            (TokenType.FAMILY_SEED, b"\x12" * 16, "s"),
            (TokenType.ACCOUNT_SECRET, derive_account_keypair("n1", KeyType.SECP256K1).secret_key, "p"),
            (TokenType.ACCOUNT_PUBLIC, derive_account_keypair("n1", KeyType.SECP256K1).public_key, "a"),
        ]
        for ttype, payload, prefix in samples:
            encoded = base58check_encode(ttype, payload)
            self.assertTrue(encoded.startswith(prefix), f"{encoded} does not start with {prefix}")
            ver, decoded = base58check_decode(encoded, expected_type=ttype)
            self.assertEqual(ver, int(ttype))
            self.assertEqual(decoded, payload)

        # Canonical zero and one AccountID encodings
        self.assertEqual(encode_account_id(b"\x00" * 20), "rrrrrrrrrrrrrrrrrrrrrhoLvTp")
        self.assertEqual(encode_account_id(b"\x00" * 19 + b"\x01"), "rrrrrrrrrrrrrrrrrrrrBZbvji")

        # Corrupt checksum, invalid alphabet chars, wrong version byte
        valid = encode_account_id(b"\x11" * 20)
        corrupt = valid[:-1] + ("r" if valid[-1] != "r" else "p")
        with self.assertRaises(ValueError):
            base58check_decode(corrupt)
        for bad_ch in ("0", "O", "I", "l"):
            with self.assertRaises(ValueError):
                base58check_decode(bad_ch + valid[1:])
        with self.assertRaises(ValueError):
            base58check_decode(valid, expected_type=TokenType.FAMILY_SEED)


class TestCodecSelftest(unittest.TestCase):
    TIER = 0
    FEATURE_AREA = "FA-3"
    FEATURE_AREAS = ("FA-3", "FA-4")

    def test_stamount_xrp_and_iou_encodings(self) -> None:
        self.assertEqual(encode_amount(0).hex().upper(), "4000000000000000")
        self.assertEqual(encode_amount(10).hex().upper(), "400000000000000A")
        self.assertEqual(encode_amount(1_000_000).hex().upper(), "40000000000F4240")
        self.assertEqual(
            encode_amount(100_000_000_000_000_000).hex().upper(),
            "416345785D8A0000",
        )
        self.assertEqual(decode_amount(bytes.fromhex("4000000000000000"))[0], "0")
        self.assertEqual(decode_amount(bytes.fromhex("40000000000F4240"))[0], "1000000")

        issuer = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        zero_iou = encode_amount({"value": "0", "currency": "USD", "issuer": issuer})
        self.assertEqual(len(zero_iou), 48)
        self.assertEqual(zero_iou[:8].hex().upper(), "8000000000000000")

        vectors = [
            ("1", "D4838D7EA4C68000"),
            ("1.5", "D485543DF729C000"),
            ("-1.5", "9485543DF729C000"),
            ("0.00000001", "D2838D7EA4C68000"),
            ("1234567.123456789", "D60462D50ED85315"),
        ]
        for val_str, expected_hdr_hex in vectors:
            raw = encode_amount({"value": val_str, "currency": "USD", "issuer": issuer})
            self.assertEqual(len(raw), 48)
            self.assertEqual(raw[:8].hex().upper(), expected_hdr_hex)
            self.assertEqual(raw[8:28], b"\x00" * 12 + b"USD" + b"\x00" * 5)
            decoded, next_off = decode_amount(raw)
            self.assertEqual(next_off, 48)
            self.assertEqual(decoded["currency"], "USD")
            self.assertEqual(decoded["issuer"], issuer)
            if val_str == "0.00000001":
                self.assertEqual(decoded["value"], "0.00000001")
            else:
                self.assertEqual(decoded["value"], val_str)

        with self.assertRaises(ValueError):
            encode_amount({"value": "10", "currency": "XRP", "issuer": issuer})

        # VL prefix boundary tests
        vl_vectors = [
            (0, "00"),
            (1, "01"),
            (192, "C0"),
            (193, "C100"),
            (300, "C16B"),
            (12480, "F0FF"),
            (12481, "F10000"),
            (20000, "F11D5F"),
            (918744, "FED417"),
        ]
        for length, expected_hex in vl_vectors:
            enc = encode_vl_length(length)
            self.assertEqual(enc.hex().upper(), expected_hex)
            dec, end_off = decode_vl_length(enc, 0)
            self.assertEqual(dec, length)
            self.assertEqual(end_off, len(enc))
        with self.assertRaises(ValueError):
            encode_vl_length(918745)

    def test_tx_blob_single_sign_multisign_and_txid(self) -> None:
        # Canonical rippled STTx_test::makeFixedTx vector
        fixed_tx = {
            "TransactionType": "AccountSet",
            "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "Sequence": 1,
            "Fee": "10",
            "SigningPubKey": "0330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD020",
        }
        signing_blob = bytes(HashPrefix.TX_SIGN) + serialize_for_signing(fixed_tx)
        self.assertEqual(
            signing_blob.hex().upper(),
            "53545800120003240000000168400000000000000A73210330E7FC9D56BB25D6893BA3F317"
            "AE5BCF33B3291BD63DB32654A313222F7FD0208114B5F762798A53D543A014CAF8B297CFF8F2F937E8",
        )
        self.assertEqual(
            sha512_half(signing_blob).hex().upper(),
            "AB7473EA8D05527A7465229447B0E9B05365C72B87E921762AD30742B253F3E6",
        )

        # Canonical rippled STValidation_test::kPayload8 vector
        val_obj = decode_validation(K_PAYLOAD_8)
        self.assertEqual(val_obj["Flags"], 0x80000001)
        self.assertEqual(val_obj["LedgerSequence"], 55306903)
        self.assertTrue(verify_validation(K_PAYLOAD_8, require_fully_canonical=True))

        # Single-sign Payment
        alice = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
        bob = derive_account_keypair("bob-selftest", KeyType.ED25519)
        payment = {
            "TransactionType": "Payment",
            "Account": alice.classic_address,
            "Destination": bob.classic_address,
            "Amount": "25000000",
            "Fee": "10",
            "Sequence": 1,
        }
        signed, blob, tid = sign_tx_single(payment, alice)
        self.assertIn("TxnSignature", signed)
        self.assertEqual(tid, sha512_half(bytes(HashPrefix.TRANSACTION_ID) + blob))
        decoded = deserialize_stobject(blob)
        self.assertEqual(decoded["TransactionType"], "Payment")
        self.assertEqual(decoded["Amount"], "25000000")
        self.assertTrue(
            verify_prefixed(
                alice.public_key,
                HashPrefix.TX_SIGN,
                serialize_for_signing(decoded),
                bytes.fromhex(decoded["TxnSignature"]),
            )
        )

        # Multi-sign Payment (SMT\0 + ascending AccountId Signers)
        s1 = derive_account_keypair("signer-1", KeyType.SECP256K1)
        s2 = derive_account_keypair("signer-2", KeyType.ED25519)
        ms_tx = {
            "TransactionType": "Payment",
            "Account": alice.classic_address,
            "Destination": bob.classic_address,
            "Amount": "1000000",
            "Fee": "30",
            "Sequence": 2,
        }
        ms_signed, ms_blob, ms_tid = sign_tx_multisign(
            ms_tx, [(s1.classic_address, s1), (s2.classic_address, s2)]
        )
        self.assertEqual(ms_signed["SigningPubKey"], "")
        self.assertEqual(ms_tid, tx_hash(ms_blob))
        ms_decoded = deserialize_stobject(ms_blob)
        acct_ids = [decode_account_id(e["Signer"]["Account"]) for e in ms_decoded["Signers"]]
        self.assertEqual(acct_ids, sorted(acct_ids))
        base_signing = serialize_for_signing(ms_decoded)
        for entry in ms_decoded["Signers"]:
            signer = entry["Signer"]
            acct20 = decode_account_id(signer["Account"])
            self.assertTrue(
                verify_prefixed(
                    bytes.fromhex(signer["SigningPubKey"]),
                    HashPrefix.TX_MULTI_SIGN,
                    base_signing + acct20,
                    bytes.fromhex(signer["TxnSignature"]),
                )
            )

    def test_ledger_header_lwr_hash(self) -> None:
        hdr = LedgerHeader(
            seq=1,
            drops=100_000_000_000_000_000,
            parent_hash=b"\x00" * 32,
            tx_hash=b"\x00" * 32,
            account_hash=bytes.fromhex("AB" * 32),
            parent_close_time=0,
            close_time=0,
            close_time_resolution=10,
            close_flags=0,
        )
        body = hdr.serialize_body()
        self.assertEqual(len(body), 118)
        rt = LedgerHeader.deserialize_body(body)
        self.assertEqual(rt, hdr)
        self.assertEqual(
            compute_ledger_header_hash(hdr),
            sha512_half(b"LWR\x00" + body),
        )
        # Smoke-check all 12 Keylets return distinct 32-byte digests
        a1 = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        a2 = "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"
        keylets = [
            Keylet.account(a1),
            Keylet.ripple_state(a1, a2, "USD"),
            Keylet.offer(a1, 1),
            Keylet.owner_dir(a1),
            Keylet.escrow(a1, 1),
            Keylet.paychan(a1, a2, 1),
            Keylet.check(a1, 1),
            Keylet.ticket(a1, 1),
            Keylet.signers(a1),
            Keylet.amendments(),
            Keylet.fees(),
            Keylet.skip_list(1),
        ]
        self.assertEqual(len(keylets), 12)
        self.assertTrue(all(len(k) == 32 for k in keylets))
        self.assertEqual(len(set(keylets)), 12)

    def test_truncated_integers_and_empty_pathset_step_rejected(self) -> None:
        # verify_validation must return False (not crash with IndexError) on truncated UINT8
        self.assertFalse(verify_validation(b"\x01\x10"))

        # Truncated UINT8, UINT16, UINT32, UINT64 inputs must raise ValueError
        for raw in (b"\x01\x10", b"\x12\x00", b"\x24\x00\x01", b"\x35\x00\x00\x01"):
            with self.assertRaises(ValueError):
                deserialize_stobject(raw)

        # Empty STPathSet step {} must raise ValueError instead of emitting 0x00 mid-stream
        acct = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        with self.assertRaises(ValueError):
            _encode_pathset([[{"account": acct}, {}, {"account": acct}]])


class TestAmendmentsSelftest(unittest.TestCase):
    TIER = 0
    FEATURE_AREA = "FA-1"
    FEATURE_AREAS = ("FA-1",)

    def test_96_amendments_parity(self) -> None:
        pairs = load_mainnet_amendments()
        self.assertEqual(len(pairs), 96)
        txt_names = [
            ln.strip()
            for ln in LOCAL_MAINNET_FEATURES.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(len(txt_names), 96)
        self.assertEqual({n for _, n in pairs}, set(txt_names))
        for hex_id, name in pairs:
            self.assertEqual(hex_id, amendment_id(name).hex().upper())


class TestOverlaySelftest(unittest.TestCase):
    TIER = 0
    FEATURE_AREA = "FA-7"
    FEATURE_AREAS = ("FA-7", "FA-8")

    def test_protobuf_and_6b_framing_roundtrips(self) -> None:
        # Exact TMPing(PING, 42) wire bytes
        ping = TMPing(type=PingType.PING, seq=42)
        self.assertEqual(
            encode_framed_message(ping).hex().upper(),
            "0000000400030800102A",
        )

        # Exact TMValidation(K_PAYLOAD_8) wire bytes (190-byte validation -> 1+2+190=193=0xC1)
        tval = TMValidation(validation=K_PAYLOAD_8)
        self.assertEqual(len(K_PAYLOAD_8), 190)
        framed_val = encode_framed_message(tval)
        self.assertEqual(
            framed_val[:9].hex().upper(),
            "000000C100290ABE01",
        )
        self.assertEqual(framed_val[9:], K_PAYLOAD_8)

        # Roundtrip all 8 core messages
        messages = [
            ping,
            TMStatusChange(
                new_status=NodeStatus.VALIDATING,
                new_event=NodeEvent.ACCEPTED_LEDGER,
                ledger_seq=5,
                ledger_hash=b"\x11" * 32,
                ledger_hash_previous=b"\x22" * 32,
                network_time=123456,
                first_seq=1,
                last_seq=5,
            ),
            TMProposeSet(
                propose_seq=0,
                current_tx_hash=b"\x33" * 32,
                node_pub_key=b"\x02" + b"\x44" * 32,
                close_time=700000,
                signature=b"\x55" * 70,
                previous_ledger=b"\x66" * 32,
                added_transactions=[b"\x77" * 32],
                removed_transactions=[b"\x88" * 32],
            ),
            tval,
            TMTransaction(
                raw_transaction=b"\x12\x00\x00",
                status=TransactionStatus.NEW,
                receive_timestamp=999,
                deferred=False,
            ),
            TMGetLedger(
                itype=LedgerInfoType.BASE,
                ltype=LedgerType.CLOSED,
                ledger_hash=b"\x99" * 32,
                ledger_seq=10,
                node_ids=[b"\xAA" * 33],
                request_cookie=77,
                query_type=1,
                query_depth=2,
            ),
            TMLedgerData(
                ledger_hash=b"\x99" * 32,
                ledger_seq=10,
                type=LedgerInfoType.BASE,
                nodes=[TMLedgerNode(nodedata=b"\xBB" * 118, nodeid=b"\xCC" * 33, depth=0)],
                request_cookie=77,
            ),
            TMHaveTransactionSet(status=TxSetStatus.HAVE, hash=b"\xDD" * 32),
        ]
        for msg in messages:
            payload = encode_message(msg)
            frame = encode_frame(msg.MSG_TYPE, payload)
            plen, mtype = decode_frame_header(frame[:6])
            self.assertEqual(plen, len(payload))
            self.assertEqual(mtype, int(msg.MSG_TYPE))
            decoded = decode_message(mtype, frame[6:])
            self.assertEqual(decoded, msg)

    def test_xrpl_22_loopback_peer_handshake(self) -> None:
        server_kp = derive_node_keypair("mock-peer-srv", KeyType.SECP256K1)
        client_kp = derive_node_keypair("mock-peer-cli", KeyType.SECP256K1)
        cfg = HandshakeConfig(session_sig_encoding="base64")

        def _on_msg(_pub: bytes, mtype: int, msg: object, conn) -> None:
            if mtype == MessageType.GET_LEDGER and isinstance(msg, TMGetLedger):
                reply = TMLedgerData(
                    ledger_hash=msg.ledger_hash or (b"\x00" * 32),
                    ledger_seq=msg.ledger_seq or 2,
                    type=msg.itype,
                    nodes=[TMLedgerNode(nodedata=b"\x01\x02\x03\x04")],
                    request_cookie=msg.request_cookie,
                )
                conn.sendall(encode_framed_message(reply))

        with MockOverlayPeer(
            "127.0.0.1",
            0,
            node_kp=server_kp,
            handshake_cfg=cfg,
            verify_client_cookie=True,
            on_message=_on_msg,
        ) as srv:
            with OverlayPeerClient(
                "127.0.0.1",
                srv.port,
                node_kp=client_kp,
                handshake_cfg=cfg,
                verify_peer_cookie=True,
            ) as cli:
                self.assertIn("101", cli.response_status)
                self.assertEqual(cli.peer_headers.get("upgrade"), "XRPL/2.2")
                self.assertEqual(cli.peer_pubkey, server_kp.public_key)

                # Ping -> Pong
                cli.send_message(TMPing(type=PingType.PING, seq=42))
                mtype, pong = cli.wait_for(
                    lambda mt, _m: mt == MessageType.PING, timeout=3.0, auto_pong=False
                )
                self.assertEqual(mtype, MessageType.PING)
                self.assertEqual(pong, TMPing(type=PingType.PONG, seq=42))

                # TMTransaction + TMProposeSet + TMValidation
                tx_msg = TMTransaction(raw_transaction=b"\x12\x00\x00\x24\x00\x00\x00\x01")
                cli.send_message(tx_msg)
                prop_dict = encode_proposal(0, 100, b"\x01" * 32, b"\x02" * 32, client_kp)
                prop_msg = TMProposeSet(
                    propose_seq=prop_dict["propose_seq"],
                    current_tx_hash=bytes.fromhex(prop_dict["currentTxHash"]),
                    node_pub_key=bytes.fromhex(prop_dict["nodePubKey"]),
                    close_time=prop_dict["close_time"],
                    signature=bytes.fromhex(prop_dict["signature"]),
                    previous_ledger=bytes.fromhex(prop_dict["previousledger"]),
                )
                cli.send_message(prop_msg)
                val_msg = TMValidation(validation=K_PAYLOAD_8)
                cli.send_message(val_msg)

                srv.wait_for_message(
                    lambda _p, mt, m: mt == MessageType.VALIDATION and m == val_msg,
                    timeout=3.0,
                )

                # TMGetLedger -> TMLedgerData
                cli.send_message(
                    TMGetLedger(
                        itype=LedgerInfoType.BASE,
                        ltype=LedgerType.CLOSED,
                        ledger_hash=b"\xAA" * 32,
                        ledger_seq=2,
                        request_cookie=77,
                    )
                )
                mtype, ldata = cli.wait_for(
                    lambda mt, _m: mt == MessageType.LEDGER_DATA, timeout=3.0
                )
                self.assertEqual(mtype, MessageType.LEDGER_DATA)
                self.assertEqual(ldata.request_cookie, 77)
                self.assertEqual(len(ldata.nodes), 1)

    def test_decode_sig_header_short_hex_and_base64(self) -> None:
        # Valid 59-byte (118 hex chars < 120) DER signature must decode cleanly as hex
        short_der_hex = "3039021B" + "01" * 27 + "021A" + "02" * 26
        self.assertEqual(len(short_der_hex), 118)
        self.assertEqual(_decode_sig_header(short_der_hex), bytes.fromhex(short_der_hex))

        # Standard base64 signature must still decode cleanly
        raw = b"\x30\x44\x02\x20" + b"\x11" * 32 + b"\x02\x20" + b"\x22" * 32
        b64 = base64.b64encode(raw).decode("ascii")
        self.assertEqual(_decode_sig_header(b64), raw)

        # Invalid encoding raises ValueError / binascii.Error
        with self.assertRaises((ValueError, binascii.Error)):
            _decode_sig_header("not-valid-signature!")

    def test_mock_overlay_peer_concurrent_broadcast_and_ping_backpressure(self) -> None:
        big_payload = b"\xAB" * (256 * 1024)
        big_msg = TMTransaction(raw_transaction=big_payload)
        broadcast_errors: list[BaseException] = []

        with MockOverlayPeer("127.0.0.1", 0, auto_pong=True) as srv:
            with OverlayPeerClient("127.0.0.1", srv.port, timeout=10.0) as cli:
                def _broadcaster() -> None:
                    try:
                        for _ in range(10):
                            srv.broadcast(big_msg)
                    except BaseException as exc:
                        broadcast_errors.append(exc)

                bt = threading.Thread(target=_broadcaster, daemon=True)
                bt.start()

                # Queue 10 PINGs before draining (>0.2s pause induces send-buffer backpressure)
                for seq in range(10):
                    cli.send_message(TMPing(type=PingType.PING, seq=seq))
                time.sleep(0.3)

                got_big = 0
                got_pongs: list[int] = []
                deadline = time.monotonic() + 10.0
                while (got_big < 10 or len(got_pongs) < 10) and time.monotonic() < deadline:
                    mt, msg = cli.recv_message(timeout=max(0.5, deadline - time.monotonic()))
                    if mt == MessageType.TRANSACTION and isinstance(msg, TMTransaction):
                        self.assertEqual(len(msg.raw_transaction), len(big_payload))
                        got_big += 1
                    elif (
                        mt == MessageType.PING
                        and isinstance(msg, TMPing)
                        and msg.type == PingType.PONG
                    ):
                        got_pongs.append(msg.seq)

                bt.join(timeout=5.0)
                self.assertFalse(bt.is_alive(), "Broadcaster thread did not finish")
                self.assertEqual(broadcast_errors, [])
                self.assertEqual(got_big, 10)
                self.assertEqual(sorted(got_pongs), list(range(10)))


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class TestRpcClusterSelftest(unittest.TestCase):
    TIER = 0
    FEATURE_AREA = "FA-1"
    FEATURE_AREAS = ("FA-1",)

    def test_mock_rpc_server_client_and_polling(self) -> None:
        state = {"poll_count": 0}
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req["method"]
                params = (req.get("params") or [{}])[0]

                if method == "server_info":
                    with lock:
                        state["poll_count"] += 1
                        cnt = state["poll_count"]
                    res = {
                        "status": "success",
                        "info": {
                            "build_version": "0.1.0-mock",
                            "server_state": "validating" if cnt >= 2 else "connected",
                            "pubkey_node": "n94a1u4jAz288pZLtw6yFWVbi89YamiC6JBXPVUj5zmExe5fTVg9",
                        },
                    }
                elif method == "ledger":
                    res = {
                        "status": "success",
                        "validated": True,
                        "ledger_index": 2,
                        "ledger_hash": "AA" * 32,
                        "ledger": {"ledger_index": 2, "ledger_hash": "AA" * 32},
                    }
                elif method == "account_info":
                    if params.get("account") == "rrrrrrrrrrrrrrrrrrrrrhoLvTp":
                        res = {
                            "status": "error",
                            "error": "actNotFound",
                            "error_code": 19,
                            "error_message": "Account not found.",
                        }
                    else:
                        res = {
                            "status": "success",
                            "account_data": {"Account": params.get("account"), "Sequence": 1},
                        }
                elif method == "submit":
                    res = {
                        "status": "success",
                        "engine_result": "tesSUCCESS",
                        "engine_result_code": 0,
                    }
                elif method == "consensus_info":
                    res = {"status": "success", "info": {"phase": "open", "proposers": 0}}
                elif method == "feature":
                    fid = amendment_id("Escrow").hex().upper()
                    res = {
                        "status": "success",
                        fid: {"name": "Escrow", "enabled": True, "supported": True},
                    }
                else:
                    res = {
                        "status": "error",
                        "error": "unknownCmd",
                        "error_code": 32,
                        "error_message": "Unknown method",
                    }

                body = json.dumps({"result": res}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            rpc = RpcClient(f"http://127.0.0.1:{port}/")
            si = wait_until(
                lambda: (
                    r
                    if (r := rpc.server_info())["info"]["server_state"] == "validating"
                    else None
                ),
                timeout=3.0,
                interval=0.05,
                description="mock server_info validating",
            )
            self.assertEqual(si["info"]["build_version"], "0.1.0-mock")
            self.assertEqual(rpc.ledger(ledger_index=2)["ledger_index"], 2)
            self.assertEqual(
                rpc.account_info("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh")["account_data"]["Sequence"],
                1,
            )
            self.assertEqual(rpc.submit_and_assert("DEADBEEF")["engine_result"], "tesSUCCESS")
            self.assertEqual(rpc.consensus_info()["info"]["phase"], "open")
            feats = rpc.list_features()
            self.assertEqual(len(feats), 1)

            with self.assertRaises(RpcError) as ctx:
                rpc.account_info("rrrrrrrrrrrrrrrrrrrrrhoLvTp")
            self.assertEqual(ctx.exception.error, "actNotFound")
            self.assertEqual(ctx.exception.error_code, 19)

            err_dict = rpc.account_info("rrrrrrrrrrrrrrrrrrrrrhoLvTp", raise_on_error=False)
            self.assertEqual(err_dict["status"], "error")
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_cluster_config_generation_and_teardown(self) -> None:
        ports = allocate_free_ports(6)
        try:
            self.assertEqual(len(ports), 6)
            self.assertEqual(len(set(ports)), 6)
        finally:
            release_ports(ports)

        with tempfile.TemporaryDirectory(prefix="xrpl_selftest_") as tmpdir:
            root = Path(tmpdir)
            cm = ClusterManager(base_dir=root / "pass_cluster", keep_tmp=False)
            nodes = cm.create_cluster(num_nodes=3)
            self.assertEqual(len(nodes), 3)
            all_ports = {p for n in nodes for p in (n.config.rpc_port, n.config.peer_port)}
            self.assertEqual(len(all_ports), 6)

            for i, node in enumerate(nodes):
                cfg_path = node.config.write_cfg()
                txt = cfg_path.read_text(encoding="utf-8")
                self.assertIn("[validators]", txt)
                self.assertIn("[ips_fixed]", txt)
                self.assertIn("[amendments]", txt)
                # Ensure 2 peers in ips_fixed and no self-port
                self.assertNotIn(f"127.0.0.1 {node.config.peer_port}", txt.split("[ips_fixed]")[1].split("[amendments]")[0])
                for j, other in enumerate(nodes):
                    self.assertIn(other.keypair.node_public_b58, txt)
                    if j != i:
                        self.assertIn(f"127.0.0.1 {other.config.peer_port}", txt)
                self.assertEqual(len(node.config.amendments), 96)

            node0_dir = nodes[0].config.work_dir
            self.assertTrue(node0_dir.exists())
            cm.cleanup(failed=False)
            self.assertFalse(node0_dir.exists())

            # Failed cleanup preserves directory
            cm_fail = ClusterManager(base_dir=root / "fail_cluster", keep_tmp=False)
            fnode = cm_fail.create_node("node0")
            fnode.config.write_cfg()
            cm_fail.cleanup(failed=True)
            self.assertTrue(fnode.config.work_dir.exists())
            shutil.rmtree(fnode.config.work_dir, ignore_errors=True)

    def test_require_binary_does_not_leak_temp_dir(self) -> None:
        tmp_root = Path(tempfile.gettempdir())
        before = {p.name for p in tmp_root.glob("xrpl_e2e_*")}
        cm = ClusterManager(bin_path="/tmp/nonexistent-xrpl-validator-selftest")
        with self.assertRaises(ValidatorBinaryMissingError):
            cm.require_binary()
        cm.cleanup()
        after = {p.name for p in tmp_root.glob("xrpl_e2e_*")}
        self.assertEqual(after - before, set())


class TestTier2NegativeHelpersSelftest(unittest.TestCase):
    TIER = 0
    FEATURE_AREA = "FA-2"
    FEATURE_AREAS = ("FA-1", "FA-2", "FA-3", "FA-7", "FA-8")

    def test_high_s_malleation_and_corrupt_base58check(self) -> None:
        kp = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
        digest = sha512_half(b"high-s-selftest")
        low_sig = kp.sign_digest(digest)
        high_sig1 = malleate_secp256k1_high_s(low_sig)
        high_sig2 = secp256k1_sign_digest_high_s(kp.secret_key, digest)
        self.assertEqual(high_sig1, high_sig2)

        _, s_high = decode_der_sig(high_sig1, require_fully_canonical=False)
        self.assertGreater(s_high, SECP256K1_HALF_N)
        with self.assertRaises(ValueError):
            decode_der_sig(high_sig1, require_fully_canonical=True)
        self.assertFalse(
            secp256k1_verify_digest(kp.public_key, digest, high_sig1, require_fully_canonical=True)
        )
        self.assertTrue(
            secp256k1_verify_digest(kp.public_key, digest, high_sig1, require_fully_canonical=False)
        )

        bad_addr = corrupt_base58check(kp.classic_address)
        self.assertNotEqual(bad_addr, kp.classic_address)
        self.assertEqual(len(bad_addr), len(kp.classic_address))
        with self.assertRaises(ValueError):
            decode_account_id(bad_addr)

    def test_raw_field_bytes_high_s_tx_and_duplicate_multisign(self) -> None:
        alice = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
        bob = derive_account_keypair("bob-neg-selftest", KeyType.SECP256K1)
        xrp_cur20 = b"\x00" * 12 + b"XRP" + b"\x00" * 5
        val64 = (1 << 63) | (1 << 62) | (97 << 54) | (10**15)
        raw_iou = encode_raw_iou_amount(val64, xrp_cur20, decode_account_id(alice.classic_address))
        self.assertEqual(len(raw_iou), 48)

        malformed_tx = {
            "TransactionType": "Payment",
            "Account": alice.classic_address,
            "Destination": bob.classic_address,
            "Amount": RawFieldBytes(raw_iou),
            "Fee": "10",
            "Sequence": 1,
        }
        _, blob, _ = sign_tx_single(malformed_tx, alice)
        self.assertIn(raw_iou, blob)

        # Non-canonical IOU mantissa (< 10^15) must fail strict decode_amount / deserialize_stobject
        noncanon_iou = encode_raw_iou_amount(
            (1 << 63) | (1 << 62) | (97 << 54) | 1,
            b"\x00" * 12 + b"USD" + b"\x00" * 5,
            decode_account_id(alice.classic_address),
        )
        malformed_tx2 = dict(malformed_tx, Amount=RawFieldBytes(noncanon_iou))
        _, blob2, _ = sign_tx_single(malformed_tx2, alice)
        with self.assertRaises(ValueError):
            deserialize_stobject(blob2)

        # High-S single-signed tx
        valid_tx = {
            "TransactionType": "Payment",
            "Account": alice.classic_address,
            "Destination": bob.classic_address,
            "Amount": "1000000",
            "Fee": "10",
            "Sequence": 1,
        }
        hs_signed, hs_blob, _ = sign_tx_single_high_s(valid_tx, alice)
        hs_decoded = deserialize_stobject(hs_blob)
        with self.assertRaises(ValueError):
            decode_der_sig(bytes.fromhex(hs_signed["TxnSignature"]), require_fully_canonical=True)
        self.assertFalse(
            verify_prefixed(
                alice.public_key,
                HashPrefix.TX_SIGN,
                serialize_for_signing(hs_decoded),
                bytes.fromhex(hs_decoded["TxnSignature"]),
                require_fully_canonical=True,
            )
        )
        self.assertTrue(
            verify_prefixed(
                alice.public_key,
                HashPrefix.TX_SIGN,
                serialize_for_signing(hs_decoded),
                bytes.fromhex(hs_decoded["TxnSignature"]),
                require_fully_canonical=False,
            )
        )

        # Duplicate multisign (disabled by default, enabled with allow_duplicates=True)
        s1 = derive_account_keypair("dup-signer-1", KeyType.SECP256K1)
        with self.assertRaises(ValueError):
            sign_tx_multisign(valid_tx, [(s1.classic_address, s1), (s1.classic_address, s1)])
        dup_signed, _, _ = sign_tx_multisign(
            valid_tx,
            [(s1.classic_address, s1), (s1.classic_address, s1)],
            allow_duplicates=True,
        )
        self.assertEqual(len(dup_signed["Signers"]), 2)

    def test_overlay_negative_helpers_and_cluster_extra_validators(self) -> None:
        kp = derive_node_keypair("neg-overlay-node", KeyType.SECP256K1)
        cfg = HandshakeConfig(session_signature_override="!!!corrupt!!!")
        req = format_upgrade_request(kp, cfg=cfg).decode("ascii")
        self.assertIn("Session-Signature: !!!corrupt!!!\r\n", req)

        bad_frame = encode_raw_frame(0x40000004, int(MessageType.PING), b"\x00\x00\x00\x00")
        self.assertEqual(len(bad_frame), 10)
        with self.assertRaises(ProtocolError):
            decode_frame_header(bad_frame[:6])

        # Verify send_raw_bytes works on connected loopback client
        with MockOverlayPeer("127.0.0.1", 0, auto_pong=True) as srv:
            with OverlayPeerClient("127.0.0.1", srv.port) as cli:
                cli.send_raw_bytes(encode_framed_message(TMPing(type=PingType.PING, seq=91)))
                mt, pong = cli.wait_for(
                    lambda mtype, _m: mtype == MessageType.PING, timeout=3.0, auto_pong=False
                )
                self.assertEqual(mt, MessageType.PING)
                self.assertEqual(pong, TMPing(type=PingType.PONG, seq=91))

        # Verify ClusterManager.create_cluster extra_validators
        extra_kp = derive_node_keypair("extra-unl-peer", KeyType.SECP256K1)
        with tempfile.TemporaryDirectory(prefix="xrpl_selftest_extra_") as tmpdir:
            cm = ClusterManager(base_dir=Path(tmpdir) / "cluster", keep_tmp=False)
            nodes = cm.create_cluster(
                num_nodes=2,
                quorum=2,
                extra_validators=[extra_kp.node_public_b58],
            )
            self.assertEqual(len(nodes), 2)
            self.assertEqual(len(nodes[0].config.validators), 3)
            self.assertIn(extra_kp.node_public_b58, nodes[0].config.validators)
            cm.cleanup(failed=False)


class TestE3RunnerAndHelperSelftest(unittest.TestCase):
    TIER = 0

    @e2e_test(tier=0, areas=("FA-2", "FA-5"))
    def test_per_method_e2e_test_decorator_and_case_areas_filtering(self) -> None:
        import run_e2e

        @e2e_test(tier=1, area="FA-1")
        class LegacyCase(unittest.TestCase):
            def test_legacy(self) -> None:
                pass

        self.assertEqual(LegacyCase.TIER, 1)
        self.assertEqual(LegacyCase.FEATURE_AREA, "FA-1")
        self.assertEqual(LegacyCase.FEATURE_AREAS, ("FA-1",))
        self.assertEqual(LegacyCase.AREAS, ("FA-1",))

        @e2e_test(tier=3)
        class MultiMethodCase(unittest.TestCase):
            @e2e_test(tier=3, areas=("FA-2", "FA-5"))
            def test_pair_a(self) -> None:
                pass

            @e2e_test(tier=4, areas=("FA-1", "FA-6"))
            def test_scen_b(self) -> None:
                pass

            def test_bare_str_guard(self) -> None:
                pass

        MultiMethodCase.test_bare_str_guard.AREAS = "FA-7"  # type: ignore[attr-defined]

        self.assertEqual(MultiMethodCase.TIER, 3)
        self.assertFalse(hasattr(MultiMethodCase, "FEATURE_AREA"))
        self.assertFalse(hasattr(MultiMethodCase, "FEATURE_AREAS"))
        self.assertFalse(hasattr(MultiMethodCase, "AREAS"))

        case_a = MultiMethodCase("test_pair_a")
        case_b = MultiMethodCase("test_scen_b")
        case_str = MultiMethodCase("test_bare_str_guard")

        self.assertEqual(run_e2e._case_areas(case_a), {"FA-2", "FA-5"})
        self.assertEqual(run_e2e._case_areas(case_b), {"FA-1", "FA-6"})
        self.assertEqual(run_e2e._case_areas(case_str), {"FA-7"})

        self.assertTrue(run_e2e.matches_area(case_a, {"FA-2"}))
        self.assertTrue(run_e2e.matches_area(case_a, {"FA-5"}))
        self.assertFalse(run_e2e.matches_area(case_a, {"FA-1"}))
        self.assertFalse(run_e2e.matches_area(case_a, {"FA-6"}))
        self.assertTrue(run_e2e.matches_area(case_b, {"FA-6"}))
        self.assertFalse(run_e2e.matches_area(case_b, {"FA-2"}))

        with self.assertRaises(TypeError):
            e2e_test(tier=3, areas="FA-1")
        with self.assertRaises(ValueError):
            e2e_test(tier=3, area="FA-1", areas=("FA-2",))

    @e2e_test(tier=0, areas=("FA-1", "FA-8"))
    def test_partitioned_cluster_cfg_and_persistent_restart_argv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xrpl_selftest_part_") as tmpdir:
            cm = ClusterManager(base_dir=Path(tmpdir) / "cluster", keep_tmp=False)
            try:
                nodes = cm.create_cluster(num_nodes=5, quorum=4, full_mesh=False)
                self.assertEqual(len(nodes), 5)
                for n in nodes:
                    self.assertEqual(n.config.ips_fixed, [])

                # Wire majority mesh on nodes[0..3]; keep nodes[4] isolated
                for i in range(4):
                    nodes[i].config.ips_fixed = [
                        nodes[j].config.peer_addr for j in range(4) if j != i
                    ]
                for n in nodes:
                    n.config.write_cfg()

                cfg0 = nodes[0].config.cfg_path.read_text(encoding="utf-8")
                self.assertIn("[ips_fixed]", cfg0)
                ips_block0 = cfg0.split("[ips_fixed]")[1].split("[amendments]")[0].strip().splitlines()
                self.assertEqual(len(ips_block0), 3)
                self.assertNotIn(f"127.0.0.1 {nodes[4].config.peer_port}", cfg0)

                cfg4 = nodes[4].config.cfg_path.read_text(encoding="utf-8")
                self.assertNotIn("[ips_fixed]", cfg4)
                self.assertIn("--start", nodes[4].build_argv())
                self.assertIn("--quorum", nodes[4].build_argv())

                # Persist a sentinel DB file and simulate restart(start_fresh=False) heal
                sentinel = nodes[4].config.node_db_path / "nudb.dat"
                sentinel.write_bytes(b"persistent-ledger-snapshot")

                nodes[4].config.ips_fixed = [n.config.peer_addr for n in nodes[:4]]
                nodes[4].config.start_fresh = False
                nodes[4].config.write_cfg()

                argv4 = nodes[4].build_argv()
                self.assertNotIn("--start", argv4)
                self.assertIn("--quorum", argv4)
                self.assertEqual(argv4[argv4.index("--quorum") + 1], "4")
                self.assertTrue(sentinel.exists())
                self.assertEqual(sentinel.read_bytes(), b"persistent-ledger-snapshot")

                healed_cfg4 = nodes[4].config.cfg_path.read_text(encoding="utf-8")
                self.assertIn("[ips_fixed]", healed_cfg4)
                ips_block4 = (
                    healed_cfg4.split("[ips_fixed]")[1].split("[amendments]")[0].strip().splitlines()
                )
                self.assertEqual(len(ips_block4), 4)
            finally:
                cm.cleanup(failed=False)

    @e2e_test(tier=0, areas=("FA-3", "FA-4"))
    def test_assert_ledger_lwr_hash_helper(self) -> None:
        from tests._base import assert_ledger_lwr_hash

        parent_h = b"\x11" * 32
        tx_h = b"\x22" * 32
        acct_h = b"\x33" * 32
        hdr = LedgerHeader(
            seq=42,
            drops=99_999_999_999_999_900,
            parent_hash=parent_h,
            tx_hash=tx_h,
            account_hash=acct_h,
            parent_close_time=750000000,
            close_time=750000010,
            close_time_resolution=10,
            close_flags=0,
        )
        expected_hex = compute_ledger_header_hash(hdr).hex().upper()
        lres = {
            "status": "success",
            "validated": True,
            "ledger_index": 42,
            "ledger_hash": expected_hex,
            "ledger": {
                "ledger_index": 42,
                "ledger_hash": expected_hex,
                "total_coins": "99999999999999900",
                "parent_hash": parent_h.hex().upper(),
                "transaction_hash": tx_h.hex().upper(),
                "account_hash": acct_h.hex().upper(),
                "parent_close_time": 750000000,
                "close_time": 750000010,
                "close_time_resolution": 10,
                "close_flags": 0,
            },
        }
        self.assertEqual(assert_ledger_lwr_hash(self, lres), expected_hex)

        bad_lres = {
            "ledger_hash": "FF" * 32,
            "ledger": dict(lres["ledger"], ledger_hash="FF" * 32),
        }
        with self.assertRaises(AssertionError):
            assert_ledger_lwr_hash(self, bad_lres)
