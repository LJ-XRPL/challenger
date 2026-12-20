use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use xrpl_codec::{serialize, serialize_for_signing, sf, STObject};
use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, TxSet};
use xrpl_crypto::{HashPrefix, KeyType, Seed};
use xrpl_overlay::{
    encode_base64, ripple_epoch_now, OverlayConfig, OverlayEvent, OverlayManager, PeerMessage,
    TMEndpointV2, TMEndpoints, TransportMode,
};
use xrpl_tx_engine::FeeSettings;
use xrpl_validator::sync::SyncEngine;
use xrpl_validator::{LedgerManager, ValidatorConfig, ValidatorNode};

#[tokio::test]
async fn node_fetches_signed_list_discovers_peer_and_bootstraps_published_hash() {
    let dir = std::env::temp_dir().join(format!("xrpl-network-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (master, master_sk) = Seed::random()
        .derive_node_keypair(KeyType::Ed25519)
        .unwrap();
    let (signer, signer_sk) = Seed::random()
        .derive_node_keypair(KeyType::Secp256k1)
        .unwrap();
    let mut manifest = STObject::new();
    manifest.set_u32(sf::SEQUENCE, 1).unwrap();
    manifest
        .set_vl(sf::PUBLIC_KEY, master.as_bytes().to_vec())
        .unwrap();
    manifest
        .set_vl(sf::SIGNING_PUB_KEY, signer.as_bytes().to_vec())
        .unwrap();
    let msg = serialize_for_signing(&manifest).unwrap();
    let sig = signer_sk
        .sign_prefixed(signer.key_type(), HashPrefix::Manifest, &[&msg])
        .unwrap();
    let master_sig = master_sk
        .sign_prefixed(master.key_type(), HashPrefix::Manifest, &[&msg])
        .unwrap();
    manifest
        .set_vl(sf::SIGNATURE, sig.as_bytes().to_vec())
        .unwrap();
    manifest
        .set_vl(sf::MASTER_SIGNATURE, master_sig.as_bytes().to_vec())
        .unwrap();
    let manifest = encode_base64(&serialize(&manifest).unwrap());
    let (listed, _) = Seed::random()
        .derive_node_keypair(KeyType::Secp256k1)
        .unwrap();
    let blob = json!({"sequence": 1, "expiration": ripple_epoch_now() + 300,
        "validators": [{"validation_public_key": hex::encode(listed.as_bytes())}]})
    .to_string();
    let sig = signer_sk.sign(signer.key_type(), blob.as_bytes()).unwrap();
    let body = json!({"version": 2, "manifest": manifest, "blobs_v2": [{
        "blob": encode_base64(blob.as_bytes()), "signature": hex::encode(sig.as_bytes())}]})
    .to_string();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    let publisher = tokio::spawn(async move {
        let (mut stream, _) = http.accept().await.unwrap();
        let mut req = Vec::new();
        while !req.ends_with(b"\r\n\r\n") {
            req.push(stream.read_u8().await.unwrap());
            assert!(req.len() < 8192);
        }
        assert!(req.starts_with(b"GET /signed-list HTTP/"));
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let mut source =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), Some(7)).unwrap();
    let parent_header = source.lcl_snapshot().unwrap().header;
    let checkpoint = source
        .close_ledger(&CloseLedgerRequest {
            parent_header,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: ripple_epoch_now() as u32,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    let hash = checkpoint.hash256();
    source.mark_validated(hash, checkpoint.ledger_seq).unwrap();
    let start_overlay = |label| async move {
        let (pk, sk) = Seed::from_passphrase(label)
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
        cfg.network_id = Some(7);
        cfg.transport_mode = TransportMode::Tls;
        OverlayManager::start(cfg).await.unwrap()
    };
    let (seed, mut seed_events) = start_overlay("bootstrap seed (no ledgers)").await;
    let (serving, mut serving_events) = start_overlay("bootstrap ledger peer").await;
    let serving_addr = serving.local_addr();
    let cfg_text = format!(
        "[server]\nport_peer\n[port_peer]\nip=127.0.0.1\nport=51235\nprotocol=peer\n[network_id]\n7\n[ips_fixed]\n{}\n[validator_list_sites]\nhttp://{http_addr}/signed-list\n[validator_list_keys]\n{}\n[bootstrap_ledger]\n{hash}\n",
        seed.local_addr(), hex::encode(master.as_bytes()),
    );
    let mut cfg = ValidatorConfig::from_ini_str(&cfg_text, &dir).unwrap();
    cfg.peer_addr.set_port(0);
    cfg.resolved_node_db_path = dir.join("database");
    let node = ValidatorNode::start(cfg.clone()).await.unwrap();
    let handle = node.handle();
    let server_info = || async { handle.call_rpc("server_info", Value::Null).await.unwrap() };
    assert_eq!(server_info().await["info"]["server_state"], "syncing");
    assert!(server_info().await["info"]
        .get("validated_ledger")
        .is_none());
    assert!(!cfg.resolved_node_db_path.join("validated.dat").exists());

    timeout(Duration::from_secs(8), publisher)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(8), async {
        loop {
            if handle
                .telemetry()
                .await
                .unwrap()
                .consensus
                .trusted_validators
                .iter()
                .any(|entry| entry.public_key == listed.to_base58())
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("published validator not applied");

    let seed_peer = timeout(Duration::from_secs(8), async {
        loop {
            if let OverlayEvent::PeerConnected(peer) = seed_events.recv().await.unwrap() {
                break peer.id;
            }
        }
    })
    .await
    .unwrap();
    // hops=0 uses the observed IP rather than trusting this placeholder.
    seed.send_to(
        seed_peer,
        &PeerMessage::Endpoints(TMEndpoints {
            version: 2,
            endpoints_v2: vec![TMEndpointV2 {
                endpoint: format!("0.0.0.0:{}", serving_addr.port()),
                hops: 0,
            }],
        }),
    )
    .await
    .unwrap();
    let responder = tokio::spawn(async move {
        let mut sync = SyncEngine::new();
        while let Some(event) = serving_events.recv().await {
            match event {
                OverlayEvent::PeerConnected(peer) => {
                    sync.on_peer_connected(peer.id, peer.protocol_version, peer.ledger_seq)
                }
                OverlayEvent::Message {
                    peer_id,
                    message: PeerMessage::GetLedger(req),
                    ..
                } => {
                    let reply = sync.build_get_ledger_reply(peer_id, &req, &mut source);
                    let _ = serving.send_ledger_data(peer_id, reply).await;
                }
                _ => {}
            }
        }
    });
    timeout(Duration::from_secs(12), async {
        while server_info().await["info"]["validated_ledger"]["hash"] != hash.to_string() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("did not acquire the published hash from the discovered peer");
    let closed = handle.call_rpc("ledger_closed", Value::Null).await.unwrap();
    assert_eq!(closed["ledger_index"], checkpoint.ledger_seq);
    assert_eq!(closed["ledger_hash"], hash.to_string());
    node.shutdown().await.unwrap();
    let mut reopened = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(reopened.validated(), (checkpoint.ledger_seq, hash));
    reopened.switch_lcl(xrpl_crypto::Hash256([99; 32]), checkpoint.ledger_seq);
    assert_eq!(reopened.lcl(), (checkpoint.ledger_seq, hash));
    drop(reopened);
    responder.abort();
    seed.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}
