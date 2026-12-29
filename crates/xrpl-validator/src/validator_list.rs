//! Signed validator lists fetched from an operator-configured publisher.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::mpsc;
use xrpl_codec::{deserialize_with_options, serialize_for_signing, sf};
use xrpl_crypto::{HashPrefix, NodePublicKey};
use xrpl_overlay::decode_base64;

const MAX_BODY: usize = 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MANIFEST: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Manifest {
    master: NodePublicKey,
    sequence: u32,
    signing: Option<NodePublicKey>,
}

impl Manifest {
    fn decode(raw: &[u8]) -> Option<Self> {
        Self::decode_if(raw, |_, _| true)
    }

    fn decode_if(raw: &[u8], accept: impl FnOnce(NodePublicKey, u32) -> bool) -> Option<Self> {
        if raw.len() > MAX_MANIFEST {
            return None;
        }
        let obj = deserialize_with_options(raw, true).ok()?;
        for (f, _) in obj.iter() {
            if !f.is_signing && *f != sf::SIGNATURE && *f != sf::MASTER_SIGNATURE {
                return None;
            }
        }
        let master = NodePublicKey::from_slice(obj.get_vl(&sf::PUBLIC_KEY)?).ok()?;
        let sequence = obj.get_u32(&sf::SEQUENCE)?;
        if !accept(master, sequence) {
            return None;
        }
        let payload = serialize_for_signing(&obj).ok()?;
        if !master.verify_prefixed(
            HashPrefix::Manifest,
            &[&payload],
            obj.get_vl(&sf::MASTER_SIGNATURE)?,
        ) {
            return None;
        }
        let signing = if sequence == u32::MAX {
            if obj.get_vl(&sf::SIGNING_PUB_KEY).is_some() || obj.get_vl(&sf::SIGNATURE).is_some() {
                return None;
            }
            None
        } else {
            let key = NodePublicKey::from_slice(obj.get_vl(&sf::SIGNING_PUB_KEY)?).ok()?;
            if !key.verify_prefixed(
                HashPrefix::Manifest,
                &[&payload],
                obj.get_vl(&sf::SIGNATURE)?,
            ) {
                return None;
            }
            Some(key)
        };
        Some(Self {
            master,
            sequence,
            signing,
        })
    }

    fn from_base64(raw: &str) -> Option<Self> {
        Self::decode(&decode_base64(raw).ok()?)
    }

    fn from_base64_with_raw(raw: &str) -> Option<(Self, Vec<u8>)> {
        let bytes = decode_base64(raw).ok()?;
        let m = Self::decode(&bytes)?;
        Some((m, bytes))
    }
}

#[derive(Deserialize)]
struct SignedBlob {
    blob: String,
    signature: String,
    manifest: Option<String>,
}

#[derive(Deserialize)]
struct Envelope {
    version: u32,
    manifest: String,
    blob: Option<String>,
    signature: Option<String>,
    blobs_v2: Option<Vec<SignedBlob>>,
}

#[derive(Deserialize)]
struct List {
    sequence: u32,
    #[serde(default)]
    effective: u32,
    expiration: u32,
    validators: Vec<ListValidator>,
}

#[derive(Deserialize)]
struct ListValidator {
    validation_public_key: String,
    manifest: Option<String>,
}

#[derive(Default)]
pub(crate) struct ValidatorList {
    pinned: Option<NodePublicKey>,
    publisher: Option<Manifest>,
    sequence: Option<u32>,
    expires: u32,
    listed: HashSet<NodePublicKey>,
    manifests: HashMap<NodePublicKey, Manifest>,
    manifest_raw: HashMap<NodePublicKey, Vec<u8>>,
}

impl ValidatorList {
    pub(crate) fn new(pinned: Option<NodePublicKey>) -> Self {
        Self {
            pinned,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn ingest(&mut self, body: &[u8], now: u32) -> Result<bool, &'static str> {
        self.ingest_inner(body, now).map(|(applied, _)| applied)
    }

    /// Ingests a signed validator-list JSON envelope and, ONLY when a verified new list
    /// was actually applied, returns a filtered `TMValidatorListCollection` containing only
    /// cryptographically verified non-expired blobs from the active publisher manifest.
    pub(crate) fn ingest_verified_collection(
        &mut self,
        body: &[u8],
        now: u32,
    ) -> Result<Option<xrpl_overlay::TMValidatorListCollection>, &'static str> {
        self.ingest_inner(body, now)
            .map(|(applied, coll)| applied.then_some(coll).flatten())
    }

    fn ingest_inner(
        &mut self,
        body: &[u8],
        now: u32,
    ) -> Result<(bool, Option<xrpl_overlay::TMValidatorListCollection>), &'static str> {
        let env: Envelope = serde_json::from_slice(body).map_err(|_| "invalid publisher JSON")?;
        let global = Manifest::from_base64(&env.manifest).ok_or("invalid publisher manifest")?;
        if Some(global.master) != self.pinned {
            return Err("publisher master key is not configured");
        }
        if global.signing.is_none() {
            let changed = self.publisher != Some(global);
            self.publisher = Some(global);
            self.listed.clear();
            return Ok((changed, None));
        }
        if self.publisher.is_some_and(|m| {
            m.sequence > global.sequence || (m.sequence == global.sequence && m != global)
        }) {
            return Err("publisher manifest sequence rollback rejected");
        }
        // Advance the publisher manifest immediately if the envelope carries a newer one,
        // so an obsolete signing key cannot remain authorized if blob selection fails.
        if self.publisher.is_none_or(|m| global.sequence > m.sequence) {
            self.publisher = Some(global);
        }
        let min_pub_seq = self
            .publisher
            .map_or(global.sequence, |m| m.sequence.max(global.sequence));
        let blobs = match (env.version, env.blob, env.signature, env.blobs_v2) {
            (1, Some(blob), Some(signature), None) => vec![SignedBlob {
                blob,
                signature,
                manifest: None,
            }],
            (2, None, None, Some(blobs)) if !blobs.is_empty() && blobs.len() <= 32 => blobs,
            _ => return Err("unsupported or malformed publisher envelope"),
        };
        let multi = blobs.len() > 1;
        let mut best: Option<(List, Manifest)> = None;
        let mut verified_blobs: Vec<(Manifest, xrpl_overlay::ValidatorBlobInfo)> = Vec::new();
        for entry in blobs {
            let manifest = match entry.manifest.as_deref() {
                Some(raw) => match Manifest::from_base64(raw) {
                    Some(m) => m,
                    None if multi => continue,
                    None => return Err("invalid local publisher manifest"),
                },
                None => global,
            };
            if manifest.master != global.master {
                if multi {
                    continue;
                }
                return Err("local manifest has a different publisher master key");
            }
            if manifest.signing.is_none() {
                let changed = self.publisher != Some(manifest);
                self.publisher = Some(manifest);
                self.listed.clear();
                return Ok((changed, None));
            }
            if manifest.sequence < min_pub_seq
                || self.publisher.is_some_and(|m| {
                    m.sequence > manifest.sequence
                        || (m.sequence == manifest.sequence && m != manifest)
                })
            {
                continue;
            }
            if self
                .publisher
                .is_none_or(|m| manifest.sequence > m.sequence)
            {
                self.publisher = Some(manifest);
                best = None;
            }
            let Ok(raw) = decode_base64(&entry.blob) else {
                if multi {
                    continue;
                }
                return Err("invalid list blob");
            };
            let Ok(sig) = hex::decode(&entry.signature) else {
                if multi {
                    continue;
                }
                return Err("invalid list signature encoding");
            };
            let Some(signing) = manifest.signing else {
                if multi {
                    continue;
                }
                return Err("missing publisher signing key");
            };
            if !signing.verify(&raw, &sig) {
                if multi {
                    continue;
                }
                return Err("invalid list signature");
            }
            let Ok(list) = serde_json::from_slice::<List>(&raw) else {
                if multi {
                    continue;
                }
                return Err("invalid list JSON");
            };
            if now < list.expiration {
                verified_blobs.push((
                    manifest,
                    xrpl_overlay::ValidatorBlobInfo {
                        manifest: entry.manifest.map(String::into_bytes),
                        blob: entry.blob.into_bytes(),
                        signature: entry.signature.into_bytes(),
                    },
                ));
            }
            if list.effective <= now
                && now < list.expiration
                && self.sequence.is_none_or(|seq| list.sequence > seq)
                && best
                    .as_ref()
                    .is_none_or(|(cur, _)| cur.sequence < list.sequence)
            {
                best = Some((list, manifest));
            }
        }
        let Some((list, manifest)) = best else {
            return Ok((false, None));
        };
        // Reject a list signed by a publisher manifest that was superseded by a later
        // higher-sequence manifest in the same v2 envelope.
        if self.publisher.is_some_and(|p| p != manifest) {
            return Ok((false, None));
        }
        let mut listed = HashSet::new();
        let mut manifests = Vec::new();
        for entry in list.validators {
            let master = hex::decode(&entry.validation_public_key)
                .ok()
                .and_then(|bytes| NodePublicKey::from_slice(&bytes).ok())
                .or_else(|| NodePublicKey::from_base58(&entry.validation_public_key).ok())
                .ok_or("invalid validator master key")?;
            if !listed.insert(master) {
                return Err("duplicate validator master key");
            }
            if let Some(raw) = entry.manifest {
                let (m, raw_bytes) = Manifest::from_base64_with_raw(&raw)
                    .filter(|(m, _)| m.master == master)
                    .ok_or("invalid validator manifest")?;
                manifests.push((m, raw_bytes));
            }
        }
        self.listed = listed;
        self.sequence = Some(list.sequence);
        self.expires = list.expiration;
        for (manifest, raw_bytes) in manifests {
            self.apply_manifest(manifest, &raw_bytes);
        }
        let filtered_blobs: Vec<xrpl_overlay::ValidatorBlobInfo> = verified_blobs
            .into_iter()
            .filter_map(|(m, info)| (m == manifest).then_some(info))
            .collect();
        let collection =
            (!filtered_blobs.is_empty()).then(|| xrpl_overlay::TMValidatorListCollection {
                version: 2,
                manifest: env.manifest.into_bytes(),
                blobs: filtered_blobs,
            });
        Ok((true, collection))
    }

    fn apply_manifest(&mut self, manifest: Manifest, raw: &[u8]) -> bool {
        if self
            .manifests
            .get(&manifest.master)
            .is_none_or(|m| m.sequence < manifest.sequence)
        {
            self.manifests.insert(manifest.master, manifest);
            self.manifest_raw.insert(manifest.master, raw.to_vec());
            true
        } else {
            false
        }
    }

    /// Ingests the node's own configured `[validator_token]` manifest on startup so ephemeral
    /// signing keys map to their UNL master key immediately, even before the first VL fetch.
    pub(crate) fn ingest_own_manifest(&mut self, raw: &[u8]) -> bool {
        Manifest::decode(raw).is_some_and(|m| self.apply_manifest(m, raw))
    }

    pub(crate) fn ingest_peer_manifest(
        &mut self,
        raw: &[u8],
        static_keys: &[NodePublicKey],
    ) -> bool {
        let pinned = self.pinned;
        let publisher_seq = self.publisher.as_ref().map(|p| p.sequence);
        let listed = &self.listed;
        let manifests = &self.manifests;
        // Pre-filter unknown master keys and non-advancing sequences BEFORE running any
        // expensive ECDSA/Ed25519 signature verifications on the consensus event loop.
        let Some(m) = Manifest::decode_if(raw, |master, seq| {
            if Some(master) == pinned && seq == u32::MAX {
                return publisher_seq.is_none_or(|pseq| seq > pseq);
            }
            if !static_keys.contains(&master) && !listed.contains(&master) {
                return false;
            }
            manifests.get(&master).is_none_or(|cur| seq > cur.sequence)
        }) else {
            return false;
        };
        if Some(m.master) == self.pinned && m.signing.is_none() {
            if self
                .publisher
                .as_ref()
                .is_none_or(|pub_m| m.sequence > pub_m.sequence)
            {
                self.publisher = Some(m);
                self.listed.clear();
                return true;
            }
            return false;
        }
        let master = m.master;
        (static_keys.contains(&master) || self.listed.contains(&master))
            && self.apply_manifest(m, raw)
    }

    /// Looks up the raw serialized manifest bytes for a master or ephemeral validator public key.
    pub(crate) fn lookup_manifest_raw(&self, pk: &NodePublicKey) -> Option<&[u8]> {
        if let Some(raw) = self.manifest_raw.get(pk) {
            return Some(raw.as_slice());
        }
        self.manifests.iter().find_map(|(master, m)| {
            (m.signing == Some(*pk))
                .then(|| self.manifest_raw.get(master).map(Vec::as_slice))
                .flatten()
        })
    }

    pub(crate) fn keys(
        &self,
        static_keys: &[NodePublicKey],
        now: u32,
    ) -> HashMap<NodePublicKey, NodePublicKey> {
        let dynamic = self.listed.iter().filter(|_| now < self.expires);
        static_keys
            .iter()
            .chain(dynamic)
            .filter_map(|&master| {
                self.manifests
                    .get(&master)
                    .map_or(Some(master), |m| m.signing)
                    .map(|key| (master, key))
            })
            .collect()
    }

    pub(crate) fn resolve_master_key(&self, signing_key: &NodePublicKey) -> Option<NodePublicKey> {
        self.manifests
            .iter()
            .find_map(|(&master, m)| (m.signing == Some(*signing_key)).then_some(master))
    }

    pub(crate) fn clear_expired(&mut self, now: u32) -> bool {
        if self.expires != 0 && now >= self.expires {
            self.expires = 0;
            self.listed.clear();
            true
        } else {
            false
        }
    }
}

pub(crate) async fn fetch_periodically(url: String, out: mpsc::Sender<Vec<u8>>) {
    loop {
        match fetch(&url).await {
            Ok(body) => {
                if out.send(body).await.is_err() {
                    break;
                }
            }
            Err(e) => tracing::warn!(error = %e, "validator-list fetch failed"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

async fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let (status, body) = xrpl_overlay::http::http_request(
        "GET",
        url,
        None,
        &[("Accept", "application/json")],
        FETCH_TIMEOUT,
        MAX_BODY,
    )
    .await?;
    if status != 200 {
        return Err(format!("validator list HTTP status {status}"));
    }
    Ok(body.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::{KeyType, Seed};

    #[test]
    fn clear_expired_clears_listed_validators() {
        let (pk, _) = Seed::from_passphrase("vl-exp-val")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut vl = ValidatorList::new(None);
        vl.listed.insert(pk);
        vl.expires = 1_000;

        assert!(!vl.clear_expired(999));
        assert!(vl.listed.contains(&pk));
        assert_eq!(vl.keys(&[], 999).len(), 1);

        assert!(vl.clear_expired(1_000));
        assert!(vl.listed.is_empty());
        assert_eq!(vl.expires, 0);
        assert!(vl.keys(&[], 1_000).is_empty());
    }

    #[test]
    fn peer_publisher_revocation_requires_strictly_higher_sequence() {
        let seed = Seed::from_passphrase("vl-pub-rev");
        let (pub_master, sec_master) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
        let (val_pk, _) = Seed::from_passphrase("vl-listed-val")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let rev_bytes = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &pub_master,
            &sec_master,
            None,
            u32::MAX,
            None,
        )
        .unwrap();

        let mut vl = ValidatorList::new(Some(pub_master));
        vl.listed.insert(val_pk);
        vl.expires = 2_000;

        // First revocation from None -> accepted, clears listed
        assert!(vl.ingest_peer_manifest(&rev_bytes, &[]));
        assert!(vl.listed.is_empty());
        assert_eq!(vl.publisher.unwrap().sequence, u32::MAX);

        // Replayed revocation with equal sequence (u32::MAX <= u32::MAX) -> rejected (returns false)
        vl.listed.insert(val_pk);
        assert!(!vl.ingest_peer_manifest(&rev_bytes, &[]));
        assert!(vl.listed.contains(&val_pk));
    }

    fn keypair(label: &str) -> (NodePublicKey, xrpl_crypto::NodePrivateKey) {
        Seed::from_passphrase(label)
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_v1_envelope(
        pub_master: &NodePublicKey,
        pub_master_sec: &xrpl_crypto::NodePrivateKey,
        pub_eph: Option<(&NodePublicKey, &xrpl_crypto::NodePrivateKey)>,
        manifest_seq: u32,
        list_seq: u32,
        effective: u32,
        expiration: u32,
        validators: &[NodePublicKey],
    ) -> Vec<u8> {
        let manifest_bytes = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            pub_master,
            pub_master_sec,
            pub_eph.map(|(pk, sk)| (KeyType::Ed25519, pk, sk)),
            manifest_seq,
            None,
        )
        .unwrap();
        let list_json = serde_json::json!({
            "sequence": list_seq,
            "effective": effective,
            "expiration": expiration,
            "validators": validators
                .iter()
                .map(|pk| serde_json::json!({
                    "validation_public_key": hex::encode(pk.as_bytes()),
                }))
                .collect::<Vec<_>>(),
        });
        let raw_blob = serde_json::to_vec(&list_json).unwrap();
        let sig_hex = match pub_eph {
            Some((_, eph_sec)) => {
                let sig = eph_sec.sign(KeyType::Ed25519, &raw_blob).unwrap();
                hex::encode(sig.as_bytes())
            }
            None => String::new(),
        };
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "manifest": xrpl_overlay::encode_base64(&manifest_bytes),
            "blob": xrpl_overlay::encode_base64(&raw_blob),
            "signature": sig_hex,
        }))
        .unwrap()
    }

    #[test]
    fn manifest_sequence_monotonicity_rejects_rollback_and_same_seq_key_conflict() {
        let (pub_master, pub_master_sec) = keypair("vl-mono-pub-master");
        let (pub_eph1, pub_eph1_sec) = keypair("vl-mono-pub-eph1");
        let (pub_eph2, pub_eph2_sec) = keypair("vl-mono-pub-eph2");
        let (val_master, val_master_sec) = keypair("vl-mono-val-master");
        let (val_eph1, val_eph1_sec) = keypair("vl-mono-val-eph1");
        let (val_eph2, val_eph2_sec) = keypair("vl-mono-val-eph2");

        let mut vl = ValidatorList::new(Some(pub_master));

        // 1. Publisher manifest at seq 5 with eph1 is accepted.
        let env_seq5 = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph1, &pub_eph1_sec)),
            5,
            1,
            100,
            1_000,
            &[val_master],
        );
        vl.ingest(&env_seq5, 500).unwrap();
        assert_eq!(vl.publisher.unwrap().sequence, 5);
        assert_eq!(vl.publisher.unwrap().signing, Some(pub_eph1));

        // 2. Older publisher manifest (seq 4) can NEVER overwrite newer ephemeral key.
        let env_seq4 = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph2, &pub_eph2_sec)),
            4,
            2,
            100,
            1_000,
            &[val_master],
        );
        assert_eq!(
            vl.ingest(&env_seq4, 500),
            Err("publisher manifest sequence rollback rejected")
        );
        assert_eq!(vl.publisher.unwrap().sequence, 5);
        assert_eq!(vl.publisher.unwrap().signing, Some(pub_eph1));

        // 3. Same-sequence (seq 5) with a DIFFERENT ephemeral key is rejected.
        let env_seq5_conflict = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph2, &pub_eph2_sec)),
            5,
            2,
            100,
            1_000,
            &[val_master],
        );
        assert_eq!(
            vl.ingest(&env_seq5_conflict, 500),
            Err("publisher manifest sequence rollback rejected")
        );
        assert_eq!(vl.publisher.unwrap().signing, Some(pub_eph1));

        // 4. Strictly newer publisher manifest (seq 6) advances ephemeral key.
        let env_seq6 = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph2, &pub_eph2_sec)),
            6,
            2,
            100,
            1_000,
            &[val_master],
        );
        vl.ingest(&env_seq6, 500).unwrap();
        assert_eq!(vl.publisher.unwrap().sequence, 6);
        assert_eq!(vl.publisher.unwrap().signing, Some(pub_eph2));

        // 5. Validator manifest sequence monotonicity via ingest_peer_manifest.
        let m10 = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &val_master,
            &val_master_sec,
            Some((KeyType::Ed25519, &val_eph1, &val_eph1_sec)),
            10,
            None,
        )
        .unwrap();
        let m9 = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &val_master,
            &val_master_sec,
            Some((KeyType::Ed25519, &val_eph2, &val_eph2_sec)),
            9,
            None,
        )
        .unwrap();
        let m10_conflict = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &val_master,
            &val_master_sec,
            Some((KeyType::Ed25519, &val_eph2, &val_eph2_sec)),
            10,
            None,
        )
        .unwrap();
        let m11 = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &val_master,
            &val_master_sec,
            Some((KeyType::Ed25519, &val_eph2, &val_eph2_sec)),
            11,
            None,
        )
        .unwrap();

        assert!(vl.ingest_peer_manifest(&m10, &[]));
        assert_eq!(vl.keys(&[], 500).get(&val_master), Some(&val_eph1));

        // Older seq 9 rejected, ephemeral key unchanged.
        assert!(!vl.ingest_peer_manifest(&m9, &[]));
        assert_eq!(vl.keys(&[], 500).get(&val_master), Some(&val_eph1));

        // Same seq 10 with different ephemeral key rejected, ephemeral key unchanged.
        assert!(!vl.ingest_peer_manifest(&m10_conflict, &[]));
        assert_eq!(vl.keys(&[], 500).get(&val_master), Some(&val_eph1));

        // Newer seq 11 accepted and updates ephemeral key.
        assert!(vl.ingest_peer_manifest(&m11, &[]));
        assert_eq!(vl.keys(&[], 500).get(&val_master), Some(&val_eph2));
    }

    #[test]
    fn master_key_revocation_is_permanent_and_clears_listed_validators() {
        let (pub_master, pub_master_sec) = keypair("vl-rev-pub-master");
        let (pub_eph1, pub_eph1_sec) = keypair("vl-rev-pub-eph1");
        let (pub_eph2, pub_eph2_sec) = keypair("vl-rev-pub-eph2");
        let (val_a, val_a_sec) = keypair("vl-rev-val-a");
        let (val_a_eph, val_a_eph_sec) = keypair("vl-rev-val-a-eph");

        let mut vl = ValidatorList::new(Some(pub_master));

        // Install valid initial UNL with val_a.
        let env_initial = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph1, &pub_eph1_sec)),
            1,
            1,
            100,
            2_000,
            &[val_a],
        );
        vl.ingest(&env_initial, 500).unwrap();
        assert!(vl.listed.contains(&val_a));
        assert_eq!(vl.keys(&[], 500).len(), 1);

        // Publisher master key revocation (sequence == u32::MAX, no signing key) clears listed validators.
        let env_revoke = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            None,
            u32::MAX,
            2,
            100,
            2_000,
            &[val_a],
        );
        vl.ingest(&env_revoke, 500).unwrap();
        assert!(vl.listed.is_empty());
        assert!(vl.keys(&[], 500).is_empty());
        assert_eq!(vl.publisher.unwrap().sequence, u32::MAX);
        assert_eq!(vl.publisher.unwrap().signing, None);

        // Revocation is permanent: subsequent envelopes with any non-revoking sequence (< u32::MAX) are rejected.
        for seq in [1u32, 2, 100, u32::MAX - 1] {
            let env_unrevoke = build_v1_envelope(
                &pub_master,
                &pub_master_sec,
                Some((&pub_eph2, &pub_eph2_sec)),
                seq,
                10 + seq.min(100),
                100,
                3_000,
                &[val_a],
            );
            assert_eq!(
                vl.ingest(&env_unrevoke, 500),
                Err("publisher manifest sequence rollback rejected")
            );
            assert!(vl.listed.is_empty());
            assert!(vl.keys(&[], 500).is_empty());
        }

        // Validator master key revocation (sequence == u32::MAX) is also permanent for static validators.
        let val_rev = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &val_a,
            &val_a_sec,
            None,
            u32::MAX,
            None,
        )
        .unwrap();
        assert!(vl.ingest_peer_manifest(&val_rev, &[val_a]));
        assert!(
            !vl.keys(&[val_a], 500).contains_key(&val_a),
            "revoked validator must be excluded from active keys"
        );

        let val_unrevoke = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &val_a,
            &val_a_sec,
            Some((KeyType::Ed25519, &val_a_eph, &val_a_eph_sec)),
            u32::MAX - 1,
            None,
        )
        .unwrap();
        assert!(!vl.ingest_peer_manifest(&val_unrevoke, &[val_a]));
        assert!(!vl.keys(&[val_a], 500).contains_key(&val_a));
    }

    #[test]
    fn fail_closed_wrong_publisher_expired_not_yet_effective_and_sequence_rollback() {
        let (pub_master, pub_master_sec) = keypair("vl-fc-pub-master");
        let (pub_eph, pub_eph_sec) = keypair("vl-fc-pub-eph");
        let (rogue_master, rogue_master_sec) = keypair("vl-fc-rogue-master");
        let (rogue_eph, rogue_eph_sec) = keypair("vl-fc-rogue-eph");
        let (val_1, _) = keypair("vl-fc-val-1");
        let (val_2, _) = keypair("vl-fc-val-2");

        // 1. Unpinned ValidatorList fails closed on any envelope.
        let mut unpinned = ValidatorList::new(None);
        let env_valid = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph, &pub_eph_sec)),
            1,
            10,
            1_000,
            2_000,
            &[val_1],
        );
        assert_eq!(
            unpinned.ingest(&env_valid, 1_500),
            Err("publisher master key is not configured")
        );
        assert!(unpinned.listed.is_empty());

        let mut vl = ValidatorList::new(Some(pub_master));

        // 2. Wrong publisher master key fails closed.
        let env_rogue = build_v1_envelope(
            &rogue_master,
            &rogue_master_sec,
            Some((&rogue_eph, &rogue_eph_sec)),
            1,
            10,
            1_000,
            2_000,
            &[val_2],
        );
        assert_eq!(
            vl.ingest(&env_rogue, 1_500),
            Err("publisher master key is not configured")
        );
        assert!(vl.listed.is_empty());
        assert_eq!(vl.sequence, None);

        // 3. Not-yet-effective UNL (now < effective) is NOT installed.
        vl.ingest(&env_valid, 999).unwrap();
        assert!(
            vl.listed.is_empty(),
            "UNL must not be activated before effective timestamp"
        );
        assert_eq!(vl.sequence, None);

        // 4. Expired UNL (now >= expiration) is NOT installed.
        vl.ingest(&env_valid, 2_000).unwrap();
        assert!(
            vl.listed.is_empty(),
            "UNL must not be activated at now == expiration"
        );
        vl.ingest(&env_valid, 2_500).unwrap();
        assert!(
            vl.listed.is_empty(),
            "UNL must not be activated after expiration"
        );
        assert_eq!(vl.sequence, None);

        // 5. Exactly at effective (now == 1_000) IS installed.
        vl.ingest(&env_valid, 1_000).unwrap();
        assert_eq!(vl.sequence, Some(10));
        assert!(vl.listed.contains(&val_1));
        assert!(!vl.listed.contains(&val_2));

        // 6. Sequence rollback (list_seq <= current 10) is ignored; existing UNL remains intact.
        for rollback_seq in [1u32, 9, 10] {
            let env_rollback = build_v1_envelope(
                &pub_master,
                &pub_master_sec,
                Some((&pub_eph, &pub_eph_sec)),
                1,
                rollback_seq,
                1_000,
                3_000,
                &[val_2],
            );
            vl.ingest(&env_rollback, 1_500).unwrap();
            assert_eq!(vl.sequence, Some(10));
            assert!(vl.listed.contains(&val_1));
            assert!(!vl.listed.contains(&val_2));
        }

        // 7. Strictly newer list sequence (11) succeeds and updates listed set.
        let env_seq11 = build_v1_envelope(
            &pub_master,
            &pub_master_sec,
            Some((&pub_eph, &pub_eph_sec)),
            1,
            11,
            1_000,
            3_000,
            &[val_2],
        );
        vl.ingest(&env_seq11, 1_500).unwrap();
        assert_eq!(vl.sequence, Some(11));
        assert!(vl.listed.contains(&val_2));
        assert!(!vl.listed.contains(&val_1));
    }

    #[test]
    fn manifest_raw_lookup_tracks_rotation_and_revocation() {
        let (master, master_sk) = keypair("manifest-rot-master");
        let (eph1, eph1_sk) = keypair("manifest-rot-eph1");
        let (eph2, eph2_sk) = keypair("manifest-rot-eph2");
        let mut vl = ValidatorList::default();

        let raw1 = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &master,
            &master_sk,
            Some((KeyType::Ed25519, &eph1, &eph1_sk)),
            1,
            None,
        )
        .unwrap();
        assert!(vl.ingest_peer_manifest(&raw1, &[master]));
        assert_eq!(vl.lookup_manifest_raw(&master), Some(raw1.as_slice()));
        assert_eq!(vl.lookup_manifest_raw(&eph1), Some(raw1.as_slice()));

        // Rotation to seq 2 updates both master and new ephemeral lookup, retiring old eph1.
        let raw2 = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &master,
            &master_sk,
            Some((KeyType::Ed25519, &eph2, &eph2_sk)),
            2,
            None,
        )
        .unwrap();
        assert!(vl.ingest_peer_manifest(&raw2, &[master]));
        assert_eq!(vl.lookup_manifest_raw(&master), Some(raw2.as_slice()));
        assert_eq!(vl.lookup_manifest_raw(&eph2), Some(raw2.as_slice()));
        assert_eq!(vl.lookup_manifest_raw(&eph1), None);

        // Revocation (seq = u32::MAX) updates manifest_raw to the revocation manifest and clears eph2.
        let rev = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &master,
            &master_sk,
            None,
            u32::MAX,
            None,
        )
        .unwrap();
        assert!(vl.ingest_peer_manifest(&rev, &[master]));
        assert_eq!(vl.lookup_manifest_raw(&master), Some(rev.as_slice()));
        assert_eq!(vl.lookup_manifest_raw(&eph2), None);
    }

    #[test]
    fn ingest_peer_manifest_rejects_non_canonical_and_extra_non_signing_fields() {
        use xrpl_codec::{deserialize, serialize, sf, STObject};

        let (master, master_sk) = keypair("manifest-canon-master");
        let (eph, eph_sk) = keypair("manifest-canon-eph");
        let mut vl = ValidatorList::default();

        let canonical_raw = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &master,
            &master_sk,
            Some((KeyType::Ed25519, &eph, &eph_sk)),
            5,
            None,
        )
        .unwrap();

        // 1. Reorder two fields (Sequence and PublicKey) so the blob is non-canonical.
        let mut seq_obj = STObject::new();
        seq_obj.set_u32(sf::SEQUENCE, 5).unwrap();
        let seq_bytes = serialize(&seq_obj).unwrap();
        let mut pk_obj = STObject::new();
        pk_obj
            .set_vl(sf::PUBLIC_KEY, master.as_bytes().to_vec())
            .unwrap();
        let pk_bytes = serialize(&pk_obj).unwrap();
        assert!(canonical_raw.starts_with(&seq_bytes));
        assert!(canonical_raw[seq_bytes.len()..].starts_with(&pk_bytes));

        let mut reordered = Vec::with_capacity(canonical_raw.len());
        reordered.extend_from_slice(&pk_bytes);
        reordered.extend_from_slice(&seq_bytes);
        reordered.extend_from_slice(&canonical_raw[seq_bytes.len() + pk_bytes.len()..]);
        assert!(
            !vl.ingest_peer_manifest(&reordered, &[master]),
            "non-canonical field order manifest must be rejected"
        );
        assert_eq!(vl.lookup_manifest_raw(&master), None);

        // 2. Inject an extraneous non-signing field (sf::TXN_SIGNATURE) into the canonical object.
        let mut extra_obj = deserialize(&canonical_raw).unwrap();
        extra_obj
            .set_vl(sf::TXN_SIGNATURE, vec![0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();
        let extra_raw = serialize(&extra_obj).unwrap();
        assert!(
            !vl.ingest_peer_manifest(&extra_raw, &[master]),
            "manifest with extraneous non-signing field must be rejected"
        );
        assert_eq!(vl.lookup_manifest_raw(&master), None);

        // 3. The genuine canonical manifest of the same sequence S=5 must still be accepted
        // and its stored raw bytes must decode under strict xrpl_codec::deserialize.
        assert!(vl.ingest_peer_manifest(&canonical_raw, &[master]));
        let stored = vl.lookup_manifest_raw(&master).unwrap();
        assert_eq!(stored, canonical_raw.as_slice());
        assert!(deserialize(stored).is_ok());
    }

    #[test]
    fn stale_and_invalid_multi_blob_envelopes_report_not_applied_and_filter_junk() {
        let (pub_master, pub_master_sec) = keypair("vl-relay-poison-master");
        let (pub_eph, pub_eph_sec) = keypair("vl-relay-poison-eph");
        let (val_1, _) = keypair("vl-relay-poison-val-1");

        let manifest_bytes = crate::ops::keys::build_signed_manifest(
            KeyType::Ed25519,
            &pub_master,
            &pub_master_sec,
            Some((KeyType::Ed25519, &pub_eph, &pub_eph_sec)),
            1,
            None,
        )
        .unwrap();
        let mnf_b64 = xrpl_overlay::encode_base64(&manifest_bytes);

        let list_raw = serde_json::to_vec(&serde_json::json!({
            "sequence": 10,
            "effective": 1_000,
            "expiration": 2_000,
            "validators": [{
                "validation_public_key": hex::encode_upper(val_1.as_bytes()),
            }]
        }))
        .unwrap();
        let list_sig = pub_eph_sec.sign(KeyType::Ed25519, &list_raw).unwrap();
        let valid_blob_b64 = xrpl_overlay::encode_base64(&list_raw);
        let valid_sig_hex = hex::encode_upper(list_sig.as_bytes());

        let mut vl = ValidatorList::new(Some(pub_master));

        // 1) Multi-blob envelope containing only invalid/junk blobs returns Ok(false) and
        //    Ok(None) from ingest_verified_collection (must never be cached or relayed).
        let junk_only_env = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "manifest": mnf_b64,
            "blobs_v2": [
                { "blob": "bm90LWpzb24=", "signature": "00".repeat(64) },
                { "blob": valid_blob_b64, "signature": "ff".repeat(64) },
            ]
        }))
        .unwrap();
        assert_eq!(vl.ingest(&junk_only_env, 1_500), Ok(false));
        assert_eq!(
            vl.ingest_verified_collection(&junk_only_env, 1_500),
            Ok(None)
        );
        assert!(vl.listed.is_empty());

        // 2) Multi-blob envelope with 1 valid new blob + 1 junk blob applies the valid blob
        //    and returns a filtered collection containing ONLY the verified blob.
        let mixed_env = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "manifest": mnf_b64,
            "blobs_v2": [
                { "blob": "bm90LWpzb24=", "signature": "00".repeat(64) },
                { "blob": valid_blob_b64, "signature": valid_sig_hex },
            ]
        }))
        .unwrap();
        let verified = vl
            .ingest_verified_collection(&mixed_env, 1_500)
            .unwrap()
            .expect("valid new list must return verified collection");
        assert_eq!(
            verified.blobs.len(),
            1,
            "junk blob must be stripped from relayed TMValidatorListCollection"
        );
        assert_eq!(verified.blobs[0].blob, valid_blob_b64.as_bytes());
        assert_eq!(vl.sequence, Some(10));

        // 3) Replaying the same (now stale) envelope returns Ok(false) / Ok(None).
        assert_eq!(vl.ingest(&mixed_env, 1_500), Ok(false));
        assert_eq!(vl.ingest_verified_collection(&mixed_env, 1_500), Ok(None));
    }
}
