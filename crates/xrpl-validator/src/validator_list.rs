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
        if raw.len() > MAX_MANIFEST {
            return None;
        }
        let obj = deserialize_with_options(raw, false).ok()?;
        let master = NodePublicKey::from_slice(obj.get_vl(&sf::PUBLIC_KEY)?).ok()?;
        let sequence = obj.get_u32(&sf::SEQUENCE)?;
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
}

impl ValidatorList {
    pub(crate) fn new(pinned: Option<NodePublicKey>) -> Self {
        Self {
            pinned,
            ..Self::default()
        }
    }

    pub(crate) fn ingest(&mut self, body: &[u8], now: u32) -> Result<(), &'static str> {
        let env: Envelope = serde_json::from_slice(body).map_err(|_| "invalid publisher JSON")?;
        let global = Manifest::from_base64(&env.manifest).ok_or("invalid publisher manifest")?;
        if Some(global.master) != self.pinned {
            return Err("publisher master key is not configured");
        }
        if global.signing.is_none() {
            self.publisher = Some(global);
            self.listed.clear();
            return Ok(());
        }
        if self.publisher.is_some_and(|m| {
            m.sequence > global.sequence || (m.sequence == global.sequence && m != global)
        }) {
            return Err("publisher manifest sequence rollback rejected");
        }
        // Advance the publisher manifest immediately if the envelope carries a newer one,
        // so an obsolete signing key cannot remain authorized if blob selection fails.
        if self
            .publisher
            .is_none_or(|m| global.sequence > m.sequence)
        {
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
        for entry in blobs {
            let manifest = match entry.manifest {
                Some(raw) => match Manifest::from_base64(&raw) {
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
                self.publisher = Some(manifest);
                self.listed.clear();
                return Ok(());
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
            }
            let Ok(raw) = decode_base64(&entry.blob) else {
                if multi {
                    continue;
                }
                return Err("invalid list blob");
            };
            let Ok(sig) = hex::decode(entry.signature) else {
                if multi {
                    continue;
                }
                return Err("invalid list signature encoding");
            };
            if !manifest.signing.unwrap().verify(&raw, &sig) {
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
            return Ok(());
        };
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
                let m = Manifest::from_base64(&raw)
                    .filter(|m| m.master == master)
                    .ok_or("invalid validator manifest")?;
                manifests.push(m);
            }
        }
        self.listed = listed;
        self.publisher = Some(manifest);
        self.sequence = Some(list.sequence);
        self.expires = list.expiration;
        for manifest in manifests {
            self.apply_manifest(manifest);
        }
        Ok(())
    }

    fn apply_manifest(&mut self, manifest: Manifest) -> bool {
        if self
            .manifests
            .get(&manifest.master)
            .is_none_or(|m| m.sequence < manifest.sequence)
        {
            self.manifests.insert(manifest.master, manifest);
            true
        } else {
            false
        }
    }

    pub(crate) fn ingest_peer_manifest(
        &mut self,
        raw: &[u8],
        static_keys: &[NodePublicKey],
    ) -> bool {
        let Some(m) = Manifest::decode(raw) else {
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
        (static_keys.contains(&m.master) || self.listed.contains(&m.master))
            && self.apply_manifest(m)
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

        let rev_bytes =
            crate::ops::keys::build_signed_manifest(KeyType::Ed25519, &pub_master, &sec_master, None, u32::MAX, None)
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
}
