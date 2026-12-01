//! `challenger keys` — Offline validator key ceremony, ephemeral token rotation,
//! `MNF\0` manifest inspection, `xrp-ledger.toml` domain attestation, and key revocation.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::json;
use xrpl_codec::{deserialize_with_options, serialize, serialize_for_signing, sf, STObject};
use xrpl_crypto::{HashPrefix, KeyType, NodePrivateKey, NodePublicKey, Seed};

use crate::error::ValidatorError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorKeyFile {
    pub key_type: String,
    pub master_public_key: String,
    pub master_public_key_hex: String,
    pub master_seed: String,
    pub master_secret_hex: String,
    pub manifest_sequence: u32,
    #[serde(default)]
    pub revoked: bool,
}

pub fn help_text() -> &'static str {
    "challenger keys — Validator key & manifest management (offline-capable)\n\n\
USAGE:\n  \
  challenger keys create [--out <FILE>] [--key-type ed25519|secp256k1]\n  \
  challenger keys token --keyfile <FILE> [--seq <N>] [--domain <DOMAIN>]\n  \
  challenger keys inspect --manifest <HEX_OR_BASE64>\n  \
  challenger keys sign-domain --keyfile <FILE> --domain <DOMAIN>\n  \
  challenger keys revoke --keyfile <FILE>\n"
}

pub fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "create" => cmd_create(&args[1..]),
        "token" => cmd_token(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "sign-domain" => cmd_sign_domain(&args[1..]),
        "revoke" => cmd_revoke(&args[1..]),
        other => Err(ValidatorError::Config(format!(
            "unknown `keys` subcommand `{other}` (expected create | token | inspect | sign-domain | revoke)"
        ))),
    }
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn cmd_create(args: &[String]) -> Result<ExitCode, ValidatorError> {
    let out_path = PathBuf::from(flag_val(args, "--out").unwrap_or("validator-keys.json"));
    let kt_str = flag_val(args, "--key-type").unwrap_or("ed25519");
    let key_type = match kt_str {
        "ed25519" => KeyType::Ed25519,
        "secp256k1" => KeyType::Secp256k1,
        other => {
            return Err(ValidatorError::Config(format!(
                "invalid --key-type `{other}` (expected ed25519 or secp256k1)"
            )));
        }
    };
    let seed = Seed::random();
    let (pub_key, sec_key) = seed.derive_node_keypair(key_type)?;
    let kf = ValidatorKeyFile {
        key_type: kt_str.to_owned(),
        master_public_key: pub_key.to_base58(),
        master_public_key_hex: hex::encode_upper(pub_key.as_bytes()),
        master_seed: seed.to_base58(),
        master_secret_hex: hex::encode_upper(sec_key.as_secret_key().as_bytes()),
        manifest_sequence: 0,
        revoked: false,
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json_bytes = serde_json::to_vec_pretty(&kf)?;
    fs::write(&out_path, &json_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(0o600));
    }
    println!("Created validator master keyfile: {}", out_path.display());
    println!("  Master Public Key: {}", kf.master_public_key);
    println!("  Key Type:          {}", kf.key_type);
    println!(
        "  IMPORTANT: Keep {} offline and backed up securely.",
        out_path.display()
    );
    println!(
        "  Next: challenger keys token --keyfile {}",
        out_path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn load_keyfile(path: &str) -> Result<ValidatorKeyFile, ValidatorError> {
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(ValidatorError::from)
}

fn parse_master_keys(
    kf: &ValidatorKeyFile,
) -> Result<(KeyType, NodePublicKey, NodePrivateKey), ValidatorError> {
    let pub_bytes = hex::decode(&kf.master_public_key_hex)?;
    let pub_arr: [u8; 33] = pub_bytes
        .try_into()
        .map_err(|_| ValidatorError::Config("master_public_key_hex must be 33 bytes".to_owned()))?;
    let pub_key = NodePublicKey::from_bytes(pub_arr)?;
    let sec_bytes = hex::decode(&kf.master_secret_hex)?;
    let sec_arr: [u8; 32] = sec_bytes
        .try_into()
        .map_err(|_| ValidatorError::Config("master_secret_hex must be 32 bytes".to_owned()))?;
    let kt = match kf.key_type.as_str() {
        "ed25519" => KeyType::Ed25519,
        "secp256k1" => KeyType::Secp256k1,
        other => {
            return Err(ValidatorError::Config(format!(
                "unsupported key_type `{other}`"
            )));
        }
    };
    let sec_key = NodePrivateKey::from_bytes(sec_arr);
    Ok((kt, pub_key, sec_key))
}

/// Builds and signs a canonical `MNF\0` manifest (optionally with ephemeral key and domain).
pub fn build_signed_manifest(
    master_kt: KeyType,
    master_pub: &NodePublicKey,
    master_sec: &NodePrivateKey,
    ephemeral: Option<(KeyType, &NodePublicKey, &NodePrivateKey)>,
    seq: u32,
    domain: Option<&str>,
) -> Result<Vec<u8>, ValidatorError> {
    let mut obj = STObject::new();
    obj.set_u32(sf::SEQUENCE, seq)?;
    obj.set_vl(sf::PUBLIC_KEY, master_pub.as_bytes().to_vec())?;
    if let Some((_, eph_pub, _)) = ephemeral {
        obj.set_vl(sf::SIGNING_PUB_KEY, eph_pub.as_bytes().to_vec())?;
    }
    if let Some(dom) = domain {
        obj.set_vl(sf::DOMAIN, dom.as_bytes().to_vec())?;
    }
    let payload = serialize_for_signing(&obj)?;
    let master_sig = master_sec.sign_prefixed(master_kt, HashPrefix::Manifest, &[&payload])?;
    obj.set_vl(sf::MASTER_SIGNATURE, master_sig.as_bytes().to_vec())?;
    if let Some((eph_kt, _, eph_sec)) = ephemeral {
        let eph_sig = eph_sec.sign_prefixed(eph_kt, HashPrefix::Manifest, &[&payload])?;
        obj.set_vl(sf::SIGNATURE, eph_sig.as_bytes().to_vec())?;
    }
    Ok(serialize(&obj)?)
}

fn cmd_token(args: &[String]) -> Result<ExitCode, ValidatorError> {
    let path = flag_val(args, "--keyfile")
        .ok_or_else(|| ValidatorError::Config("--keyfile <PATH> is required".to_owned()))?;
    let mut kf = load_keyfile(path)?;
    if kf.revoked {
        return Err(ValidatorError::Config(
            "master key has been permanently revoked".to_owned(),
        ));
    }
    let seq = match flag_val(args, "--seq") {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| ValidatorError::Config(format!("invalid --seq `{s}`")))?,
        None => kf.manifest_sequence.saturating_add(1),
    };
    let domain = flag_val(args, "--domain");
    let (master_kt, master_pub, master_sec) = parse_master_keys(&kf)?;

    let eph_seed = Seed::random();
    let (eph_pub, eph_sec) = eph_seed.derive_node_keypair(KeyType::Secp256k1)?;
    let manifest_bytes = build_signed_manifest(
        master_kt,
        &master_pub,
        &master_sec,
        Some((KeyType::Secp256k1, &eph_pub, &eph_sec)),
        seq,
        domain,
    )?;

    let token_json = json!({
        "validation_secret_key": hex::encode_upper(eph_sec.as_secret_key().as_bytes()),
        "manifest": base64_encode(&manifest_bytes),
    });
    let token_b64 = base64_encode(token_json.to_string().as_bytes());

    kf.manifest_sequence = seq;
    fs::write(path, serde_json::to_vec_pretty(&kf)?)?;

    println!("Minted ephemeral validator token (manifest sequence #{seq}):");
    println!("  Master Public Key:    {}", master_pub.to_base58());
    println!("  Ephemeral Public Key: {}", eph_pub.to_base58());
    if let Some(d) = domain {
        println!("  Domain:               {d}");
    }
    println!("\n[validator_token]");
    for chunk in token_b64.as_bytes().chunks(72) {
        println!("{}", std::str::from_utf8(chunk).unwrap_or(""));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_inspect(args: &[String]) -> Result<ExitCode, ValidatorError> {
    let raw_str = flag_val(args, "--manifest")
        .ok_or_else(|| ValidatorError::Config("--manifest <HEX_OR_BASE64> is required".to_owned()))?
        .trim();
    let bytes = hex::decode(raw_str)
        .or_else(|_| base64_decode(raw_str))
        .map_err(|_| ValidatorError::Config("manifest must be valid hex or base64".to_owned()))?;
    let obj = deserialize_with_options(&bytes, false)?;
    let seq = obj.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let master_bytes = obj
        .get_vl(&sf::PUBLIC_KEY)
        .ok_or_else(|| ValidatorError::Config("manifest missing PublicKey".to_owned()))?;
    let master_arr: [u8; 33] = master_bytes
        .try_into()
        .map_err(|_| ValidatorError::Config("PublicKey must be 33 bytes".to_owned()))?;
    let master_pub = NodePublicKey::from_bytes(master_arr)?;
    let master_sig = obj
        .get_vl(&sf::MASTER_SIGNATURE)
        .ok_or_else(|| ValidatorError::Config("manifest missing MasterSignature".to_owned()))?;
    let payload = serialize_for_signing(&obj)?;
    let master_ok = master_pub.verify_prefixed(HashPrefix::Manifest, &[&payload], master_sig);

    let eph_info = if let Some(eph_bytes) = obj.get_vl(&sf::SIGNING_PUB_KEY) {
        let eph_arr: [u8; 33] = eph_bytes
            .try_into()
            .map_err(|_| ValidatorError::Config("SigningPubKey must be 33 bytes".to_owned()))?;
        let eph_pub = NodePublicKey::from_bytes(eph_arr)?;
        let eph_ok = obj
            .get_vl(&sf::SIGNATURE)
            .is_some_and(|sig| eph_pub.verify_prefixed(HashPrefix::Manifest, &[&payload], sig));
        Some((eph_pub.to_base58(), eph_ok))
    } else {
        None
    };
    let domain = obj
        .get_vl(&sf::DOMAIN)
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(ToOwned::to_owned);

    println!("Manifest Inspection:");
    println!(
        "  Sequence:          {seq}{}",
        if seq == u32::MAX { " (REVOKED)" } else { "" }
    );
    println!("  Master Public Key: {}", master_pub.to_base58());
    println!(
        "  Master Signature:  {}",
        if master_ok {
            "VALID ✓"
        } else {
            "INVALID ✗"
        }
    );
    if let Some((eph, ok)) = eph_info {
        println!("  Ephemeral Key:     {eph}");
        println!(
            "  Ephemeral Sig:     {}",
            if ok { "VALID ✓" } else { "INVALID ✗" }
        );
    }
    if let Some(d) = domain {
        println!("  Domain:            {d}");
    }
    Ok(if master_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn cmd_sign_domain(args: &[String]) -> Result<ExitCode, ValidatorError> {
    let path = flag_val(args, "--keyfile")
        .ok_or_else(|| ValidatorError::Config("--keyfile <PATH> is required".to_owned()))?;
    let domain = flag_val(args, "--domain")
        .ok_or_else(|| ValidatorError::Config("--domain <DOMAIN> is required".to_owned()))?;
    let kf = load_keyfile(path)?;
    let (master_kt, master_pub, master_sec) = parse_master_keys(&kf)?;
    let prefix = format!(
        "[domain-attestation-blob:{domain}:{}]",
        master_pub.to_base58()
    );
    let sig = master_sec.sign_prefixed(master_kt, HashPrefix::Manifest, &[prefix.as_bytes()])?;

    println!("# Add to https://{domain}/.well-known/xrp-ledger.toml");
    println!("[[VALIDATORS]]");
    println!("public_key = \"{}\"", master_pub.to_base58());
    println!("attestation = \"{}\"", hex::encode_upper(sig.as_bytes()));
    Ok(ExitCode::SUCCESS)
}

fn cmd_revoke(args: &[String]) -> Result<ExitCode, ValidatorError> {
    let path = flag_val(args, "--keyfile")
        .ok_or_else(|| ValidatorError::Config("--keyfile <PATH> is required".to_owned()))?;
    let mut kf = load_keyfile(path)?;
    let (master_kt, master_pub, master_sec) = parse_master_keys(&kf)?;
    let manifest_bytes =
        build_signed_manifest(master_kt, &master_pub, &master_sec, None, u32::MAX, None)?;
    kf.manifest_sequence = u32::MAX;
    kf.revoked = true;
    fs::write(path, serde_json::to_vec_pretty(&kf)?)?;

    println!("PERMANENT KEY REVOCATION MANIFEST (sequence = 0xFFFFFFFF):");
    println!("  Master Public Key: {}", master_pub.to_base58());
    println!(
        "  Manifest (hex):    {}",
        hex::encode_upper(&manifest_bytes)
    );
    println!("  Manifest (base64): {}", base64_encode(&manifest_bytes));
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn base64_decode(s: &str) -> Result<Vec<u8>, ()> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(());
    }
    let val = |b: u8| -> Result<u8, ()> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    };
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_sign_verify_and_revoke_roundtrip() {
        let seed = Seed::from_passphrase("test-validator-master");
        let (master_pub, master_sec) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
        let eph_seed = Seed::from_passphrase("test-validator-eph");
        let (eph_pub, eph_sec) = eph_seed.derive_node_keypair(KeyType::Secp256k1).unwrap();

        let manifest = build_signed_manifest(
            KeyType::Ed25519,
            &master_pub,
            &master_sec,
            Some((KeyType::Secp256k1, &eph_pub, &eph_sec)),
            1,
            Some("validator.example.com"),
        )
        .unwrap();
        let b64 = base64_encode(&manifest);
        assert_eq!(base64_decode(&b64).unwrap(), manifest);

        let obj = deserialize_with_options(&manifest, false).unwrap();
        let payload = serialize_for_signing(&obj).unwrap();
        assert!(master_pub.verify_prefixed(
            HashPrefix::Manifest,
            &[&payload],
            obj.get_vl(&sf::MASTER_SIGNATURE).unwrap()
        ));
        assert!(eph_pub.verify_prefixed(
            HashPrefix::Manifest,
            &[&payload],
            obj.get_vl(&sf::SIGNATURE).unwrap()
        ));

        let rev = build_signed_manifest(
            KeyType::Ed25519,
            &master_pub,
            &master_sec,
            None,
            u32::MAX,
            None,
        )
        .unwrap();
        let rev_obj = deserialize_with_options(&rev, false).unwrap();
        assert_eq!(rev_obj.get_u32(&sf::SEQUENCE), Some(u32::MAX));
    }
}
