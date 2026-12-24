//! Minimal S3/Cloudflare R2 SigV4 object store client + local-filesystem backend.
//! Zero heavy AWS SDK dependencies — pure reqwest + hmac + sha2.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub enum ObjectStore {
    Local(PathBuf),
    R2(R2Client),
}

#[derive(Clone)]
pub struct R2Client {
    http: reqwest::Client,
    endpoint: String, // e.g. https://<account_id>.r2.cloudflarestorage.com
    bucket: String,
    access_key: String,
    secret_key: String,
}

impl R2Client {
    pub fn new(
        endpoint: String,
        bucket: String,
        access_key: String,
        secret_key: String,
    ) -> Result<Self, String> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(300))
                .build()
                .map_err(|e| format!("reqwest client: {e}"))?,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            bucket,
            access_key,
            secret_key,
        })
    }

    fn host_header(&self) -> String {
        self.endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_owned()
    }

    fn sign_headers(
        &self,
        method: &str,
        key: &str,
        payload_hash: &str,
    ) -> (String, String, String, String) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let (date_stamp, amz_date) = format_utc_timestamps(now);
        let host = self.host_header();
        let canonical_uri = format!("/{}/{}", self.bucket, key.trim_start_matches('/'));
        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/auto/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, b"auto");
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key
        );
        let url = format!("{}{}", self.endpoint, canonical_uri);
        (url, auth, amz_date, payload_hash.to_owned())
    }

    pub async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<(), String> {
        let payload_hash = sha256_hex(&body);
        let (url, auth, amz_date, hash_hdr) = self.sign_headers("PUT", key, &payload_hash);
        let resp = self
            .http
            .put(&url)
            .header("Authorization", auth)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", hash_hdr)
            .header("Content-Type", content_type)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("R2 PUT {key} failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("R2 PUT {key} HTTP {status}: {text}"));
        }
        Ok(())
    }

    pub async fn head_object(&self, key: &str) -> Result<bool, String> {
        let payload_hash = sha256_hex(b"");
        let (url, auth, amz_date, hash_hdr) = self.sign_headers("HEAD", key, &payload_hash);
        let resp = self
            .http
            .head(&url)
            .header("Authorization", auth)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", hash_hdr)
            .send()
            .await
            .map_err(|e| format!("R2 HEAD {key} failed: {e}"))?;
        if resp.status().is_success() {
            Ok(true)
        } else if resp.status().as_u16() == 404 {
            Ok(false)
        } else {
            Err(format!("R2 HEAD {key} HTTP {}", resp.status()))
        }
    }

    pub async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let payload_hash = sha256_hex(b"");
        let (url, auth, amz_date, hash_hdr) = self.sign_headers("GET", key, &payload_hash);
        let resp = self
            .http
            .get(&url)
            .header("Authorization", auth)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", hash_hdr)
            .send()
            .await
            .map_err(|e| format!("R2 GET {key} failed: {e}"))?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!("R2 GET {key} HTTP {}", resp.status()));
        }
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        Ok(Some(bytes.to_vec()))
    }
}

impl ObjectStore {
    pub async fn put(&self, key: &str, body: Vec<u8>, content_type: &str) -> Result<(), String> {
        match self {
            ObjectStore::Local(root) => {
                let path = local_path(root, key)?;
                if let Some(p) = path.parent() {
                    tokio::fs::create_dir_all(p)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let tmp = path.with_extension(format!(
                    "tmp.{}.{}",
                    std::process::id(),
                    TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                tokio::fs::write(&tmp, &body)
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::fs::rename(&tmp, &path)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            ObjectStore::R2(c) => c.put_object(key, body, content_type).await,
        }
    }

    pub async fn exists(&self, key: &str) -> Result<bool, String> {
        match self {
            ObjectStore::Local(root) => Ok(local_path(root, key)?.exists()),
            ObjectStore::R2(c) => c.head_object(key).await,
        }
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        match self {
            ObjectStore::Local(root) => {
                let p = local_path(root, key)?;
                if !p.exists() {
                    return Ok(None);
                }
                let bytes = tokio::fs::read(&p).await.map_err(|e| e.to_string())?;
                Ok(Some(bytes))
            }
            ObjectStore::R2(c) => c.get_object(key).await,
        }
    }
}

fn local_path(root: &Path, key: &str) -> Result<PathBuf, String> {
    if key.is_empty() || key.contains('\0') || key.contains('\\') {
        return Err(format!("invalid object key: {key:?}"));
    }
    let mut out = root.to_path_buf();
    let mut has_normal = false;
    for comp in Path::new(key).components() {
        match comp {
            Component::Normal(part) => {
                out.push(part);
                has_normal = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "invalid object key (disallowed path component): {key:?}"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!("invalid object key (no path components): {key:?}"));
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// Converts UNIX epoch seconds to `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC without external chrono dep.
fn format_utc_timestamps(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamp_formats_known_epoch() {
        let (d, dt) = format_utc_timestamps(0);
        assert_eq!(d, "19700101");
        assert_eq!(dt, "19700101T000000Z");

        // 2024-02-29T12:34:56Z (leap day)
        let (d2, dt2) = format_utc_timestamps(1709210096);
        assert_eq!(d2, "20240229");
        assert_eq!(dt2, "20240229T123456Z");
    }

    #[test]
    fn local_path_rejects_traversal_and_special_chars() {
        let root = Path::new("/tmp/archive-root");
        assert_eq!(
            local_path(root, "state_v3/manifest.json").unwrap(),
            root.join("state_v3").join("manifest.json")
        );
        for bad in [
            "../etc/passwd",
            "state_v3/../../escape",
            "/etc/passwd",
            "a\\b",
            "a\0b",
            "",
        ] {
            assert!(
                local_path(root, bad).is_err(),
                "expected key {bad:?} to be rejected"
            );
        }
    }
}
