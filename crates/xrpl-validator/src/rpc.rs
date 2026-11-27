//! Zero-dependency Tokio HTTP/1.1 `POST /` JSON-RPC admin server (`[port_rpc_admin_local]`).

use std::net::SocketAddr;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::error::{RpcError, ValidatorError};
use crate::node::ValidatorHandle;

const MAX_RPC_HEADER_BYTES: usize = 64 * 1024;
const MAX_RPC_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Binds the HTTP JSON-RPC listener on `bind_addr` and spawns its accept loop.
pub async fn spawn_rpc_server(
    bind_addr: SocketAddr,
    handle: ValidatorHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), ValidatorError> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let task = tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let h = handle.clone();
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                tokio::select! {
                                    biased;
                                    _ = conn_shutdown.changed() => {}
                                    () = handle_http_connection(stream, h) => {}
                                }
                            });
                        }
                        Err(e) => {
                            debug!(error = %e, "RPC accept error");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok((local_addr, task))
}

async fn handle_http_connection(mut stream: TcpStream, handle: ValidatorHandle) {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err((status, reason, msg)) => {
            let _ = write_http_response(&mut stream, status, reason, msg.as_bytes()).await;
            return;
        }
    };

    if !req.method.eq_ignore_ascii_case("POST") {
        let env = RpcError::bad_syntax("Only HTTP POST is supported.").into_envelope();
        let bytes = serde_json::to_vec(&env).unwrap_or_default();
        let _ = write_http_response(&mut stream, 405, "Method Not Allowed", &bytes).await;
        return;
    }

    let envelope = process_json_rpc_payload(&req.body, &handle).await;
    let resp_bytes = serde_json::to_vec(&envelope).unwrap_or_else(|_| {
        br#"{"result":{"status":"error","error":"internal","error_message":"serialize failed"}}"#
            .to_vec()
    });
    let _ = write_http_response(&mut stream, 200, "OK", &resp_bytes).await;
}

/// Parses a raw JSON-RPC request body, dispatches to [`ValidatorHandle`], and returns
/// the canonical `{"result": ...}` JSON envelope.
pub async fn process_json_rpc_payload(body: &[u8], handle: &ValidatorHandle) -> Value {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return RpcError::bad_syntax(format!("Invalid JSON: {e}")).into_envelope();
        }
    };

    let Some(obj) = parsed.as_object() else {
        return RpcError::bad_syntax("Request body must be a JSON object.").into_envelope();
    };

    let Some(method_val) = obj.get("method") else {
        return RpcError::command_missing("Missing command entry.").into_envelope();
    };
    let Some(method) = method_val.as_str() else {
        return RpcError::bad_syntax("Field 'method' must be a string.").into_envelope();
    };
    if method.is_empty() {
        return RpcError::command_missing("Missing command entry.").into_envelope();
    }

    let params = match obj.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                json!({})
            } else if arr.len() == 1 && arr[0].is_object() {
                arr[0].clone()
            } else {
                return RpcError::invalid_params(
                    "Field 'params' must be an array containing a single JSON object.",
                )
                .into_envelope();
            }
        }
        Some(Value::Object(_)) => obj["params"].clone(),
        Some(_) => {
            return RpcError::invalid_params("Field 'params' must be an array or object.")
                .into_envelope();
        }
    };

    match handle.call_rpc(method, params).await {
        Ok(result) => json!({ "result": result }),
        Err(err) => err.into_envelope(),
    }
}

struct HttpRequest {
    method: String,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<HttpRequest, (u16, &'static str, String)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;

    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() >= MAX_RPC_HEADER_BYTES {
            return Err((
                431,
                "Request Header Fields Too Large",
                "headers too large".to_owned(),
            ));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| (400, "Bad Request", e.to_string()))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF".to_owned()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "Bad Request", "invalid UTF-8 headers".to_owned()))?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "Bad Request", "empty request".to_owned()))?;
    let method = req_line
        .split_whitespace()
        .next()
        .ok_or_else(|| (400, "Bad Request", "missing HTTP method".to_owned()))?
        .to_owned();

    let mut content_len: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| (400, "Bad Request", "invalid Content-Length".to_owned()))?;
            }
        }
    }

    if content_len > MAX_RPC_BODY_BYTES {
        return Err((413, "Payload Too Large", "body too large".to_owned()));
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..need])
            .await
            .map_err(|e| (400, "Bad Request", e.to_string()))?;
        if n == 0 {
            return Err((400, "Bad Request", "truncated HTTP body".to_owned()));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Ok(HttpRequest { method, body })
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ValidatorConfig;
    use crate::node::ValidatorNode;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/validator_unit_tmp")
            .join(format!(
                "{}_{}_{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[tokio::test]
    async fn json_rpc_methods_and_error_codes_work() {
        let dir = temp_dir("rpc_unit");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        let running = ValidatorNode::start(cfg).await.unwrap();
        let h = running.handle();

        // Missing method -> commandMissing (47)
        let missing = process_json_rpc_payload(br#"{"params":[{}]}"#, &h).await;
        assert_eq!(missing["result"]["error"], "commandMissing");
        assert_eq!(missing["result"]["error_code"], 47);

        // Unknown method -> unknownCmd (32)
        let unk = process_json_rpc_payload(br#"{"method":"nope","params":[{}]}"#, &h).await;
        assert_eq!(unk["result"]["error"], "unknownCmd");
        assert_eq!(unk["result"]["error_code"], 32);

        // server_info & consensus_info
        let si = process_json_rpc_payload(br#"{"method":"server_info","params":[{}]}"#, &h).await;
        assert_eq!(si["result"]["status"], "success");
        assert_eq!(si["result"]["info"]["validated_ledger"]["seq"], 1);

        let ci =
            process_json_rpc_payload(br#"{"method":"consensus_info","params":[{}]}"#, &h).await;
        assert_eq!(ci["result"]["status"], "success");
        assert!(ci["result"]["info"]["proposers"].is_u64());

        // feature invalidParams (31) & badFeature (40)
        let f_bad_type =
            process_json_rpc_payload(br#"{"method":"feature","params":[{"feature":123}]}"#, &h)
                .await;
        assert_eq!(f_bad_type["result"]["error_code"], 31);

        let f_unk = process_json_rpc_payload(
            br#"{"method":"feature","params":[{"feature":"NoSuch"}]}"#,
            &h,
        )
        .await;
        assert_eq!(f_unk["result"]["error_code"], 40);

        let f_all = process_json_rpc_payload(br#"{"method":"feature","params":[{}]}"#, &h).await;
        assert_eq!(f_all["result"]["status"], "success");
        assert!(f_all["result"]["features"].as_object().unwrap().len() >= 96);

        // account_info actMalformed (35) & actNotFound (19) & Genesis success
        let a_bad = process_json_rpc_payload(
            br#"{"method":"account_info","params":[{"account":"bad"}]}"#,
            &h,
        )
        .await;
        assert_eq!(a_bad["result"]["error_code"], 35);

        let a_gen = process_json_rpc_payload(
            br#"{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}"#,
            &h,
        )
        .await;
        assert_eq!(a_gen["result"]["status"], "success");
        assert_eq!(
            a_gen["result"]["account_data"]["Balance"],
            "100000000000000000"
        );

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
