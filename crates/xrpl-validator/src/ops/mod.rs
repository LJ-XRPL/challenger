//! Operator tooling subcommands (`challenger doctor | keys | watch | shadow | amendments | snapshot | upgrade`).

pub mod amendments;
pub mod doctor;
pub mod keys;
pub mod shadow;
pub mod snapshot;
pub mod upgrade;
pub mod watch;

use std::process::ExitCode;
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::ValidatorError;

/// Dispatches an operator tooling subcommand (`doctor`, `keys`, `watch`, `shadow`,
/// `amendments`, `snapshot`, `upgrade`).
pub async fn run_ops_subcommand(sub: &str, args: &[String]) -> ExitCode {
    let res = match sub {
        "doctor" => doctor::run(args).await,
        "keys" => keys::run(args),
        "watch" => watch::run(args).await,
        "shadow" => shadow::run(args).await,
        "amendments" => amendments::run(args).await,
        "snapshot" => snapshot::run(args),
        "upgrade" => upgrade::run(args).await,
        other => Err(ValidatorError::Config(format!(
            "unknown operator subcommand `{other}`"
        ))),
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("challenger {sub} error: {e}");
            ExitCode::from(1)
        }
    }
}

const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Returns the value immediately following `flag` in `args`, if present.
pub(crate) fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

/// Parses an optional `u64` CLI flag value, returning `ValidatorError::Config` if malformed.
pub(crate) fn flag_u64(args: &[String], flag: &str) -> Result<Option<u64>, ValidatorError> {
    match flag_val(args, flag) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| ValidatorError::Config(format!("invalid {flag} value `{raw}`"))),
    }
}

/// Minimal zero-external-HTTP-client async HTTP/HTTPS request helper shared by operator tools.
pub(crate) async fn http_request(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    req_timeout: Duration,
) -> Result<(u16, Vec<u8>), ValidatorError> {
    let body_str = body
        .map(|b| {
            std::str::from_utf8(b).map_err(|e| {
                ValidatorError::Config(format!("HTTP request body is not valid UTF-8: {e}"))
            })
        })
        .transpose()?;
    let (status, resp_body) = xrpl_overlay::http::http_request(
        method,
        url,
        body_str,
        extra_headers,
        req_timeout,
        MAX_HTTP_RESPONSE_BYTES,
    )
    .await
    .map_err(ValidatorError::Startup)?;
    Ok((status, resp_body.into_bytes()))
}

/// Calls a `rippled` / `challenger` JSON-RPC endpoint and returns the parsed `"result"` JSON object.
pub(crate) async fn json_rpc_call(
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, ValidatorError> {
    let body = serde_json::to_vec(&json!({ "method": method, "params": [params] }))?;
    let (status, resp_body) = http_request(
        "POST",
        url,
        Some(&body),
        &[("Content-Type", "application/json")],
        Duration::from_secs(10),
    )
    .await?;
    if status >= 400 {
        return Err(ValidatorError::Startup(format!(
            "RPC {method} returned HTTP {status}"
        )));
    }
    let parsed: Value = serde_json::from_slice(&resp_body)?;
    let result = parsed
        .get("result")
        .cloned()
        .ok_or_else(|| ValidatorError::Startup(format!("missing `result` in RPC {method}")))?;
    if result.get("status").and_then(Value::as_str) == Some("error")
        || result.get("error").is_some()
    {
        let err = result
            .get("error_message")
            .or_else(|| result.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        return Err(ValidatorError::Startup(format!(
            "RPC {method} error: {err}"
        )));
    }
    Ok(result)
}
