//! Pluggable external XRPL client adapter (`--exec`) and N-way differential matrix runner.
//!
//! Any XRPL client implementation (Rust, Go, Zig, C++, TypeScript, Python) can run against
//! Pitwall fixtures by implementing the `exec-response-v1` stdin/stdout JSON contract:
//! read one `fixture-v1` JSON object from `stdin`, execute `tx_blob` against `pre_state`,
//! and write one `ExecResponse` JSON object to `stdout`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::PitwallError;
use crate::repro::{
    compare_exec_response, eval_builtin, load_reproducer, ExecResponse, ReplayOutcome, TxReproducer,
};

/// A client under test in [`run_matrix`] or [`verify_dir_with_client`].
#[derive(Debug, Clone)]
pub enum ClientTarget {
    /// Challenger's built-in `xrpl-tx-engine`.
    Builtin {
        /// Display name (e.g. `"challenger"`).
        name: String,
    },
    /// Any external client command speaking the `exec-response-v1` stdin/stdout JSON protocol.
    External {
        /// Display name (e.g. `"my-go-xrpl"`).
        name: String,
        /// Shell command invoked via `sh -c <cmd>`.
        cmd: String,
    },
}

impl ClientTarget {
    /// Display name of this client.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Builtin { name } | Self::External { name, .. } => name,
        }
    }

    /// Parses a `--client` CLI spec: `"builtin"` (or `"challenger"`) or `"name=<cmd>"`.
    pub fn parse_spec(spec: &str) -> Result<Self, PitwallError> {
        if spec == "builtin" || spec == "challenger" {
            return Ok(Self::Builtin {
                name: "challenger".to_string(),
            });
        }
        let Some((name, cmd)) = spec.split_once('=') else {
            return Err(PitwallError::InvalidArg(format!(
                "invalid --client spec `{spec}` (expected `builtin` or `name=<command>`)"
            )));
        };
        if name.trim().is_empty() || cmd.trim().is_empty() {
            return Err(PitwallError::InvalidArg(format!(
                "invalid --client spec `{spec}`: name and command must be non-empty"
            )));
        }
        Ok(Self::External {
            name: name.trim().to_string(),
            cmd: cmd.trim().to_string(),
        })
    }

    /// Evaluates `repro` using this client and compares the result byte-for-byte against `rippled`.
    pub fn evaluate(&self, repro: &TxReproducer) -> Result<ReplayOutcome, PitwallError> {
        let resp = match self {
            Self::Builtin { .. } => eval_builtin(repro)?,
            Self::External { cmd, .. } => eval_with_external_cmd(cmd, repro)?,
        };
        compare_exec_response(repro, &resp)
    }
}

/// Runs an external client adapter command (`sh -c <cmd>`), piping `repro` as JSON to `stdin`
/// and parsing an [`ExecResponse`] JSON object from `stdout`.
pub fn eval_with_external_cmd(
    cmd: &str,
    repro: &TxReproducer,
) -> Result<ExecResponse, PitwallError> {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let payload = serde_json::to_vec(repro)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }

    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(PitwallError::Rpc(format!(
            "external client `{cmd}` exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }

    let resp: ExecResponse = serde_json::from_slice(&output.stdout).map_err(|e| {
        let stdout_preview = String::from_utf8_lossy(&output.stdout);
        PitwallError::Rpc(format!(
            "invalid ExecResponse JSON from `{cmd}`: {e} (stdout: {})",
            stdout_preview.chars().take(200).collect::<String>()
        ))
    })?;
    Ok(resp)
}

/// Verifies every `.json` fixture in `target` (file or directory) against `client`.
pub fn verify_dir_with_client(
    target: &Path,
    client: &ClientTarget,
) -> Result<Vec<(PathBuf, ReplayOutcome)>, PitwallError> {
    let paths = collect_fixture_paths(target)?;
    let mut results = Vec::with_capacity(paths.len());
    for path in paths {
        let repro = load_reproducer(&path)?;
        let outcome = client.evaluate(&repro)?;
        results.push((path, outcome));
    }
    Ok(results)
}

/// Single row of an N-way differential [`MatrixReport`].
#[derive(Debug, Clone)]
pub struct MatrixRow {
    /// Fixture provenance label.
    pub label: String,
    /// Fixture path on disk.
    pub path: PathBuf,
    /// Per-client outcome (in the same order as `MatrixReport::client_names`).
    pub outcomes: Vec<ReplayOutcome>,
}

/// Full N-way multi-client conformance matrix across a corpus directory.
#[derive(Debug, Clone)]
pub struct MatrixReport {
    /// Client names (column headers).
    pub client_names: Vec<String>,
    /// Per-fixture rows.
    pub rows: Vec<MatrixRow>,
}

impl MatrixReport {
    /// Returns `(passed, total)` for client column `col`.
    #[must_use]
    pub fn client_score(&self, col: usize) -> (usize, usize) {
        let total = self.rows.len();
        let passed = self
            .rows
            .iter()
            .filter(|r| r.outcomes.get(col).is_some_and(|o| o.matched))
            .count();
        (passed, total)
    }

    /// Returns `true` iff every client passed every fixture.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.rows
            .iter()
            .all(|r| r.outcomes.iter().all(|o| o.matched))
    }

    /// Renders a GitHub-flavored Markdown compatibility matrix table.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("| Fixture | rippled |");
        for name in &self.client_names {
            out.push_str(&format!(" {name} |"));
        }
        out.push('\n');
        out.push_str("|---|---|");
        for _ in &self.client_names {
            out.push_str("---|");
        }
        out.push('\n');
        for row in &self.rows {
            let expected = row
                .outcomes
                .first()
                .map_or("?", |o| o.expected_ter.as_str());
            out.push_str(&format!("| `{}` | `{}` |", row.label, expected));
            for o in &row.outcomes {
                if o.matched {
                    out.push_str(" PASS |");
                } else {
                    out.push_str(&format!(" FAIL (`{}`) |", o.actual_ter));
                }
            }
            out.push('\n');
        }
        out.push_str("| **Total** | **ref** |");
        for col in 0..self.client_names.len() {
            let (p, t) = self.client_score(col);
            let pct = if t == 0 {
                100.0
            } else {
                (p as f64) * 100.0 / (t as f64)
            };
            out.push_str(&format!(" **{p}/{t} ({pct:.1}%)** |"));
        }
        out.push('\n');
        out
    }
}

/// Runs every fixture in `target` across all `clients` and builds an N-way [`MatrixReport`].
pub fn run_matrix(target: &Path, clients: &[ClientTarget]) -> Result<MatrixReport, PitwallError> {
    if clients.is_empty() {
        return Err(PitwallError::InvalidArg(
            "matrix requires at least one --client".into(),
        ));
    }
    let paths = collect_fixture_paths(target)?;
    let mut rows = Vec::with_capacity(paths.len());
    for path in paths {
        let repro = load_reproducer(&path)?;
        let mut outcomes = Vec::with_capacity(clients.len());
        for client in clients {
            outcomes.push(client.evaluate(&repro)?);
        }
        rows.push(MatrixRow {
            label: repro.label,
            path,
            outcomes,
        });
    }
    Ok(MatrixReport {
        client_names: clients.iter().map(|c| c.name().to_string()).collect(),
        rows,
    })
}

fn collect_fixture_paths(target: &Path) -> Result<Vec<PathBuf>, PitwallError> {
    let mut paths = Vec::new();
    if target.is_file() {
        paths.push(target.to_path_buf());
    } else if target.is_dir() {
        for entry in fs::read_dir(target)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                paths.push(path);
            }
        }
    }
    paths.sort();
    Ok(paths)
}
