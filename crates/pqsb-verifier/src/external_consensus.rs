#![forbid(unsafe_code)]

//! External Bitcoin Core (`bitcoind`) & `libbitcoinconsensus` (`qsb_verify`) Integration Harness.
//!
//! Strictly separates external consensus binaries from Q-SHIELD's internal pure-Rust Script VM:
//! never mocks or synthesizes external validation results when binaries are absent.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExternalBackendStatus {
    Available(String),
    Missing {
        binary_names: Vec<String>,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalConsensusProbe {
    pub bitcoind: ExternalBackendStatus,
    pub bitcoin_cli: ExternalBackendStatus,
    pub qsb_verify_libbitcoinconsensus: ExternalBackendStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExternalConsensusOutcome {
    Accepted {
        backend: String,
    },
    Rejected {
        backend: String,
        detail: String,
    },
    Blocked {
        missing_dependencies: Vec<String>,
        reason: String,
    },
}

fn find_in_path(candidates: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for cand in candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Probes external Bitcoin Core and `PQSB-main` `libbitcoinconsensus` (`qsb_verify`) binaries.
/// Uses OS-aware `.exe` resolution on Windows (`F-05`).
pub fn probe_external_consensus(repo_root: Option<&Path>) -> ExternalConsensusProbe {
    let bd_names: &[&str] = if cfg!(windows) {
        &["bitcoind.exe", "bitcoind"]
    } else {
        &["bitcoind"]
    };
    let cli_names: &[&str] = if cfg!(windows) {
        &["bitcoin-cli.exe", "bitcoin-cli"]
    } else {
        &["bitcoin-cli"]
    };
    let qv_names: &[&str] = if cfg!(windows) {
        &["qsb_verify.exe", "qsb_verify"]
    } else {
        &["qsb_verify"]
    };

    let bitcoind = match find_in_path(bd_names) {
        Some(p) => ExternalBackendStatus::Available(p.display().to_string()),
        None => ExternalBackendStatus::Missing {
            binary_names: bd_names.iter().map(|s| s.to_string()).collect(),
            reason: "bitcoind not found in PATH".into(),
        },
    };
    let bitcoin_cli = match find_in_path(cli_names) {
        Some(p) => ExternalBackendStatus::Available(p.display().to_string()),
        None => ExternalBackendStatus::Missing {
            binary_names: cli_names.iter().map(|s| s.to_string()).collect(),
            reason: "bitcoin-cli not found in PATH".into(),
        },
    };

    let mut qv_found = find_in_path(qv_names);
    if qv_found.is_none()
        && let Some(root) = repo_root
    {
        for rel in [
            "../PQSB-main/PQSB-main/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify",
            "../PQSB-main/PQSB-main/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify.exe",
        ] {
            let cand = root.join(rel);
            if cand.is_file() {
                qv_found = Some(cand);
                break;
            }
        }
    }
    let qsb_verify_libbitcoinconsensus = match qv_found {
        Some(p) => ExternalBackendStatus::Available(p.display().to_string()),
        None => ExternalBackendStatus::Missing {
            binary_names: qv_names.iter().map(|s| s.to_string()).collect(),
            reason: "qsb_verify (Rust libbitcoinconsensus wrapper) not built or not in PATH".into(),
        },
    };

    ExternalConsensusProbe {
        bitcoind,
        bitcoin_cli,
        qsb_verify_libbitcoinconsensus,
    }
}

/// Validates a spend transaction using external `qsb_verify` (`libbitcoinconsensus`) if built;
/// otherwise returns `ExternalConsensusOutcome::Blocked` without simulating consensus acceptance.
pub fn validate_via_qsb_verify(
    repo_root: Option<&Path>,
    spend_hex: &str,
    prevout_spk_hex: &str,
    amount_sat: i64,
    flags: u32,
) -> ExternalConsensusOutcome {
    let probe = probe_external_consensus(repo_root);
    let bin = match probe.qsb_verify_libbitcoinconsensus {
        ExternalBackendStatus::Available(path) => path,
        ExternalBackendStatus::Missing {
            binary_names,
            reason,
        } => {
            return ExternalConsensusOutcome::Blocked {
                missing_dependencies: binary_names,
                reason,
            };
        }
    };

    let input_line = format!(
        "{{\"tx\":\"{spend_hex}\",\"index\":0,\"scriptPubKey\":\"{prevout_spk_hex}\",\"amount\":{amount_sat},\"flags\":{flags}}}\n"
    );
    match Command::new(&bin)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(mut child) => {
            use std::io::Write;
            if let Some(mut sin) = child.stdin.take() {
                let _ = sin.write_all(input_line.as_bytes());
            }
            match child.wait_with_output() {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if out.status.success() && stdout.contains("\"ok\":true") {
                        ExternalConsensusOutcome::Accepted {
                            backend: format!("libbitcoinconsensus ({bin})"),
                        }
                    } else {
                        ExternalConsensusOutcome::Rejected {
                            backend: format!("libbitcoinconsensus ({bin})"),
                            detail: stdout,
                        }
                    }
                }
                Err(e) => ExternalConsensusOutcome::Blocked {
                    missing_dependencies: vec![bin],
                    reason: format!("failed reading qsb_verify output: {e}"),
                },
            }
        }
        Err(e) => ExternalConsensusOutcome::Blocked {
            missing_dependencies: vec![bin],
            reason: format!("failed spawning qsb_verify: {e}"),
        },
    }
}
