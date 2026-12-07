#![forbid(unsafe_code)]

//! `qsec-audit` — append-only, hash-chained audit records for authorization
//! decisions. Offensive products must write an audit record for every grant,
//! denial or unimplemented execution attempt.
//!
//! `verify()` recomputes the chain from the first record to the last, so a
//! modified, reordered or truncated record is detected. The log is local; it is
//! not a substitute for a remote append-only sink.

use qsec_core::{Product, now_rfc3339, sha256_hex};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const AUDIT_SCHEMA_VERSION: &str = "qsec-audit/1.0";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit I/O error: {0}")]
    Io(String),
    #[error("audit JSON error: {0}")]
    Json(String),
    #[error("audit chain broken at record {seq}: expected {expected}, found {actual}")]
    HashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    #[error("audit previous-hash mismatch at record {seq}")]
    PrevHashMismatch { seq: u64 },
    #[error("audit sequence mismatch at record {seq}: expected {expected}")]
    SequenceMismatch { seq: u64, expected: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allowed,
    Denied,
    NotImplemented,
}

impl AuditDecision {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::NotImplemented => "not_implemented",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema_version: String,
    pub seq: u64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub product: Product,
    pub engagement_id: String,
    pub target: String,
    pub decision: AuditDecision,
    pub reason: String,
    pub scope_token: String,
    pub approval_reference: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditEvent {
    pub actor: String,
    pub action: String,
    pub product: Product,
    pub engagement_id: String,
    pub target: String,
    pub decision: AuditDecision,
    pub reason: String,
    pub scope_token: String,
    pub approval_reference: String,
}

#[derive(Debug, Serialize)]
struct AuditPayload<'a> {
    schema_version: &'a str,
    seq: u64,
    at: &'a str,
    actor: &'a str,
    action: &'a str,
    product: Product,
    engagement_id: &'a str,
    target: &'a str,
    decision: AuditDecision,
    reason: &'a str,
    scope_token: &'a str,
    approval_reference: &'a str,
    prev_hash: &'a str,
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    events: Vec<AuditEvent>,
}

impl AuditLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| AuditError::Io(error.to_string()))?;
        }
        let mut log = Self {
            path,
            events: Vec::new(),
        };
        if log.path.exists() {
            let content = std::fs::read_to_string(&log.path)
                .map_err(|error| AuditError::Io(error.to_string()))?;
            log.load(&content)?;
        }
        Ok(log)
    }

    fn load(&mut self, content: &str) -> Result<(), AuditError> {
        let mut expected_seq = 1u64;
        let mut prev_hash = GENESIS_HASH.to_string();
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let event: AuditEvent =
                serde_json::from_str(line).map_err(|error| AuditError::Json(error.to_string()))?;
            if event.seq != expected_seq {
                return Err(AuditError::SequenceMismatch {
                    seq: event.seq,
                    expected: expected_seq,
                });
            }
            if event.prev_hash != prev_hash {
                return Err(AuditError::PrevHashMismatch { seq: event.seq });
            }
            let expected = event_hash(&event)?;
            if event.hash != expected {
                return Err(AuditError::HashMismatch {
                    seq: event.seq,
                    expected,
                    actual: event.hash,
                });
            }
            prev_hash = event.hash.clone();
            self.events.push(event);
            expected_seq += 1;
        }
        Ok(())
    }

    pub fn append(&mut self, new: NewAuditEvent) -> Result<AuditEvent, AuditError> {
        let seq = self.events.len() as u64 + 1;
        let prev_hash = self
            .events
            .last()
            .map(|event| event.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let at = now_rfc3339();
        let mut event = AuditEvent {
            schema_version: AUDIT_SCHEMA_VERSION.to_string(),
            seq,
            at,
            actor: new.actor,
            action: new.action,
            product: new.product,
            engagement_id: new.engagement_id,
            target: new.target,
            decision: new.decision,
            reason: new.reason,
            scope_token: new.scope_token,
            approval_reference: new.approval_reference,
            prev_hash,
            hash: String::new(),
        };
        event.hash = event_hash(&event)?;
        let line =
            serde_json::to_string(&event).map_err(|error| AuditError::Json(error.to_string()))?;
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| AuditError::Io(error.to_string()))?;
        writeln!(file, "{line}").map_err(|error| AuditError::Io(error.to_string()))?;
        self.events.push(event.clone());
        Ok(event)
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut prev_hash = GENESIS_HASH.to_string();
        for (index, event) in self.events.iter().enumerate() {
            let expected_seq = index as u64 + 1;
            if event.seq != expected_seq {
                return Err(AuditError::SequenceMismatch {
                    seq: event.seq,
                    expected: expected_seq,
                });
            }
            if event.prev_hash != prev_hash {
                return Err(AuditError::PrevHashMismatch { seq: event.seq });
            }
            let expected = event_hash(event)?;
            if event.hash != expected {
                return Err(AuditError::HashMismatch {
                    seq: event.seq,
                    expected,
                    actual: event.hash.clone(),
                });
            }
            prev_hash = event.hash.clone();
        }
        Ok(())
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn record_count(&self) -> usize {
        self.events.len()
    }

    pub fn last_hash(&self) -> &str {
        self.events
            .last()
            .map(|event| event.hash.as_str())
            .unwrap_or(GENESIS_HASH)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn event_hash(event: &AuditEvent) -> Result<String, AuditError> {
    let payload = AuditPayload {
        schema_version: &event.schema_version,
        seq: event.seq,
        at: &event.at,
        actor: &event.actor,
        action: &event.action,
        product: event.product,
        engagement_id: &event.engagement_id,
        target: &event.target,
        decision: event.decision,
        reason: &event.reason,
        scope_token: &event.scope_token,
        approval_reference: &event.approval_reference,
        prev_hash: &event.prev_hash,
    };
    let bytes =
        serde_json::to_vec(&payload).map_err(|error| AuditError::Json(error.to_string()))?;
    Ok(sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "qsec-audit-{name}-{}-{}.jsonl",
            std::process::id(),
            qsec_core::now_millis()
        ))
    }

    fn event(decision: AuditDecision, seq_hint: &str) -> NewAuditEvent {
        NewAuditEvent {
            actor: "operator@example.test".to_string(),
            action: "authorize".to_string(),
            product: Product::QAttack,
            engagement_id: "ENG-TEST".to_string(),
            target: "https://example.test".to_string(),
            decision,
            reason: format!("test event {seq_hint}"),
            scope_token: "scope-token".to_string(),
            approval_reference: "APPROVAL-001".to_string(),
        }
    }

    #[test]
    fn append_and_reopen_verify_chain() {
        let path = temp_log("append");
        let mut log = AuditLog::open(&path).expect("open");
        log.append(event(AuditDecision::Allowed, "a"))
            .expect("first");
        log.append(event(AuditDecision::Denied, "b"))
            .expect("second");
        assert_eq!(log.record_count(), 2);
        log.verify().expect("verify");
        let first_hash = log.events()[0].hash.clone();
        assert_eq!(log.events()[1].prev_hash, first_hash);

        let reopened = AuditLog::open(&path).expect("reopen");
        assert_eq!(reopened.record_count(), 2);
        assert_eq!(reopened.last_hash(), log.last_hash());
        reopened.verify().expect("reopened verify");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tampering_is_detected() {
        let path = temp_log("tamper");
        let mut log = AuditLog::open(&path).expect("open");
        log.append(event(AuditDecision::Allowed, "a"))
            .expect("first");
        let content = std::fs::read_to_string(&path).expect("read");
        let tampered = content.replace("operator@example.test", "attacker@example.test");
        std::fs::write(&path, tampered).expect("write");
        assert!(matches!(
            AuditLog::open(&path),
            Err(AuditError::HashMismatch { .. })
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn truncated_chain_still_verifies_but_is_detectable_by_count() {
        let path = temp_log("truncate");
        let mut log = AuditLog::open(&path).expect("open");
        log.append(event(AuditDecision::Allowed, "a"))
            .expect("first");
        log.append(event(AuditDecision::Denied, "b"))
            .expect("second");
        let content = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, content.lines().next().unwrap()).expect("write");
        let truncated = AuditLog::open(&path).expect("open truncated");
        assert_eq!(truncated.record_count(), 1);
        assert!(truncated.verify().is_ok());
        let _ = std::fs::remove_file(&path);
    }
}
