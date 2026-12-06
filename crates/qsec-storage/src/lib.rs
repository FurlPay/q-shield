#![forbid(unsafe_code)]

//! `qsec-storage` — append-only JSONL storage with a SHA-256 hash chain.
//!
//! Every record contains its sequence number, the previous record hash and its
//! own hash over `(previous_hash, finding)`. Deleting, reordering or editing a
//! record breaks verification. The store is intentionally simple and
//! dependency-free; it is suitable for a CI runner or a single-writer service.
//!
//! Concurrency contract: one writer per store file. Multi-writer operation
//! requires an external lock and is not provided here.

use qsec_core::sha256_hex;
use qsec_findings::{Finding, FindingError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    #[error("store I/O error: {0}")]
    Io(String),
    #[error("store JSON error at line {line}: {message}")]
    Json { line: usize, message: String },
    #[error("store chain error at line {line}: {message}")]
    Chain { line: usize, message: String },
    #[error("finding validation failed for '{id}': {message}")]
    InvalidFinding { id: String, message: String },
    #[error("store sequence overflow")]
    SequenceOverflow,
}

impl From<FindingError> for StoreError {
    fn from(error: FindingError) -> Self {
        Self::InvalidFinding {
            id: "unknown".to_string(),
            message: error.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub hash: String,
    pub finding: Finding,
}

#[derive(Debug, Clone)]
pub struct JsonlStore {
    path: PathBuf,
    records: Vec<StoredRecord>,
    last_hash: String,
}

impl JsonlStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| StoreError::Io(error.to_string()))?;
        }
        let mut store = Self {
            path,
            records: Vec::new(),
            last_hash: GENESIS_HASH.to_string(),
        };
        if store.path.exists() {
            let content = std::fs::read_to_string(&store.path)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            store.load_content(&content)?;
        }
        Ok(store)
    }

    fn load_content(&mut self, content: &str) -> Result<(), StoreError> {
        for (index, line) in content.lines().enumerate() {
            let line_number = index + 1;
            if line.trim().is_empty() {
                continue;
            }
            let record: StoredRecord =
                serde_json::from_str(line).map_err(|error| StoreError::Json {
                    line: line_number,
                    message: error.to_string(),
                })?;
            let expected_seq = self.records.len() as u64 + 1;
            if record.seq != expected_seq {
                return Err(StoreError::Chain {
                    line: line_number,
                    message: format!("expected sequence {expected_seq}, found {}", record.seq),
                });
            }
            if record.prev_hash != self.last_hash {
                return Err(StoreError::Chain {
                    line: line_number,
                    message: "previous hash does not match the preceding record".to_string(),
                });
            }
            let expected_hash = record_hash(&record.prev_hash, &record.finding)?;
            if record.hash != expected_hash {
                return Err(StoreError::Chain {
                    line: line_number,
                    message: "record hash does not match its contents".to_string(),
                });
            }
            self.last_hash = record.hash.clone();
            self.records.push(record);
        }
        Ok(())
    }

    pub fn append(&mut self, finding: &Finding) -> Result<(), StoreError> {
        finding
            .validate()
            .map_err(|error| StoreError::InvalidFinding {
                id: finding.id.clone(),
                message: error.to_string(),
            })?;
        let seq = (self.records.len() as u64)
            .checked_add(1)
            .ok_or(StoreError::SequenceOverflow)?;
        let prev_hash = self.last_hash.clone();
        let hash = record_hash(&prev_hash, finding)?;
        let record = StoredRecord {
            seq,
            prev_hash,
            hash: hash.clone(),
            finding: finding.clone(),
        };
        let line = serde_json::to_string(&record).map_err(|error| StoreError::Json {
            line: self.records.len() + 1,
            message: error.to_string(),
        })?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| StoreError::Io(error.to_string()))?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|error| StoreError::Io(error.to_string()))?;
        self.last_hash = hash;
        self.records.push(record);
        Ok(())
    }

    /// Recompute the entire chain from disk, detecting external modification.
    pub fn verify(&self) -> Result<(), StoreError> {
        let mut previous = GENESIS_HASH.to_string();
        for (index, record) in self.records.iter().enumerate() {
            let line_number = index + 1;
            if record.seq != line_number as u64 {
                return Err(StoreError::Chain {
                    line: line_number,
                    message: "sequence number is not contiguous".to_string(),
                });
            }
            if record.prev_hash != previous {
                return Err(StoreError::Chain {
                    line: line_number,
                    message: "previous hash does not match".to_string(),
                });
            }
            let expected = record_hash(&record.prev_hash, &record.finding)?;
            if record.hash != expected {
                return Err(StoreError::Chain {
                    line: line_number,
                    message: "record hash does not match".to_string(),
                });
            }
            previous = record.hash.clone();
        }
        Ok(())
    }

    /// Latest version of every finding, keyed by ID. Returns values ordered by
    /// finding ID for deterministic reports.
    pub fn latest_findings(&self) -> Vec<Finding> {
        let mut latest: BTreeMap<String, &Finding> = BTreeMap::new();
        for record in &self.records {
            latest.insert(record.finding.id.clone(), &record.finding);
        }
        latest.into_values().cloned().collect()
    }

    pub fn get_latest(&self, id: &str) -> Option<&Finding> {
        self.records
            .iter()
            .rev()
            .find(|record| record.finding.id == id)
            .map(|record| &record.finding)
    }

    /// All versions of a finding in insertion order.
    pub fn history(&self, id: &str) -> Vec<&Finding> {
        self.records
            .iter()
            .filter(|record| record.finding.id == id)
            .map(|record| &record.finding)
            .collect()
    }

    /// Latest finding with a matching fingerprint, used for deduplication.
    pub fn find_latest_by_fingerprint(&self, fingerprint: &str) -> Option<&Finding> {
        self.records
            .iter()
            .rev()
            .find(|record| record.finding.fingerprint == fingerprint)
            .map(|record| &record.finding)
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }
}

fn record_hash(previous_hash: &str, finding: &Finding) -> Result<String, StoreError> {
    let canonical = serde_json::to_string(finding).map_err(|error| StoreError::Json {
        line: 0,
        message: error.to_string(),
    })?;
    Ok(sha256_hex(
        format!("{previous_hash}|{canonical}").as_bytes(),
    ))
}

/// Convenience helper for new stores that need a human-readable creation marker.
#[cfg(test)]
mod tests {
    use super::*;
    use qsec_core::{AssetCriticality, Confidence, Product, QuantumRisk, Severity};
    use qsec_evidence::Evidence;
    use qsec_findings::{AssetKind, AssetRef};

    fn temp_store_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "qsec-store-{name}-{}-{}.jsonl",
            std::process::id(),
            qsec_core::now_millis()
        ))
    }

    fn finding(rule: &str, file: &str) -> Finding {
        let evidence = Evidence::from_snippet(
            qsec_evidence::EvidenceKind::FileSnippet,
            file,
            "line 1",
            "secp256k1.sign(message, key)",
        )
        .expect("evidence");
        Finding::new(
            Product::QShield,
            "qshield-crypto",
            rule,
            "secp256k1 usage",
            "cryptographic",
            AssetRef::new(AssetKind::SourceFile, file).with_criticality(AssetCriticality::High),
            Severity::High,
            Confidence::High,
            QuantumRisk::ShorBroken,
            "description",
            "impact",
            "remediation",
            "ENG-001",
        )
        .with_location(file, 1, 1, "secp256k1.sign(message, key)")
        .with_evidence(evidence)
    }

    #[test]
    fn append_reopen_and_verify() {
        let path = temp_store_path("append");
        let _ = std::fs::remove_file(&path);
        {
            let mut store = JsonlStore::open(&path).expect("open");
            store.append(&finding("R-1", "a.ts")).expect("append 1");
            store.append(&finding("R-2", "b.ts")).expect("append 2");
            assert_eq!(store.record_count(), 2);
            assert_eq!(store.latest_findings().len(), 2);
            store.verify().expect("chain");
        }
        let reopened = JsonlStore::open(&path).expect("reopen");
        assert_eq!(reopened.record_count(), 2);
        reopened.verify().expect("chain after reopen");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn external_tampering_is_detected_on_open() {
        let path = temp_store_path("tamper");
        let _ = std::fs::remove_file(&path);
        {
            let mut store = JsonlStore::open(&path).expect("open");
            store.append(&finding("R-1", "a.ts")).expect("append");
        }
        let content = std::fs::read_to_string(&path).expect("read");
        let tampered = content.replace("secp256k1 usage", "benign usage");
        std::fs::write(&path, tampered).expect("write");
        assert!(matches!(
            JsonlStore::open(&path),
            Err(StoreError::Chain { .. })
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn history_and_latest_version_are_available() {
        let path = temp_store_path("history");
        let _ = std::fs::remove_file(&path);
        let mut store = JsonlStore::open(&path).expect("open");
        let mut first = finding("R-1", "a.ts");
        store.append(&first).expect("append");
        first
            .transition(
                qsec_core::FindingStatus::Triaged,
                "analyst",
                "reviewed",
                "2026-12-06T19:00:00Z",
            )
            .expect("triage");
        store.append(&first).expect("append update");
        assert_eq!(store.history(&first.id).len(), 2);
        assert_eq!(
            store.get_latest(&first.id).expect("latest").status,
            qsec_core::FindingStatus::Triaged
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn invalid_finding_is_rejected_before_write() {
        let path = temp_store_path("invalid");
        let _ = std::fs::remove_file(&path);
        let mut store = JsonlStore::open(&path).expect("open");
        let mut bad = finding("R-1", "a.ts");
        bad.status = qsec_core::FindingStatus::Verified;
        assert!(matches!(
            store.append(&bad),
            Err(StoreError::InvalidFinding { .. })
        ));
        assert_eq!(store.record_count(), 0);
        let _ = std::fs::remove_file(&path);
    }
}
