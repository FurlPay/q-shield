#![forbid(unsafe_code)]

//! Directory monitoring, ingestion records, and duplicate suppression.
//!
//! Scanning is polling-based on purpose: no filesystem-notification crate is
//! needed, and a periodic scan also catches files written while the process was
//! down. Identity of a run is its content hash, so a re-written but identical
//! file is never ingested twice, and a genuinely new run is never missed.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::{BenchRun, RunProvenance};
use crate::parse::{self, BenchFormat, ParseOutcome};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// How a file is treated by the watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Part of the current comparison chain (latest vs previous).
    Current,
    /// Retained as history, excluded from the latest/previous pairing.
    Previous,
    /// Discovered in the directory but not in the comparison chain.
    Historical,
}

/// One file found in the watched directory.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceFile {
    pub path: PathBuf,
    pub name: String,
    pub modified_unix: u64,
    pub size: u64,
    pub role: Role,
}

/// Outcome of ingesting one file.
#[derive(Debug, Clone, PartialEq)]
pub enum IngestOutcome {
    /// Well-formed file that is simply not benchmark output. Not an alert.
    NotBenchmarks { path: String, reason: String },
    /// New content, parsed, stored.
    Ingested(BenchRun),
    /// Same hash as an already-ingested file.
    Duplicate { path: String, sha256: String },
    /// Unreadable or truncated; recorded, never guessed at.
    Rejected { path: String, reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IngestIndex {
    /// sha256 -> first path that produced it.
    pub by_hash: BTreeMap<String, String>,
    /// run identity -> path.
    pub by_identity: BTreeMap<String, String>,
}

impl IngestIndex {
    pub fn already_seen(&self, sha: &str, identity: &str) -> bool {
        self.by_hash.contains_key(sha) || self.by_identity.contains_key(identity)
    }

    fn remember(&mut self, run: &BenchRun) {
        self.by_hash
            .entry(run.source_sha256.clone())
            .or_insert_with(|| run.source_path.clone());
        self.by_identity
            .entry(run.identity())
            .or_insert_with(|| run.source_path.clone());
    }
}

/// Classification of a file name into its comparison role.
pub fn classify_role(name: &str, index: usize) -> Role {
    if name.contains("previous") {
        Role::Previous
    } else if index == 0 {
        Role::Current
    } else {
        Role::Historical
    }
}

/// Is this file a benchmark artifact we should ingest?
pub fn is_candidate(name: &str) -> bool {
    let lower = name.to_lowercase();
    let has_ext = lower.ends_with(".txt") || lower.ends_with(".json");
    has_ext
        && (lower.contains("bench")
            || lower.contains("global_results")
            || lower.contains("dataset-")
            || lower.contains("run"))
        && !lower.contains("history")
        && !lower.contains("comparison")
        && !lower.contains("validation")
        && !lower.contains("trends")
        && !lower.contains("report")
}

/// List candidate benchmark files in a directory, newest first.
pub fn scan_dir(dir: &Path) -> std::io::Result<Vec<SourceFile>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_candidate(&name) {
            continue;
        }
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        files.push(SourceFile {
            path: entry.path(),
            name,
            modified_unix,
            size: meta.len(),
            role: Role::Historical,
        });
    }
    files.sort_by(|a, b| {
        b.modified_unix
            .cmp(&a.modified_unix)
            .then_with(|| a.name.cmp(&b.name))
    });
    for (i, f) in files.iter_mut().enumerate() {
        f.role = classify_role(&f.name, i);
    }
    Ok(files)
}

/// Read a file completely. A read that cannot complete is an error, not a
/// partial document — half a benchmark table is worse than none.
pub fn read_complete(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    let expected = f.metadata()?.len();
    let mut buf = Vec::with_capacity(expected as usize);
    f.read_to_end(&mut buf)?;
    if buf.len() as u64 != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "short read: got {} of {expected} bytes (file still being written?)",
                buf.len()
            ),
        ));
    }
    Ok(buf)
}

/// Ingest one file, honouring the duplicate index.
pub fn ingest_file(
    path: &Path,
    index: &mut IngestIndex,
    ingested_unix: u64,
    override_run_id: Option<String>,
) -> IngestOutcome {
    ingest_file_with_env(path, index, ingested_unix, override_run_id, None)
}

/// As `ingest_file`, also folding the environment facts the artifact states
/// into `env`, so the manifest can describe the machine the data came from.
pub fn ingest_file_with_env(
    path: &Path,
    index: &mut IngestIndex,
    ingested_unix: u64,
    override_run_id: Option<String>,
    env: Option<&mut crate::parse::EnvironmentFacts>,
) -> IngestOutcome {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let bytes = match read_complete(path) {
        Ok(b) => b,
        Err(e) => {
            return IngestOutcome::Rejected {
                path: name,
                reason: format!("read failed: {e}"),
            };
        }
    };
    let sha = sha256_hex(&bytes);
    let mut run = match parse::parse(&bytes) {
        ParseOutcome::Complete(p) => p,
        ParseOutcome::Rejected { reason } => {
            return IngestOutcome::Rejected { path: name, reason };
        }
        ParseOutcome::NotBenchmarks { reason } => {
            return IngestOutcome::NotBenchmarks { path: name, reason };
        }
    };
    if let Some(env) = env {
        let header = parse::decode(&bytes);
        parse::absorb(env, &run.provenance, &header);
    }
    let run_id = override_run_id.or_else(|| run.run_id.clone());
    let identity = match &run_id {
        Some(id) if !id.is_empty() => format!("run-id:{id}"),
        _ => format!("sha256:{sha}"),
    };
    if index.already_seen(&sha, &identity) {
        return IngestOutcome::Duplicate {
            path: name,
            sha256: sha,
        };
    }

    let modified_unix = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let fmt: BenchFormat = run.format.clone();
    let provenance: RunProvenance = run.provenance.clone();
    let rows = std::mem::take(&mut run.rows);
    let warnings = std::mem::take(&mut run.warnings);

    // Measurement identity: what this file actually contains. Artifacts that
    // state a parent hash are the same data as that parent.
    let declared = run.declared_runs;
    let parent = run.parent_sha256.clone();
    let measurement_id = match (&parent, &run.measurement_id) {
        (Some(p), _) => format!("derived:{p}"),
        (None, Some(id)) if !id.is_empty() => format!("dataset:{id}"),
        _ => format!("artifact:{sha}"),
    };
    let capture_unix = run.capture_unix.unwrap_or(modified_unix);
    let run_key = format!("{}:{}:{}", measurement_id, sha, ingested_unix);

    let dropped = run.dropped_records.clone();
    let raw_samples_us = run
        .rows
        .iter()
        .find_map(|r| r.raw_samples_us.clone())
        .filter(|s| !s.is_empty());
    let record = BenchRun {
        raw_samples_us,
        dropped_records: dropped,
        run_key,
        measurement_id,
        parent_sha256: parent,
        declared_runs: declared,
        capture_unix,
        source_sha256: sha.clone(),
        run_id: run_id.clone(),
        source_path: name.clone(),
        modified_unix,
        ingested_unix,
        source_format: fmt.id().to_string(),
        provenance,
        rows,
        warnings,
    };
    index.remember(&record);
    IngestOutcome::Ingested(record)
}
