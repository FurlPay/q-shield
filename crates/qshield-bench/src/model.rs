#![forbid(unsafe_code)]

//! Row/run data model shared by ingestion, comparison, validation and reporting.
//!
//! Every measured field is `Option`. A missing value stays `None` and is rendered
//! as `UNKNOWN` — never as `0.0`, never as another operation's value.

use serde::{Deserialize, Serialize};

/// Cryptographic family. Extensible by design: an unrecognised name is mapped by
/// ::`classify` to ::`AlgorithmClass::Unclassified`, which keeps flowing through
/// the pipeline instead of being dropped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AlgorithmClass {
    ClassicalEcdsa,
    ClassicalEd25519,
    LatticeSignatureMlDsa,
    HashSignatureSlhDsa,
    PostQuantumKemMlKem,
    HybridKeyExchange,
    Unclassified,
}

impl AlgorithmClass {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ClassicalEcdsa => "classical-ecdsa",
            Self::ClassicalEd25519 => "classical-ed25519",
            Self::LatticeSignatureMlDsa => "lattice-ml-dsa",
            Self::HashSignatureSlhDsa => "hash-slh-dsa",
            Self::PostQuantumKemMlKem => "pq-kem-ml-kem",
            Self::HybridKeyExchange => "hybrid-kx",
            Self::Unclassified => "unclassified",
        }
    }

    /// True when the class is a post-quantum or hybrid primitive.
    pub fn is_post_quantum(&self) -> bool {
        matches!(
            self,
            Self::LatticeSignatureMlDsa
                | Self::HashSignatureSlhDsa
                | Self::PostQuantumKemMlKem
                | Self::HybridKeyExchange
        )
    }
}

/// Classify a benchmark name. Pure string matching, no lookup table to fall
/// behind — new algorithms land in `Unclassified` and are still processed.
pub fn classify(benchmark: &str) -> AlgorithmClass {
    let lower = benchmark.to_lowercase();
    if lower.contains("x25519mlkem768") || lower.contains("x25519+mlkem") {
        AlgorithmClass::HybridKeyExchange
    } else if lower.contains("ml-kem") || lower.contains("mlkem") {
        AlgorithmClass::PostQuantumKemMlKem
    } else if lower.contains("ml-dsa") || lower.contains("mldsa") {
        AlgorithmClass::LatticeSignatureMlDsa
    } else if lower.contains("slh-dsa") || lower.contains("slhdsa") || lower.contains("sphincs") {
        AlgorithmClass::HashSignatureSlhDsa
    } else if lower.contains("ecdsa") || lower.contains("secp256k1") {
        AlgorithmClass::ClassicalEcdsa
    } else if lower.contains("ed25519") || lower.contains("eddsa") {
        AlgorithmClass::ClassicalEd25519
    } else {
        AlgorithmClass::Unclassified
    }
}

/// One measured (algorithm, operation) cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchRow {
    /// Fastest and slowest observation, when the source states them.
    #[serde(default)]
    pub min_us: Option<f64>,
    #[serde(default)]
    pub max_us: Option<f64>,
    /// Identity of the independent execution this row belongs to
    /// (a file name, or the original capture for a multi-run dataset).
    /// Comparison refuses to treat two rows with the same id as independent.
    #[serde(default)]
    pub run_id: Option<String>,
    /// Index of the independent process run when a source records several
    /// (a cross-run dataset). `None` for a single-capture source.
    #[serde(default)]
    pub run_index: Option<u32>,
    /// Individual timing observations, when the artifact actually contains
    /// them. `None` means the source published only summary statistics, and no
    /// significance may then be claimed.
    #[serde(default)]
    pub raw_samples_us: Option<Vec<f64>>,
    pub division: String,
    pub benchmark: String,
    pub operation: String,
    pub class: AlgorithmClass,
    pub samples: u32,
    pub median_us: Option<f64>,
    pub p95_us: Option<f64>,
    pub mean_us: Option<f64>,
    pub stddev_us: Option<f64>,
    pub ci95_low_us: Option<f64>,
    pub ci95_high_us: Option<f64>,
    pub throughput_ops_s: Option<f64>,
}

impl BenchRow {
    pub fn key(&self) -> String {
        // deliberately ignores run_index: comparisons are per operation, and a
        // multi-run source contributes its newest run to the shared key.
        format!("{}/{}/{}", self.division, self.benchmark, self.operation)
    }

    /// Recompute throughput from the documented definition: operations per
    /// second, derived from median latency. The harness itself derives it from
    /// the *mean* (see `qshield-bench/src/main.rs`), which this crate reports as
    /// a discrepancy rather than silently overwriting.
    pub fn derived_throughput_from_median(&self) -> Option<f64> {
        match self.median_us {
            Some(m) if m > 0.0 => Some(1_000_000.0 / m),
            _ => None,
        }
    }
}

/// Provenance captured at ingestion. Fields the file does not carry stay `None`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunProvenance {
    /// Human-readable CPU name when the capture states one.
    pub cpu: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub compiler: Option<String>,
    /// Compiler release, when stated.
    pub compiler_version: Option<String>,
    /// Optimization flags / profile as recorded by the harness.
    pub optimization: Option<String>,
    pub openssl_version: Option<String>,
    /// Version of the crypto crate under test, when stated.
    pub crypto_library_version: Option<String>,
    /// Benchmark framework that produced the numbers.
    pub framework: Option<String>,
    pub rustc_version: Option<String>,
    pub profile: Option<String>,
    pub warmup: Option<u64>,
    pub threads: Option<u32>,
    /// Samples per benchmark as declared by the source.
    pub samples: Option<u64>,
}

impl RunProvenance {
    /// Environment fields whose difference makes a cross-run comparison
    /// unsound. Arch, OS and compiler identity change the machine code; thread
    /// count changes the contention under which it runs.
    pub const MATERIAL_FIELDS: [&'static str; 8] = [
        "cpu",
        "arch",
        "os",
        "compiler",
        "compiler_version",
        "optimization",
        "openssl_version",
        "threads",
    ];

    fn get(&self, field: &str) -> Option<String> {
        match field {
            "cpu" => self.cpu.clone(),
            "arch" => self.arch.clone(),
            "os" => self.os.clone(),
            "compiler" => self.compiler.clone(),
            "compiler_version" => self.compiler_version.clone(),
            "optimization" => self.optimization.clone(),
            "openssl_version" => self.openssl_version.clone(),
            "threads" => self.threads.map(|t| t.to_string()),
            _ => None,
        }
    }

    /// Material environment differences between two runs. A field that either
    /// run does not state is reported as UNKNOWN, never as equal.
    pub fn differences(&self, other: &Self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for f in Self::MATERIAL_FIELDS {
            let (a, b) = (self.get(f), other.get(f));
            if a.is_none() && b.is_none() {
                continue;
            }
            if a != b {
                out.push(serde_json::json!({
                    "field": f,
                    "previous": a.unwrap_or_else(|| "UNKNOWN".to_string()),
                    "latest": b.unwrap_or_else(|| "UNKNOWN".to_string()),
                }));
            }
        }
        out
    }
}

/// A single ingested benchmark run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchRun {
    /// Unique id for THIS ingestion event: identifies one benchmark execution
    /// artifact. Never reused across ingestions.
    #[serde(default)]
    pub run_key: String,
    /// Identity of the underlying measurement. Several artifacts may share it
    /// (a curated dataset and the capture it was derived from); such rows are
    /// the same data and must never be compared against each other.
    #[serde(default)]
    pub measurement_id: String,
    /// sha256 of the wider artifact this file was derived from, when stated.
    #[serde(default)]
    pub parent_sha256: Option<String>,
    /// Individual timing observations, when the artifact actually contains them.
    /// Absent means the source published only summary statistics, and no
    /// significance claim may then be made.
    #[serde(default)]
    pub raw_samples_us: Option<Vec<f64>>,
    /// Records the document could not describe well enough to use, kept so the
    /// loss is visible instead of silent.
    #[serde(default)]
    pub dropped_records: Vec<String>,
    /// Independent executions the file records, when stated.
    #[serde(default)]
    pub declared_runs: Option<u32>,
    /// Timestamp of the original capture, when the file states one; otherwise
    /// the file modification time.
    #[serde(default)]
    pub capture_unix: u64,
    /// Stable deduplication identity: SHA-256 of the raw file bytes.
    pub source_sha256: String,
    /// Explicit run identifier when the file declares one.
    pub run_id: Option<String>,
    pub source_path: String,
    /// File modification time as Unix seconds (ingestion ordering).
    pub modified_unix: u64,
    /// Ingestion time as Unix seconds.
    pub ingested_unix: u64,
    /// `rust` | `cpp` | `unknown`
    pub source_format: String,
    pub provenance: RunProvenance,
    pub rows: Vec<BenchRow>,
    /// Non-fatal problems found while reading (e.g. a row with no median).
    pub warnings: Vec<String>,
}

impl BenchRun {
    /// Identity used for duplicate suppression: run id when present, else the hash.
    pub fn identity(&self) -> String {
        match &self.run_id {
            Some(id) if !id.is_empty() => format!("run-id:{id}"),
            _ => format!("sha256:{}", self.source_sha256),
        }
    }

    pub fn row(&self, key: &str) -> Option<&BenchRow> {
        self.rows.iter().find(|r| r.key() == key)
    }

    /// Operation keys this run shares with another, i.e. what can be compared.
    pub fn shared_keys(&self, other: &BenchRun) -> Vec<String> {
        let mine: std::collections::BTreeSet<String> = self.rows.iter().map(|r| r.key()).collect();
        other
            .rows
            .iter()
            .map(|r| r.key())
            .filter(|k| mine.contains(k))
            .collect()
    }
}
