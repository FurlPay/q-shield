use crate::patterns::{PATTERNS, PATTERNSET_VERSION};
use crate::rules::{CryptoRule, RULES, RULESET_VERSION};

pub mod patterns;
pub mod rules;
use qsec_core::{QuantumRisk, Severity, now_millis, now_rfc3339};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const SCAN_SCHEMA_VERSION: &str = "qshield-scan/1.0";

const DEFAULT_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "sol", "go", "py", "rb", "java", "kt", "kts",
    "swift", "c", "h", "cc", "cpp", "cxx", "hpp", "cs", "php", "scala", "toml", "yaml", "yml",
    "json", "tf", "tfvars", "sh", "ps1", "sql",
];

const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "coverage",
    "results",
    "qshield-data",
    ".pytest_cache",
];

const DEFAULT_SKIP_FILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "composer.lock",
    "gemfile.lock",
    "bun.lockb",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScanError {
    #[error("scan root does not exist: {0}")]
    MissingRoot(String),
    #[error("scan root is not a directory: {0}")]
    NotDirectory(String),
    #[error("scan root could not be resolved: {0}")]
    UnresolvableRoot(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileError {
    pub file: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_file_bytes: u64,
    pub follow_symlinks: bool,
    pub include_extensions: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub skip_file_names: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 1_048_576,
            follow_symlinks: false,
            include_extensions: DEFAULT_EXTENSIONS
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            exclude_dirs: DEFAULT_EXCLUDED_DIRS
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            skip_file_names: DEFAULT_SKIP_FILES
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoHit {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub family: String,
    pub algorithm: String,
    pub severity: Severity,
    pub quantum_risk: QuantumRisk,
    /// Path relative to the scan root, using forward slashes.
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub ruleset_version: String,
    pub root: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub bytes_scanned: u64,
    pub hits: Vec<CryptoHit>,
    pub errors: Vec<FileError>,
}

impl ScanReport {
    pub fn hits_by_severity(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for hit in &self.hits {
            *counts.entry(hit.severity.label().to_string()).or_insert(0) += 1;
        }
        counts
    }

    pub fn quantum_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for hit in &self.hits {
            *counts
                .entry(hit.quantum_risk.label().to_string())
                .or_insert(0) += 1;
        }
        counts
    }

    pub fn highest_severity(&self) -> Option<Severity> {
        self.hits.iter().map(|hit| hit.severity).max()
    }

    pub fn hits_for_rule(&self, rule_id: &str) -> usize {
        self.hits
            .iter()
            .filter(|hit| hit.rule_id == rule_id)
            .count()
    }
}

/// Scan a directory tree. The root must exist and be a directory. Per-file read
/// failures are recorded in `ScanReport::errors` and do not abort the scan.
pub fn scan_path(root: &Path, config: &ScanConfig) -> Result<ScanReport, ScanError> {
    let canonical =
        fs::canonicalize(root).map_err(|error| ScanError::UnresolvableRoot(error.to_string()))?;
    let metadata =
        fs::metadata(&canonical).map_err(|error| ScanError::MissingRoot(error.to_string()))?;
    if !metadata.is_dir() {
        return Err(ScanError::NotDirectory(canonical.display().to_string()));
    }

    let started = now_millis();
    let mut files = Vec::new();
    let mut errors = Vec::new();
    collect_candidate_files(&canonical, config, &mut files, &mut errors);
    files.sort();

    let mut report = ScanReport {
        schema_version: SCAN_SCHEMA_VERSION.to_string(),
        ruleset_version: format!("{RULESET_VERSION} + {PATTERNSET_VERSION}"),
        root: clean_display(&canonical),
        started_at: now_rfc3339(),
        finished_at: String::new(),
        duration_ms: 0,
        files_scanned: 0,
        files_skipped: 0,
        bytes_scanned: 0,
        hits: Vec::new(),
        errors,
    };

    for file in files {
        scan_file(&file, &canonical, config, &mut report);
    }

    let finished = now_millis();
    report.duration_ms = finished.saturating_sub(started);
    report.finished_at = now_rfc3339();
    Ok(report)
}

fn collect_candidate_files(
    directory: &Path,
    config: &ScanConfig,
    files: &mut Vec<PathBuf>,
    errors: &mut Vec<FileError>,
) {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            errors.push(FileError {
                file: directory.display().to_string(),
                message: error.to_string(),
            });
            return;
        }
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                errors.push(FileError {
                    file: path.display().to_string(),
                    message: error.to_string(),
                });
                continue;
            }
        };
        if file_type.is_symlink() && !config.follow_symlinks {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !config
                .exclude_dirs
                .iter()
                .any(|excluded| excluded.eq_ignore_ascii_case(&name))
            {
                collect_candidate_files(&path, config, files, errors);
            }
        } else if file_type.is_file() && is_candidate(&path, config) {
            files.push(path);
        }
    }
}

fn is_candidate(path: &Path, config: &ScanConfig) -> bool {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if config
        .skip_file_names
        .iter()
        .any(|skipped| skipped.eq_ignore_ascii_case(&file_name))
    {
        return false;
    }
    if matches!(
        file_name.as_str(),
        "dockerfile" | "makefile" | "cmakelists.txt"
    ) {
        return true;
    }
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    config
        .include_extensions
        .iter()
        .any(|included| included.eq_ignore_ascii_case(&extension))
}

fn scan_file(path: &Path, root: &Path, config: &ScanConfig, report: &mut ScanReport) {
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");

    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            report.files_skipped += 1;
            report.errors.push(FileError {
                file: relative,
                message: error.to_string(),
            });
            return;
        }
    };
    if metadata.len() > config.max_file_bytes {
        report.files_skipped += 1;
        return;
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            report.files_skipped += 1;
            report.errors.push(FileError {
                file: relative,
                message: error.to_string(),
            });
            return;
        }
    };
    if bytes.iter().take(4_096).any(|byte| *byte == 0) {
        report.files_skipped += 1;
        return;
    }
    let text = String::from_utf8_lossy(&bytes);
    if text
        .lines()
        .take(5)
        .any(|line| line.to_ascii_lowercase().contains("qshield:ignore-file"))
    {
        report.files_skipped += 1;
        return;
    }

    let mut per_rule_hits: BTreeMap<&'static str, u8> = BTreeMap::new();
    let mut ignore_next_line = false;
    let mut hits = Vec::new();

    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        if ignore_next_line {
            ignore_next_line = false;
            continue;
        }
        let scan_line: String = if line.len() > 8_000 {
            line.chars().take(8_000).collect()
        } else {
            line.to_string()
        };
        let lower_line = scan_line.to_ascii_lowercase();
        if lower_line.contains("qshield:ignore-next-line") {
            ignore_next_line = true;
            continue;
        }

        for rule in RULES.iter().chain(PATTERNS.iter()) {
            let count = per_rule_hits.get(rule.id).copied().unwrap_or(0);
            if count >= rule.max_hits_per_file {
                continue;
            }
            if is_ignored_line(line, rule.id) {
                continue;
            }
            if rule.excludes.iter().any(|token| lower_line.contains(token)) {
                continue;
            }
            let Some((needle, position)) = rule
                .needles
                .iter()
                .find_map(|needle| lower_line.find(needle).map(|position| (*needle, position)))
            else {
                continue;
            };
            let column = lower_line[..position].chars().count() + 1;
            let (mut snippet, mut redacted) =
                qsec_core::redact_excerpt(&excerpt(&scan_line, position, 240));
            if rule.family == "secret" {
                // A secret-family rule must never persist a string literal,
                // even when the credential is reached through a fallback
                // expression rather than a direct assignment.
                let (masked, changed) = qsec_core::redact_string_literals(&snippet);
                snippet = masked;
                redacted |= changed;
            }
            let mut tags: Vec<String> = rule.tags.iter().map(|tag| (*tag).to_string()).collect();
            tags.push(format!("needle:{needle}"));
            if redacted {
                tags.push("redacted".to_string());
            }
            hits.push(CryptoHit {
                rule_id: rule.id.to_string(),
                title: rule.title.to_string(),
                category: rule.category.to_string(),
                family: rule.family.to_string(),
                algorithm: rule.algorithm.to_string(),
                severity: rule.severity,
                quantum_risk: rule.quantum_risk,
                file: relative.clone(),
                line: line_number,
                column,
                snippet,
                description: rule.description.to_string(),
                impact: rule.impact.to_string(),
                remediation: rule.remediation.to_string(),
                tags,
            });
            per_rule_hits.insert(rule.id, count + 1);
        }
    }

    report.files_scanned += 1;
    report.bytes_scanned += bytes.len() as u64;
    report.hits.extend(hits);
}

fn is_ignored_line(line: &str, rule_id: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(index) = lower.find("qshield:ignore") else {
        return false;
    };
    let tail = &lower[index..];
    if tail.contains("ignore-next-line") || tail.contains("ignore-file") {
        return false;
    }
    if tail.contains("qs-crypto-") {
        return tail.contains(&rule_id.to_ascii_lowercase());
    }
    true
}

/// Extract a bounded excerpt around a byte offset. `position` must be a char
/// boundary in `line` (guaranteed by `str::find`).
fn excerpt(line: &str, position: usize, limit: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    let char_position = line[..position].chars().count();
    let start = char_position.saturating_sub(80);
    let end = (start + limit).min(chars.len());
    chars[start..end]
        .iter()
        .collect::<String>()
        .trim()
        .to_string()
}

/// Render a canonical path without the Windows verbatim prefix, which is an
/// implementation detail that should not leak into reports.
fn clean_display(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

/// Every detection rule, cryptographic inventory first and present-day
/// vulnerability patterns second. Ordering is stable so reports are
/// reproducible.
pub fn available_rules() -> Vec<&'static CryptoRule> {
    RULES.iter().chain(PATTERNS.iter()).collect()
}

pub fn available_rule_count() -> usize {
    RULES.len() + PATTERNS.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qshield-crypto-{name}-{}-{}",
            std::process::id(),
            now_millis()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp dir");
        fs::canonicalize(&path).expect("canonical")
    }

    fn write(root: &Path, relative: &str, content: &[u8]) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, content).expect("write");
    }

    #[test]
    fn scans_sources_and_skips_noise() {
        let root = temp_root("scan");
        write(
            &root,
            "sign.ts",
            b"import { secp256k1 } from '@noble/curves/secp256k1';\n\
              const signature = secp256k1.sign(message, key);\n\
              // qshield:ignore-next-line\n\
              const other = ed25519.sign(message, key);\n",
        );
        write(&root, "hash.ts", b"const digest = sha256(data);\n");
        write(&root, "nested/key.rs", b"use rsa::RsaPrivateKey;\n");
        write(&root, "binary.ts", &[0x00, 0x01, 0x02]);
        write(&root, "target/skip.ts", b"secp256k1.sign(x, y);\n");
        write(&root, "README.md", b"secp256k1 is mentioned in prose.\n");

        let report = scan_path(&root, &ScanConfig::default()).expect("scan");
        assert_eq!(report.files_scanned, 3);
        assert_eq!(report.files_skipped, 1);
        assert!(report.errors.is_empty());
        assert_eq!(report.hits_for_rule("QS-CRYPTO-001"), 2);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-002"), 0);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-003"), 0);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-004"), 1);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-011"), 1);
        assert!(
            report
                .hits
                .iter()
                .all(|hit| !hit.file.starts_with("target/") && hit.file != "README.md")
        );
        assert_eq!(report.highest_severity(), Some(Severity::High));

        let second = scan_path(&root, &ScanConfig::default()).expect("rescan");
        assert_eq!(
            report.hits, second.hits,
            "scan output must be deterministic"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn size_limit_skips_large_files() {
        let root = temp_root("limits");
        write(
            &root,
            "large.ts",
            b"secp256k1.sign(message, key); secp256k1.sign(message, key);\n",
        );
        let config = ScanConfig {
            max_file_bytes: 10,
            ..ScanConfig::default()
        };
        let report = scan_path(&root, &config).expect("scan");
        assert_eq!(report.files_scanned, 0);
        assert_eq!(report.files_skipped, 1);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-001"), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ignore_file_directive_skips_file() {
        let root = temp_root("ignored");
        write(
            &root,
            "ignored.ts",
            b"// qshield:ignore-file\nsecp256k1.sign(message, key);\n",
        );
        let report = scan_path(&root, &ScanConfig::default()).expect("scan");
        assert_eq!(report.files_scanned, 0);
        assert_eq!(report.files_skipped, 1);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-001"), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn every_rule_is_reachable() {
        let root = temp_root("rules");
        let all = available_rules();
        let mut content = String::new();
        for rule in &all {
            content.push_str(rule.needles[0]);
            content.push('\n');
        }
        write(&root, "all_rules.rs", content.as_bytes());
        let report = scan_path(&root, &ScanConfig::default()).expect("scan");
        for rule in &all {
            assert!(
                report.hits_for_rule(rule.id) > 0,
                "rule {} was not detected by its own needle",
                rule.id
            );
        }
        assert_eq!(available_rule_count(), all.len());
        assert_eq!(available_rule_count(), RULES.len() + PATTERNS.len());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hybrid_rule_takes_precedence_over_component_rules() {
        let root = temp_root("hybrid");
        write(&root, "tls.ts", b"const group = \"X25519MLKEM768\";\n");
        let report = scan_path(&root, &ScanConfig::default()).expect("scan");
        assert_eq!(report.hits_for_rule("QS-CRYPTO-021"), 1);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-007"), 0);
        assert_eq!(report.hits_for_rule("QS-CRYPTO-018"), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn root_display_has_no_verbatim_prefix() {
        let root = temp_root("display");
        let report = scan_path(&root, &ScanConfig::default()).expect("scan");
        assert!(!report.root.starts_with(r"\\?\"));
        assert!(report.root.contains("qshield-crypto-display"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_root_is_an_error() {
        let path = std::env::temp_dir().join("qshield-crypto-definitely-missing-root");
        assert!(matches!(
            scan_path(&path, &ScanConfig::default()),
            Err(ScanError::UnresolvableRoot(_))
        ));
    }
}
