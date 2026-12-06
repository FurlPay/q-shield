//! Thread-safe, crash-safe write-ahead-logged (WAL) hybrid vault wrapper.
//!
//! Ensures:
//!   1. Strict mutual exclusion across concurrent caller threads via `Arc<Mutex<_>>`.
//!   2. Reservation BEFORE signing: `(seq_nonce, ots_index)` is appended to an
//!      append-only WAL journal and flushed with `File::sync_all()` prior to
//!      emitting any WOTS+ signature shares.
//!   3. Crash recovery: on reopen, any `Reserved` entry without a matching
//!      `Committed` entry permanently quarantines that OTS leaf index and advances
//!      monotonic counters past the partial operation — zero leaf reuse is possible.

use crate::{
    AuthError, HybridAuthorizationPacket, HybridVaultPolicy, HybridVaultSigner, WotsSignature,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WalRecord {
    Reserved { seq_nonce: u64, ots_index: u64 },
    Committed { seq_nonce: u64, ots_index: u64 },
    Quarantined { ots_index: u64, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalState {
    pub next_seq: u64,
    pub next_ots: u64,
    pub committed_leaves: BTreeSet<u64>,
    pub quarantined_leaves: BTreeSet<u64>,
    pub touched_leaves: BTreeSet<u64>,
}

impl WalState {
    fn from_records(records: &[WalRecord]) -> Self {
        let mut max_seq: Option<u64> = None;
        let mut max_ots: Option<u64> = None;
        let mut pending: BTreeSet<u64> = BTreeSet::new();
        let mut committed: BTreeSet<u64> = BTreeSet::new();
        let mut explicit_quarantine: BTreeSet<u64> = BTreeSet::new();
        let mut touched: BTreeSet<u64> = BTreeSet::new();

        for rec in records {
            match rec {
                WalRecord::Reserved {
                    seq_nonce,
                    ots_index,
                } => {
                    max_seq = Some(max_seq.map_or(*seq_nonce, |m| m.max(*seq_nonce)));
                    max_ots = Some(max_ots.map_or(*ots_index, |m| m.max(*ots_index)));
                    pending.insert(*ots_index);
                    touched.insert(*ots_index);
                }
                WalRecord::Committed {
                    seq_nonce,
                    ots_index,
                } => {
                    max_seq = Some(max_seq.map_or(*seq_nonce, |m| m.max(*seq_nonce)));
                    max_ots = Some(max_ots.map_or(*ots_index, |m| m.max(*ots_index)));
                    pending.remove(ots_index);
                    committed.insert(*ots_index);
                    touched.insert(*ots_index);
                }
                WalRecord::Quarantined { ots_index, .. } => {
                    max_ots = Some(max_ots.map_or(*ots_index, |m| m.max(*ots_index)));
                    pending.remove(ots_index);
                    explicit_quarantine.insert(*ots_index);
                    touched.insert(*ots_index);
                }
            }
        }

        let mut quarantined_leaves = pending;
        quarantined_leaves.extend(explicit_quarantine);

        Self {
            next_seq: max_seq.map_or(1, |m| m.saturating_add(1)),
            next_ots: max_ots.map_or(0, |m| m.saturating_add(1)),
            committed_leaves: committed,
            quarantined_leaves,
            touched_leaves: touched,
        }
    }
}

struct PersistentVaultInner {
    signer: HybridVaultSigner,
    wal_path: PathBuf,
    wal_state: WalState,
}

/// Thread-safe durable hybrid signer backed by a `sync_all()` write-ahead log.
#[derive(Clone)]
pub struct PersistentHybridVault {
    inner: Arc<Mutex<PersistentVaultInner>>,
}

impl PersistentHybridVault {
    /// Open or initialize a durable hybrid vault, replaying `wal_path` and
    /// permanently quarantining any uncommitted reserved OTS leaves.
    pub fn open_or_create(
        wal_path: impl AsRef<Path>,
        domain_tag: &str,
        chain_id: u64,
        vault_id: &str,
        mldsa_seed: [u8; 32],
        ots_seed: [u8; 32],
        ots_height: u32,
    ) -> Result<Self, AuthError> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| AuthError::WalIoError(format!("create wal dir: {e}")))?;
        }

        let mut records = Vec::new();
        if wal_path.exists() {
            let file = File::open(&wal_path)
                .map_err(|e| AuthError::WalIoError(format!("open wal: {e}")))?;
            let reader = BufReader::new(file);
            for (idx, line_res) in reader.lines().enumerate() {
                let line = line_res
                    .map_err(|e| AuthError::WalIoError(format!("read wal line {idx}: {e}")))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: WalRecord = serde_json::from_str(trimmed)
                    .map_err(|e| AuthError::WalIoError(format!("parse wal line {idx}: {e}")))?;
                records.push(rec);
            }
        } else {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&wal_path)
                .map_err(|e| AuthError::WalIoError(format!("init wal: {e}")))?;
            f.sync_all()
                .map_err(|e| AuthError::WalIoError(format!("sync new wal: {e}")))?;
        }

        let wal_state = WalState::from_records(&records);
        let mut signer = HybridVaultSigner::from_seeds(
            domain_tag, chain_id, vault_id, mldsa_seed, ots_seed, ots_height,
        );
        signer.restore_wal_state(
            wal_state.next_seq,
            wal_state.next_ots,
            &wal_state.touched_leaves,
        );

        Ok(Self {
            inner: Arc::new(Mutex::new(PersistentVaultInner {
                signer,
                wal_path,
                wal_state,
            })),
        })
    }

    fn append_wal_record(wal_path: &Path, rec: &WalRecord) -> Result<(), AuthError> {
        let mut line = serde_json::to_string(rec)
            .map_err(|e| AuthError::WalIoError(format!("serialize wal record: {e}")))?;
        line.push('\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(wal_path)
            .map_err(|e| AuthError::WalIoError(format!("open wal append: {e}")))?;
        f.write_all(line.as_bytes())
            .map_err(|e| AuthError::WalIoError(format!("write wal record: {e}")))?;
        f.sync_all()
            .map_err(|e| AuthError::WalIoError(format!("sync wal record: {e}")))?;
        Ok(())
    }

    pub fn verifying_key_material(&self) -> Result<HybridVaultPolicy, AuthError> {
        let guard = self.inner.lock().map_err(|_| AuthError::SignerPoisoned)?;
        Ok(guard.signer.verifying_key_material())
    }

    pub fn wal_state(&self) -> Result<WalState, AuthError> {
        let guard = self.inner.lock().map_err(|_| AuthError::SignerPoisoned)?;
        Ok(guard.wal_state.clone())
    }

    pub fn is_ots_consumed(&self, leaf_idx: u64) -> Result<bool, AuthError> {
        let guard = self.inner.lock().map_err(|_| AuthError::SignerPoisoned)?;
        Ok(guard.signer.is_ots_consumed(leaf_idx))
    }

    /// Atomically reserve `(seq_nonce, ots_index)` in the WAL (`sync_all()`),
    /// generate both `ML-DSA-65` and `Merkle-WOTS+` signatures, and commit the WAL record.
    pub fn authorize_withdrawal_durable(
        &self,
        rail_id: &str,
        recipient: &str,
        amount_sat: u64,
    ) -> Result<HybridAuthorizationPacket, AuthError> {
        let mut guard = self.inner.lock().map_err(|_| AuthError::SignerPoisoned)?;
        let (seq_nonce, ots_index) = guard.signer.peek_next_slot();
        let cap = guard.signer.ots_capacity();
        if ots_index >= cap {
            return Err(AuthError::OtsLeafOutOfRange {
                index: ots_index,
                capacity: cap,
            });
        }
        if guard.signer.is_ots_consumed(ots_index) {
            return Err(AuthError::OtsLeafReused { index: ots_index });
        }

        // Phase 1 (WAL Reservation BEFORE any secret-share signing)
        Self::append_wal_record(
            &guard.wal_path,
            &WalRecord::Reserved {
                seq_nonce,
                ots_index,
            },
        )?;
        guard.wal_state.quarantined_leaves.insert(ots_index);
        guard.wal_state.touched_leaves.insert(ots_index);
        guard.wal_state.next_seq = seq_nonce.saturating_add(1);
        guard.wal_state.next_ots = ots_index.saturating_add(1);

        // Phase 2 (Sign atomically; updates signer counters & marks leaf consumed)
        let pkt = match guard
            .signer
            .authorize_withdrawal(rail_id, recipient, amount_sat)
        {
            Ok(p) => p,
            Err(e) => {
                let next_seq = guard.wal_state.next_seq;
                let next_ots = guard.wal_state.next_ots;
                let touched = guard.wal_state.touched_leaves.clone();
                guard.signer.restore_wal_state(next_seq, next_ots, &touched);
                return Err(e);
            }
        };

        // Phase 3 (WAL Commit)
        Self::append_wal_record(
            &guard.wal_path,
            &WalRecord::Committed {
                seq_nonce,
                ots_index,
            },
        )?;
        guard.wal_state.quarantined_leaves.remove(&ots_index);
        guard.wal_state.committed_leaves.insert(ots_index);

        Ok(pkt)
    }

    /// Deterministically reserve `(seq_nonce, ots_index)` on durable storage and halt
    /// prior to signing/committing — used by crash-recovery tests to verify that
    /// interrupted operations quarantine the leaf instead of rolling back.
    pub fn reserve_without_commit_for_crash_sim(&self) -> Result<(u64, u64), AuthError> {
        let mut guard = self.inner.lock().map_err(|_| AuthError::SignerPoisoned)?;
        let (seq_nonce, ots_index) = guard.signer.peek_next_slot();
        let cap = guard.signer.ots_capacity();
        if ots_index >= cap {
            return Err(AuthError::OtsLeafOutOfRange {
                index: ots_index,
                capacity: cap,
            });
        }
        Self::append_wal_record(
            &guard.wal_path,
            &WalRecord::Reserved {
                seq_nonce,
                ots_index,
            },
        )?;
        let next_seq = seq_nonce.saturating_add(1);
        let next_ots = ots_index.saturating_add(1);
        guard.wal_state.quarantined_leaves.insert(ots_index);
        guard.wal_state.touched_leaves.insert(ots_index);
        guard.wal_state.next_seq = next_seq;
        guard.wal_state.next_ots = next_ots;
        let touched = guard.wal_state.touched_leaves.clone();
        guard.signer.restore_wal_state(next_seq, next_ots, &touched);
        Ok((seq_nonce, ots_index))
    }

    /// Attempt direct raw WOTS+ signing at an arbitrary `leaf_idx` (must fail for consumed/quarantined leaves).
    pub fn attempt_raw_ots_sign(
        &self,
        leaf_idx: u64,
        digest: &[u8; 32],
    ) -> Result<WotsSignature, AuthError> {
        let mut guard = self.inner.lock().map_err(|_| AuthError::SignerPoisoned)?;
        guard.signer.attempt_raw_ots_sign(leaf_idx, digest)
    }
}
