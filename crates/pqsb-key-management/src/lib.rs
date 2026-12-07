#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-key-management`
//!
//! Remediates PQSB findings `F-07` (plaintext `lock.json`), `F-11` (temp-file race),
//! and single-use OTS crash/concurrency leakage:
//!   - Encrypted & MAC-authenticated vault persistence at rest (SHA-256 CTR + keyed MAC)
//!   - `Zeroize` key wrapper cleared on drop
//!   - Thread-safe (`Arc<Mutex<_>>`) durable `WAL` slot reservation (`Reserved -> sync_all -> Committed -> sync_all`)
//!   - Permanent crash quarantine on uncommitted reserved OTS/PQSB lock IDs

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeyError {
    #[error("authenticated decryption MAC failed or vault corrupted")]
    MacAuthFailed,
    #[error("one-time lock/leaf slot {0} already consumed or quarantined")]
    SlotAlreadyConsumed(u64),
    #[error("no remaining unspent slots (capacity={0})")]
    KeyStoreExhausted(u64),
    #[error("WAL / keystore I/O error: {0}")]
    Io(String),
    #[error("keystore mutex poisoned after panic")]
    Poisoned,
}

#[derive(Clone)]
pub struct SecretKeyMaterial(pub [u8; 32]);

impl Drop for SecretKeyMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeyEnvelope {
    pub salt: [u8; 16],
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub mac_tag: [u8; 32],
}

fn derive_enc_mac_keys(passphrase: &[u8], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut h_enc = Sha256::new();
    h_enc.update(b"QSHIELD-VAULT-KDF-ENC-V1");
    h_enc.update(salt);
    h_enc.update(passphrase);
    let mut ke: [u8; 32] = h_enc.finalize().into();

    let mut h_mac = Sha256::new();
    h_mac.update(b"QSHIELD-VAULT-KDF-MAC-V1");
    h_mac.update(salt);
    h_mac.update(passphrase);
    let mut km: [u8; 32] = h_mac.finalize().into();

    // Key stretching (2,048 rounds for passphrase resilience while remaining fast in tests)
    for r in 0..2048u32 {
        let mut s1 = Sha256::new();
        s1.update(ke);
        s1.update(r.to_le_bytes());
        ke = s1.finalize().into();

        let mut s2 = Sha256::new();
        s2.update(km);
        s2.update(r.to_le_bytes());
        km = s2.finalize().into();
    }
    (ke, km)
}

fn compute_env_mac(mac_key: &[u8; 32], salt: &[u8; 16], nonce: &[u8; 16], ct: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(mac_key);
    h.update(salt);
    h.update(nonce);
    h.update((ct.len() as u64).to_le_bytes());
    h.update(ct);
    h.finalize().into()
}

pub fn encrypt_vault_blob(
    passphrase: &[u8],
    salt: [u8; 16],
    nonce: [u8; 16],
    plaintext: &[u8],
) -> EncryptedKeyEnvelope {
    let (mut ke, mut km) = derive_enc_mac_keys(passphrase, &salt);
    let mut ct = Vec::with_capacity(plaintext.len());
    for (blk, chunk) in plaintext.chunks(32).enumerate() {
        let mut ks = Sha256::new();
        ks.update(ke);
        ks.update(nonce);
        ks.update((blk as u64).to_le_bytes());
        let pad: [u8; 32] = ks.finalize().into();
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ pad[i]);
        }
    }
    let mac_tag = compute_env_mac(&km, &salt, &nonce, &ct);
    ke.zeroize();
    km.zeroize();
    EncryptedKeyEnvelope {
        salt,
        nonce,
        ciphertext: ct,
        mac_tag,
    }
}

pub fn decrypt_vault_blob(
    passphrase: &[u8],
    env: &EncryptedKeyEnvelope,
) -> Result<Vec<u8>, KeyError> {
    let (mut ke, mut km) = derive_enc_mac_keys(passphrase, &env.salt);
    let want_mac = compute_env_mac(&km, &env.salt, &env.nonce, &env.ciphertext);
    if !bool::from(want_mac.ct_eq(&env.mac_tag)) {
        ke.zeroize();
        km.zeroize();
        return Err(KeyError::MacAuthFailed);
    }
    let mut pt = Vec::with_capacity(env.ciphertext.len());
    for (blk, chunk) in env.ciphertext.chunks(32).enumerate() {
        let mut ks = Sha256::new();
        ks.update(ke);
        ks.update(env.nonce);
        ks.update((blk as u64).to_le_bytes());
        let pad: [u8; 32] = ks.finalize().into();
        for (i, &b) in chunk.iter().enumerate() {
            pt.push(b ^ pad[i]);
        }
    }
    ke.zeroize();
    km.zeroize();
    Ok(pt)
}

/// Atomically writes an authenticated encrypted vault JSON file (`O_EXCL` / `create_new` temp file,
/// `0o600` POSIX permissions where supported, `sync_all`, rename) — remediates `F-07` & `F-11`.
pub fn atomic_save_encrypted_vault(
    path: impl AsRef<Path>,
    passphrase: &[u8],
    salt: [u8; 16],
    nonce: [u8; 16],
    plaintext: &[u8],
) -> Result<(), KeyError> {
    let target = path.as_ref();
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| KeyError::Io(e.to_string()))?;
    }
    let env = encrypt_vault_blob(passphrase, salt, nonce, plaintext);
    let mut json = serde_json::to_vec_pretty(&env).map_err(|e| KeyError::Io(e.to_string()))?;
    json.push(b'\n');

    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| KeyError::Io(e.to_string()))?
        .as_nanos();
    let tmp = target.with_extension(format!("tmp.{pid}.{nanos}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| KeyError::Io(e.to_string()))?;
    f.write_all(&json)
        .map_err(|e| KeyError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| KeyError::Io(e.to_string()))?;
    drop(f);
    std::fs::rename(&tmp, target).map_err(|e| KeyError::Io(e.to_string()))?;
    json.zeroize();
    Ok(())
}

/// Loads and MAC-verifies an encrypted vault JSON file (`F-07` recovery).
pub fn load_encrypted_vault(
    path: impl AsRef<Path>,
    passphrase: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let bytes = std::fs::read(path.as_ref()).map_err(|e| KeyError::Io(e.to_string()))?;
    let env: EncryptedKeyEnvelope =
        serde_json::from_slice(&bytes).map_err(|e| KeyError::Io(e.to_string()))?;
    decrypt_vault_blob(passphrase, &env)
}

/// Re-encrypts vault payload under fresh salt/nonce and passphrase (key rotation + atomic replace).
pub fn rotate_encrypted_vault_passphrase(
    path: impl AsRef<Path>,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    new_salt: [u8; 16],
    new_nonce: [u8; 16],
) -> Result<(), KeyError> {
    let mut pt = load_encrypted_vault(&path, old_passphrase)?;
    let res = atomic_save_encrypted_vault(path, new_passphrase, new_salt, new_nonce, &pt);
    pt.zeroize();
    res
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SlotWalRecord {
    Reserved { slot: u64, purpose: String },
    Committed { slot: u64, txid_hex: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotJournalState {
    pub next_slot: u64,
    pub committed_slots: BTreeSet<u64>,
    pub quarantined_slots: BTreeSet<u64>,
}

impl SlotJournalState {
    fn from_records(records: &[SlotWalRecord]) -> Self {
        let mut max_slot: Option<u64> = None;
        let mut pending = BTreeSet::new();
        let mut committed = BTreeSet::new();
        for rec in records {
            match rec {
                SlotWalRecord::Reserved { slot, .. } => {
                    max_slot = Some(max_slot.map_or(*slot, |m| m.max(*slot)));
                    pending.insert(*slot);
                }
                SlotWalRecord::Committed { slot, .. } => {
                    max_slot = Some(max_slot.map_or(*slot, |m| m.max(*slot)));
                    pending.remove(slot);
                    committed.insert(*slot);
                }
            }
        }
        Self {
            next_slot: max_slot.map_or(0, |m| m.saturating_add(1)),
            committed_slots: committed,
            quarantined_slots: pending,
        }
    }
}

struct InnerKeyManager {
    wal_path: PathBuf,
    capacity: u64,
    state: SlotJournalState,
}

/// Durable thread-safe manager preventing any duplicate slot usage across crashes and concurrency.
#[derive(Clone)]
pub struct DurableSlotManager {
    inner: Arc<Mutex<InnerKeyManager>>,
}

impl DurableSlotManager {
    pub fn open_or_create(wal_path: impl AsRef<Path>, capacity: u64) -> Result<Self, KeyError> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| KeyError::Io(e.to_string()))?;
        }
        let mut records = Vec::new();
        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(|e| KeyError::Io(e.to_string()))?;
            for (i, line_res) in BufReader::new(file).lines().enumerate() {
                let line = line_res.map_err(|e| KeyError::Io(e.to_string()))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: SlotWalRecord = serde_json::from_str(trimmed)
                    .map_err(|e| KeyError::Io(format!("corrupt WAL line {i}: {e}")))?;
                records.push(rec);
            }
        } else {
            let f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&wal_path)
                .map_err(|e| KeyError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| KeyError::Io(e.to_string()))?;
        }

        let state = SlotJournalState::from_records(&records);
        Ok(Self {
            inner: Arc::new(Mutex::new(InnerKeyManager {
                wal_path,
                capacity,
                state,
            })),
        })
    }

    fn append_and_sync(path: &Path, rec: &SlotWalRecord) -> Result<(), KeyError> {
        let mut line = serde_json::to_string(rec).map_err(|e| KeyError::Io(e.to_string()))?;
        line.push('\n');
        let mut f = OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(|e| KeyError::Io(e.to_string()))?;
        f.write_all(line.as_bytes())
            .map_err(|e| KeyError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| KeyError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn reserve_next_slot(&self, purpose: &str) -> Result<u64, KeyError> {
        let mut g = self.inner.lock().map_err(|_| KeyError::Poisoned)?;
        let slot = g.state.next_slot;
        if slot >= g.capacity {
            return Err(KeyError::KeyStoreExhausted(g.capacity));
        }
        if g.state.committed_slots.contains(&slot) || g.state.quarantined_slots.contains(&slot) {
            return Err(KeyError::SlotAlreadyConsumed(slot));
        }
        Self::append_and_sync(
            &g.wal_path,
            &SlotWalRecord::Reserved {
                slot,
                purpose: purpose.to_string(),
            },
        )?;
        g.state.quarantined_slots.insert(slot);
        g.state.next_slot = slot + 1;
        Ok(slot)
    }

    pub fn commit_slot(&self, slot: u64, txid_hex: &str) -> Result<(), KeyError> {
        let mut g = self.inner.lock().map_err(|_| KeyError::Poisoned)?;
        Self::append_and_sync(
            &g.wal_path,
            &SlotWalRecord::Committed {
                slot,
                txid_hex: txid_hex.to_string(),
            },
        )?;
        g.state.quarantined_slots.remove(&slot);
        g.state.committed_slots.insert(slot);
        Ok(())
    }

    pub fn snapshot(&self) -> Result<SlotJournalState, KeyError> {
        let g = self.inner.lock().map_err(|_| KeyError::Poisoned)?;
        Ok(g.state.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_envelope_roundtrip_and_tamper_rejection() {
        let salt = [0xAA; 16];
        let nonce = [0xBB; 16];
        let pt = br#"{"lock":"p2wsh-pins","level":80}"#;
        let mut env = encrypt_vault_blob(b"strong-furlpay-passphrase", salt, nonce, pt);
        assert_eq!(
            decrypt_vault_blob(b"strong-furlpay-passphrase", &env).unwrap(),
            pt
        );
        assert_eq!(
            decrypt_vault_blob(b"wrong-passphrase", &env).unwrap_err(),
            KeyError::MacAuthFailed
        );
        env.ciphertext[0] ^= 1;
        assert_eq!(
            decrypt_vault_blob(b"strong-furlpay-passphrase", &env).unwrap_err(),
            KeyError::MacAuthFailed
        );
    }

    #[test]
    fn wal_crash_quarantine_blocks_slot_reuse() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let wal = std::env::temp_dir().join(format!("pqsb_km_{nanos}.wal.jsonl"));
        let _ = std::fs::remove_file(&wal);

        {
            let mgr = DurableSlotManager::open_or_create(&wal, 8).unwrap();
            let s0 = mgr.reserve_next_slot("tx0").unwrap();
            mgr.commit_slot(s0, "deadbeef").unwrap();
            let s1 = mgr.reserve_next_slot("tx1-crash").unwrap();
            assert_eq!(s1, 1);
        } // crash without commit!

        let mgr2 = DurableSlotManager::open_or_create(&wal, 8).unwrap();
        let snap = mgr2.snapshot().unwrap();
        assert!(snap.committed_slots.contains(&0));
        assert!(snap.quarantined_slots.contains(&1));
        assert_eq!(snap.next_slot, 2);
        let _ = std::fs::remove_file(&wal);
    }

    #[test]
    fn atomic_vault_save_load_and_passphrase_rotation_f07_f11() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let vault_path = std::env::temp_dir().join(format!("pqsb_vault_{nanos}.json"));
        let secret = br#"{"master_seed":"0123456789abcdef"}"#;

        atomic_save_encrypted_vault(&vault_path, b"old-pw", [0x11; 16], [0x22; 16], secret)
            .unwrap();
        assert_eq!(
            load_encrypted_vault(&vault_path, b"old-pw").unwrap(),
            secret
        );
        assert_eq!(
            load_encrypted_vault(&vault_path, b"wrong-pw").unwrap_err(),
            KeyError::MacAuthFailed
        );

        rotate_encrypted_vault_passphrase(
            &vault_path,
            b"old-pw",
            b"new-pw",
            [0x33; 16],
            [0x44; 16],
        )
        .unwrap();
        assert_eq!(
            load_encrypted_vault(&vault_path, b"old-pw").unwrap_err(),
            KeyError::MacAuthFailed
        );
        assert_eq!(
            load_encrypted_vault(&vault_path, b"new-pw").unwrap(),
            secret
        );
        let _ = std::fs::remove_file(&vault_path);
    }
}
