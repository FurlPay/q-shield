#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD-PQC & Q-SHIELD-FIN
//!
//! Quantum-resistant financial authorization engine combining:
//!   1. Domain-separated canonical `WithdrawalIntent` matching `QShield.DomainSeparation`.
//!   2. Strict AND-combiner combining FIPS 204 `ML-DSA-65` (lattice) AND stateful
//!      `SHA-256` `Merkle-WOTS+` (hash-based) matching `QShield.HybridCombiner`.
//!   3. Monotonic sequence nonce + non-reusable OTS leaf lock matching
//!      `QShield.ReplayMonotonicity` (strictly single-use state updates).
//!   4. FIPS 203 `ML-KEM-768` private mempool / settlement relay sealing to defeat
//!      on-spend public mempool key-harvesting attacks.

use ml_dsa::{Keypair, MlDsa65, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, MlKem768};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use zeroize::Zeroize;

/// Canonical withdrawal intent mirroring Lean 4 `QShield.DomainSeparation.WithdrawalIntent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalIntent {
    pub domain_tag: String,
    pub chain_id: u64,
    pub vault_id: String,
    pub seq_nonce: u64,
    pub ots_index: u64,
    pub rail_id: String,
    pub recipient: String,
    pub amount_sat: u64,
}

impl WithdrawalIntent {
    /// Length-prefixed injective canonical encoding matching `encodeIntent`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        let push_chunk = |buf: &mut Vec<u8>, s: &str| {
            let b = s.as_bytes();
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        };
        push_chunk(&mut out, &self.domain_tag);
        out.extend_from_slice(&self.chain_id.to_le_bytes());
        push_chunk(&mut out, &self.vault_id);
        out.extend_from_slice(&self.seq_nonce.to_le_bytes());
        out.extend_from_slice(&self.ots_index.to_le_bytes());
        push_chunk(&mut out, &self.rail_id);
        push_chunk(&mut out, &self.recipient);
        out.extend_from_slice(&self.amount_sat.to_le_bytes());
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"QSHIELD-INTENT-V1");
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

pub mod persistent;
pub use persistent::{PersistentHybridVault, WalRecord, WalState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    DomainMismatch,
    ChainOrVaultMismatch,
    ReplayNonceNotMonotonic { expected_gt: u64, got: u64 },
    OtsLeafOutOfRange { index: u64, capacity: u64 },
    OtsLeafReused { index: u64 },
    MlDsaSignFailed,
    MlDsaVerifyFailed,
    MerkleOtsVerifyFailed,
    EnvelopeMacFailed,
    WalIoError(String),
    SignerPoisoned,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AuthError {}

// ---------------------------------------------------------------------------
// Winternitz One-Time Signatures (w = 16 -> 64 data nibbles + 3 checksum = 67 chains)
// ---------------------------------------------------------------------------

const WOTS_CHAINS: usize = 67;
const WOTS_MAX_STEPS: usize = 15;

fn hash_chain(
    seed: [u8; 32],
    leaf_idx: u64,
    chain_idx: usize,
    start_step: usize,
    steps: usize,
) -> [u8; 32] {
    let mut cur = seed;
    for s in start_step..(start_step + steps) {
        let mut h = Sha256::new();
        h.update(b"QSHIELD-WOTS-CHAIN-V1");
        h.update(leaf_idx.to_le_bytes());
        h.update((chain_idx as u16).to_le_bytes());
        h.update((s as u16).to_le_bytes());
        h.update(cur);
        cur = h.finalize().into();
    }
    cur
}

fn wots_sk_element(master_seed: &[u8; 32], leaf_idx: u64, chain_idx: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-WOTS-SK-V1");
    h.update(master_seed);
    h.update(leaf_idx.to_le_bytes());
    h.update((chain_idx as u16).to_le_bytes());
    h.finalize().into()
}

fn digest_to_wots_digits(digest: &[u8; 32]) -> [usize; WOTS_CHAINS] {
    let mut digits = [0usize; WOTS_CHAINS];
    let mut csum: usize = 0;
    for i in 0..32 {
        let hi = (digest[i] >> 4) as usize;
        let lo = (digest[i] & 0x0f) as usize;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (WOTS_MAX_STEPS - hi) + (WOTS_MAX_STEPS - lo);
    }
    // 64 * 15 = 960 max checksum fits in 3 base-16 digits (16^3 = 4096)
    digits[64] = (csum >> 8) & 0x0f;
    digits[65] = (csum >> 4) & 0x0f;
    digits[66] = csum & 0x0f;
    digits
}

fn wots_leaf_pk_hash(master_seed: &[u8; 32], leaf_idx: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-WOTS-PK-V1");
    h.update(leaf_idx.to_le_bytes());
    for c in 0..WOTS_CHAINS {
        let sk_c = wots_sk_element(master_seed, leaf_idx, c);
        let pk_c = hash_chain(sk_c, leaf_idx, c, 0, WOTS_MAX_STEPS);
        h.update(pk_c);
    }
    h.finalize().into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WotsSignature {
    pub leaf_index: u64,
    pub sig_elements: Vec<[u8; 32]>,
    pub merkle_siblings: Vec<([u8; 32], bool)>,
}

/// Stateful Winternitz + Binary Merkle One-Time Signature tree with Zeroize on drop
/// and mandatory single-use leaf tracking.
pub struct MerkleOtsSigner {
    master_seed: [u8; 32],
    height: u32,
    tree_levels: Vec<Vec<[u8; 32]>>,
    consumed_leaves: BTreeSet<u64>,
}

impl Drop for MerkleOtsSigner {
    fn drop(&mut self) {
        self.master_seed.zeroize();
    }
}

impl MerkleOtsSigner {
    pub fn new(master_seed: [u8; 32], height: u32) -> Self {
        assert!(height <= 12, "keep in-memory demo tree <= 4096 leaves");
        let n_leaves = 1usize << height;
        let mut leaves = Vec::with_capacity(n_leaves);
        for idx in 0..n_leaves {
            leaves.push(wots_leaf_pk_hash(&master_seed, idx as u64));
        }
        let mut tree_levels = vec![leaves];
        while tree_levels.last().unwrap().len() > 1 {
            let prev = tree_levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(hash_merkle_pair(pair[0], pair[1]));
            }
            tree_levels.push(next);
        }
        Self {
            master_seed,
            height,
            tree_levels,
            consumed_leaves: BTreeSet::new(),
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.tree_levels.last().unwrap()[0]
    }

    pub fn capacity(&self) -> u64 {
        1u64 << self.height
    }

    /// Permanently quarantine a leaf index (e.g., on WAL crash recovery) so it
    /// can never produce a signature even if signing never completed cleanly.
    pub fn mark_quarantined(&mut self, leaf_idx: u64) {
        self.consumed_leaves.insert(leaf_idx);
    }

    /// Returns true if `leaf_idx` has already been used or quarantined.
    pub fn is_consumed(&self, leaf_idx: u64) -> bool {
        self.consumed_leaves.contains(&leaf_idx)
    }

    /// Total number of consumed + quarantined OTS leaves tracked by this signer.
    pub fn consumed_count(&self) -> usize {
        self.consumed_leaves.len()
    }

    /// Sign `digest` with one-time leaf `leaf_idx`.
    ///
    /// Enforces single-use atomically at the signer boundary: a leaf is marked
    /// consumed before any WOTS+ signature elements are revealed, preventing
    /// caller bugs or retries from producing two signatures on the same leaf.
    pub fn sign_leaf(
        &mut self,
        leaf_idx: u64,
        digest: &[u8; 32],
    ) -> Result<WotsSignature, AuthError> {
        let cap = self.capacity();
        if leaf_idx >= cap {
            return Err(AuthError::OtsLeafOutOfRange {
                index: leaf_idx,
                capacity: cap,
            });
        }
        if !self.consumed_leaves.insert(leaf_idx) {
            return Err(AuthError::OtsLeafReused { index: leaf_idx });
        }
        let digits = digest_to_wots_digits(digest);
        let mut sig_elements = Vec::with_capacity(WOTS_CHAINS);
        for (c, &d) in digits.iter().enumerate() {
            let sk_c = wots_sk_element(&self.master_seed, leaf_idx, c);
            sig_elements.push(hash_chain(sk_c, leaf_idx, c, 0, d));
        }

        let mut cur = leaf_idx as usize;
        let mut siblings = Vec::with_capacity(self.height as usize);
        for level in &self.tree_levels[..self.tree_levels.len() - 1] {
            let is_left = cur % 2 == 0;
            let sib_idx = if is_left { cur + 1 } else { cur - 1 };
            siblings.push((level[sib_idx], is_left));
            cur /= 2;
        }

        Ok(WotsSignature {
            leaf_index: leaf_idx,
            sig_elements,
            merkle_siblings: siblings,
        })
    }
}

pub fn verify_wots_merkle(root: [u8; 32], digest: &[u8; 32], sig: &WotsSignature) -> bool {
    if sig.sig_elements.len() != WOTS_CHAINS {
        return false;
    }
    let digits = digest_to_wots_digits(digest);
    let mut pk_hasher = Sha256::new();
    pk_hasher.update(b"QSHIELD-WOTS-PK-V1");
    pk_hasher.update(sig.leaf_index.to_le_bytes());

    for (c, (&d, &elem)) in digits.iter().zip(sig.sig_elements.iter()).enumerate() {
        let remaining = WOTS_MAX_STEPS - d;
        let recovered_pk_c = hash_chain(elem, sig.leaf_index, c, d, remaining);
        pk_hasher.update(recovered_pk_c);
    }
    let leaf_hash: [u8; 32] = pk_hasher.finalize().into();

    let mut cur = leaf_hash;
    for &(sib, sibling_is_right) in &sig.merkle_siblings {
        cur = if sibling_is_right {
            hash_merkle_pair(cur, sib)
        } else {
            hash_merkle_pair(sib, cur)
        };
    }
    cur == root
}

fn hash_merkle_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-MERKLE-NODE-V1");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Hybrid Dual-PQ Vault Signer & Stateful Monotonic Verifier (FIPS 204 ∧ Merkle-WOTS+)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridAuthorizationPacket {
    pub intent: WithdrawalIntent,
    pub mldsa65_sig: Vec<u8>,
    pub wots_sig: WotsSignature,
}

/// Stateful signing identity enforcing monotonic nonces and single-use OTS leaves.
pub struct HybridVaultSigner {
    pub expected_domain: String,
    pub chain_id: u64,
    pub vault_id: String,
    mldsa_sk: SigningKey<MlDsa65>,
    ots_tree: MerkleOtsSigner,
    next_seq: u64,
    next_ots: u64,
}

impl HybridVaultSigner {
    pub fn from_seeds(
        domain_tag: &str,
        chain_id: u64,
        vault_id: &str,
        mldsa_seed: [u8; 32],
        ots_seed: [u8; 32],
        ots_height: u32,
    ) -> Self {
        let seed_arr = ml_dsa::Seed::from(mldsa_seed);
        let mldsa_sk = SigningKey::<MlDsa65>::from_seed(&seed_arr);
        let ots_tree = MerkleOtsSigner::new(ots_seed, ots_height);
        Self {
            expected_domain: domain_tag.to_string(),
            chain_id,
            vault_id: vault_id.to_string(),
            mldsa_sk,
            ots_tree,
            next_seq: 1,
            next_ots: 0,
        }
    }

    pub fn verifying_key_material(&self) -> HybridVaultPolicy {
        let vk_bytes = self.mldsa_sk.verifying_key().encode();
        HybridVaultPolicy {
            expected_domain: self.expected_domain.clone(),
            chain_id: self.chain_id,
            vault_id: self.vault_id.clone(),
            mldsa65_vk: vk_bytes.to_vec(),
            merkle_ots_root: self.ots_tree.root(),
            ots_capacity: self.ots_tree.capacity(),
            last_seq: 0,
            used_ots_leaves: BTreeSet::new(),
        }
    }

    pub fn peek_next_slot(&self) -> (u64, u64) {
        (self.next_seq, self.next_ots)
    }

    pub fn ots_capacity(&self) -> u64 {
        self.ots_tree.capacity()
    }

    pub fn is_ots_consumed(&self, leaf_idx: u64) -> bool {
        self.ots_tree.is_consumed(leaf_idx)
    }

    /// Restore monotonic counters and consumed/quarantined OTS leaf locks after WAL replay.
    pub fn restore_wal_state(
        &mut self,
        next_seq: u64,
        next_ots: u64,
        touched_leaves: &BTreeSet<u64>,
    ) {
        self.next_seq = next_seq.max(1);
        self.next_ots = next_ots;
        for &leaf in touched_leaves {
            self.ots_tree.mark_quarantined(leaf);
        }
    }

    /// Low-level raw leaf signing helper exposed for OTS single-use enforcement tests.
    pub fn attempt_raw_ots_sign(
        &mut self,
        leaf_idx: u64,
        digest: &[u8; 32],
    ) -> Result<WotsSignature, AuthError> {
        self.ots_tree.sign_leaf(leaf_idx, digest)
    }

    pub fn authorize_withdrawal(
        &mut self,
        rail_id: &str,
        recipient: &str,
        amount_sat: u64,
    ) -> Result<HybridAuthorizationPacket, AuthError> {
        let seq_nonce = self.next_seq;
        let ots_index = self.next_ots;
        let cap = self.ots_tree.capacity();
        if ots_index >= cap {
            return Err(AuthError::OtsLeafOutOfRange {
                index: ots_index,
                capacity: cap,
            });
        }
        if self.ots_tree.is_consumed(ots_index) {
            return Err(AuthError::OtsLeafReused { index: ots_index });
        }

        let intent = WithdrawalIntent {
            domain_tag: self.expected_domain.clone(),
            chain_id: self.chain_id,
            vault_id: self.vault_id.clone(),
            seq_nonce,
            ots_index,
            rail_id: rail_id.to_string(),
            recipient: recipient.to_string(),
            amount_sat,
        };
        let canonical = intent.canonical_bytes();
        let digest = intent.digest();

        // Advance monotonic counters and consume OTS leaf BEFORE emitting signatures
        // so failed retries cannot reuse an already-touched nonce or OTS leaf index.
        let wots_sig = self.ots_tree.sign_leaf(ots_index, &digest)?;
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_ots = self.next_ots.saturating_add(1);

        // Sign component 1: FIPS 204 ML-DSA-65 deterministic with domain context
        let sig = self
            .mldsa_sk
            .expanded_key()
            .sign_deterministic(&canonical, self.expected_domain.as_bytes())
            .map_err(|_| AuthError::MlDsaSignFailed)?;
        let mldsa65_sig = sig.encode().to_vec();

        Ok(HybridAuthorizationPacket {
            intent,
            mldsa65_sig,
            wots_sig,
        })
    }
}

/// Stateful on-vault / verifier policy state enforcing Lean 4 `ReplayMonotonicity`,
/// `DomainSeparation`, and `HybridCombiner`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridVaultPolicy {
    pub expected_domain: String,
    pub chain_id: u64,
    pub vault_id: String,
    pub mldsa65_vk: Vec<u8>,
    pub merkle_ots_root: [u8; 32],
    pub ots_capacity: u64,
    pub last_seq: u64,
    pub used_ots_leaves: BTreeSet<u64>,
}

impl HybridVaultPolicy {
    pub fn verify_and_apply(&mut self, pkt: &HybridAuthorizationPacket) -> Result<(), AuthError> {
        if pkt.intent.domain_tag != self.expected_domain {
            return Err(AuthError::DomainMismatch);
        }
        if pkt.intent.chain_id != self.chain_id || pkt.intent.vault_id != self.vault_id {
            return Err(AuthError::ChainOrVaultMismatch);
        }
        if pkt.intent.seq_nonce <= self.last_seq {
            return Err(AuthError::ReplayNonceNotMonotonic {
                expected_gt: self.last_seq,
                got: pkt.intent.seq_nonce,
            });
        }
        if pkt.intent.ots_index >= self.ots_capacity
            || pkt.wots_sig.leaf_index != pkt.intent.ots_index
        {
            return Err(AuthError::OtsLeafOutOfRange {
                index: pkt.intent.ots_index,
                capacity: self.ots_capacity,
            });
        }
        if self.used_ots_leaves.contains(&pkt.intent.ots_index) {
            return Err(AuthError::OtsLeafReused {
                index: pkt.intent.ots_index,
            });
        }

        // Verify FIPS 204 ML-DSA-65 BEFORE state mutation
        let enc_vk = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa65_vk.as_slice())
            .map_err(|_| AuthError::MlDsaVerifyFailed)?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        let sig = ml_dsa::Signature::<MlDsa65>::try_from(pkt.mldsa65_sig.as_slice())
            .map_err(|_| AuthError::MlDsaVerifyFailed)?;

        let canonical = pkt.intent.canonical_bytes();
        if !vk.verify_with_context(&canonical, self.expected_domain.as_bytes(), &sig) {
            return Err(AuthError::MlDsaVerifyFailed);
        }

        // Verify SHA-256 WOTS+ Merkle proof BEFORE state mutation (AND-combiner)
        let digest = pkt.intent.digest();
        if !verify_wots_merkle(self.merkle_ots_root, &digest, &pkt.wots_sig) {
            return Err(AuthError::MerkleOtsVerifyFailed);
        }

        // Atomic monotonic state transition (matches ReplayMonotonicity.applyTx_preserves_valid)
        self.last_seq = pkt.intent.seq_nonce;
        self.used_ots_leaves.insert(pkt.intent.ots_index);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// FIPS 203 ML-KEM-768 Private Settlement Relay Seal (blocks on-spend exposure)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedSettlementEnvelope {
    pub kem_ciphertext: Vec<u8>,
    pub encrypted_payload: Vec<u8>,
    pub mac_tag: [u8; 32],
}

fn xor_keystream_and_mac(shared_secret: &[u8], aad: &[u8], input: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut enc_key_h = Sha256::new();
    enc_key_h.update(b"QSHIELD-KEM-ENC-V1");
    enc_key_h.update(shared_secret);
    let enc_key: [u8; 32] = enc_key_h.finalize().into();

    let mut mac_key_h = Sha256::new();
    mac_key_h.update(b"QSHIELD-KEM-MAC-V1");
    mac_key_h.update(shared_secret);
    let mac_key: [u8; 32] = mac_key_h.finalize().into();

    let mut out = Vec::with_capacity(input.len());
    for (block_idx, chunk) in input.chunks(32).enumerate() {
        let mut ks = Sha256::new();
        ks.update(enc_key);
        ks.update((block_idx as u64).to_le_bytes());
        let pad: [u8; 32] = ks.finalize().into();
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ pad[i]);
        }
    }

    // MAC over ciphertext (Wait: compute separate helper for seal vs open on ciphertext)
    let mut m = Sha256::new();
    m.update(mac_key);
    m.update(aad);
    m.update(&(out.len() as u64).to_le_bytes());
    m.update(&out);
    (out, m.finalize().into())
}

fn compute_ciphertext_mac(shared_secret: &[u8], aad: &[u8], ct_bytes: &[u8]) -> [u8; 32] {
    let mut mac_key_h = Sha256::new();
    mac_key_h.update(b"QSHIELD-KEM-MAC-V1");
    mac_key_h.update(shared_secret);
    let mac_key: [u8; 32] = mac_key_h.finalize().into();

    let mut m = Sha256::new();
    m.update(mac_key);
    m.update(aad);
    m.update(&(ct_bytes.len() as u64).to_le_bytes());
    m.update(ct_bytes);
    m.finalize().into()
}

pub fn generate_kem768_relay_keys() -> (
    <MlKem768 as Kem>::DecapsulationKey,
    <MlKem768 as Kem>::EncapsulationKey,
) {
    MlKem768::generate_keypair()
}

pub fn seal_for_private_relay(
    ek: &<MlKem768 as Kem>::EncapsulationKey,
    aad: &[u8],
    plaintext: &[u8],
) -> SealedSettlementEnvelope {
    let (ct, ss) = ek.encapsulate();
    let (encrypted_payload, mac_tag) = xor_keystream_and_mac(ss.as_slice(), aad, plaintext);
    SealedSettlementEnvelope {
        kem_ciphertext: ct.to_vec(),
        encrypted_payload,
        mac_tag,
    }
}

pub fn open_from_private_relay(
    dk: &<MlKem768 as Kem>::DecapsulationKey,
    aad: &[u8],
    env: &SealedSettlementEnvelope,
) -> Result<Vec<u8>, AuthError> {
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(env.kem_ciphertext.as_slice())
        .map_err(|_| AuthError::EnvelopeMacFailed)?;
    let ss = dk.decapsulate(&ct);
    let expected_mac = compute_ciphertext_mac(ss.as_slice(), aad, &env.encrypted_payload);
    if expected_mac != env.mac_tag {
        return Err(AuthError::EnvelopeMacFailed);
    }
    let (plaintext, _) = xor_keystream_and_mac(ss.as_slice(), aad, &env.encrypted_payload);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signer() -> (HybridVaultSigner, HybridVaultPolicy) {
        let signer = HybridVaultSigner::from_seeds(
            "FURLPAY-QSHIELD-AUTH-V1",
            0,
            "btc-treasury-01",
            [0x11; 32],
            [0x22; 32],
            4,
        );
        let policy = signer.verifying_key_material();
        (signer, policy)
    }

    #[test]
    fn hybrid_mldsa65_plus_wots_roundtrip_and_monotonic_lock() {
        let (mut signer, mut policy) = test_signer();
        let pkt1 = signer
            .authorize_withdrawal("btc-p2wsh", "bc1qtestrecipient01", 125_000_000)
            .unwrap();
        let pkt2 = signer
            .authorize_withdrawal("btc-p2wsh", "bc1qtestrecipient02", 42_000)
            .unwrap();

        policy.verify_and_apply(&pkt1).unwrap();
        assert_eq!(policy.last_seq, 1);

        // Immediate replay of pkt1 MUST fail strictly
        assert!(matches!(
            policy.verify_and_apply(&pkt1).unwrap_err(),
            AuthError::ReplayNonceNotMonotonic {
                expected_gt: 1,
                got: 1
            }
        ));

        policy.verify_and_apply(&pkt2).unwrap();
        assert_eq!(policy.last_seq, 2);
        assert!(policy.used_ots_leaves.contains(&0));
        assert!(policy.used_ots_leaves.contains(&1));
    }

    #[test]
    fn and_combiner_rejects_if_either_mldsa_or_wots_fails() {
        let (mut signer, mut policy) = test_signer();
        let pkt = signer
            .authorize_withdrawal("eth-erc4337", "0xabc123", 1_000_000)
            .unwrap();

        // Corrupt ML-DSA-65 only
        let mut bad_mldsa = pkt.clone();
        bad_mldsa.mldsa65_sig[10] ^= 0xff;
        assert_eq!(
            policy.verify_and_apply(&bad_mldsa).unwrap_err(),
            AuthError::MlDsaVerifyFailed
        );

        // Corrupt WOTS only (ML-DSA still valid -> AND-combiner rejects!)
        let mut bad_wots = pkt.clone();
        bad_wots.wots_sig.sig_elements[0][0] ^= 0xff;
        assert_eq!(
            policy.verify_and_apply(&bad_wots).unwrap_err(),
            AuthError::MerkleOtsVerifyFailed
        );

        // Cross-chain replay (change chain_id)
        let mut cross_chain = pkt;
        cross_chain.intent.chain_id = 1;
        assert_eq!(
            policy.verify_and_apply(&cross_chain).unwrap_err(),
            AuthError::ChainOrVaultMismatch
        );
    }

    #[test]
    fn mlkem768_private_relay_seals_and_rejects_tamper() {
        let (dk, ek) = generate_kem768_relay_keys();
        let (mut signer, mut policy) = test_signer();
        let pkt = signer
            .authorize_withdrawal("btc-p2mr", "bc1zfuturepq", 50_000_000)
            .unwrap();
        let bytes = serde_json::to_vec(&pkt).unwrap();
        let aad = b"FURLPAY-RELAY-V1";

        let mut env = seal_for_private_relay(&ek, aad, &bytes);
        let opened = open_from_private_relay(&dk, aad, &env).unwrap();
        let recovered: HybridAuthorizationPacket = serde_json::from_slice(&opened).unwrap();
        policy.verify_and_apply(&recovered).unwrap();

        // Tamper ciphertext -> MAC rejection
        env.encrypted_payload[0] ^= 0x01;
        assert_eq!(
            open_from_private_relay(&dk, aad, &env).unwrap_err(),
            AuthError::EnvelopeMacFailed
        );
    }
}
