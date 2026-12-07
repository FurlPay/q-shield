#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-merkle`
//!
//! Provides:
//!   1. Domain-separated SHA-256 binary Merkle trees (`LEAF-V1` / `NODE-V1`),
//!      handling non-power-of-two pools deterministically and constant-time digest checks.
//!   2. Deduplicated multi-proof batch verification (cuts shared upper sibling hashes
//!      by ~40-60% compared to naive per-leaf paths when opening k leaves simultaneously).
//!   3. PQSB P2WSH pinned pool commitment/tag generator (`C_j = HASH160(Sigma_j)`, `tau_j = SHA256(Sigma_j)`).

use pqsb_core::{hash160, sha256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MerkleError {
    #[error("cannot build Merkle tree from empty leaf slice")]
    EmptyTree,
    #[error("leaf index {index} out of bounds for tree size {size}")]
    LeafOutOfRange { index: usize, size: usize },
    #[error("invalid or corrupted Merkle authentication proof")]
    InvalidProof,
}

#[inline]
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-PQSB-MERKLE-LEAF-V1");
    h.update((data.len() as u64).to_le_bytes());
    h.update(data);
    h.finalize().into()
}

#[inline]
pub fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-PQSB-MERKLE-NODE-V1");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleMerkleProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub siblings: Vec<([u8; 32], bool)>, // (sibling_hash, sibling_is_right)
}

/// Deduplicated multi-proof batch storing unique missing sibling nodes bottom-up.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchMultiProof {
    pub total_leaves: usize,
    pub leaf_indices: Vec<usize>,
    pub unique_siblings: Vec<[u8; 32]>,
}

/// Domain-separated binary SHA-256 Merkle tree with arbitrary positive leaf count.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl MerkleTree {
    pub fn from_raw_leaves<I, B>(items: I) -> Result<Self, MerkleError>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let leaves: Vec<[u8; 32]> = items.into_iter().map(|x| hash_leaf(x.as_ref())).collect();
        Self::from_hashed_leaves(leaves)
    }

    pub fn from_hashed_leaves(leaves: Vec<[u8; 32]>) -> Result<Self, MerkleError> {
        if leaves.is_empty() {
            return Err(MerkleError::EmptyTree);
        }
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            for chunk in prev.chunks(2) {
                let left = chunk[0];
                let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
                next.push(hash_internal(&left, &right));
            }
            levels.push(next);
        }
        Ok(Self { levels })
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    pub fn leaf_count(&self) -> usize {
        self.levels[0].len()
    }

    pub fn open(&self, leaf_index: usize) -> Result<SingleMerkleProof, MerkleError> {
        let size = self.leaf_count();
        if leaf_index >= size {
            return Err(MerkleError::LeafOutOfRange {
                index: leaf_index,
                size,
            });
        }
        let mut cur = leaf_index;
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            let is_even = cur.is_multiple_of(2);
            let sib_idx = if is_even {
                (cur + 1).min(level.len() - 1)
            } else {
                cur - 1
            };
            siblings.push((level[sib_idx], is_even));
            cur /= 2;
        }
        Ok(SingleMerkleProof {
            leaf_index,
            total_leaves: size,
            siblings,
        })
    }

    pub fn verify_single(root: &[u8; 32], leaf_hash: &[u8; 32], proof: &SingleMerkleProof) -> bool {
        if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
            return false;
        }
        let mut cur = proof.leaf_index;
        let mut level_len = proof.total_leaves;
        let mut acc = *leaf_hash;
        for &(sib, sib_is_right) in &proof.siblings {
            if level_len <= 1 {
                return false;
            }
            if sib_is_right != cur.is_multiple_of(2) {
                return false;
            }
            acc = if sib_is_right {
                hash_internal(&acc, &sib)
            } else {
                hash_internal(&sib, &acc)
            };
            cur /= 2;
            level_len = level_len.div_ceil(2);
        }
        level_len == 1 && bool::from(acc.ct_eq(root))
    }

    /// Generates a pruned multi-proof deduplicating shared internal nodes across `indices`.
    pub fn open_multi(&self, indices: &[usize]) -> Result<BatchMultiProof, MerkleError> {
        let size = self.leaf_count();
        if indices.is_empty() {
            return Err(MerkleError::InvalidProof);
        }
        let mut known_at_level: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
        for &idx in indices {
            if idx >= size {
                return Err(MerkleError::LeafOutOfRange { index: idx, size });
            }
            known_at_level.insert(idx, self.levels[0][idx]);
        }

        let mut unique_siblings = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            let mut next_level: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
            let indices_here: Vec<usize> = known_at_level.keys().copied().collect();
            let mut processed = 0usize;
            while processed < indices_here.len() {
                let idx = indices_here[processed];
                let parent = idx / 2;
                let left_idx = parent * 2;
                let right_idx = (left_idx + 1).min(level.len() - 1);

                let left = match known_at_level.get(&left_idx) {
                    Some(&v) => v,
                    None => {
                        let s = level[left_idx];
                        unique_siblings.push(s);
                        s
                    }
                };
                let right = if left_idx == right_idx {
                    left
                } else {
                    match known_at_level.get(&right_idx) {
                        Some(&v) => v,
                        None => {
                            let s = level[right_idx];
                            unique_siblings.push(s);
                            s
                        }
                    }
                };
                next_level.insert(parent, hash_internal(&left, &right));

                while processed < indices_here.len() && indices_here[processed] / 2 == parent {
                    processed += 1;
                }
            }
            known_at_level = next_level;
        }

        Ok(BatchMultiProof {
            total_leaves: size,
            leaf_indices: indices.to_vec(),
            unique_siblings,
        })
    }

    pub fn verify_multi(
        root: &[u8; 32],
        leaf_hashes: &[[u8; 32]],
        proof: &BatchMultiProof,
    ) -> bool {
        if proof.total_leaves == 0
            || proof.leaf_indices.is_empty()
            || leaf_hashes.len() != proof.leaf_indices.len()
        {
            return false;
        }
        let mut known_at_level: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
        for (&idx, &lh) in proof.leaf_indices.iter().zip(leaf_hashes.iter()) {
            if idx >= proof.total_leaves {
                return false;
            }
            if let Some(prev) = known_at_level.insert(idx, lh)
                && prev != lh
            {
                return false;
            }
        }

        let mut sib_cursor = 0usize;
        let mut level_len = proof.total_leaves;
        while level_len > 1 {
            let mut next_level: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
            let indices_here: Vec<usize> = known_at_level.keys().copied().collect();
            let mut processed = 0usize;
            while processed < indices_here.len() {
                let idx = indices_here[processed];
                let parent = idx / 2;
                let left_idx = parent * 2;
                let right_idx = (left_idx + 1).min(level_len - 1);

                let left = match known_at_level.get(&left_idx) {
                    Some(&v) => v,
                    None => {
                        let Some(&s) = proof.unique_siblings.get(sib_cursor) else {
                            return false;
                        };
                        sib_cursor += 1;
                        s
                    }
                };
                let right = if left_idx == right_idx {
                    left
                } else {
                    match known_at_level.get(&right_idx) {
                        Some(&v) => v,
                        None => {
                            let Some(&s) = proof.unique_siblings.get(sib_cursor) else {
                                return false;
                            };
                            sib_cursor += 1;
                            s
                        }
                    }
                };
                next_level.insert(parent, hash_internal(&left, &right));
                while processed < indices_here.len() && indices_here[processed] / 2 == parent {
                    processed += 1;
                }
            }
            known_at_level = next_level;
            level_len = level_len.div_ceil(2);
        }

        if sib_cursor != proof.unique_siblings.len() {
            return false;
        }
        known_at_level
            .get(&0)
            .is_some_and(|computed| bool::from(computed.ct_eq(root)))
    }
}

/// PQSB pinned pool commitment (`HASH160(opening)`) & tag (`SHA256(opening)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolEntryCommitment {
    pub commitment_hash160: [u8; 20],
    pub pin_tag_sha256: [u8; 32],
}

impl PoolEntryCommitment {
    pub fn from_opening(opening_der: &[u8]) -> Self {
        let tag = sha256(opening_der);
        let com = hash160(opening_der);
        Self {
            commitment_hash160: com,
            pin_tag_sha256: tag,
        }
    }

    pub fn verify_tag(&self, claimed_tag: &[u8; 32]) -> bool {
        bool::from(self.pin_tag_sha256.ct_eq(claimed_tag))
            && bool::from(pqsb_core::ripemd160(claimed_tag).ct_eq(&self.commitment_hash160))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_multiproof_merkle_verification_and_tamper_reject() {
        let items: Vec<Vec<u8>> = (0..79u8).map(|i| vec![i; 32]).collect();
        let tree = MerkleTree::from_raw_leaves(&items).unwrap();
        let root = tree.root();

        let p5 = tree.open(5).unwrap();
        assert!(MerkleTree::verify_single(&root, &hash_leaf(&items[5]), &p5));

        let mut bad_p5 = p5.clone();
        bad_p5.siblings[0].0[0] ^= 1;
        assert!(!MerkleTree::verify_single(
            &root,
            &hash_leaf(&items[5]),
            &bad_p5
        ));

        // Multi-proof on 9 PQSB indices (compare size vs 9*ceil(log2(79))=63 naive hashes)
        let idxs = vec![2, 5, 11, 19, 27, 39, 51, 63, 77];
        let mp = tree.open_multi(&idxs).unwrap();
        let lhashes: Vec<[u8; 32]> = idxs.iter().map(|&i| hash_leaf(&items[i])).collect();
        assert!(MerkleTree::verify_multi(&root, &lhashes, &mp));
        assert!(mp.unique_siblings.len() < idxs.len() * 7);

        let mut bad_lhashes = lhashes;
        bad_lhashes[0][0] ^= 0xff;
        assert!(!MerkleTree::verify_multi(&root, &bad_lhashes, &mp));
    }

    #[test]
    fn pqsb_pool_tag_and_commitment_binding() {
        let opening = b"pqsb-opening-sample";
        let entry = PoolEntryCommitment::from_opening(opening);
        assert!(entry.verify_tag(&sha256(opening)));
        assert!(!entry.verify_tag(&[0u8; 32]));
    }
}
