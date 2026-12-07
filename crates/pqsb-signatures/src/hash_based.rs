#![forbid(unsafe_code)]

//! Clean-room hash-based signature suite (WOTS+, Lamport OTS, Stateful Merkle-XMSS)
//! with explicit tweakable domain separation and subtle constant-time verification.

use pqsb_merkle::{MerkleTree, SingleMerkleProof, hash_leaf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WotsPlusSignature {
    pub leaf_index: u64,
    pub winternitz_w: usize,
    pub sig_elements: Vec<[u8; 32]>,
}

/// Tweakable RFC 8391-inspired SHA-256 WOTS+ (`w = 4` or `w = 16`).
pub struct WotsPlusSigner {
    seed: [u8; 32],
    w: usize,
}

impl Drop for WotsPlusSigner {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl WotsPlusSigner {
    pub fn new(seed: [u8; 32], w: usize) -> Self {
        assert!(
            w == 4 || w == 16,
            "supported Winternitz parameters are w=4 or w=16"
        );
        Self { seed, w }
    }

    pub fn chain_count(w: usize) -> usize {
        if w == 16 { 67 } else { 133 } // w=4: 128 data base-4 digits + 5 checksum digits
    }

    fn base_digits(digest: &[u8; 32], w: usize) -> Vec<usize> {
        let max_step = w - 1;
        if w == 16 {
            let mut d = Vec::with_capacity(67);
            let mut csum = 0usize;
            for &b in digest {
                let hi = (b >> 4) as usize;
                let lo = (b & 0x0f) as usize;
                d.push(hi);
                d.push(lo);
                csum += (max_step - hi) + (max_step - lo);
            }
            d.push((csum >> 8) & 0x0f);
            d.push((csum >> 4) & 0x0f);
            d.push(csum & 0x0f);
            d
        } else {
            let mut d = Vec::with_capacity(133);
            let mut csum = 0usize;
            for &b in digest {
                for shift in [6, 4, 2, 0] {
                    let digit = ((b >> shift) & 0x03) as usize;
                    d.push(digit);
                    csum += max_step - digit;
                }
            }
            for k in (0..5).rev() {
                d.push((csum >> (2 * k)) & 0x03);
            }
            d
        }
    }

    fn chain(
        mut cur: [u8; 32],
        leaf_idx: u64,
        chain_idx: usize,
        start: usize,
        steps: usize,
    ) -> [u8; 32] {
        for s in start..(start + steps) {
            let mut h = Sha256::new();
            h.update(b"QSHIELD-WOTS-PLUS-CHAIN-V1");
            h.update(leaf_idx.to_le_bytes());
            h.update((chain_idx as u16).to_le_bytes());
            h.update((s as u16).to_le_bytes());
            h.update(cur);
            cur = h.finalize().into();
        }
        cur
    }

    fn sk_elem(&self, leaf_idx: u64, chain_idx: usize) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"QSHIELD-WOTS-PLUS-SK-V1");
        h.update(self.seed);
        h.update(leaf_idx.to_le_bytes());
        h.update((chain_idx as u16).to_le_bytes());
        h.finalize().into()
    }

    pub fn pk_digest(&self, leaf_idx: u64) -> [u8; 32] {
        let len = Self::chain_count(self.w);
        let max_step = self.w - 1;
        let mut h = Sha256::new();
        h.update(b"QSHIELD-WOTS-PLUS-PK-V1");
        h.update((self.w as u16).to_le_bytes());
        h.update(leaf_idx.to_le_bytes());
        for c in 0..len {
            let sk = self.sk_elem(leaf_idx, c);
            h.update(Self::chain(sk, leaf_idx, c, 0, max_step));
        }
        h.finalize().into()
    }

    pub fn sign(&self, leaf_idx: u64, digest: &[u8; 32]) -> WotsPlusSignature {
        let digits = Self::base_digits(digest, self.w);
        let mut elems = Vec::with_capacity(digits.len());
        for (c, &d) in digits.iter().enumerate() {
            elems.push(Self::chain(self.sk_elem(leaf_idx, c), leaf_idx, c, 0, d));
        }
        WotsPlusSignature {
            leaf_index: leaf_idx,
            winternitz_w: self.w,
            sig_elements: elems,
        }
    }

    pub fn verify_pk_digest(
        sig: &WotsPlusSignature,
        digest: &[u8; 32],
        expected_pk: &[u8; 32],
    ) -> bool {
        if sig.winternitz_w != 4 && sig.winternitz_w != 16 {
            return false;
        }
        let digits = Self::base_digits(digest, sig.winternitz_w);
        if sig.sig_elements.len() != digits.len() {
            return false;
        }
        let max_step = sig.winternitz_w - 1;
        let mut h = Sha256::new();
        h.update(b"QSHIELD-WOTS-PLUS-PK-V1");
        h.update((sig.winternitz_w as u16).to_le_bytes());
        h.update(sig.leaf_index.to_le_bytes());
        for (c, &d) in digits.iter().enumerate() {
            h.update(Self::chain(
                sig.sig_elements[c],
                sig.leaf_index,
                c,
                d,
                max_step - d,
            ));
        }
        let computed: [u8; 32] = h.finalize().into();
        bool::from(computed.ct_eq(expected_pk))
    }
}

/// Classic 256-bit Lamport One-Time Signature (benchmark baseline: huge 16 KB sig, 1 hash per bit).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LamportSignature {
    pub revealed_preimages: Vec<[u8; 32]>, // 256 elements = 8,192 B
}

pub struct LamportSigner {
    seed: [u8; 32],
    consumed: bool,
    pub pk_commitment: [u8; 32],
}

impl Drop for LamportSigner {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl LamportSigner {
    fn elem_sk(seed: &[u8; 32], bit_idx: usize, val: u8) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"QSHIELD-LAMPORT-SK-V1");
        h.update(seed);
        h.update((bit_idx as u16).to_le_bytes());
        h.update([val]);
        h.finalize().into()
    }

    fn pk_pair(seed: &[u8; 32], bit_idx: usize) -> ([u8; 32], [u8; 32]) {
        let p0: [u8; 32] = Sha256::digest(Self::elem_sk(seed, bit_idx, 0)).into();
        let p1: [u8; 32] = Sha256::digest(Self::elem_sk(seed, bit_idx, 1)).into();
        (p0, p1)
    }

    pub fn new(seed: [u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"QSHIELD-LAMPORT-PKROOT-V1");
        for i in 0..256 {
            let (p0, p1) = Self::pk_pair(&seed, i);
            h.update(p0);
            h.update(p1);
        }
        Self {
            seed,
            consumed: false,
            pk_commitment: h.finalize().into(),
        }
    }

    pub fn sign(&mut self, digest: &[u8; 32]) -> Result<LamportSignature, &'static str> {
        if self.consumed {
            return Err("Lamport OTS already consumed");
        }
        self.consumed = true;
        let mut preimages = Vec::with_capacity(256);
        for i in 0..256 {
            let bit = (digest[i / 8] >> (7 - (i % 8))) & 1;
            preimages.push(Self::elem_sk(&self.seed, i, bit));
        }
        Ok(LamportSignature {
            revealed_preimages: preimages,
        })
    }

    pub fn verify(&self, digest: &[u8; 32], sig: &LamportSignature) -> bool {
        if sig.revealed_preimages.len() != 256 {
            return false;
        }
        let mut ok = subtle::Choice::from(1u8);
        for i in 0..256 {
            let bit = (digest[i / 8] >> (7 - (i % 8))) & 1;
            let got: [u8; 32] = Sha256::digest(sig.revealed_preimages[i]).into();
            let (p0, p1) = Self::pk_pair(&self.seed, i);
            let want = if bit == 0 { p0 } else { p1 };
            ok &= got.ct_eq(&want);
        }
        bool::from(ok)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XmssSignature {
    pub wots: WotsPlusSignature,
    pub merkle_proof: SingleMerkleProof,
}

/// Stateful Merkle-XMSS signer enforcing `&mut self` monotonic single-use leaf advancement.
pub struct XmssSigner {
    wots: WotsPlusSigner,
    tree: MerkleTree,
    next_leaf: u64,
}

impl XmssSigner {
    pub fn new(seed: [u8; 32], tree_height: u32, w: usize) -> Self {
        assert!(tree_height <= 12);
        let n = 1usize << tree_height;
        let wots = WotsPlusSigner::new(seed, w);
        let leaves: Vec<[u8; 32]> = (0..n)
            .map(|i| hash_leaf(&wots.pk_digest(i as u64)))
            .collect();
        let tree = MerkleTree::from_hashed_leaves(leaves).unwrap();
        Self {
            wots,
            tree,
            next_leaf: 0,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.tree.root()
    }

    pub fn sign(&mut self, digest: &[u8; 32]) -> Result<XmssSignature, &'static str> {
        let cap = self.tree.leaf_count() as u64;
        if self.next_leaf >= cap {
            return Err("XMSS tree exhausted");
        }
        let idx = self.next_leaf;
        self.next_leaf += 1;
        let wots_sig = self.wots.sign(idx, digest);
        let proof = self.tree.open(idx as usize).map_err(|_| "open failed")?;
        Ok(XmssSignature {
            wots: wots_sig,
            merkle_proof: proof,
        })
    }

    pub fn verify(root: &[u8; 32], digest: &[u8; 32], sig: &XmssSignature) -> bool {
        if sig.wots.leaf_index != sig.merkle_proof.leaf_index as u64 {
            return false;
        }
        let digits = WotsPlusSigner::base_digits(digest, sig.wots.winternitz_w);
        if sig.wots.sig_elements.len() != digits.len() {
            return false;
        }
        let max_step = sig.wots.winternitz_w - 1;
        let mut h = Sha256::new();
        h.update(b"QSHIELD-WOTS-PLUS-PK-V1");
        h.update((sig.wots.winternitz_w as u16).to_le_bytes());
        h.update(sig.wots.leaf_index.to_le_bytes());
        for (c, &d) in digits.iter().enumerate() {
            h.update(WotsPlusSigner::chain(
                sig.wots.sig_elements[c],
                sig.wots.leaf_index,
                c,
                d,
                max_step - d,
            ));
        }
        let computed_pk: [u8; 32] = h.finalize().into();
        MerkleTree::verify_single(root, &hash_leaf(&computed_pk), &sig.merkle_proof)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureSchemeSummary {
    pub name: &'static str,
    pub stateful: bool,
    pub sig_bytes: usize,
    pub pubkey_bytes: usize,
    pub bitcoin_consensus_today: bool,
    pub security_assumption: &'static str,
}

pub fn scheme_comparison_table() -> Vec<SignatureSchemeSummary> {
    vec![
        SignatureSchemeSummary {
            name: "PQSB SegWit Pinned (N=79, h=9, k=4, Level 80)",
            stateful: true,
            sig_bytes: 3420,
            pubkey_bytes: 32, // P2WSH script hash
            bitcoin_consensus_today: true,
            security_assumption: "HASH160 preimage at rest (150b); 80b search in flight",
        },
        SignatureSchemeSummary {
            name: "PQSB Paper Table 1 Pinned (N=110, h=8, k=4, Level 91.42)",
            stateful: true,
            sig_bytes: 3860,
            pubkey_bytes: 32,
            bitcoin_consensus_today: true,
            security_assumption: "HASH160 preimage at rest (150b); 91.42b search in flight",
        },
        SignatureSchemeSummary {
            name: "XMSS-SHA256 (H=8, WOTS+ w=16, 256-leaf)",
            stateful: true,
            sig_bytes: 67 * 32 + 8 * 32,
            pubkey_bytes: 32,
            bitcoin_consensus_today: false,
            security_assumption: "QROM SHA-256 2nd-preimage / PRF (128b PQ / 256b classical)",
        },
        SignatureSchemeSummary {
            name: "XMSS-SHA256 (H=8, WOTS+ w=4, 256-leaf)",
            stateful: true,
            sig_bytes: 133 * 32 + 8 * 32,
            pubkey_bytes: 32,
            bitcoin_consensus_today: false,
            security_assumption: "QROM SHA-256 2nd-preimage / PRF (faster sign/ver vs w=16, 1.88x larger)",
        },
        SignatureSchemeSummary {
            name: "Lamport OTS (SHA-256, 256-bit)",
            stateful: true,
            sig_bytes: 8192,
            pubkey_bytes: 32,
            bitcoin_consensus_today: false,
            security_assumption: "One-way SHA-256 preimage (single use only)",
        },
        SignatureSchemeSummary {
            name: "FIPS 205 SLH-DSA-SHA2-128s (Stateless Ref)",
            stateful: false,
            sig_bytes: 7856,
            pubkey_bytes: 32,
            bitcoin_consensus_today: false,
            security_assumption: "Stateless hypertree + FORS hash preimages (128b PQ)",
        },
    ]
}
