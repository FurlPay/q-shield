#![forbid(unsafe_code)]

//! Layer 4 foundation: Merkle root computation with duplicate-leaf mutation
//! detection (CVE-2012-2459 class) for Bitcoin block integrity.
//!
//! Scope note: a matching Merkle root establishes consistency between a set of
//! transaction ids and a supplied root. It does NOT establish that the header
//! belongs to a valid chain, and it does NOT validate proof of work.

use sha2::{Digest, Sha256};

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    /// No transaction ids supplied.
    Empty,
    /// The final pair of a level is identical, so two different transaction
    /// lists can produce the same root. Rejected rather than silently hashed.
    DuplicateLeafAmbiguity,
}

/// Compute the Bitcoin Merkle root. Odd levels duplicate the last element.
///
/// A duplicated final pair is treated as an error, not as a normal tree: that
/// is the mutation ambiguity Bitcoin Core fixed after CVE-2012-2459.
pub fn merkle_root(txids: &[[u8; 32]]) -> Result<[u8; 32], MerkleError> {
    if txids.is_empty() {
        return Err(MerkleError::Empty);
    }
    let mut level: Vec<[u8; 32]> = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 && level[level.len() - 1] == level[level.len() - 2] {
            return Err(MerkleError::DuplicateLeafAmbiguity);
        }
        let mut next: Vec<[u8; 32]> = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                level[i]
            };
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&left);
            buf[32..].copy_from_slice(&right);
            next.push(double_sha256(&buf));
            i += 2;
        }
        level = next;
    }
    Ok(level[0])
}

#[cfg(test)]
fn decode_hex_local(s: &str) -> Option<Vec<u8>> {
    let b = s.trim().as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)? as u8;
        let lo = (b[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Bitcoin genesis block coinbase transaction, serialized (authoritative).
    const GENESIS_TX_HEX: &str = concat!(
        "01000000010000000000000000000000000000000000000000000000000000000000000000",
        "ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368",
        "616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f7574",
        "20666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967",
        "f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec",
        "112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
    );
    const GENESIS_TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

    fn hex32(s: &str) -> [u8; 32] {
        let v = decode_hex_local(s).expect("hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    fn to_hex(b: &[u8; 32]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn genesis_txid_matches_authoritative_value() {
        let raw = decode_hex_local(GENESIS_TX_HEX).expect("genesis hex");
        let txid = double_sha256(&raw);
        // Bitcoin displays txids in reversed byte order relative to the digest.
        let mut display = txid;
        display.reverse();
        assert_eq!(to_hex(&display), GENESIS_TXID, "genesis txid mismatch");
    }

    #[test]
    fn genesis_merkle_root_equals_single_txid() {
        let txid = hex32(GENESIS_TXID);
        assert_eq!(merkle_root(&[txid]).unwrap(), txid);
    }

    #[test]
    fn two_leaf_root_is_double_sha256_of_concatenation() {
        let a = hex32(GENESIS_TXID);
        let mut b = a;
        b[0] ^= 0xff;
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&a);
        buf[32..].copy_from_slice(&b);
        assert_eq!(merkle_root(&[a, b]).unwrap(), double_sha256(&buf));
    }

    #[test]
    fn duplicate_final_pair_is_rejected() {
        let a = hex32(GENESIS_TXID);
        let mut b = a;
        b[0] ^= 0x01;
        // odd length with last two equal => mutation ambiguity
        assert_eq!(
            merkle_root(&[a, b, b]),
            Err(MerkleError::DuplicateLeafAmbiguity)
        );
    }

    #[test]
    fn empty_input_is_rejected() {
        assert_eq!(merkle_root(&[]), Err(MerkleError::Empty));
    }
}
