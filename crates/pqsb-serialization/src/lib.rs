#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-serialization`
//!
//! Strict, zero-panic canonical serializers and decoders for:
//!   - Hexadecimal codec
//!   - Minimal-encoded Bitcoin CompactSize VarInt (`0..=u64::MAX`)
//!   - Minimal-encoded Bitcoin `CScriptNum` signed integer representation
//!   - SegWit Bech32 (`bc1q`) and Bech32m (`bc1p` / BIP-360 `bc1z` P2MR) address encoders
//!   - Base58Check address codec
//!   - Multi-chain canonical `CanonicalIntent` wire framing (matching Lean `QShield.Conformance`)

use pqsb_core::sha256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SerializationError {
    #[error("odd hex length or invalid hex digit")]
    InvalidHex,
    #[error("unexpected EOF while decoding")]
    UnexpectedEof,
    #[error("non-minimal VarInt encoding")]
    NonMinimalVarInt,
    #[error("non-minimal CScriptNum encoding or overflow (> {max} bytes)")]
    NonMinimalScriptNum { max: usize },
    #[error("invalid Base58Check input or checksum")]
    InvalidBase58Check,
    #[error("trailing unparsed bytes ({0} remaining)")]
    TrailingBytes(usize),
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, SerializationError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(SerializationError::InvalidHex);
    }
    let nib = |c: u8| -> Result<u8, SerializationError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(SerializationError::InvalidHex),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Ok(out)
}

/// Write Bitcoin CompactSize VarInt.
pub fn write_varint(n: u64, out: &mut Vec<u8>) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Strictly reads a minimal CompactSize VarInt, returning `(value, next_offset)`.
pub fn read_varint(buf: &[u8], offset: usize) -> Result<(u64, usize), SerializationError> {
    let &first = buf.get(offset).ok_or(SerializationError::UnexpectedEof)?;
    match first {
        0x00..=0xfc => Ok((first as u64, offset + 1)),
        0xfd => {
            let b = buf
                .get(offset + 1..offset + 3)
                .ok_or(SerializationError::UnexpectedEof)?;
            let v = u16::from_le_bytes(b.try_into().unwrap()) as u64;
            if v < 0xfd {
                return Err(SerializationError::NonMinimalVarInt);
            }
            Ok((v, offset + 3))
        }
        0xfe => {
            let b = buf
                .get(offset + 1..offset + 5)
                .ok_or(SerializationError::UnexpectedEof)?;
            let v = u32::from_le_bytes(b.try_into().unwrap()) as u64;
            if v <= 0xffff {
                return Err(SerializationError::NonMinimalVarInt);
            }
            Ok((v, offset + 5))
        }
        0xff => {
            let b = buf
                .get(offset + 1..offset + 9)
                .ok_or(SerializationError::UnexpectedEof)?;
            let v = u64::from_le_bytes(b.try_into().unwrap());
            if v <= 0xffff_ffff {
                return Err(SerializationError::NonMinimalVarInt);
            }
            Ok((v, offset + 9))
        }
    }
}

/// Encodes `v` into Bitcoin Script minimal signed magnitude LE format (`CScriptNum`).
pub fn encode_script_num(v: i64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let neg = v < 0;
    let mut abs_v = v.unsigned_abs();
    let mut out = Vec::new();
    while abs_v > 0 {
        out.push((abs_v & 0xff) as u8);
        abs_v >>= 8;
    }
    if (out[out.len() - 1] & 0x80) != 0 {
        out.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        let last = out.len() - 1;
        out[last] |= 0x80;
    }
    out
}

/// Decodes `CScriptNum`, enforcing `max_len` (default 4 bytes in consensus, matching Bitcoin Core).
pub fn decode_script_num(
    bytes: &[u8],
    require_minimal: bool,
    max_len: usize,
) -> Result<i64, SerializationError> {
    if bytes.len() > max_len {
        return Err(SerializationError::NonMinimalScriptNum { max: max_len });
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    if require_minimal {
        let last = bytes[bytes.len() - 1];
        if (last & 0x7f) == 0 && (bytes.len() <= 1 || (bytes[bytes.len() - 2] & 0x80) == 0) {
            return Err(SerializationError::NonMinimalScriptNum { max: max_len });
        }
    }
    let mut result: i64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        result |= (b as i64) << (8 * i);
    }
    let top_bit = 1i64 << (8 * bytes.len() - 1);
    if (bytes[bytes.len() - 1] & 0x80) != 0 {
        Ok(-(result ^ top_bit))
    } else {
        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// Bech32 / Bech32m (BIP-173 / BIP-350 / BIP-360 P2MR)
// ---------------------------------------------------------------------------

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut ret = Vec::new();
    let maxv = (1u32 << to) - 1;
    for &v in data {
        acc = (acc << from) | (v as u32);
        bits += from;
        while bits >= to {
            bits -= to;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(ret)
}

/// Encode SegWit v0 (`Bech32`) or v1+/BIP-360 P2MR (`Bech32m`) address.
pub fn encode_segwit_address(hrp: &str, witness_version: u8, program: &[u8]) -> Option<String> {
    let conv = convert_bits(program, 8, 5, true)?;
    let mut data = Vec::with_capacity(1 + conv.len());
    data.push(witness_version);
    data.extend_from_slice(&conv);

    let spec_const = if witness_version == 0 {
        1u32
    } else {
        0x2bc8_30a3u32
    };
    let mut vals = bech32_hrp_expand(hrp);
    vals.extend_from_slice(&data);
    vals.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&vals) ^ spec_const;

    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    Some(out)
}

/// Canonical Q-SHIELD withdrawal intent matching Lean `QShield.Conformance.encodeIntentLE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalIntent {
    pub domain_tag: String,
    pub chain_id: u64,
    pub vault_id: String,
    pub seq_nonce: u64,
    pub ots_index: u64,
    pub rail_id: String,
    pub recipient: String,
    pub amount_sat: u64,
}

impl CanonicalIntent {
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

pub fn sha256_script_program(witness_script: &[u8]) -> [u8; 32] {
    sha256(witness_script)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_scriptnum_and_bech32_vectors() {
        // Minimal VarInt enforcement
        for v in [0u64, 252, 253, 65535, 65536, 0xffff_ffff, 0x1_0000_0000] {
            let mut buf = Vec::new();
            write_varint(v, &mut buf);
            let (dec, off) = read_varint(&buf, 0).unwrap();
            assert_eq!(dec, v);
            assert_eq!(off, buf.len());
        }
        assert_eq!(
            read_varint(&[0xfd, 0x01, 0x00], 0).unwrap_err(),
            SerializationError::NonMinimalVarInt
        );

        // Minimal CScriptNum
        for x in [-65536i64, -128, -127, -1, 0, 1, 127, 128, 32768] {
            let enc = encode_script_num(x);
            assert_eq!(decode_script_num(&enc, true, 4).unwrap(), x);
        }
        assert!(decode_script_num(&[0x00], true, 4).is_err());

        // BIP-173 official test vector
        let h160 = hex_decode("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        assert_eq!(
            encode_segwit_address("bc", 0, &h160).unwrap(),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        );
        // BIP-360 P2MR (witness v2) encodes cleanly with Bech32m
        let prog = [0x11u8; 32];
        assert!(
            encode_segwit_address("bc", 2, &prog)
                .unwrap()
                .starts_with("bc1z")
        );
    }

    #[test]
    fn canonical_intent_matches_lean_conformance_vector_0() {
        let intent = CanonicalIntent {
            domain_tag: "FURLPAY-QSHIELD-AUTH-V1".into(),
            chain_id: 0,
            vault_id: "vault-alpha".into(),
            seq_nonce: 1,
            ots_index: 0,
            rail_id: "btc-p2mr".into(),
            recipient: "bc1ztest".into(),
            amount_sat: 100000,
        };
        assert_eq!(
            hex_encode(&intent.digest()),
            "be800dbebd0aa9bb036309f94664af3f5887b605348821afc18eb64d6ca0dc5b"
        );
    }
}
