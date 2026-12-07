#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-transaction`
//!
//! Zero-panic Bitcoin transaction serializer/parser, BIP-143 (SegWit v0) and Legacy
//! preimage/digest engine, weight/vsize accounting, and default P2WSH relay checks.

use pqsb_core::sha256d;
use pqsb_serialization::{SerializationError, read_varint, write_varint};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SEQ_NO_RELATIVE_TIMELOCK: u32 = 0x8000_0000;
pub const LOCKTIME_PQSB_BASE: u32 = 500_000_000;
pub const MAX_STANDARD_P2WSH_SCRIPT_BYTES: usize = 3_600;
pub const MAX_STANDARD_P2WSH_STACK_ITEMS: usize = 100;
pub const MAX_STANDARD_P2WSH_STACK_ITEM_BYTES: usize = 80;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TxError {
    #[error("transaction parse error: {0}")]
    Parse(#[from] SerializationError),
    #[error("malformed transaction structure: {0}")]
    Malformed(&'static str),
    #[error("input index {index} out of bounds ({len} inputs)")]
    InputOutOfRange { index: usize, len: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub txid_le: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

impl TxInput {
    pub fn from_txid_hex(txid_be_hex: &str, vout: u32, sequence: u32) -> Result<Self, TxError> {
        let raw = pqsb_serialization::hex_decode(txid_be_hex)?;
        if raw.len() != 32 {
            return Err(TxError::Malformed("txid must be exactly 32 bytes"));
        }
        let mut txid_le = [0u8; 32];
        txid_le.copy_from_slice(&raw);
        txid_le.reverse();
        Ok(Self {
            txid_le,
            vout,
            script_sig: Vec::new(),
            sequence,
            witness: Vec::new(),
        })
    }

    pub fn outpoint_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..32].copy_from_slice(&self.txid_le);
        out[32..36].copy_from_slice(&self.vout.to_le_bytes());
        out
    }

    pub fn txid_hex(&self) -> String {
        let mut be = self.txid_le;
        be.reverse();
        pqsb_serialization::hex_encode(&be)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub value_sat: i64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinTx {
    pub version: i32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub locktime: u32,
}

impl BitcoinTx {
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    pub fn serialize(&self, include_witness: bool) -> Vec<u8> {
        let wit = include_witness && self.has_witness();
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&self.version.to_le_bytes());
        if wit {
            out.extend_from_slice(&[0x00, 0x01]);
        }
        write_varint(self.inputs.len() as u64, &mut out);
        for inp in &self.inputs {
            out.extend_from_slice(&inp.outpoint_bytes());
            write_varint(inp.script_sig.len() as u64, &mut out);
            out.extend_from_slice(&inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        write_varint(self.outputs.len() as u64, &mut out);
        for outp in &self.outputs {
            out.extend_from_slice(&outp.value_sat.to_le_bytes());
            write_varint(outp.script_pubkey.len() as u64, &mut out);
            out.extend_from_slice(&outp.script_pubkey);
        }
        if wit {
            for inp in &self.inputs {
                write_varint(inp.witness.len() as u64, &mut out);
                for item in &inp.witness {
                    write_varint(item.len() as u64, &mut out);
                    out.extend_from_slice(item);
                }
            }
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
        out
    }

    pub fn txid(&self) -> [u8; 32] {
        let mut h = sha256d(&self.serialize(false));
        h.reverse();
        h
    }

    pub fn txid_hex(&self) -> String {
        pqsb_serialization::hex_encode(&self.txid())
    }

    pub fn weight(&self) -> usize {
        let base_len = self.serialize(false).len();
        let total_len = self.serialize(true).len();
        3 * base_len + total_len
    }

    pub fn vsize(&self) -> usize {
        self.weight().div_ceil(4)
    }

    pub fn parse_raw(raw: &[u8]) -> Result<Self, TxError> {
        if raw.len() < 10 {
            return Err(TxError::Parse(SerializationError::UnexpectedEof));
        }
        let version = i32::from_le_bytes(raw[0..4].try_into().unwrap());
        let is_segwit = raw.get(4) == Some(&0x00) && raw.get(5) == Some(&0x01);
        let mut off = if is_segwit { 6 } else { 4 };

        let (n_in, next) = read_varint(raw, off)?;
        off = next;
        if n_in == 0 || n_in > 100_000 {
            return Err(TxError::Malformed("invalid input count"));
        }
        let mut inputs = Vec::with_capacity(n_in as usize);
        for _ in 0..n_in {
            let txid_slice = raw
                .get(off..off + 32)
                .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?;
            let mut txid_le = [0u8; 32];
            txid_le.copy_from_slice(txid_slice);
            let vout_slice = raw
                .get(off + 32..off + 36)
                .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?;
            let vout = u32::from_le_bytes(vout_slice.try_into().unwrap());
            off += 36;

            let (ss_len, next_off) = read_varint(raw, off)?;
            off = next_off;
            let ss = raw
                .get(off..off + ss_len as usize)
                .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?
                .to_vec();
            off += ss_len as usize;

            let seq_slice = raw
                .get(off..off + 4)
                .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?;
            let sequence = u32::from_le_bytes(seq_slice.try_into().unwrap());
            off += 4;
            inputs.push(TxInput {
                txid_le,
                vout,
                script_sig: ss,
                sequence,
                witness: Vec::new(),
            });
        }

        let (n_out, next) = read_varint(raw, off)?;
        off = next;
        if n_out == 0 || n_out > 100_000 {
            return Err(TxError::Malformed("invalid output count"));
        }
        let mut outputs = Vec::with_capacity(n_out as usize);
        for _ in 0..n_out {
            let val_slice = raw
                .get(off..off + 8)
                .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?;
            let value_sat = i64::from_le_bytes(val_slice.try_into().unwrap());
            off += 8;

            let (spk_len, next_off) = read_varint(raw, off)?;
            off = next_off;
            let spk = raw
                .get(off..off + spk_len as usize)
                .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?
                .to_vec();
            off += spk_len as usize;
            outputs.push(TxOutput {
                value_sat,
                script_pubkey: spk,
            });
        }

        if is_segwit {
            for inp in &mut inputs {
                let (w_cnt, next_off) = read_varint(raw, off)?;
                off = next_off;
                if w_cnt > 10_000 {
                    return Err(TxError::Malformed("excessive witness count"));
                }
                for _ in 0..w_cnt {
                    let (w_len, next_w) = read_varint(raw, off)?;
                    off = next_w;
                    let item = raw
                        .get(off..off + w_len as usize)
                        .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?
                        .to_vec();
                    off += w_len as usize;
                    inp.witness.push(item);
                }
            }
        }

        let lt_slice = raw
            .get(off..off + 4)
            .ok_or(TxError::Parse(SerializationError::UnexpectedEof))?;
        let locktime = u32::from_le_bytes(lt_slice.try_into().unwrap());
        off += 4;
        if off != raw.len() {
            return Err(TxError::Parse(SerializationError::TrailingBytes(
                raw.len() - off,
            )));
        }

        Ok(Self {
            version,
            inputs,
            outputs,
            locktime,
        })
    }

    pub fn outputs_serialized(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        for outp in &self.outputs {
            out.extend_from_slice(&outp.value_sat.to_le_bytes());
            write_varint(outp.script_pubkey.len() as u64, &mut out);
            out.extend_from_slice(&outp.script_pubkey);
        }
        out
    }

    /// BIP-143 SegWit v0 sighash preimage (`SIGHASH_ALL = 0x01`).
    pub fn bip143_preimage(
        &self,
        input_idx: usize,
        script_code: &[u8],
        amount_sat: i64,
        sighash_type: u32,
    ) -> Result<Vec<u8>, TxError> {
        let inp = self.inputs.get(input_idx).ok_or(TxError::InputOutOfRange {
            index: input_idx,
            len: self.inputs.len(),
        })?;
        let mut prevouts_raw = Vec::with_capacity(self.inputs.len() * 36);
        let mut seqs_raw = Vec::with_capacity(self.inputs.len() * 4);
        for i in &self.inputs {
            prevouts_raw.extend_from_slice(&i.outpoint_bytes());
            seqs_raw.extend_from_slice(&i.sequence.to_le_bytes());
        }
        let hash_prevouts = sha256d(&prevouts_raw);
        let hash_sequences = sha256d(&seqs_raw);
        let hash_outputs = sha256d(&self.outputs_serialized());

        let mut pre = Vec::with_capacity(156 + script_code.len());
        pre.extend_from_slice(&self.version.to_le_bytes());
        pre.extend_from_slice(&hash_prevouts);
        pre.extend_from_slice(&hash_sequences);
        pre.extend_from_slice(&inp.outpoint_bytes());
        write_varint(script_code.len() as u64, &mut pre);
        pre.extend_from_slice(script_code);
        pre.extend_from_slice(&amount_sat.to_le_bytes());
        pre.extend_from_slice(&inp.sequence.to_le_bytes());
        pre.extend_from_slice(&hash_outputs);
        pre.extend_from_slice(&self.locktime.to_le_bytes());
        pre.extend_from_slice(&sighash_type.to_le_bytes());
        Ok(pre)
    }

    pub fn bip143_digest(
        &self,
        input_idx: usize,
        script_code: &[u8],
        amount_sat: i64,
        sighash_type: u32,
    ) -> Result<[u8; 32], TxError> {
        Ok(sha256d(&self.bip143_preimage(
            input_idx,
            script_code,
            amount_sat,
            sighash_type,
        )?))
    }

    /// Legacy sighash preimage (`script_code` must already have `OP_CODESEPARATOR` stripped and `FindAndDelete` applied).
    pub fn legacy_preimage(
        &self,
        input_idx: usize,
        clean_script_code: &[u8],
        sighash_type: u32,
    ) -> Result<Vec<u8>, TxError> {
        if input_idx >= self.inputs.len() {
            return Err(TxError::InputOutOfRange {
                index: input_idx,
                len: self.inputs.len(),
            });
        }
        let mut pre = Vec::with_capacity(256 + clean_script_code.len());
        pre.extend_from_slice(&self.version.to_le_bytes());
        write_varint(self.inputs.len() as u64, &mut pre);
        for (idx, inp) in self.inputs.iter().enumerate() {
            pre.extend_from_slice(&inp.outpoint_bytes());
            if idx == input_idx {
                write_varint(clean_script_code.len() as u64, &mut pre);
                pre.extend_from_slice(clean_script_code);
            } else {
                write_varint(0, &mut pre);
            }
            pre.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        write_varint(self.outputs.len() as u64, &mut pre);
        pre.extend_from_slice(&self.outputs_serialized());
        pre.extend_from_slice(&self.locktime.to_le_bytes());
        pre.extend_from_slice(&sighash_type.to_le_bytes());
        Ok(pre)
    }

    pub fn legacy_digest(
        &self,
        input_idx: usize,
        clean_script_code: &[u8],
        sighash_type: u32,
    ) -> Result<[u8; 32], TxError> {
        Ok(sha256d(&self.legacy_preimage(
            input_idx,
            clean_script_code,
            sighash_type,
        )?))
    }

    /// Evaluates Bitcoin Core's default P2WSH relay policy limits (distinct from consensus!).
    pub fn p2wsh_relay_violations(&self, input_idx: usize) -> Result<Vec<String>, TxError> {
        let inp = self.inputs.get(input_idx).ok_or(TxError::InputOutOfRange {
            index: input_idx,
            len: self.inputs.len(),
        })?;
        let mut issues = Vec::new();
        if inp.witness.is_empty() {
            issues.push("empty witness".into());
            return Ok(issues);
        }
        let witness_script = inp.witness.last().unwrap();
        if witness_script.len() > MAX_STANDARD_P2WSH_SCRIPT_BYTES {
            issues.push(format!(
                "witnessScript size {} > {MAX_STANDARD_P2WSH_SCRIPT_BYTES} B relay limit",
                witness_script.len()
            ));
        }
        let stack_items = inp.witness.len() - 1;
        if stack_items > MAX_STANDARD_P2WSH_STACK_ITEMS {
            issues.push(format!(
                "witness stack items {stack_items} > {MAX_STANDARD_P2WSH_STACK_ITEMS} relay limit"
            ));
        }
        for (i, item) in inp.witness[..stack_items].iter().enumerate() {
            if item.len() > MAX_STANDARD_P2WSH_STACK_ITEM_BYTES {
                issues.push(format!(
                    "witness stack item #{i} len {} > {MAX_STANDARD_P2WSH_STACK_ITEM_BYTES} B",
                    item.len()
                ));
            }
        }
        Ok(issues)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_roundtrip_and_trailing_byte_rejection() {
        let mut inp = TxInput::from_txid_hex(
            "eba4784c157f531ea4152defaaef7fbe6ec4aba9b136c256c39709f1612eea9d",
            6,
            SEQ_NO_RELATIVE_TIMELOCK | 652,
        )
        .unwrap();
        inp.witness = vec![vec![0x01; 71], vec![0x51]];
        let tx = BitcoinTx {
            version: 2,
            inputs: vec![inp],
            outputs: vec![TxOutput {
                value_sat: 35_512,
                script_pubkey: vec![0x00, 0x14, 0xaa],
            }],
            locktime: 995_695_500,
        };
        let raw = tx.serialize(true);
        let parsed = BitcoinTx::parse_raw(&raw).unwrap();
        assert_eq!(parsed, tx);
        assert!(parsed.vsize() > 0);

        let mut bad = raw;
        bad.push(0x00);
        assert!(matches!(
            BitcoinTx::parse_raw(&bad),
            Err(TxError::Parse(SerializationError::TrailingBytes(1)))
        ));
    }
}
