#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-bitcoin-script`
//!
//! Independent pure-Rust Bitcoin Script compiler, opcode counter, `FindAndDelete`,
//! PQSB P2WSH & P2WSH-Pin script builders, consensus-faithful Stack VM evaluator,
//! and Track B (future soft-fork) vs Track A (consensus today) weight model.

use pqsb_core::{
    SECP256K1_HALF_N, SecpPoint, ecdsa_verify, hash160, parse_der_sig, ripemd160, sha1, sha256,
};
use pqsb_serialization::{decode_script_num, encode_script_num};
use pqsb_transaction::BitcoinTx;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_PUSHDATA4: u8 = 0x4e;
pub const OP_1NEGATE: u8 = 0x4f;
pub const OP_1: u8 = 0x51;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_2DUP: u8 = 0x6e;
pub const OP_3DUP: u8 = 0x6f;
pub const OP_2SWAP: u8 = 0x72;
pub const OP_DEPTH: u8 = 0x74;
pub const OP_DROP: u8 = 0x75;
pub const OP_DUP: u8 = 0x76;
pub const OP_OVER: u8 = 0x78;
pub const OP_PICK: u8 = 0x79;
pub const OP_ROLL: u8 = 0x7a;
pub const OP_ROT: u8 = 0x7b;
pub const OP_SWAP: u8 = 0x7c;
pub const OP_TUCK: u8 = 0x7d;
pub const OP_SIZE: u8 = 0x82;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_ADD: u8 = 0x93;
pub const OP_MIN: u8 = 0xa3;
pub const OP_RIPEMD160: u8 = 0xa6;
pub const OP_SHA1: u8 = 0xa7;
pub const OP_SHA256: u8 = 0xa8;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_CODESEPARATOR: u8 = 0xab;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
pub const OP_CHECKMULTISIG: u8 = 0xae;
pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;

pub const MAX_OPS: usize = 201;
pub const MAX_SCRIPT_BYTES: usize = 10_000;
pub const MAX_ELEMENT_BYTES: usize = 520;
pub const MAX_STACK_ITEMS: usize = 1_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScriptError {
    #[error("push element exceeds 520-byte consensus limit ({0} bytes)")]
    PushTooLarge(usize),
    #[error("malformed script push runs past script end at offset {0}")]
    TruncatedPush(usize),
    #[error("script size {0} exceeds 10,000-byte limit")]
    ScriptTooLarge(usize),
    #[error("counted opcodes {0} exceed 201 limit")]
    TooManyOps(usize),
    #[error("script execution failed: {0}")]
    EvalFailed(String),
}

pub fn push_data(data: &[u8]) -> Result<Vec<u8>, ScriptError> {
    let n = data.len();
    if n > MAX_ELEMENT_BYTES {
        return Err(ScriptError::PushTooLarge(n));
    }
    let mut out = Vec::with_capacity(n + 3);
    if n == 0 {
        out.push(OP_0);
    } else if n <= 0x4b {
        out.push(n as u8);
        out.extend_from_slice(data);
    } else if n <= 0xff {
        out.push(OP_PUSHDATA1);
        out.push(n as u8);
        out.extend_from_slice(data);
    } else {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(data);
    }
    Ok(out)
}

pub fn push_num(v: i64) -> Result<Vec<u8>, ScriptError> {
    if v == 0 {
        return Ok(vec![OP_0]);
    }
    if (1..=16).contains(&v) {
        return Ok(vec![OP_1 + (v as u8) - 1]);
    }
    if v == -1 {
        return Ok(vec![OP_1NEGATE]);
    }
    push_data(&encode_script_num(v))
}

pub struct ParsedOp<'a> {
    pub offset: usize,
    pub opcode: u8,
    pub raw: &'a [u8],
}

pub fn parse_script(script: &[u8]) -> Result<Vec<ParsedOp<'_>>, ScriptError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let o = script[i];
        let mut j = i + 1;
        if (1..=0x4b).contains(&o) {
            j += o as usize;
        } else if o == OP_PUSHDATA1 {
            let len = *script.get(i + 1).ok_or(ScriptError::TruncatedPush(i))? as usize;
            j += 1 + len;
        } else if o == OP_PUSHDATA2 {
            let b = script
                .get(i + 1..i + 3)
                .ok_or(ScriptError::TruncatedPush(i))?;
            let len = u16::from_le_bytes(b.try_into().unwrap()) as usize;
            j += 2 + len;
        } else if o == OP_PUSHDATA4 {
            let b = script
                .get(i + 1..i + 5)
                .ok_or(ScriptError::TruncatedPush(i))?;
            let len = u32::from_le_bytes(b.try_into().unwrap()) as usize;
            j += 4 + len;
        }
        if j > script.len() {
            return Err(ScriptError::TruncatedPush(i));
        }
        out.push(ParsedOp {
            offset: i,
            opcode: o,
            raw: &script[i..j],
        });
        i = j;
    }
    Ok(out)
}

fn push_value_of(op: &ParsedOp<'_>) -> Option<Vec<u8>> {
    match op.opcode {
        OP_0 => Some(Vec::new()),
        0x01..=0x4b => Some(op.raw[1..].to_vec()),
        OP_PUSHDATA1 => Some(op.raw[2..].to_vec()),
        OP_PUSHDATA2 => Some(op.raw[3..].to_vec()),
        OP_PUSHDATA4 => Some(op.raw[5..].to_vec()),
        OP_1NEGATE => Some(vec![0x81]),
        0x51..=0x60 => Some(vec![op.opcode - 0x50]),
        _ => None,
    }
}

pub fn count_ops(script: &[u8]) -> Result<usize, ScriptError> {
    let ops = parse_script(script)?;
    let mut n = 0usize;
    let mut last_small: Option<usize> = None;
    for item in ops {
        if item.opcode > 0x60 {
            n += 1;
        }
        if item.opcode == OP_CHECKMULTISIG || item.opcode == OP_CHECKMULTISIGVERIFY {
            n += last_small.unwrap_or(20);
        }
        last_small = if (0x51..=0x60).contains(&item.opcode) {
            Some((item.opcode - 0x50) as usize)
        } else {
            None
        };
    }
    Ok(n)
}

pub fn codeseparator_offsets(script: &[u8]) -> Result<Vec<usize>, ScriptError> {
    let ops = parse_script(script)?;
    let mut offs = Vec::new();
    for item in ops {
        if item.opcode == OP_CODESEPARATOR {
            offs.push(item.offset + item.raw.len());
        }
    }
    Ok(offs)
}

pub fn strip_codeseparators(script: &[u8]) -> Result<Vec<u8>, ScriptError> {
    let ops = parse_script(script)?;
    let mut out = Vec::with_capacity(script.len());
    for item in ops {
        if item.opcode != OP_CODESEPARATOR {
            out.extend_from_slice(item.raw);
        }
    }
    Ok(out)
}

/// Bitcoin Core `FindAndDelete`: removes canonical push of `sig` ONLY at opcode boundaries.
pub fn find_and_delete(script: &[u8], sig: &[u8]) -> Result<Vec<u8>, ScriptError> {
    if sig.len() > MAX_ELEMENT_BYTES {
        return Ok(script.to_vec());
    }
    let pat = push_data(sig)?;
    let ops = parse_script(script)?;
    let mut out = Vec::with_capacity(script.len());
    for item in ops {
        if item.raw != pat.as_slice() {
            out.extend_from_slice(item.raw);
        }
    }
    Ok(out)
}

pub fn p2wsh_script_pubkey(witness_script: &[u8]) -> [u8; 34] {
    let h = sha256(witness_script);
    let mut spk = [0u8; 34];
    spk[0] = OP_0;
    spk[1] = 0x20;
    spk[2..34].copy_from_slice(&h);
    spk
}

/// Builds a pinned (or unpinned when `pins_k == 0`) SegWit PQSB witness script
/// using strictly consensus-valid Bitcoin Script opcodes (`OP_ROLL`, `OP_PICK`,
/// `OP_HASH160`, `OP_RIPEMD160`, `OP_CODESEPARATOR`, `OP_CHECKSIG[VERIFY]`).
pub fn build_pqsb_p2wsh_script(
    commitments: &[[u8; 20]],
    ordinary_pk33: &[u8; 33],
    limits: &[usize],
    pins_k: usize,
) -> Result<Vec<u8>, ScriptError> {
    let n = commitments.len();
    let h = limits.len();
    if pins_k > h || n < h + pins_k {
        return Err(ScriptError::EvalFailed(
            "invalid pool/position/pin parameters".into(),
        ));
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StackLabel {
        Tag(usize),
        T(usize),
        A(usize),
        H(usize),
        B(usize),
        Idx(usize),
    }

    let mut below = Vec::new();
    for i in (0..h).rev() {
        if i < pins_k {
            below.push(StackLabel::Tag(i));
        }
        below.push(StackLabel::T(i));
        below.push(StackLabel::A(i));
        below.push(StackLabel::H(i));
        below.push(StackLabel::B(i));
        below.push(StackLabel::Idx(i));
    }

    let mut pool = n;
    let mut top = 0usize;
    let depth = |below: &[StackLabel], pool: usize, top: usize, target: StackLabel| -> usize {
        let idx = below.iter().position(|x| *x == target).unwrap();
        top + pool + below.len() - 1 - idx
    };

    let mut s = Vec::with_capacity(2048);
    for j in (1..=n).rev() {
        s.extend_from_slice(&push_data(&commitments[j - 1])?);
    }
    for i in 0..h {
        let d_idx = depth(&below, pool, top, StackLabel::Idx(i)) as i64;
        if i < pins_k {
            s.extend_from_slice(&push_num(d_idx)?);
            s.push(OP_PICK);
        } else {
            s.extend_from_slice(&push_num(d_idx)?);
            s.push(OP_ROLL);
            below.retain(|x| *x != StackLabel::Idx(i));
        }
        s.push(OP_ROLL);
        pool -= 1;
        top = 1;

        let d_h = depth(&below, pool, top, StackLabel::H(i)) as i64;
        s.extend_from_slice(&push_num(d_h)?);
        s.extend_from_slice(&[OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
        top = 0;

        if i < pins_k {
            let d_pin_idx = depth(&below, pool, top, StackLabel::Idx(i)) as i64;
            s.extend_from_slice(&push_num(d_pin_idx)?);
            s.push(OP_ROLL);
            below.retain(|x| *x != StackLabel::Idx(i));
            if i > 0 {
                s.extend_from_slice(&push_num(i as i64)?);
                s.push(OP_ADD);
            }
            s.push(OP_ROLL);
            pool -= 1;
            top = 1;

            let d_tag = depth(&below, pool, top, StackLabel::Tag(i)) as i64;
            s.extend_from_slice(&push_num(d_tag)?);
            s.extend_from_slice(&[OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]);
            below.retain(|x| *x != StackLabel::Tag(i));
            top = 0;
        }
    }
    s.extend(std::iter::repeat_n(OP_2DROP, pool / 2));
    s.extend(std::iter::repeat_n(OP_DROP, pool % 2));

    for &lim in limits {
        s.push(OP_OVER);
        s.extend_from_slice(&push_num(3)?);
        s.extend_from_slice(&[OP_PICK, OP_CHECKSIGVERIFY]);
        s.extend_from_slice(&push_num(3)?);
        s.extend_from_slice(&[OP_PICK, OP_SIZE]);
        s.extend_from_slice(&push_num(lim as i64)?);
        s.extend_from_slice(&[
            OP_EQUALVERIFY,
            OP_OVER,
            OP_CHECKSIGVERIFY,
            OP_CODESEPARATOR,
            OP_CHECKSIGVERIFY,
            OP_CHECKSIGVERIFY,
        ]);
    }
    s.extend_from_slice(&push_data(ordinary_pk33)?);
    s.push(OP_CHECKSIG);

    let ops = count_ops(&s)?;
    if ops > MAX_OPS {
        return Err(ScriptError::TooManyOps(ops));
    }
    Ok(s)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptEvalReport {
    pub accepted: bool,
    pub reason: String,
    pub ops_counted: usize,
    pub peak_stack_items: usize,
    pub checksig_count: usize,
}

/// Consensus-faithful Bitcoin Script VM supporting all opcodes exercised by P2WSH & Legacy PQSB.
pub fn execute_script(
    script: &[u8],
    initial_stack: &[Vec<u8>],
    tx: &BitcoinTx,
    input_idx: usize,
    amount_sat: i64,
    legacy_mode: bool,
) -> ScriptEvalReport {
    let mut stack: Vec<Vec<u8>> = initial_stack.to_vec();
    let mut peak = stack.len();
    let fail = |msg: String, ops: usize, peak: usize, checks: usize| ScriptEvalReport {
        accepted: false,
        reason: msg,
        ops_counted: ops,
        peak_stack_items: peak,
        checksig_count: checks,
    };

    if script.len() > MAX_SCRIPT_BYTES {
        return fail("script exceeds 10,000 bytes".into(), 0, peak, 0);
    }
    if stack.iter().any(|x| x.len() > MAX_ELEMENT_BYTES) {
        return fail("stack item exceeds 520 bytes".into(), 0, peak, 0);
    }
    if stack.len() > MAX_STACK_ITEMS {
        return fail("initial stack exceeds 1,000 items".into(), 0, peak, 0);
    }

    let parsed = match parse_script(script) {
        Ok(p) => p,
        Err(e) => return fail(e.to_string(), 0, peak, 0),
    };

    let mut code_begin = 0usize;
    let mut ops_counted = 0usize;
    let mut checksig_count = 0usize;

    let check_ecdsa = |sig: &[u8], pub_bytes: &[u8], sub_code: &[u8]| -> Result<bool, String> {
        if !sig.is_empty() && parse_der_sig(sig).is_none() {
            return Err("signature is not strict BIP-66 DER".into());
        }
        if sig.is_empty() {
            return Ok(false);
        }
        let Some((r, s, ht)) = parse_der_sig(sig) else {
            return Err("invalid DER signature".into());
        };
        if s > SECP256K1_HALF_N {
            return Err("signature fails BIP-146 low-s requirement".into());
        }
        if ht != 0x01 {
            return Err(format!("unsupported sighash type 0x{ht:02x}"));
        }
        let Some(pt) = SecpPoint::from_pubkey_bytes(pub_bytes) else {
            return Ok(false);
        };
        let digest = if legacy_mode {
            let stripped = strip_codeseparators(sub_code).map_err(|e| e.to_string())?;
            tx.legacy_digest(input_idx, &stripped, ht as u32)
                .map_err(|e| e.to_string())?
        } else {
            tx.bip143_digest(input_idx, sub_code, amount_sat, ht as u32)
                .map_err(|e| e.to_string())?
        };
        Ok(ecdsa_verify(pt, digest, r, s))
    };

    for item in parsed {
        if item.opcode > 0x60 {
            ops_counted += 1;
            if ops_counted > MAX_OPS {
                return fail(
                    "exceeded 201 operations limit".into(),
                    ops_counted,
                    peak,
                    checksig_count,
                );
            }
        }

        if let Some(val) = push_value_of(&item) {
            if val.len() > MAX_ELEMENT_BYTES {
                return fail(
                    "push exceeds 520 bytes".into(),
                    ops_counted,
                    peak,
                    checksig_count,
                );
            }
            stack.push(val);
        } else {
            match item.opcode {
                OP_DEPTH => stack.push(encode_script_num(stack.len() as i64)),
                OP_DROP => {
                    if stack.pop().is_none() {
                        return fail(
                            "stack underflow at OP_DROP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                }
                OP_2DROP => {
                    if stack.len() < 2 {
                        return fail(
                            "stack underflow at OP_2DROP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    stack.truncate(stack.len() - 2);
                }
                OP_DUP => {
                    let Some(x) = stack.last().cloned() else {
                        return fail(
                            "stack underflow at OP_DUP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    stack.push(x);
                }
                OP_2DUP => {
                    let n = stack.len();
                    if n < 2 {
                        return fail(
                            "stack underflow at OP_2DUP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let (a, b) = (stack[n - 2].clone(), stack[n - 1].clone());
                    stack.push(a);
                    stack.push(b);
                }
                OP_3DUP => {
                    let n = stack.len();
                    if n < 3 {
                        return fail(
                            "stack underflow at OP_3DUP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let slice = stack[n - 3..n].to_vec();
                    stack.extend(slice);
                }
                OP_OVER => {
                    let n = stack.len();
                    if n < 2 {
                        return fail(
                            "stack underflow at OP_OVER".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    stack.push(stack[n - 2].clone());
                }
                OP_SWAP => {
                    let n = stack.len();
                    if n < 2 {
                        return fail(
                            "stack underflow at OP_SWAP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    stack.swap(n - 1, n - 2);
                }
                OP_2SWAP => {
                    let n = stack.len();
                    if n < 4 {
                        return fail(
                            "stack underflow at OP_2SWAP".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    stack.swap(n - 4, n - 2);
                    stack.swap(n - 3, n - 1);
                }
                OP_ROT => {
                    let n = stack.len();
                    if n < 3 {
                        return fail(
                            "stack underflow at OP_ROT".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let v = stack.remove(n - 3);
                    stack.push(v);
                }
                OP_TUCK => {
                    let n = stack.len();
                    if n < 2 {
                        return fail(
                            "stack underflow at OP_TUCK".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let v = stack[n - 1].clone();
                    stack.insert(n - 2, v);
                }
                OP_PICK | OP_ROLL => {
                    let Some(idx_bytes) = stack.pop() else {
                        return fail(
                            "stack underflow at PICK/ROLL".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    let Ok(idx) = decode_script_num(&idx_bytes, true, 4) else {
                        return fail(
                            "non-minimal script index at PICK/ROLL".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    if idx < 0 || (idx as usize) >= stack.len() {
                        return fail(
                            format!(
                                "PICK/ROLL index {idx} out of bounds at offset {}",
                                item.offset
                            ),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let pos = stack.len() - 1 - (idx as usize);
                    let picked = if item.opcode == OP_PICK {
                        stack[pos].clone()
                    } else {
                        stack.remove(pos)
                    };
                    stack.push(picked);
                }
                OP_SIZE => {
                    let Some(top) = stack.last() else {
                        return fail(
                            "stack underflow at OP_SIZE".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    stack.push(encode_script_num(top.len() as i64));
                }
                OP_EQUALVERIFY => {
                    let (Some(a), Some(b)) = (stack.pop(), stack.pop()) else {
                        return fail(
                            "stack underflow at OP_EQUALVERIFY".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    if a != b {
                        return fail(
                            format!("OP_EQUALVERIFY failed at offset {}", item.offset),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                }
                OP_ADD | OP_MIN => {
                    let (Some(b_raw), Some(a_raw)) = (stack.pop(), stack.pop()) else {
                        return fail(
                            "stack underflow at arithmetic op".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    let (Ok(a), Ok(b)) = (
                        decode_script_num(&a_raw, true, 4),
                        decode_script_num(&b_raw, true, 4),
                    ) else {
                        return fail(
                            "non-minimal operand in arithmetic op".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    let res = if item.opcode == OP_ADD {
                        a + b
                    } else {
                        a.min(b)
                    };
                    stack.push(encode_script_num(res));
                }
                OP_HASH160 => {
                    let Some(x) = stack.pop() else {
                        return fail(
                            "stack underflow at OP_HASH160".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    stack.push(hash160(&x).to_vec());
                }
                OP_RIPEMD160 => {
                    let Some(x) = stack.pop() else {
                        return fail(
                            "stack underflow at OP_RIPEMD160".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    stack.push(ripemd160(&x).to_vec());
                }
                OP_SHA1 => {
                    let Some(x) = stack.pop() else {
                        return fail(
                            "stack underflow at OP_SHA1".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    stack.push(sha1(&x).to_vec());
                }
                OP_SHA256 => {
                    let Some(x) = stack.pop() else {
                        return fail(
                            "stack underflow at OP_SHA256".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    stack.push(sha256(&x).to_vec());
                }
                OP_CODESEPARATOR => {
                    code_begin = item.offset + item.raw.len();
                }
                OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                    let (Some(pub_b), Some(sig_b)) = (stack.pop(), stack.pop()) else {
                        return fail(
                            "stack underflow at OP_CHECKSIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    checksig_count += 1;
                    let mut sub = script[code_begin..].to_vec();
                    if legacy_mode {
                        match find_and_delete(&sub, &sig_b) {
                            Ok(s) => sub = s,
                            Err(e) => {
                                return fail(e.to_string(), ops_counted, peak, checksig_count);
                            }
                        }
                    }
                    let ok = match check_ecdsa(&sig_b, &pub_b, &sub) {
                        Ok(v) => v,
                        Err(reason) => return fail(reason, ops_counted, peak, checksig_count),
                    };
                    if item.opcode == OP_CHECKSIGVERIFY {
                        if !ok {
                            return fail(
                                format!("OP_CHECKSIGVERIFY failed at offset {}", item.offset),
                                ops_counted,
                                peak,
                                checksig_count,
                            );
                        }
                    } else {
                        stack.push(if ok { vec![1] } else { Vec::new() });
                    }
                }
                OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                    let Some(nk_b) = stack.pop() else {
                        return fail(
                            "stack underflow at CHECKMULTISIG keys".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    let Ok(nk) = decode_script_num(&nk_b, true, 4) else {
                        return fail(
                            "invalid n_keys at CHECKMULTISIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    if !(0..=20).contains(&nk) {
                        return fail(
                            "n_keys out of bounds at CHECKMULTISIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    ops_counted += nk as usize;
                    if ops_counted > MAX_OPS {
                        return fail(
                            "exceeded 201 ops in CHECKMULTISIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let mut keys = Vec::with_capacity(nk as usize);
                    for _ in 0..nk {
                        let Some(k) = stack.pop() else {
                            return fail(
                                "underflow popping CHECKMULTISIG keys".into(),
                                ops_counted,
                                peak,
                                checksig_count,
                            );
                        };
                        keys.push(k);
                    }
                    let Some(ns_b) = stack.pop() else {
                        return fail(
                            "underflow popping CHECKMULTISIG sig count".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    let Ok(ns) = decode_script_num(&ns_b, true, 4) else {
                        return fail(
                            "invalid n_sigs at CHECKMULTISIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    if ns < 0 || ns > nk {
                        return fail(
                            "n_sigs out of bounds at CHECKMULTISIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let mut sigs = Vec::with_capacity(ns as usize);
                    for _ in 0..ns {
                        let Some(g) = stack.pop() else {
                            return fail(
                                "underflow popping CHECKMULTISIG sigs".into(),
                                ops_counted,
                                peak,
                                checksig_count,
                            );
                        };
                        sigs.push(g);
                    }
                    let Some(dummy) = stack.pop() else {
                        return fail(
                            "underflow popping CHECKMULTISIG dummy".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    };
                    if !dummy.is_empty() {
                        return fail(
                            "NULLDUMMY violated at CHECKMULTISIG".into(),
                            ops_counted,
                            peak,
                            checksig_count,
                        );
                    }
                    let mut sub = script[code_begin..].to_vec();
                    if legacy_mode {
                        for g in &sigs {
                            sub = match find_and_delete(&sub, g) {
                                Ok(v) => v,
                                Err(e) => {
                                    return fail(e.to_string(), ops_counted, peak, checksig_count);
                                }
                            };
                        }
                    }
                    let mut ok = true;
                    let mut si = 0usize;
                    let mut ki = 0usize;
                    while ok && si < sigs.len() {
                        checksig_count += 1;
                        match check_ecdsa(&sigs[si], &keys[ki], &sub) {
                            Ok(true) => si += 1,
                            Ok(false) => {}
                            Err(reason) => return fail(reason, ops_counted, peak, checksig_count),
                        }
                        ki += 1;
                        if (sigs.len() - si) > (keys.len() - ki) {
                            ok = false;
                        }
                    }
                    if item.opcode == OP_CHECKMULTISIGVERIFY {
                        if !ok {
                            return fail(
                                format!("OP_CHECKMULTISIGVERIFY failed at offset {}", item.offset),
                                ops_counted,
                                peak,
                                checksig_count,
                            );
                        }
                    } else {
                        stack.push(if ok { vec![1] } else { Vec::new() });
                    }
                }
                other => {
                    return fail(
                        format!("unsupported opcode 0x{other:02x} at offset {}", item.offset),
                        ops_counted,
                        peak,
                        checksig_count,
                    );
                }
            }
        }
        peak = peak.max(stack.len());
        if stack.len() > MAX_STACK_ITEMS {
            return fail(
                "stack exceeded 1,000 items".into(),
                ops_counted,
                peak,
                checksig_count,
            );
        }
    }

    let Some(top) = stack.last() else {
        return fail(
            "empty final stack".into(),
            ops_counted,
            peak,
            checksig_count,
        );
    };
    let is_true =
        !top.is_empty() && !(top.len() == 1 && top[0] == 0x80) && top.iter().any(|&b| b != 0);
    if !is_true {
        return fail(
            "top stack item evaluated to false".into(),
            ops_counted,
            peak,
            checksig_count,
        );
    }
    if !legacy_mode && stack.len() != 1 {
        return fail(
            format!(
                "CLEANSTACK violated: {} items left on SegWit stack",
                stack.len()
            ),
            ops_counted,
            peak,
            checksig_count,
        );
    }

    ScriptEvalReport {
        accepted: true,
        reason: "accepted".into(),
        ops_counted,
        peak_stack_items: peak,
        checksig_count,
    }
}

/// Track B Future Protocol Research Comparison (explicitly non-consensus without soft fork).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftForkComparisonRow {
    pub construction: &'static str,
    pub consensus_today: bool,
    pub required_soft_fork: &'static str,
    pub est_spend_vbytes: usize,
    pub post_quantum_assumption: &'static str,
}

pub fn track_a_vs_track_b_comparison() -> Vec<SoftForkComparisonRow> {
    vec![
        SoftForkComparisonRow {
            construction: "Track A: PQSB SegWit v0 Pinned (N=79, h=9, k=4, level 80/88)",
            consensus_today: true,
            required_soft_fork: "None (existing Bitcoin Script P2WSH)",
            est_spend_vbytes: 1060,
            post_quantum_assumption: "HASH160/SHA-256 preimage at rest + 80/88-bit search in flight",
        },
        SoftForkComparisonRow {
            construction: "Track A: PQSB Paper Table 1 Pinned (N=110, h=8, k=4, level 91.42)",
            consensus_today: true,
            required_soft_fork: "None (existing Bitcoin Script P2WSH)",
            est_spend_vbytes: 1173,
            post_quantum_assumption: "91.42-bit in-flight search + 150-bit commitment preimage",
        },
        SoftForkComparisonRow {
            construction: "Track B (Research): BIP-360 P2MR + OP_CAT + Merkle-WOTS+(w=16)",
            consensus_today: false,
            required_soft_fork: "BIP-360 (P2MR) + OP_CAT",
            est_spend_vbytes: 790,
            post_quantum_assumption: "Full 128-bit PQ hash-based one-time security (at rest & in flight)",
        },
        SoftForkComparisonRow {
            construction: "Track B (Research): BIP-360 P2MR + Native ML-DSA-44 Opcode",
            consensus_today: false,
            required_soft_fork: "BIP-360 + OP_CHECKMLDSASIG",
            est_spend_vbytes: 942,
            post_quantum_assumption: "NIST FIPS 204 Level-2 Module-LWE/SIS stateless PQ signature",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqsb_p2wsh_script_sizes_match_spec_including_level91() {
        let dummy_pk = [0x02u8; 33];
        let com79 = vec![[0x11u8; 20]; 79];
        let lim80 = [vec![56], vec![59; 8]].concat();
        let s80 = build_pqsb_p2wsh_script(&com79, &dummy_pk, &lim80, 4).unwrap();
        assert_eq!(s80.len(), 1985);
        assert_eq!(count_ops(&s80).unwrap(), 201);
        assert_eq!(codeseparator_offsets(&s80).unwrap().len(), 9);

        let com88 = vec![[0x22u8; 20]; 88];
        let lim87 = [vec![55], vec![59; 7]].concat();
        let s87 = build_pqsb_p2wsh_script(&com88, &dummy_pk, &lim87, 6).unwrap();
        assert_eq!(s87.len(), 2176);
        assert_eq!(count_ops(&s87).unwrap(), 201);

        // Paper Table 1 & PinsLevel91: (N=110, h=8, k=4) -> 2,629 bytes, 201 ops!
        let com110 = vec![[0x33u8; 20]; 110];
        let lim91 = [vec![54], vec![59; 7]].concat();
        let s91 = build_pqsb_p2wsh_script(&com110, &dummy_pk, &lim91, 4).unwrap();
        assert_eq!(s91.len(), 2629);
        assert_eq!(count_ops(&s91).unwrap(), 201);
    }

    #[test]
    fn find_and_delete_preserves_embedded_bytes_inside_pushes() {
        let a = vec![0x01, 0x02];
        let b = vec![0x03];
        let mut script = Vec::new();
        script.extend_from_slice(&push_data(&a).unwrap());
        script.extend_from_slice(&push_data(&b).unwrap());
        script.extend_from_slice(&push_data(&a).unwrap());
        // Embed push(a) inside an unrelated OP_PUSHDATA1 blob
        let mut blob = push_data(&a).unwrap();
        blob.push(0x99);
        script.extend_from_slice(&push_data(&blob).unwrap());

        let stripped = find_and_delete(&script, &a).unwrap();
        let mut expected = push_data(&b).unwrap();
        expected.extend_from_slice(&push_data(&blob).unwrap());
        assert_eq!(stripped, expected);
    }
}
