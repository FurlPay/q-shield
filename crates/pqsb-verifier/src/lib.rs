#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-verifier`
//!
//! Zero-panic, fail-closed verifier validating P2WSH & Legacy spends against Bitcoin consensus
//! script rules, witness program hash commitments, default P2WSH relay limits, and spent-UTXO replay locks.

pub mod external_consensus;

use pqsb_bitcoin_script::{
    OP_0, OP_1NEGATE, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, ScriptEvalReport, execute_script,
    p2wsh_script_pubkey, parse_script,
};
use pqsb_transaction::BitcoinTx;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    #[error("input index {0} out of range")]
    InputOutOfRange(usize),
    #[error("prevout scriptPubKey is not P2WSH (OP_0 <32B>)")]
    NotP2wshScriptPubKey,
    #[error("witness stack missing witnessScript")]
    EmptyWitness,
    #[error("witnessScript SHA-256 does not match P2WSH program")]
    WitnessProgramMismatch,
    #[error("P2WSH relay standardness violated: {0}")]
    RelayStandardnessFailed(String),
    #[error("script evaluation rejected spend: {0}")]
    ScriptRejected(String),
    #[error("double-spend / outpoint replay rejected: {0}")]
    OutpointAlreadySpent(String),
}

#[derive(Debug, Default, Clone)]
pub struct SpentOutpointTracker {
    spent: BTreeSet<([u8; 32], u32)>,
}

impl SpentOutpointTracker {
    pub fn check_and_mark(&mut self, txid_le: [u8; 32], vout: u32) -> Result<(), VerifyError> {
        if !self.spent.insert((txid_le, vout)) {
            return Err(VerifyError::OutpointAlreadySpent(format!(
                "{}:{vout}",
                pqsb_serialization::hex_encode(&txid_le)
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendVerifyReport {
    pub txid_hex: String,
    pub vsize: usize,
    pub relay_standard: bool,
    pub relay_issues: Vec<String>,
    pub script_report: ScriptEvalReport,
}

/// Fail-closed SegWit v0 P2WSH spend verifier.
pub fn verify_p2wsh_spend(
    spend_tx: &BitcoinTx,
    input_idx: usize,
    prevout_spk: &[u8],
    prevout_amount_sat: i64,
    require_standard_relay: bool,
    replay_tracker: Option<&mut SpentOutpointTracker>,
) -> Result<SpendVerifyReport, VerifyError> {
    let inp = spend_tx
        .inputs
        .get(input_idx)
        .ok_or(VerifyError::InputOutOfRange(input_idx))?;

    if prevout_spk.len() != 34 || prevout_spk[0] != 0x00 || prevout_spk[1] != 0x20 {
        return Err(VerifyError::NotP2wshScriptPubKey);
    }
    let Some(witness_script) = inp.witness.last() else {
        return Err(VerifyError::EmptyWitness);
    };
    let expected_spk = p2wsh_script_pubkey(witness_script);
    if expected_spk.as_slice() != prevout_spk {
        return Err(VerifyError::WitnessProgramMismatch);
    }

    let relay_issues = spend_tx
        .p2wsh_relay_violations(input_idx)
        .unwrap_or_else(|e| vec![e.to_string()]);
    if require_standard_relay && !relay_issues.is_empty() {
        return Err(VerifyError::RelayStandardnessFailed(
            relay_issues.join("; "),
        ));
    }

    let initial_stack = &inp.witness[..inp.witness.len() - 1];
    let eval = execute_script(
        witness_script,
        initial_stack,
        spend_tx,
        input_idx,
        prevout_amount_sat,
        false,
    );
    if !eval.accepted {
        return Err(VerifyError::ScriptRejected(eval.reason));
    }

    if let Some(tracker) = replay_tracker {
        tracker.check_and_mark(inp.txid_le, inp.vout)?;
    }

    Ok(SpendVerifyReport {
        txid_hex: spend_tx.txid_hex(),
        vsize: spend_tx.vsize(),
        relay_standard: relay_issues.is_empty(),
        relay_issues,
        script_report: eval,
    })
}

/// Decodes push-only `scriptSig` stack items for Legacy bare-script evaluation.
fn decode_push_only_stack(script_sig: &[u8]) -> Result<Vec<Vec<u8>>, VerifyError> {
    let parsed =
        parse_script(script_sig).map_err(|e| VerifyError::ScriptRejected(e.to_string()))?;
    let mut stack = Vec::with_capacity(parsed.len());
    for item in parsed {
        let data = match item.opcode {
            OP_0 => Vec::new(),
            0x01..=0x4b => item.raw[1..].to_vec(),
            OP_PUSHDATA1 => item.raw[2..].to_vec(),
            OP_PUSHDATA2 => item.raw[3..].to_vec(),
            OP_PUSHDATA4 => item.raw[5..].to_vec(),
            OP_1NEGATE => vec![0x81],
            0x51..=0x60 => vec![item.opcode - 0x50],
            other => {
                return Err(VerifyError::ScriptRejected(format!(
                    "non-push opcode 0x{other:02x} in scriptSig (SIGPUSHONLY)"
                )));
            }
        };
        stack.push(data);
    }
    Ok(stack)
}

/// Fail-closed Legacy bare-script spend verifier (`scriptSig` push-only -> `prevout_spk` with `FindAndDelete`).
pub fn verify_legacy_spend(
    spend_tx: &BitcoinTx,
    input_idx: usize,
    prevout_spk: &[u8],
    replay_tracker: Option<&mut SpentOutpointTracker>,
) -> Result<SpendVerifyReport, VerifyError> {
    let inp = spend_tx
        .inputs
        .get(input_idx)
        .ok_or(VerifyError::InputOutOfRange(input_idx))?;
    let stack = decode_push_only_stack(&inp.script_sig)?;
    let eval = execute_script(prevout_spk, &stack, spend_tx, input_idx, 0, true);
    if !eval.accepted {
        return Err(VerifyError::ScriptRejected(eval.reason));
    }
    if let Some(tracker) = replay_tracker {
        tracker.check_and_mark(inp.txid_le, inp.vout)?;
    }
    Ok(SpendVerifyReport {
        txid_hex: spend_tx.txid_hex(),
        vsize: spend_tx.vsize(),
        relay_standard: false, // Legacy bare PQSB scripts > 3,600 B require miner submission
        relay_issues: vec!["legacy bare scriptPubKey (nonstandard relay policy)".into()],
        script_report: eval,
    })
}
