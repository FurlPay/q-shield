use crate::classifier::{
    ExposureCategory, ScriptExposureType, canonical_x_only_key, classify_script_pubkey, decode_hex,
    extract_revealed_pubkeys_from_spend,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TrackerError {
    #[error(
        "block height discontinuity at {height}: expected prev_hash {expected_prev}, got {got_prev}"
    )]
    ChainReorgRequired {
        height: u64,
        expected_prev: String,
        got_prev: String,
    },
    #[error("non-contiguous block height: tip is {tip_height}, received {received_height}")]
    NonContiguousHeight {
        tip_height: u64,
        received_height: u64,
    },
    #[error("invalid scriptPubKey hex on outpoint {txid}:{vout}")]
    InvalidScriptHex { txid: String, vout: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: String,
    pub vout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub prev_txid: String,
    pub prev_vout: u32,
    #[serde(default)]
    pub script_sig_hex: Option<String>,
    #[serde(default)]
    pub witness_hex: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorTx {
    pub txid: String,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorBlock {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp: u64,
    pub transactions: Vec<MonitorTx>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveUtxoRecord {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub block_height: u64,
    pub script_type: ScriptExposureType,
    pub script_pubkey_hex: String,
    pub exposed_at_rest: bool,
    pub pubkeys: Vec<String>,
    pub script_hash_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndoLog {
    pub block_height: u64,
    pub block_hash: String,
    pub prev_hash: String,
    pub created_outpoints: Vec<OutPoint>,
    pub spent_utxos: Vec<ActiveUtxoRecord>,
    pub newly_revealed_keys: Vec<(String, String)>, // (x_only, address_type_label)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockEvents {
    pub height: u64,
    pub block_hash: String,
    pub new_p2tr_count: usize,
    pub new_p2pk_count: usize,
    pub new_p2ms_count: usize,
    pub large_exposed_utxos: Vec<ActiveUtxoRecord>,
    pub newly_revealed_on_spend: Vec<(OutPoint, Vec<String>)>,
    pub newly_detected_reuse: Vec<KeyReuseEvent>,
    pub total_exposed_sats_before: u64,
    pub total_exposed_sats_after: u64,
    pub active_p2tr_sats: u64,
    pub active_p2tr_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExposureCategoryStats {
    pub category: ExposureCategory,
    pub utxo_count: usize,
    pub exposed_sats: u64,
    pub exposed_btc: f64,
    pub pubkey_visibility: String,
    pub first_exposure_block: Option<u64>,
    pub last_activity_block: Option<u64>,
    pub observed_at: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreeCategoryExposureSummary {
    pub tip_height: Option<u64>,
    pub p2tr_structural: ExposureCategoryStats,
    pub p2pk_legacy: ExposureCategoryStats,
    pub address_reuse: ExposureCategoryStats,
    pub total_exposed_utxos: usize,
    pub total_exposed_sats: u64,
    pub total_exposed_btc: f64,
    pub observed_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReuseEvent {
    pub x_only_key: String,
    pub address_types: Vec<String>,
    pub active_outpoints_affected: usize,
    pub active_sats_affected: u64,
    pub trigger_block_height: u64,
}

/// Stateful UTXO & Revealed Public-Key Exposure Tracker with Block Undo for Chain Reorgs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExposureTracker {
    pub active_utxos: BTreeMap<OutPoint, ActiveUtxoRecord>,
    /// Maps canonical 32B x-only pubkey -> distinct address/script types where seen.
    pub revealed_key_types: BTreeMap<String, BTreeSet<String>>,
    /// Maps canonical 32B x-only pubkey -> currently unspent outpoints carrying that key.
    pub active_outpoints_by_key: BTreeMap<String, BTreeSet<OutPoint>>,
    /// Maps 20-byte hash160 -> active UTXOs so spending one P2PKH/P2WPKH marks sibling UTXOs exposed.
    pub revealed_hashes: BTreeSet<String>,
    pub chain_stack: Vec<BlockUndoLog>,
    pub large_utxo_threshold_sats: u64,
}

impl ExposureTracker {
    pub fn new(large_utxo_threshold_sats: u64) -> Self {
        Self {
            large_utxo_threshold_sats,
            ..Self::default()
        }
    }

    pub fn tip(&self) -> Option<(u64, &str)> {
        self.chain_stack
            .last()
            .map(|b| (b.block_height, b.block_hash.as_str()))
    }

    pub fn total_exposed_sats(&self) -> u64 {
        self.active_utxos
            .values()
            .filter(|u| self.is_utxo_currently_exposed(u))
            .map(|u| u.value_sats)
            .sum()
    }

    pub fn active_sats_by_type(&self) -> BTreeMap<String, u64> {
        let mut by_type: BTreeMap<String, u64> = BTreeMap::new();
        for u in self.active_utxos.values() {
            if self.is_utxo_currently_exposed(u) {
                *by_type
                    .entry(u.script_type.label().to_string())
                    .or_insert(0) += u.value_sats;
            }
        }
        by_type
    }

    pub fn active_p2tr_stats(&self) -> (usize, u64) {
        let mut cnt = 0usize;
        let mut sats = 0u64;
        for u in self.active_utxos.values() {
            if u.script_type == ScriptExposureType::P2tr {
                cnt += 1;
                sats = sats.saturating_add(u.value_sats);
            }
        }
        (cnt, sats)
    }

    pub fn is_utxo_currently_exposed(&self, u: &ActiveUtxoRecord) -> bool {
        self.classify_active_category(u) != ExposureCategory::NotExposed
    }

    pub fn classify_active_category(&self, u: &ActiveUtxoRecord) -> ExposureCategory {
        match u.script_type {
            ScriptExposureType::P2tr => ExposureCategory::P2trStructural,
            ScriptExposureType::P2pk | ScriptExposureType::P2ms => ExposureCategory::P2pkLegacy,
            ScriptExposureType::P2pkh
            | ScriptExposureType::P2wpkh
            | ScriptExposureType::P2sh
            | ScriptExposureType::P2wsh => {
                if let Some(h) = &u.script_hash_hex
                    && self.revealed_hashes.contains(h)
                {
                    ExposureCategory::AddressReuse
                } else {
                    ExposureCategory::NotExposed
                }
            }
            _ => ExposureCategory::NotExposed,
        }
    }

    pub fn three_category_summary(&self, observed_at: u64) -> ThreeCategoryExposureSummary {
        let mut p2tr_cnt = 0usize;
        let mut p2tr_sats = 0u64;
        let mut p2tr_first: Option<u64> = None;
        let mut p2tr_last: Option<u64> = None;

        let mut p2pk_cnt = 0usize;
        let mut p2pk_sats = 0u64;
        let mut p2pk_first: Option<u64> = None;
        let mut p2pk_last: Option<u64> = None;

        let mut reuse_cnt = 0usize;
        let mut reuse_sats = 0u64;
        let mut reuse_first: Option<u64> = None;
        let mut reuse_last: Option<u64> = None;

        let update_bounds = |first: &mut Option<u64>, last: &mut Option<u64>, h: u64| {
            *first = Some(first.map_or(h, |cur| cur.min(h)));
            *last = Some(last.map_or(h, |cur| cur.max(h)));
        };

        for u in self.active_utxos.values() {
            match self.classify_active_category(u) {
                ExposureCategory::P2trStructural => {
                    p2tr_cnt += 1;
                    p2tr_sats = p2tr_sats.saturating_add(u.value_sats);
                    update_bounds(&mut p2tr_first, &mut p2tr_last, u.block_height);
                }
                ExposureCategory::P2pkLegacy => {
                    p2pk_cnt += 1;
                    p2pk_sats = p2pk_sats.saturating_add(u.value_sats);
                    update_bounds(&mut p2pk_first, &mut p2pk_last, u.block_height);
                }
                ExposureCategory::AddressReuse => {
                    reuse_cnt += 1;
                    reuse_sats = reuse_sats.saturating_add(u.value_sats);
                    update_bounds(&mut reuse_first, &mut reuse_last, u.block_height);
                }
                ExposureCategory::NotExposed => {}
            }
        }

        let total_sats = p2tr_sats
            .saturating_add(p2pk_sats)
            .saturating_add(reuse_sats);
        ThreeCategoryExposureSummary {
            tip_height: self.tip().map(|(h, _)| h),
            p2tr_structural: ExposureCategoryStats {
                category: ExposureCategory::P2trStructural,
                utxo_count: p2tr_cnt,
                exposed_sats: p2tr_sats,
                exposed_btc: (p2tr_sats as f64) / 100_000_000.0,
                pubkey_visibility: "visible_x_only_tweak_at_rest".to_string(),
                first_exposure_block: p2tr_first,
                last_activity_block: p2tr_last,
                observed_at,
            },
            p2pk_legacy: ExposureCategoryStats {
                category: ExposureCategory::P2pkLegacy,
                utxo_count: p2pk_cnt,
                exposed_sats: p2pk_sats,
                exposed_btc: (p2pk_sats as f64) / 100_000_000.0,
                pubkey_visibility: "visible_raw_pubkey_in_scriptpubkey".to_string(),
                first_exposure_block: p2pk_first,
                last_activity_block: p2pk_last,
                observed_at,
            },
            address_reuse: ExposureCategoryStats {
                category: ExposureCategory::AddressReuse,
                utxo_count: reuse_cnt,
                exposed_sats: reuse_sats,
                exposed_btc: (reuse_sats as f64) / 100_000_000.0,
                pubkey_visibility: "revealed_via_prior_spend_witness_or_scriptsig".to_string(),
                first_exposure_block: reuse_first,
                last_activity_block: reuse_last,
                observed_at,
            },
            total_exposed_utxos: p2tr_cnt + p2pk_cnt + reuse_cnt,
            total_exposed_sats: total_sats,
            total_exposed_btc: (total_sats as f64) / 100_000_000.0,
            observed_at,
        }
    }

    /// Processes a canonical block, enforcing height + prev_hash continuity cleanly.
    pub fn apply_block(&mut self, block: &MonitorBlock) -> Result<BlockEvents, TrackerError> {
        if let Some((tip_h, tip_hash)) = self.tip() {
            if block.height <= tip_h {
                return Err(TrackerError::ChainReorgRequired {
                    height: block.height,
                    expected_prev: tip_hash.to_string(),
                    got_prev: block.prev_hash.clone(),
                });
            }
            if block.height != tip_h + 1 {
                return Err(TrackerError::NonContiguousHeight {
                    tip_height: tip_h,
                    received_height: block.height,
                });
            }
            if block.prev_hash != tip_hash {
                return Err(TrackerError::ChainReorgRequired {
                    height: block.height,
                    expected_prev: tip_hash.to_string(),
                    got_prev: block.prev_hash.clone(),
                });
            }
        }

        let total_before = self.total_exposed_sats();
        let mut undo = BlockUndoLog {
            block_height: block.height,
            block_hash: block.hash.clone(),
            prev_hash: block.prev_hash.clone(),
            created_outpoints: Vec::new(),
            spent_utxos: Vec::new(),
            newly_revealed_keys: Vec::new(),
        };

        let mut new_p2tr_count = 0usize;
        let mut new_p2pk_count = 0usize;
        let mut new_p2ms_count = 0usize;
        let mut large_exposed = Vec::new();
        let mut newly_revealed_on_spend = Vec::new();
        let mut reuse_candidates: BTreeSet<String> = BTreeSet::new();

        for tx in &block.transactions {
            // 1. Spend inputs: remove spent UTXOs and extract revealed public keys (Rules 016 & 021)
            for inp in &tx.inputs {
                let op = OutPoint {
                    txid: inp.prev_txid.clone(),
                    vout: inp.prev_vout,
                };
                let spent_rec = self.active_utxos.remove(&op);
                let revealed_pks = extract_revealed_pubkeys_from_spend(
                    inp.script_sig_hex.as_deref(),
                    &inp.witness_hex,
                );

                if let Some(rec) = spent_rec {
                    for pk in &rec.pubkeys {
                        let xk = canonical_x_only_key(pk);
                        if let Some(set) = self.active_outpoints_by_key.get_mut(&xk) {
                            set.remove(&op);
                        }
                    }
                    if let Some(h) = &rec.script_hash_hex
                        && !revealed_pks.is_empty()
                    {
                        self.revealed_hashes.insert(h.clone());
                    }
                    let spend_type_label = rec.script_type.label().to_string();
                    for pk in &revealed_pks {
                        let xk = canonical_x_only_key(pk);
                        let types = self.revealed_key_types.entry(xk.clone()).or_default();
                        if types.insert(spend_type_label.clone()) {
                            undo.newly_revealed_keys
                                .push((xk.clone(), spend_type_label.clone()));
                        }
                        if types.len() > 1 {
                            reuse_candidates.insert(xk);
                        }
                    }
                    if !revealed_pks.is_empty() && !rec.exposed_at_rest {
                        newly_revealed_on_spend.push((op.clone(), revealed_pks));
                    }
                    undo.spent_utxos.push(rec);
                } else if !revealed_pks.is_empty() {
                    newly_revealed_on_spend.push((op.clone(), revealed_pks.clone()));
                    for pk in &revealed_pks {
                        let xk = canonical_x_only_key(pk);
                        let types = self.revealed_key_types.entry(xk.clone()).or_default();
                        if types.insert("SPEND_UNKNOWN_PREVOUT".to_string()) {
                            undo.newly_revealed_keys
                                .push((xk.clone(), "SPEND_UNKNOWN_PREVOUT".to_string()));
                        }
                    }
                }
            }

            // 2. Create outputs: classify ScriptPubKey & update live UTXO set
            for out in &tx.outputs {
                let raw_script = decode_hex(&out.script_pubkey_hex).ok_or_else(|| {
                    TrackerError::InvalidScriptHex {
                        txid: tx.txid.clone(),
                        vout: out.vout,
                    }
                })?;
                let cls = classify_script_pubkey(&raw_script);
                if cls.script_type == ScriptExposureType::OpReturnOrUnspendable {
                    continue;
                }

                let op = OutPoint {
                    txid: tx.txid.clone(),
                    vout: out.vout,
                };
                let rec = ActiveUtxoRecord {
                    outpoint: op.clone(),
                    value_sats: out.value_sats,
                    block_height: block.height,
                    script_type: cls.script_type,
                    script_pubkey_hex: out.script_pubkey_hex.clone(),
                    exposed_at_rest: cls.exposed_at_rest,
                    pubkeys: cls.extracted_pubkeys_hex.clone(),
                    script_hash_hex: cls.script_hash_hex.clone(),
                };

                match cls.script_type {
                    ScriptExposureType::P2tr => new_p2tr_count += 1,
                    ScriptExposureType::P2pk => new_p2pk_count += 1,
                    ScriptExposureType::P2ms => new_p2ms_count += 1,
                    _ => {}
                }

                for pk in &rec.pubkeys {
                    let xk = canonical_x_only_key(pk);
                    let types = self.revealed_key_types.entry(xk.clone()).or_default();
                    let lbl = cls.script_type.label().to_string();
                    if types.insert(lbl.clone()) {
                        undo.newly_revealed_keys.push((xk.clone(), lbl));
                    }
                    if types.len() > 1 {
                        reuse_candidates.insert(xk.clone());
                    }
                    self.active_outpoints_by_key
                        .entry(xk)
                        .or_default()
                        .insert(op.clone());
                }

                if self.is_utxo_currently_exposed(&rec)
                    && self.large_utxo_threshold_sats > 0
                    && rec.value_sats >= self.large_utxo_threshold_sats
                {
                    large_exposed.push(rec.clone());
                }

                self.active_utxos.insert(op.clone(), rec);
                undo.created_outpoints.push(op);
            }
        }

        self.chain_stack.push(undo);

        let mut reuse_events = Vec::new();
        for xk in reuse_candidates {
            let types: Vec<String> = self
                .revealed_key_types
                .get(&xk)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let active_ops = self.active_outpoints_by_key.get(&xk);
            let active_cnt = active_ops.map_or(0, BTreeSet::len);
            let active_sats: u64 = active_ops
                .into_iter()
                .flatten()
                .filter_map(|op| self.active_utxos.get(op))
                .map(|u| u.value_sats)
                .sum();
            reuse_events.push(KeyReuseEvent {
                x_only_key: xk,
                address_types: types,
                active_outpoints_affected: active_cnt,
                active_sats_affected: active_sats,
                trigger_block_height: block.height,
            });
        }

        let (p2tr_cnt, p2tr_sats) = self.active_p2tr_stats();
        Ok(BlockEvents {
            height: block.height,
            block_hash: block.hash.clone(),
            new_p2tr_count,
            new_p2pk_count,
            new_p2ms_count,
            large_exposed_utxos: large_exposed,
            newly_revealed_on_spend,
            newly_detected_reuse: reuse_events,
            total_exposed_sats_before: total_before,
            total_exposed_sats_after: self.total_exposed_sats(),
            active_p2tr_sats: p2tr_sats,
            active_p2tr_count: p2tr_cnt,
        })
    }

    /// Rolls back the canonical chain strictly down to `keep_height` (inclusive) upon reorg.
    pub fn rollback_to_height(&mut self, keep_height: u64) -> Vec<String> {
        let mut rolled_back_hashes = Vec::new();
        while let Some(top) = self.chain_stack.last() {
            if top.block_height <= keep_height {
                break;
            }
            let undo = self.chain_stack.pop().expect("top checked");
            rolled_back_hashes.push(undo.block_hash);

            for op in &undo.created_outpoints {
                if let Some(removed) = self.active_utxos.remove(op) {
                    for pk in &removed.pubkeys {
                        let xk = canonical_x_only_key(pk);
                        if let Some(set) = self.active_outpoints_by_key.get_mut(&xk) {
                            set.remove(op);
                        }
                    }
                }
            }
            for restored in undo.spent_utxos {
                let op = restored.outpoint.clone();
                for pk in &restored.pubkeys {
                    let xk = canonical_x_only_key(pk);
                    self.active_outpoints_by_key
                        .entry(xk)
                        .or_default()
                        .insert(op.clone());
                }
                self.active_utxos.insert(op, restored);
            }
        }
        rolled_back_hashes
    }
}
