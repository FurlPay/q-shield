#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Bitcoin Quantum Exposure Monitor (`qshield-bitcoin-monitor`).
//!
//! Independently classifies Bitcoin ScriptPubKeys (P2PK, P2TR, P2MS, P2PKH, P2WPKH,
//! P2SH, P2WSH, research P2MR), tracks live active UTXO exposure (removing spent
//! outputs), detects key revelation & cross-address key reuse (Rules 015-022),
//! handles chain reorganizations cleanly, and feeds aggregated Threshold Findings
//! into `qshield-alerts` without spamming per-UTXO emails.

pub mod aggregator;
pub mod classifier;
pub mod tracker;

pub use aggregator::{
    AlertThresholdPolicy, build_findings_from_block_events, finding_for_chain_reorg,
    finding_from_key_reuse,
};
pub use classifier::{
    ExposureCategory, ScriptClassification, ScriptExposureType, canonical_x_only_key,
    classify_script_pubkey, decode_hex, encode_hex, extract_revealed_pubkeys_from_spend,
};
pub use tracker::{
    ActiveUtxoRecord, BlockEvents, BlockUndoLog, ExposureCategoryStats, ExposureTracker,
    KeyReuseEvent, MonitorBlock, MonitorTx, OutPoint, ThreeCategoryExposureSummary, TrackerError,
    TxInput, TxOutput,
};

#[cfg(test)]
mod tests {
    use super::*;
    use qshield_alerts::{
        AlertDispatcher, DeliveryStatus, RetryPolicy, Severity,
        channels::email::{EmailConfig, MockEmailTransport},
    };
    use zeroize::Zeroizing;

    fn sample_x_only_hex(seed: u8) -> String {
        encode_hex(&[seed; 32])
    }

    fn sample_compressed_pubkey_hex(seed: u8) -> String {
        let mut buf = [seed; 33];
        buf[0] = 0x02;
        encode_hex(&buf)
    }

    fn p2tr_script_hex(seed: u8) -> String {
        format!("5120{}", sample_x_only_hex(seed))
    }

    fn p2pk_script_hex(seed: u8) -> String {
        format!("21{}ac", sample_compressed_pubkey_hex(seed))
    }

    fn p2wpkh_script_hex(hash_seed: u8) -> String {
        format!("0014{}", encode_hex(&[hash_seed; 20]))
    }

    fn p2ms_1of2_script_hex(seed_a: u8, seed_b: u8) -> String {
        format!(
            "5121{}21{}52ae",
            sample_compressed_pubkey_hex(seed_a),
            sample_compressed_pubkey_hex(seed_b)
        )
    }

    #[test]
    fn script_classifier_separates_exposed_at_rest_from_hash_protected() {
        let p2tr = classify_script_pubkey(&decode_hex(&p2tr_script_hex(0x11)).unwrap());
        assert_eq!(p2tr.script_type, ScriptExposureType::P2tr);
        assert!(p2tr.exposed_at_rest);
        assert_eq!(p2tr.rule_id, "019");
        assert_eq!(p2tr.extracted_pubkeys_hex.len(), 1);

        let p2pk = classify_script_pubkey(&decode_hex(&p2pk_script_hex(0x22)).unwrap());
        assert_eq!(p2pk.script_type, ScriptExposureType::P2pk);
        assert!(p2pk.exposed_at_rest);
        assert_eq!(p2pk.rule_id, "015");

        let p2ms = classify_script_pubkey(&decode_hex(&p2ms_1of2_script_hex(0x33, 0x44)).unwrap());
        assert_eq!(p2ms.script_type, ScriptExposureType::P2ms);
        assert!(p2ms.exposed_at_rest);
        assert_eq!(p2ms.rule_id, "020");
        assert_eq!(p2ms.extracted_pubkeys_hex.len(), 2);

        let p2wpkh = classify_script_pubkey(&decode_hex(&p2wpkh_script_hex(0x55)).unwrap());
        assert_eq!(p2wpkh.script_type, ScriptExposureType::P2wpkh);
        assert!(!p2wpkh.exposed_at_rest);
        assert_eq!(p2wpkh.rule_id, "016");

        let op_ret = classify_script_pubkey(&decode_hex("6a04deadbeef").unwrap());
        assert_eq!(
            op_ret.script_type,
            ScriptExposureType::OpReturnOrUnspendable
        );
        assert!(!op_ret.exposed_at_rest);
    }

    #[test]
    fn active_utxo_accounting_deletes_spent_outputs_and_does_not_spam_small_p2tr() {
        let mut tracker = ExposureTracker::new(10_000_000_000);
        let policy = AlertThresholdPolicy {
            large_utxo_threshold_sats: 10_000_000_000,
            material_exposure_delta_sats: 50_000_000_000,
            emit_informational_p2tr_summary: false,
            ..Default::default()
        };

        // Block 1: 25 small P2TR outputs (100_000 sats each) -> total 2_500_000 sats
        let outputs: Vec<TxOutput> = (0..25u32)
            .map(|i| TxOutput {
                vout: i,
                value_sats: 100_000,
                script_pubkey_hex: p2tr_script_hex((i as u8) + 1),
            })
            .collect();
        let blk1 = MonitorBlock {
            height: 1,
            hash: "0000blk1".to_string(),
            prev_hash: "0000gen".to_string(),
            timestamp: 1000,
            transactions: vec![MonitorTx {
                txid: "tx1".to_string(),
                inputs: vec![],
                outputs,
            }],
        };
        let ev1 = tracker.apply_block(&blk1).unwrap();
        assert_eq!(ev1.new_p2tr_count, 25);
        assert_eq!(ev1.active_p2tr_sats, 2_500_000);

        let f1 = build_findings_from_block_events(&ev1, &policy, "2026-12-06T14:00:00Z");
        // No spam emails for routine small P2TR outputs
        assert!(f1.is_empty());

        // Block 2: spend 10 of those P2TR UTXOs to a hash-protected P2WPKH output -> exposed balance drops cleanly!
        let inputs: Vec<TxInput> = (0..10u32)
            .map(|i| TxInput {
                prev_txid: "tx1".to_string(),
                prev_vout: i,
                script_sig_hex: None,
                witness_hex: vec!["00".repeat(64)],
            })
            .collect();
        let blk2 = MonitorBlock {
            height: 2,
            hash: "0000blk2".to_string(),
            prev_hash: "0000blk1".to_string(),
            timestamp: 1600,
            transactions: vec![MonitorTx {
                txid: "tx2".to_string(),
                inputs,
                outputs: vec![TxOutput {
                    vout: 0,
                    value_sats: 1_000_000,
                    script_pubkey_hex: p2wpkh_script_hex(0x99),
                }],
            }],
        };
        let ev2 = tracker.apply_block(&blk2).unwrap();
        assert_eq!(ev2.active_p2tr_count, 15);
        assert_eq!(ev2.active_p2tr_sats, 1_500_000);
        assert_eq!(tracker.total_exposed_sats(), 1_500_000);
    }

    #[test]
    fn key_reuse_across_p2tr_and_p2wpkh_triggers_high_email_finding() {
        let shared_seed = 0x7a;
        let mut tracker = ExposureTracker::new(10_000_000_000);
        let policy = AlertThresholdPolicy::default();

        // Block 1: P2TR UTXO + a P2WPKH UTXO controlled by the SAME underlying secp256k1 key
        let blk1 = MonitorBlock {
            height: 100,
            hash: "blk100".to_string(),
            prev_hash: "blk99".to_string(),
            timestamp: 1000,
            transactions: vec![MonitorTx {
                txid: "tx_init".to_string(),
                inputs: vec![],
                outputs: vec![
                    TxOutput {
                        vout: 0,
                        value_sats: 50_000_000,
                        script_pubkey_hex: p2tr_script_hex(shared_seed),
                    },
                    TxOutput {
                        vout: 1,
                        value_sats: 25_000_000,
                        script_pubkey_hex: p2wpkh_script_hex(0x42),
                    },
                ],
            }],
        };
        tracker.apply_block(&blk1).unwrap();

        // Block 2: spend P2WPKH UTXO revealing the compressed pubkey with identical x-coord -> triggers Rule 022 High finding!
        let blk2 = MonitorBlock {
            height: 101,
            hash: "blk101".to_string(),
            prev_hash: "blk100".to_string(),
            timestamp: 1600,
            transactions: vec![MonitorTx {
                txid: "tx_spend".to_string(),
                inputs: vec![TxInput {
                    prev_txid: "tx_init".to_string(),
                    prev_vout: 1,
                    script_sig_hex: None,
                    witness_hex: vec![
                        "3044".to_string(),
                        sample_compressed_pubkey_hex(shared_seed),
                    ],
                }],
                outputs: vec![],
            }],
        };
        let ev2 = tracker.apply_block(&blk2).unwrap();
        assert_eq!(ev2.newly_detected_reuse.len(), 1);
        assert!(
            ev2.newly_detected_reuse[0]
                .address_types
                .contains(&"P2TR".to_string())
        );
        assert!(
            ev2.newly_detected_reuse[0]
                .address_types
                .contains(&"P2WPKH".to_string())
        );

        let findings = build_findings_from_block_events(&ev2, &policy, "2026-12-06T14:00:00Z");
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::High && f.category == "bitcoin-key-reuse")
        );

        // Verify finding dispatches cleanly via qshield-alerts!
        let cfg = EmailConfig {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port: 2525,
            username: "bot".to_string(),
            password: Zeroizing::new("secret".to_string()),
            recipient: "sec@example.org".to_string(),
            from_addr: "qshield@example.org".to_string(),
            timeout_secs: 5,
        };
        let mut dispatcher = AlertDispatcher::new(
            cfg,
            RetryPolicy::default(),
            MockEmailTransport::new("secret"),
        );
        let dlv = dispatcher
            .process_finding(&findings[0], "2026-12-06T14:01:00Z")
            .unwrap();
        assert_eq!(dlv.status, DeliveryStatus::Sent);
    }

    #[test]
    fn reorg_rollback_restores_exact_utxo_exposure_and_emits_operational_finding() {
        let mut tracker = ExposureTracker::new(0);
        let blk1 = MonitorBlock {
            height: 10,
            hash: "h10".to_string(),
            prev_hash: "h9".to_string(),
            timestamp: 1000,
            transactions: vec![MonitorTx {
                txid: "t10".to_string(),
                inputs: vec![],
                outputs: vec![TxOutput {
                    vout: 0,
                    value_sats: 123_456,
                    script_pubkey_hex: p2tr_script_hex(0x01),
                }],
            }],
        };
        tracker.apply_block(&blk1).unwrap();
        assert_eq!(tracker.total_exposed_sats(), 123_456);

        let blk2_stale = MonitorBlock {
            height: 11,
            hash: "h11_stale".to_string(),
            prev_hash: "h10".to_string(),
            timestamp: 1600,
            transactions: vec![MonitorTx {
                txid: "t11".to_string(),
                inputs: vec![TxInput {
                    prev_txid: "t10".to_string(),
                    prev_vout: 0,
                    script_sig_hex: None,
                    witness_hex: vec![],
                }],
                outputs: vec![TxOutput {
                    vout: 0,
                    value_sats: 999_000,
                    script_pubkey_hex: p2pk_script_hex(0x02),
                }],
            }],
        };
        tracker.apply_block(&blk2_stale).unwrap();
        assert_eq!(tracker.total_exposed_sats(), 999_000);

        // New fork at height 11 with different prev_hash rejects, then rollback restores blk1 exact state!
        let blk2_canon = MonitorBlock {
            height: 11,
            hash: "h11_canon".to_string(),
            prev_hash: "h10_other".to_string(),
            timestamp: 1605,
            transactions: vec![],
        };
        assert!(matches!(
            tracker.apply_block(&blk2_canon),
            Err(TrackerError::ChainReorgRequired { .. })
        ));
        let rolled = tracker.rollback_to_height(10);
        assert_eq!(rolled, vec!["h11_stale".to_string()]);
        assert_eq!(tracker.total_exposed_sats(), 123_456);
    }

    #[test]
    fn three_category_summary_separates_p2tr_p2pk_and_address_reuse() {
        let mut tracker = ExposureTracker::new(10_000_000_000);
        let p2pkh_hash = encode_hex(&[0x31; 20]);
        let p2pkh_script = format!("76a914{p2pkh_hash}88ac");

        let blk1 = MonitorBlock {
            height: 1,
            hash: "b1".to_string(),
            prev_hash: "b0".to_string(),
            timestamp: 1000,
            transactions: vec![MonitorTx {
                txid: "t1".to_string(),
                inputs: vec![],
                outputs: vec![
                    TxOutput {
                        vout: 0,
                        value_sats: 200_000,
                        script_pubkey_hex: p2tr_script_hex(0x11),
                    },
                    TxOutput {
                        vout: 1,
                        value_sats: 300_000,
                        script_pubkey_hex: p2pk_script_hex(0x22),
                    },
                    TxOutput {
                        vout: 2,
                        value_sats: 400_000,
                        script_pubkey_hex: p2pkh_script.clone(),
                    },
                    TxOutput {
                        vout: 3,
                        value_sats: 500_000,
                        script_pubkey_hex: p2pkh_script,
                    },
                ],
            }],
        };
        tracker.apply_block(&blk1).unwrap();
        let s1 = tracker.three_category_summary(1000);
        assert_eq!(s1.p2tr_structural.exposed_sats, 200_000);
        assert_eq!(s1.p2pk_legacy.exposed_sats, 300_000);
        // Sibling P2PKH outputs are NOT exposed until one spends and reveals its pubkey!
        assert_eq!(s1.address_reuse.exposed_sats, 0);

        // Spend vout 2 (400_000) revealing pubkey -> remaining 500_000 on same hash becomes ADDRESS_REUSE!
        let blk2 = MonitorBlock {
            height: 2,
            hash: "b2".to_string(),
            prev_hash: "b1".to_string(),
            timestamp: 1600,
            transactions: vec![MonitorTx {
                txid: "t2".to_string(),
                inputs: vec![TxInput {
                    prev_txid: "t1".to_string(),
                    prev_vout: 2,
                    script_sig_hex: Some(format!("21{}", sample_compressed_pubkey_hex(0x31))),
                    witness_hex: vec![],
                }],
                outputs: vec![],
            }],
        };
        tracker.apply_block(&blk2).unwrap();
        let s2 = tracker.three_category_summary(1600);
        assert_eq!(s2.p2tr_structural.exposed_sats, 200_000);
        assert_eq!(s2.p2pk_legacy.exposed_sats, 300_000);
        assert_eq!(s2.address_reuse.exposed_sats, 500_000);
        assert_eq!(s2.address_reuse.utxo_count, 1);
    }
}

pub mod tx;

pub mod merkle;
