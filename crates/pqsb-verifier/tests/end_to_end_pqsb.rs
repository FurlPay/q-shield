#![forbid(unsafe_code)]

use pqsb_core::pqsb_segwit_catalog;
use pqsb_serialization::hex_decode;
use pqsb_signatures::{PqsbPinLock, count_arrangements, picks_and_pins};
use pqsb_transaction::{BitcoinTx, SEQ_NO_RELATIVE_TIMELOCK, TxInput, TxOutput};
use pqsb_verifier::{SpentOutpointTracker, VerifyError, verify_legacy_spend, verify_p2wsh_spend};
use std::path::Path;

#[test]
fn end_to_end_independent_pqsb_solve_verify_and_adversarial_rejections() {
    // 1. Construct independent clean-room SegWit PQSB lock at test widths (9 positions, 79 comms, 4 pins)
    let seed = [0x42u8; 32];
    let lock = PqsbPinLock::from_seed(seed, vec![59; 9], 79, 4).expect("valid cell-disjoint lock");
    let prevout_spk = pqsb_bitcoin_script::p2wsh_script_pubkey(&lock.witness_script);
    let amount_sat = 100_000i64;

    let template = BitcoinTx {
        version: 2,
        inputs: vec![TxInput {
            txid_le: [0x17u8; 32],
            vout: 0,
            script_sig: Vec::new(),
            sequence: SEQ_NO_RELATIVE_TIMELOCK | 1,
            witness: Vec::new(),
        }],
        outputs: vec![TxOutput {
            value_sat: 98_500,
            script_pubkey: [&[0x00u8, 0x14][..], &[0x33u8; 20]].concat(),
        }],
        locktime: 500_000_000,
    };

    let (signed_tx, info) = lock
        .solve_parallel(&template, amount_sat, 4, 200_000)
        .expect("must find passing test-width PQSB spend cleanly");
    assert!(info.arrangements_exposed <= lock.cutoff);
    assert!(info.vsize < 1120);

    // 2. Consensus + standard relay + anti-replay acceptance
    let mut tracker = SpentOutpointTracker::default();
    let rep = verify_p2wsh_spend(
        &signed_tx,
        0,
        &prevout_spk,
        amount_sat,
        true,
        Some(&mut tracker),
    )
    .expect("independent Bitcoin Script VM must accept honest PQSB spend");
    assert!(rep.script_report.accepted);
    assert!(rep.relay_standard);
    assert_eq!(rep.script_report.ops_counted, 201);
    assert_eq!(rep.script_report.checksig_count, 37); // 9 * 4 + 1 co-sig = 37 ECDSA checks!

    // 3. Immediate outpoint double-spend / replay rejected
    let replay_err = verify_p2wsh_spend(
        &signed_tx,
        0,
        &prevout_spk,
        amount_sat,
        true,
        Some(&mut tracker),
    )
    .unwrap_err();
    assert!(matches!(replay_err, VerifyError::OutpointAlreadySpent(_)));

    // 4. Paying 1 satoshi less MUST fail consensus ECDSA verification!
    let mut underpaid = signed_tx.clone();
    underpaid.outputs[0].value_sat -= 1;
    let under_err =
        verify_p2wsh_spend(&underpaid, 0, &prevout_spk, amount_sat, true, None).unwrap_err();
    assert!(matches!(under_err, VerifyError::ScriptRejected(_)));

    // 5. Swapping two pin tags on witness MUST fail OP_RIPEMD160 OP_EQUALVERIFY!
    // Witness layout: [last_sig, group(8), ..., group(0), witness_script]
    // Last group pushed (index 0) is near top before witness_script; tag(0) is first item of group(0),
    // tag(1) is in group(1). Corrupting a pin tag anywhere before the final script must fail.
    let mut bad_tag_tx = signed_tx.clone();
    let wlen = bad_tag_tx.inputs[0].witness.len();
    // Corrupt the pin tag of position 0 (located 6 items before witness_script: tag, T, A, H, B, idx, script)
    bad_tag_tx.inputs[0].witness[wlen - 7][0] ^= 0xff;
    let tag_err =
        verify_p2wsh_spend(&bad_tag_tx, 0, &prevout_spk, amount_sat, true, None).unwrap_err();
    assert!(matches!(tag_err, VerifyError::ScriptRejected(_)));

    // 6. Paper Table 1 Level 91.42 (N=110, h=8, k=4) builds valid 2,629-byte, 201-op script!
    let cat = pqsb_segwit_catalog();
    let lv91 = cat.iter().find(|c| c.level_bits == 91).unwrap();
    let lock91 = PqsbPinLock::from_seed(
        [0x91; 32],
        lv91.limits.clone(),
        lv91.commitments_n,
        lv91.pins_k,
    )
    .unwrap();
    assert_eq!(lock91.witness_script.len(), 2629);
    let (_idxs, _tags) = picks_and_pins(79, 4, &[0, 2, 5, 9, 12, 18, 25, 30, 41]).unwrap();
    let _ = count_arrangements(79, 9, 4, &[0, 2, 5, 9, 12, 18, 25, 30, 41], &_tags);
}

#[test]
fn independent_verifier_validates_all_real_pqsb_mainnet_spends_if_present() {
    let mainnet_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../PQSB-main/PQSB-main/pqai-btc-everything/implementation-app/mainnet");
    if !mainnet_dir.exists() {
        eprintln!(
            "Skipping external mainnet hex fixture check: {:?}",
            mainnet_dir
        );
        return;
    }

    let read_tx = |fname: &str| -> BitcoinTx {
        let s = std::fs::read_to_string(mainnet_dir.join(fname)).unwrap();
        let bytes = hex_decode(s.trim()).unwrap();
        BitcoinTx::parse_raw(&bytes).unwrap()
    };

    // Real Mainnet SegWit Unpinned #1 (block 978,245), #2 (block 978,324), and SegWit-Pin #1 (block 978,542)
    for (fund_f, spend_f, expected_checks) in [
        ("p2wsh-funding.hex", "p2wsh-spend.hex", 41usize),
        ("p2wsh-2-funding.hex", "p2wsh-2-spend.hex", 41usize),
        ("pins-88-1-funding.hex", "pins-88-1-spend.hex", 37usize),
    ] {
        let fund = read_tx(fund_f);
        let spend = read_tx(spend_f);
        assert_eq!(spend.inputs[0].txid_hex(), fund.txid_hex());
        let prevout = &fund.outputs[spend.inputs[0].vout as usize];

        let rep = verify_p2wsh_spend(
            &spend,
            0,
            &prevout.script_pubkey,
            prevout.value_sat,
            true,
            None,
        )
        .unwrap_or_else(|e| panic!("mainnet spend {spend_f} rejected: {e}"));
        assert!(rep.script_report.accepted);
        assert!(rep.relay_standard);
        assert_eq!(rep.script_report.checksig_count, expected_checks);

        // Adversarial negative control on real mainnet tx: mutate 1 satoshi -> must fail!
        let mut altered = spend.clone();
        altered.outputs[0].value_sat -= 1;
        assert!(
            verify_p2wsh_spend(
                &altered,
                0,
                &prevout.script_pubkey,
                prevout.value_sat,
                true,
                None,
            )
            .is_err()
        );
    }

    // Real Mainnet Legacy Level-124 Spend (block 978,560, FindAndDelete + CHECKMULTISIGVERIFY)
    let leg_fund = read_tx("legacy-124-1-funding.hex");
    let leg_spend = read_tx("legacy-124-1-spend.hex");
    assert_eq!(leg_spend.inputs[0].txid_hex(), leg_fund.txid_hex());
    let leg_prev = &leg_fund.outputs[leg_spend.inputs[0].vout as usize];
    let leg_rep = verify_legacy_spend(&leg_spend, 0, &leg_prev.script_pubkey, None)
        .expect("mainnet legacy-124-1 spend must verify via FindAndDelete + CHECKMULTISIGVERIFY");
    assert!(leg_rep.script_report.accepted);
    assert!(!leg_rep.relay_standard);

    let mut leg_altered = leg_spend.clone();
    leg_altered.outputs[0].value_sat -= 1;
    assert!(verify_legacy_spend(&leg_altered, 0, &leg_prev.script_pubkey, None).is_err());

    // Malformed / edge-case P2WSH witness rejections (CLEANSTACK, wrong witness program, wrong pubkey commitment, trailing tx bytes)
    let p2wsh_fund = read_tx("p2wsh-funding.hex");
    let p2wsh_spend = read_tx("p2wsh-spend.hex");
    let p2wsh_prev = &p2wsh_fund.outputs[p2wsh_spend.inputs[0].vout as usize];

    let mut cleanstack_tx = p2wsh_spend.clone();
    cleanstack_tx.inputs[0].witness.insert(0, vec![0x01]);
    assert!(matches!(
        verify_p2wsh_spend(
            &cleanstack_tx,
            0,
            &p2wsh_prev.script_pubkey,
            p2wsh_prev.value_sat,
            true,
            None
        ),
        Err(VerifyError::ScriptRejected(_))
    ));

    let mut bad_prog = p2wsh_prev.script_pubkey.clone();
    bad_prog[2] ^= 0xff;
    assert!(matches!(
        verify_p2wsh_spend(&p2wsh_spend, 0, &bad_prog, p2wsh_prev.value_sat, true, None),
        Err(VerifyError::WitnessProgramMismatch)
    ));

    let mut trailing = hex_decode(
        std::fs::read_to_string(mainnet_dir.join("p2wsh-spend.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    trailing.push(0x00);
    assert!(BitcoinTx::parse_raw(&trailing).is_err());
}

#[test]
fn external_consensus_probe_never_fabricates_when_bitcoind_or_qsb_verify_missing() {
    use pqsb_verifier::external_consensus::{
        ExternalBackendStatus, ExternalConsensusOutcome, probe_external_consensus,
        validate_via_qsb_verify,
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let probe = probe_external_consensus(Some(&root));
    if matches!(
        probe.qsb_verify_libbitcoinconsensus,
        ExternalBackendStatus::Missing { .. }
    ) {
        let out = validate_via_qsb_verify(Some(&root), "00", "0020", 1000, 0);
        assert!(matches!(out, ExternalConsensusOutcome::Blocked { .. }));
    }
    let _ = probe.bitcoind;
    let _ = probe.bitcoin_cli;
}
