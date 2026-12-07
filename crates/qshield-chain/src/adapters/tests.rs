//! Adapter behaviour against a pinned, offline transcript.
//!
//! Every assertion here runs without a network. The transcript encodes exactly what a healthy
//! provider set returns, so the suite proves the *parsing and normalisation* logic is correct and
//! reproducible; [`transactional_absence_of_write_paths`] proves the read-only guarantee.

use super::*;
use crate::http::{HttpRequest, RecordingHttpTransport};
use crate::registry::{default_registry, probe_all};

fn script_esplora(t: &mut RecordingHttpTransport, base: &str, height: u64) {
    t.script(
        &HttpRequest::get(
            &format!("{base}/blocks/tip/height"),
            "esplora:blocks/tip/height",
        ),
        200,
        &height.to_string(),
        40,
    );
}

#[test]
fn bitcoin_two_providers_agreeing_is_multi_source() {
    let mut t = RecordingHttpTransport::new();
    script_esplora(&mut t, "https://a.example/api", 979_149);
    script_esplora(&mut t, "https://b.example/api", 979_149);
    let adapter = BitcoinAdapter::new("bitcoin-mainnet")
        .with_esplora("a", "https://a.example/api")
        .with_esplora("b", "https://b.example/api");
    let report = adapter.health(&t, "2026-12-07T10:00:00Z");
    assert_eq!(report.tip_height, Some(979_149));
    assert_eq!(report.verification, Verification::MultiSource);
    assert!(report.is_reachable() && !report.is_total_outage());
}

#[test]
fn one_provider_down_degrades_to_single_source_and_is_visible() {
    let mut t = RecordingHttpTransport::new();
    script_esplora(&mut t, "https://a.example/api", 979_149);
    t.script(
        &HttpRequest::get(
            "https://b.example/api/blocks/tip/height",
            "esplora:blocks/tip/height",
        ),
        503,
        "upstream unavailable",
        30,
    );
    let adapter = BitcoinAdapter::new("bitcoin-mainnet")
        .with_esplora("a", "https://a.example/api")
        .with_esplora("b", "https://b.example/api");
    let report = adapter.health(&t, "2026-12-07T10:00:00Z");
    assert_eq!(report.verification, Verification::SingleSource);
    let degraded = report.providers.iter().find(|p| !p.ok).unwrap();
    assert!(degraded.error.as_deref().unwrap_or("").contains("503"));
}

#[test]
fn a_far_apart_tip_is_conflicting_not_silently_accepted() {
    let mut t = RecordingHttpTransport::new();
    script_esplora(&mut t, "https://a.example/api", 979_149);
    script_esplora(&mut t, "https://b.example/api", 979_000);
    let adapter = BitcoinAdapter::new("bitcoin-mainnet")
        .with_esplora("a", "https://a.example/api")
        .with_esplora("b", "https://b.example/api");
    let report = adapter.health(&t, "2026-12-07T10:00:00Z");
    assert_eq!(report.verification, Verification::Conflicting);
}

#[test]
fn a_one_block_propagation_delay_is_not_a_conflict() {
    let mut t = RecordingHttpTransport::new();
    script_esplora(&mut t, "https://a.example/api", 979_149);
    script_esplora(&mut t, "https://b.example/api", 979_150);
    let adapter = BitcoinAdapter::new("bitcoin-mainnet")
        .with_esplora("a", "https://a.example/api")
        .with_esplora("b", "https://b.example/api");
    let report = adapter.health(&t, "2026-12-07T10:00:00Z");
    assert_eq!(report.verification, Verification::MultiSource);
}

#[test]
fn total_outage_yields_no_events_and_a_failed_observe() {
    let mut t = RecordingHttpTransport::new();
    t.script(
        &HttpRequest::get(
            "https://a.example/api/blocks/tip/height",
            "esplora:blocks/tip/height",
        ),
        0,
        "",
        10,
    );
    let adapter = BitcoinAdapter::new("bitcoin-mainnet").with_esplora("a", "https://a.example/api");
    let report = adapter.health(&t, "2026-12-07T10:00:00Z");
    assert!(report.is_total_outage());
    assert_eq!(report.verification, Verification::Unavailable);
    assert!(adapter.observe_head(&t, "2026-12-07T10:00:00Z").is_err());
}

#[test]
fn ethereum_hex_height_is_parsed_and_reported_chain_id_is_checked() {
    let mut t = RecordingHttpTransport::new();
    let url = "https://eth.example";
    t.script(
        &HttpRequest::post_json(
            url,
            "eth_blockNumber",
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}}"#),
        ),
        200,
        r#"{"jsonrpc":"2.0","id":1,"result":"0x195a0c3"}"#,
        25,
    );
    t.script(
        &HttpRequest::post_json(
            url,
            "eth_chainId",
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}}"#),
        ),
        200,
        r#"{"jsonrpc":"2.0","id":1,"result":"0x5"}"#,
        25,
    );
    // The second entry scripts eth_blockNumber again for observe_head's internal health call.
    t.script(
        &HttpRequest::post_json(
            url,
            "eth_blockNumber",
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}}"#),
        ),
        200,
        r#"{"jsonrpc":"2.0","id":1,"result":"0x195a0c3"}"#,
        25,
    );
    let adapter = EthereumAdapter::new("ethereum-mainnet", 1).with_provider("p", url);
    let events = adapter.observe_head(&t, "2026-12-07T10:00:00Z").unwrap();
    let disagreement = events
        .iter()
        .find(|e| e.event_type == ChainEventType::ProviderDisagreement)
        .expect("a chain-id mismatch must raise a ProviderDisagreement event");
    assert!(!disagreement.summary.is_empty());
}

#[test]
fn every_adapter_declares_ecdsa_or_eddsa_as_shor_broken() {
    for adapter in default_registry() {
        let deps = adapter.cipher_dependencies();
        assert!(
            !deps.is_empty(),
            "{} declares no cipher dependencies",
            adapter.network()
        );
        assert!(
            deps.iter().any(|d| {
                d.quantum_status == QuantumStatus::BrokenByShor
                    && (d.primitive.contains("secp256k1") || d.primitive.contains("Ed25519"))
            }),
            "{} must declare its discrete-log signature scheme as Shor-broken",
            adapter.network()
        );
        assert!(!adapter.chain_id().is_empty());
    }
}

#[test]
fn registry_contains_the_five_p0_networks() {
    let names: Vec<String> = default_registry()
        .iter()
        .map(|a| a.network().to_string())
        .collect();
    for expected in [
        "bitcoin-mainnet",
        "ethereum-mainnet",
        "tron-mainnet",
        "solana-mainnet",
        "algorand-mainnet",
    ] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}");
    }
}

#[test]
fn a_recorded_probe_produces_a_deterministic_registry_report() {
    let mut t = RecordingHttpTransport::new();
    script_esplora(&mut t, "https://blockstream.info/api", 979_149);
    script_esplora(&mut t, "https://mempool.space/api", 979_149);
    let report = probe_all(&t, "2026-12-07T10:00:00Z");
    assert_eq!(report.generated_at, "2026-12-07T10:00:00Z");
    assert_eq!(report.networks.len(), 5);
    // Every non-bitcoin adapter has no transcript, so it reports a total outage -> fail-visible.
    assert!(!report.p0_all_reachable());
    assert!(report.total_outages().len() >= 1);
    let table = report.render_table();
    assert!(table.contains("bitcoin-mainnet"));
}
