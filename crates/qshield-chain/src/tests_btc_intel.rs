#[cfg(test)]
mod btc_intel {
    use crate::btc_intel::*;

    #[test]
    fn every_domain_owns_exactly_one_channel_and_they_are_distinct() {
        let chans: Vec<&str> = BtcDomain::all().iter().map(|d| d.channel()).collect();
        let unique: std::collections::BTreeSet<_> = chans.iter().collect();
        assert_eq!(chans.len(), 6);
        assert_eq!(unique.len(), 6, "two domains must never share a channel");
        assert_eq!(BtcDomain::Mainnet.channel(), "btc-mainnet-alerts");
    }

    #[test]
    fn a_mainnet_outage_pages_once_not_six_times() {
        // The failure this architecture exists to prevent: one root cause
        // sprinkled across six domain modules.
        let root = Some("INC-bitcoin-mainnet-chain_stalled".to_string());
        let findings = vec![
            Finding {
                domain: BtcDomain::Mainnet,
                level: Level::Critical,
                root_cause: root.clone(),
                title: "head stalled".into(),
                detail: "no block for 52m".into(),
                evidence: vec![],
            },
            Finding {
                domain: BtcDomain::Provider,
                level: Level::Medium,
                root_cause: root.clone(),
                title: "providers stale".into(),
                detail: "both providers stale".into(),
                evidence: vec![],
            },
            Finding {
                domain: BtcDomain::Taproot,
                level: Level::Info,
                root_cause: root.clone(),
                title: "p2tr share flat".into(),
                detail: "no new p2tr outputs".into(),
                evidence: vec![],
            },
            Finding {
                domain: BtcDomain::Coinbase,
                level: Level::Low,
                root_cause: root.clone(),
                title: "api slow".into(),
                detail: "latency 4s".into(),
                evidence: vec![],
            },
        ];
        assert_eq!(
            page_count(&findings),
            1,
            "one root cause must cost one page"
        );

        let routed = route(&findings);
        assert_eq!(routed.len(), 4, "every domain still gets its own message");
        let mainnet = routed
            .iter()
            .find(|r| r.domain == BtcDomain::Mainnet)
            .unwrap();
        assert_eq!(mainnet.channel, "btc-mainnet-alerts");
        assert!(
            mainnet.suppressed.is_empty(),
            "the root finding is never suppressed"
        );
        for other in routed.iter().filter(|r| r.domain != BtcDomain::Mainnet) {
            assert!(
                !other.suppressed.is_empty(),
                "subordinate domains must say they yielded"
            );
            assert!(other.title.starts_with("[correlated]"));
            assert!(other.detail.contains("not a new page"));
        }
        // Each of those still goes to its OWN channel, so the fund-path channel
        // keeps its independent view.
        assert_eq!(
            routed
                .iter()
                .find(|r| r.domain == BtcDomain::Coinbase)
                .unwrap()
                .channel,
            "btc-coinbase-alerts"
        );
    }

    #[test]
    fn a_fund_path_high_always_reaches_its_channel() {
        // A correlated root cause must never hide a genuine funding failure.
        let root = Some("INC-bitcoin-mainnet-chain_stalled".to_string());
        let findings = vec![
            Finding {
                domain: BtcDomain::Mainnet,
                level: Level::Critical,
                root_cause: root.clone(),
                title: "head stalled".into(),
                detail: "silent".into(),
                evidence: vec![],
            },
            Finding {
                domain: BtcDomain::Liquid,
                level: Level::High,
                root_cause: root.clone(),
                title: "peg-outs delayed".into(),
                detail: "federation quorum lost".into(),
                evidence: vec![],
            },
        ];
        let routed = route(&findings);
        let liquid = routed
            .iter()
            .find(|r| r.domain == BtcDomain::Liquid)
            .unwrap();
        assert!(
            liquid.suppressed.is_empty(),
            "a High fund-path finding must not be suppressed"
        );
        assert!(!liquid.title.starts_with("[correlated]"));
    }

    #[test]
    fn unrelated_incidents_are_not_merged() {
        let findings = vec![
            Finding {
                domain: BtcDomain::Mainnet,
                level: Level::High,
                root_cause: Some("A".into()),
                title: "a".into(),
                detail: "".into(),
                evidence: vec![],
            },
            Finding {
                domain: BtcDomain::Liquid,
                level: Level::High,
                root_cause: Some("B".into()),
                title: "b".into(),
                detail: "".into(),
                evidence: vec![],
            },
        ];
        assert_eq!(page_count(&findings), 2);
        assert!(route(&findings).iter().all(|r| r.suppressed.is_empty()));
    }

    #[test]
    fn only_market_venue_domains_are_fund_paths() {
        assert!(!BtcDomain::Taproot.is_fund_path());
        assert!(!BtcDomain::Pqc.is_fund_path());
        assert!(BtcDomain::Coinbase.is_fund_path());
        assert!(BtcDomain::Mainnet.is_consensus_domain());
        assert!(!BtcDomain::Provider.is_consensus_domain());
    }
}
