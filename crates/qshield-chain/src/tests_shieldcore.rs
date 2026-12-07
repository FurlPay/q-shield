#[cfg(test)]
mod shieldcore {
    use crate::evidence::*;
    use crate::incident::*;

    fn obs(pairs: &[(&str, Option<u64>)]) -> Vec<Observation> {
        pairs
            .iter()
            .map(|(p, v)| Observation {
                provider: (*p).to_string(),
                value: *v,
            })
            .collect()
    }

    // ---- TASK 3: quorum never launders a liar's number into the truth ----

    #[test]
    fn two_of_three_agreeing_is_multi_source_and_takes_the_cluster_not_the_max() {
        // 760, 760, 741: the outlier is BELOW, and the canonical must be the
        // highest height the agreeing cluster actually reported - never a value
        // nobody reported above it (which would be 760 + window = 762).
        let q = quorum(
            &obs(&[("a", Some(760)), ("b", Some(760)), ("c", Some(741))]),
            2,
        );
        assert_eq!(q.answered, 3);
        assert_eq!(q.agreed, 2);
        assert_eq!(q.diverged, 1);
        assert_eq!(q.verification(), VerificationStatus::Conflicting);
        assert_eq!(q.canonical.as_deref(), Some("760"));
    }

    #[test]
    fn a_lone_high_liar_cannot_become_the_canonical_height() {
        // Two honest nodes far ahead, one laggard claiming a wild height.
        let q = quorum(
            &obs(&[("a", Some(100)), ("b", Some(100)), ("c", Some(9_999))]),
            2,
        );
        assert_eq!(q.canonical.as_deref(), Some("100"));
        assert_eq!(q.diverged, 1);
    }

    #[test]
    fn a_single_answering_provider_is_not_corroboration() {
        let q = quorum(&obs(&[("a", Some(500)), ("b", None), ("c", None)]), 2);
        assert_eq!(q.answered, 1);
        assert!(!q.corroborated);
        assert_eq!(q.verification(), VerificationStatus::SingleSource);
    }

    #[test]
    fn no_provider_answering_is_unavailable_not_silent() {
        let q = quorum(&obs(&[("a", None), ("b", None)]), 2);
        assert_eq!(q.verification(), VerificationStatus::Unavailable);
        assert_eq!(q.canonical, None);
    }

    // ---- TASK 4/5: chain failure is not monitoring failure ----

    fn facts(
        answered: usize,
        corroborated: bool,
        head_age: Option<u64>,
        aux: &[&str],
    ) -> ProbeFacts {
        ProbeFacts {
            network: "algorand-mainnet".to_string(),
            quorum: Quorum {
                answered,
                agreed: if corroborated {
                    answered
                } else {
                    answered.min(1)
                },
                diverged: 0,
                silent: if answered == 0 { 2 } else { 0 },
                canonical: if answered > 0 {
                    Some("67658751".to_string())
                } else {
                    None
                },
                spread: Some(0),
                corroborated,
            },
            observation_age_secs: 30,
            stale_after_secs: 900,
            head_age_secs: head_age,
            p99_block_interval_secs: None,
            auxiliary_failures: aux.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn total_provider_outage_is_a_monitoring_incident_not_a_chain_outage() {
        let f = facts(0, false, None, &["algonode-indexer ETIMEDOUT"]);
        let a = classify(&f, 3);
        assert_eq!(a, Assessment::MonitoringOutage);
        assert!(
            !a.is_about_chain(),
            "must not claim anything about the chain"
        );
        assert!(a.is_pageable(), "an outage with no read path still pages");
        assert!(a.headline().contains("UNKNOWN"));
    }

    #[test]
    fn a_failed_indexer_alone_never_escalates_to_chain_failure() {
        // Algod answers and agrees; only the indexer is down. This is exactly the
        // case that produced a false CRITICAL before the classifier existed.
        let f = facts(2, true, Some(5), &["algonode-indexer HTTP 502"]);
        let a = classify(&f, 3);
        assert_eq!(a, Assessment::Degraded);
        assert!(!a.is_about_chain());
        assert!(!a.is_pageable(), "a degraded indexer must not page anyone");
    }

    #[test]
    fn a_lone_provider_cannot_establish_an_anomaly() {
        // One provider says the chain has been silent for an hour. Without
        // corroboration that is a provider problem, not a chain problem.
        let f = facts(1, false, Some(3600), &[]);
        assert_eq!(classify(&f, 10), Assessment::Degraded);
    }

    #[test]
    fn a_corroborated_silent_head_is_a_chain_anomaly() {
        let f = facts(2, true, Some(3600), &[]);
        let a = classify(&f, 10);
        assert_eq!(a, Assessment::ChainAnomaly);
        assert!(a.is_about_chain());
        assert!(a.is_pageable());
    }

    #[test]
    fn stale_ingest_outranks_a_healthy_looking_reading() {
        // Providers agreed perfectly an hour ago. That tells us nothing now.
        let mut f = facts(2, true, Some(5), &[]);
        f.observation_age_secs = 3_600;
        assert_eq!(classify(&f, 10), Assessment::Stale);
        assert!(!classify(&f, 10).is_about_chain());
    }

    #[test]
    fn bitcoin_silence_threshold_uses_empirical_p99_not_the_600s_mean() {
        // The 600s figure is Bitcoin's MEAN, not a schedule. Paging on the mean
        // fires on every routine unlucky draw. The threshold is twice the observed
        // p99, so the classify boundary is stated explicitly here.
        let gap = 41 * 60; // the 41-minute gap seen in production
        let mut f = facts(2, true, Some(gap), &[]);

        // p99 = 300s -> threshold 600s: a 41-minute gap is far outside it.
        f.p99_block_interval_secs = Some(300);
        assert_eq!(f.silence_threshold_secs(600), 600);
        assert_eq!(classify(&f, 600), Assessment::ChainAnomaly);

        // p99 = 1820s -> threshold 3640s (60.6 min): the same gap is INSIDE the
        // chain's own normal behaviour and must not page. This is precisely the
        // false positive that paging on the 600s mean would have produced.
        f.p99_block_interval_secs = Some(1_820);
        assert_eq!(f.silence_threshold_secs(600), 3_640);
        assert_eq!(classify(&f, 600), Assessment::Healthy);

        // And the same 41-minute gap WOULD have paged under the naive mean rule.
        assert!(gap > 600, "the naive mean-based rule would have fired here");
    }

    #[test]
    fn interval_stats_refuse_to_guess_from_too_few_samples() {
        assert_eq!(interval_stats(&[600; 7]), None);
        let s = interval_stats(&[600, 540, 720, 480, 900, 600, 660, 3600]).expect("enough samples");
        assert_eq!(s.samples, 8);
        assert_eq!(s.p99_secs, 3600);
        assert!(s.median_secs >= 480 && s.median_secs <= 720);
    }

    // ---- TASK 2: the dedup policy ----

    #[test]
    fn an_unchanged_condition_notifies_once_and_then_folds() {
        let mut store = IncidentStore::default();
        let t0 = "2026-12-07T10:00:00Z";
        let first = store.observe(
            "algorand-mainnet",
            IncidentKind::MonitoringOutage,
            Assessment::MonitoringOutage,
            t0,
            "all providers failed",
            "unavailable",
        );
        assert_eq!(first, Some(Transition::Opened));
        assert_eq!(store.total_notifications, 1);

        // Nineteen more identical cycles: no new notifications, all suppressed.
        for i in 1..20 {
            let at = format!("2026-12-07T10:{:02}:00Z", i);
            let tr = store.observe(
                "algorand-mainnet",
                IncidentKind::MonitoringOutage,
                Assessment::MonitoringOutage,
                &at,
                "all providers failed",
                "unavailable",
            );
            assert_eq!(tr, Some(Transition::Observed), "cycle {i} must not notify");
            assert!(!tr.expect("some").notifies());
        }
        assert_eq!(
            store.total_notifications, 1,
            "exactly one notification for one condition"
        );
        assert_eq!(store.total_suppressed, 19);
        let inc = &store.incidents["INC-algorand-mainnet-monitoring_outage"];
        assert_eq!(inc.consecutive_observations, 20);
        assert_eq!(inc.state, IncidentState::Confirmed);
    }

    #[test]
    fn escalation_notifies_exactly_once_per_severity_increase() {
        let mut store = IncidentStore::default();
        let t = "2026-12-07T10:00:00Z";
        store.observe(
            "ethereum-mainnet",
            IncidentKind::ProviderConflict,
            Assessment::Degraded,
            t,
            "one provider slow",
            "single",
        );
        let esc = store.observe(
            "ethereum-mainnet",
            IncidentKind::ProviderConflict,
            Assessment::ProviderConflict,
            "2026-12-07T10:01:00Z",
            "providers disagree",
            "conflicting",
        );
        assert_eq!(esc, Some(Transition::Escalated { from: 1, to: 3 }));
        let again = store.observe(
            "ethereum-mainnet",
            IncidentKind::ProviderConflict,
            Assessment::ProviderConflict,
            "2026-12-07T10:02:00Z",
            "providers disagree",
            "conflicting",
        );
        assert_eq!(
            again,
            Some(Transition::Observed),
            "same severity must not re-page"
        );
        assert_eq!(store.total_notifications, 2);
    }

    #[test]
    fn recovery_notifies_exactly_once_and_recurrence_reopens() {
        let mut store = IncidentStore::default();
        store.observe(
            "bitcoin-mainnet",
            IncidentKind::ChainStalled,
            Assessment::ChainAnomaly,
            "2026-12-07T10:00:00Z",
            "silent",
            "multi_source",
        );
        let resolved = store.observe(
            "bitcoin-mainnet",
            IncidentKind::ChainStalled,
            Assessment::Healthy,
            "2026-12-07T10:10:00Z",
            "advanced",
            "multi_source",
        );
        assert_eq!(resolved, Some(Transition::Resolved));
        let none = store.observe(
            "bitcoin-mainnet",
            IncidentKind::ChainStalled,
            Assessment::Healthy,
            "2026-12-07T10:11:00Z",
            "advanced",
            "multi_source",
        );
        assert_eq!(none, None, "healthy on a healthy record is silent");
        let back = store.observe(
            "bitcoin-mainnet",
            IncidentKind::ChainStalled,
            Assessment::ChainAnomaly,
            "2026-12-07T10:20:00Z",
            "silent again",
            "multi_source",
        );
        assert_eq!(back, Some(Transition::Reopened));
        assert_eq!(store.total_notifications, 3);
    }

    // ---- TASK 9: restart recovery ----

    #[test]
    fn a_restart_does_not_replay_open_incidents() {
        let dir = std::env::temp_dir().join("qshield-shieldcore-test");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("incidents.json");
        {
            let mut store = IncidentStore::default();
            store.observe(
                "tron-mainnet",
                IncidentKind::MonitoringOutage,
                Assessment::MonitoringOutage,
                "2026-12-07T10:00:00Z",
                "down",
                "unavailable",
            );
            store.save(&path).expect("save");
            assert_eq!(store.total_notifications, 1);
        }
        // A fresh process re-reads the ledger and observes the same condition.
        let mut restored = IncidentStore::load(&path);
        assert_eq!(restored.incidents.len(), 1);
        let tr = restored.observe(
            "tron-mainnet",
            IncidentKind::MonitoringOutage,
            Assessment::MonitoringOutage,
            "2026-12-07T10:05:00Z",
            "down",
            "unavailable",
        );
        assert_eq!(
            tr,
            Some(Transition::Observed),
            "restart must not re-page an open incident"
        );
        assert_eq!(restored.total_notifications, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suppression_rate_reads_zero_on_a_pager_storm_and_high_when_quiet() {
        let mut storm = IncidentStore::default();
        let mut quiet = IncidentStore::default();
        for i in 0..10 {
            let at = format!("2026-12-07T10:{:02}:00Z", i);
            storm.observe(
                &format!("net-{i}"),
                IncidentKind::MonitoringOutage,
                Assessment::MonitoringOutage,
                &at,
                "x",
                "u",
            );
        }
        assert_eq!(storm.suppression_rate(), 0.0);
        quiet.observe(
            "a",
            IncidentKind::MonitoringOutage,
            Assessment::MonitoringOutage,
            "2026-12-07T10:00:00Z",
            "x",
            "u",
        );
        for i in 1..10 {
            let at = format!("2026-12-07T10:{:02}:00Z", i);
            quiet.observe(
                "a",
                IncidentKind::MonitoringOutage,
                Assessment::MonitoringOutage,
                &at,
                "x",
                "u",
            );
        }
        assert!(quiet.suppression_rate() > 0.85);
    }

    #[test]
    fn epoch_parsing_matches_known_timestamps() {
        assert_eq!(parse_epoch("1970-01-01T00:00:00Z"), 0);
        assert_eq!(
            parse_epoch("2026-12-07T10:00:00Z") - parse_epoch("2026-12-07T09:00:00Z"),
            3600
        );
    }
}
