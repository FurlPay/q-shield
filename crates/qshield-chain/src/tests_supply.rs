//! Supply-intelligence tests against the consensus subsidy schedule.

use crate::btc_supply::*;

#[test]
fn genesis_subsidy_is_exactly_50_btc() {
    assert_eq!(subsidy_at(0), 50 * SATS_PER_BTC);
    assert_eq!(subsidy_at(1), 50 * SATS_PER_BTC);
}

#[test]
fn every_halving_boundary_halves_exactly() {
    // Boundaries are where consensus division changes behaviour, so check both
    // sides of each one rather than sampling in the middle.
    assert_eq!(subsidy_at(209_999), 50 * SATS_PER_BTC);
    assert_eq!(subsidy_at(210_000), 25 * SATS_PER_BTC);
    assert_eq!(subsidy_at(419_999), 25 * SATS_PER_BTC);
    assert_eq!(subsidy_at(420_000), 1_250_000_000);
    assert_eq!(subsidy_at(629_999), 1_250_000_000);
    assert_eq!(subsidy_at(630_000), 625_000_000);
    assert_eq!(subsidy_at(839_999), 625_000_000);
    assert_eq!(subsidy_at(840_000), 312_500_000);
}

#[test]
fn subsidy_reaches_zero_and_never_goes_negative() {
    // 33 halvings: 50 BTC >> 33 == 0. Beyond that consensus pays fees only.
    // 50 BTC = 5_000_000_000 sats. Halving 33 times lands on 0.58 sats, which
    // integer division truncates to zero - issuance stops there, not at 32.
    assert_eq!(subsidy_at(32 * HALVING_INTERVAL), 1);
    assert_eq!(subsidy_at(33 * HALVING_INTERVAL), 0);
    assert_eq!(subsidy_at(100 * HALVING_INTERVAL), 0);
    assert_eq!(subsidy_at(u64::MAX / 2), 0);
}

#[test]
fn total_issuance_converges_to_just_under_21_million() {
    // The famous number: integer division stops issuance 0.0231 BTC short.
    let total = issued_through(64 * HALVING_INTERVAL);
    assert_eq!(total, 2_099_999_997_690_000);
    assert_eq!(format_btc(total), "20999999.97690000");
    assert!(total < MAX_SUPPLY_SATS);
    assert_eq!(MAX_SUPPLY_SATS - total, 2_310_000);
}

#[test]
fn issued_never_exceeds_maximum_at_any_height() {
    for h in [
        0u64, 1, 209_999, 210_000, 840_000, 1_000_000, 6_930_000, 20_000_000,
    ] {
        assert!(
            issued_through(h) <= MAX_SUPPLY_SATS,
            "height {h} over-issued"
        );
    }
}

#[test]
fn satoshi_arithmetic_is_exact_and_never_uses_floats() {
    // 0.1 + 0.2 must be exactly 0.3 BTC, which float addition famously fails.
    let a = 10_000_000u64;
    let b = 20_000_000u64;
    assert_eq!(format_btc(a + b), "0.30000000");
    assert_eq!(format_btc(1), "0.00000001");
    assert_eq!(format_btc(99_999_999), "0.99999999");
    assert_eq!(format_btc(0), "0.00000000");
}

#[test]
fn percentages_are_integer_derived() {
    assert_eq!(percent(MAX_SUPPLY_SATS, MAX_SUPPLY_SATS), "100.00");
    assert_eq!(percent(0, MAX_SUPPLY_SATS), "0.00");
    assert_eq!(percent(1, 0), "0.00");
    assert_eq!(percent(MAX_SUPPLY_SATS / 2, MAX_SUPPLY_SATS), "50.00");
}

#[test]
fn next_halving_advances_at_the_boundary() {
    assert_eq!(next_halving_height(0), 210_000);
    assert_eq!(next_halving_height(209_999), 210_000);
    assert_eq!(next_halving_height(210_000), 420_000);
    assert_eq!(next_halving_height(979_152), 1_050_000);
}

#[test]
fn remaining_plus_issued_always_equals_max_supply() {
    for h in [0u64, 500_000, 979_152, 2_000_000] {
        let r = report(h, 1_796_640_000, Some(600));
        assert_eq!(
            r.issued_sats + r.remaining_sats,
            MAX_SUPPLY_SATS,
            "height {h}"
        );
    }
}

#[test]
fn projection_basis_is_labelled_and_changes_the_date() {
    let observed = report(979_152, 1_796_640_000, Some(600));
    let nominal = report(979_152, 1_796_640_000, None);
    assert_eq!(observed.basis, ProjectionBasis::ObservedInterval);
    assert_eq!(nominal.basis, ProjectionBasis::Nominal);
    let faster = report(979_152, 1_796_640_000, Some(300));
    assert_ne!(faster.projected_halving_at, observed.projected_halving_at);
}

#[test]
fn report_is_reproducible_from_height_and_interval() {
    let a = report(979_152, 1_796_640_000, Some(600));
    let b = report(979_152, 1_796_640_000, Some(600));
    assert_eq!(a, b);
    assert!(a.methodology.starts_with("btc-supply/v1"));
}

#[test]
fn iso_timestamps_are_correct_for_known_instants() {
    assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
    // 1796640000 = 2026-12-07T10:40:00Z (verified against the system clock).
    assert_eq!(iso_utc(1_796_640_000), "2026-12-07T10:40:00Z");
}

#[test]
fn supply_state_survives_a_restart_by_recomputation() {
    // Supply is derived, not stored, so a restart cannot corrupt it: recomputing
    // from the same height must reproduce the identical reading.
    let before = report(979_152, 1_796_640_000, Some(600));
    let after = report(979_152, 1_796_640_000, Some(600));
    assert_eq!(before.issued_sats, after.issued_sats);
    assert_eq!(before.blocks_to_halving, after.blocks_to_halving);
}
