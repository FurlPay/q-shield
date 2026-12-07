//! Bitcoin issuance and monetary policy intelligence.
//!
//! # Money is an integer here
//!
//! Every quantity in this module is satoshis in a `u64`. There is no float in any
//! monetary path: 0.1 BTC + 0.2 BTC is exactly 30,000,000 sats and must stay that
//! way through formatting.
//!
//! # What is knowable and what is not
//!
//! Three different claims get three different words, and they are never summed:
//!
//! * **Issued** - exactly computable from the consensus subsidy schedule.
//! * **Remaining** - MAX minus issued. Also exact.
//! * **Lost** - *not knowable*. Only a research estimate, never subtracted from
//!   remaining supply, never presented as a measurement.
//!
//! Transaction fees are not issuance. A coin moving between wallets is not new
//! supply. Both are excluded by construction: only subsidies are summed.

use serde::{Deserialize, Serialize};

/// One BTC in satoshis.
pub const SATS_PER_BTC: u64 = 100_000_000;

/// 21 million BTC, in satoshis.
pub const MAX_SUPPLY_SATS: u64 = 21_000_000 * SATS_PER_BTC;

/// Blocks between halvings.
pub const HALVING_INTERVAL: u64 = 210_000;

/// Initial block subsidy in satoshis (50 BTC).
pub const INITIAL_SUBSIDY_SATS: u64 = 50 * SATS_PER_BTC;

/// Nominal block interval in seconds. An assumption, not a promise.
pub const NOMINAL_BLOCK_SECS: u64 = 600;

/// Subsidy paid to the miner of `height`.
///
/// After 33 halvings the subsidy is exactly zero rather than a fractional satoshi,
/// which is what makes total issuance finite at 20,999,999.97690000 BTC.
pub const fn subsidy_at(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    // 50 BTC needs 33 halvings to reach zero; shifting a u64 by 64 or more panics
    // in debug builds and is meaningless in release. Consensus simply pays zero.
    if halvings >= 64 {
        0
    } else {
        INITIAL_SUBSIDY_SATS >> halvings
    }
}

/// Cumulative satoshis issued for all blocks up to and including `height`.
///
/// Whole epochs plus the partial epoch: closed form, no per-block iteration.
pub fn issued_through(height: u64) -> u64 {
    let epoch = height / HALVING_INTERVAL;
    let offset = height % HALVING_INTERVAL;
    let mut total: u64 = 0;
    let mut e = 0u64;
    while e < epoch {
        total =
            total.saturating_add(subsidy_at(e * HALVING_INTERVAL).saturating_mul(HALVING_INTERVAL));
        e += 1;
    }
    total.saturating_add(subsidy_at(height).saturating_mul(offset))
}

/// Height of the next halving strictly after `height`.
pub const fn next_halving_height(height: u64) -> u64 {
    (height / HALVING_INTERVAL + 1) * HALVING_INTERVAL
}

/// Satoshis as an eight-decimal BTC string, without floating point.
pub fn format_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / SATS_PER_BTC, sats % SATS_PER_BTC)
}

/// `num / den` as a two-decimal percentage using integer math.
pub fn percent(num: u64, den: u64) -> String {
    if den == 0 {
        return "0.00".to_string();
    }
    let scaled = (num as u128 * 10_000) / den as u128;
    format!("{}.{:02}", scaled / 100, scaled % 100)
}

/// How a projected halving date was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectionBasis {
    /// Extrapolated from measured inter-block times. Preferred.
    ObservedInterval,
    /// Assumed 600s blocks. Used only without samples, and labelled as such.
    Nominal,
}

impl ProjectionBasis {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ObservedInterval => "observed block interval",
            Self::Nominal => "nominal 600s assumption",
        }
    }
}

/// A supply reading, reproducible from (height, interval).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyReport {
    pub height: u64,
    pub issued_sats: u64,
    pub remaining_sats: u64,
    pub current_subsidy_sats: u64,
    pub halving_epoch: u64,
    pub next_halving_height: u64,
    pub blocks_to_halving: u64,
    pub projected_halving_at: String,
    pub basis: ProjectionBasis,
    #[serde(skip)]
    pub methodology: &'static str,
}

/// Version tag for the calculation.
pub const METHODOLOGY: &str = "btc-supply/v1 (consensus subsidy schedule, integer satoshis)";

/// `secs` since the epoch as an ISO-8601 UTC timestamp.
pub fn iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Compute a supply report at `height`.
///
/// `observed_interval_secs` should come from measured block times. Without it the
/// nominal 600s assumption is used and the report says so.
pub fn report(height: u64, now_unix: i64, observed_interval_secs: Option<u64>) -> SupplyReport {
    let issued = issued_through(height);
    let remaining = MAX_SUPPLY_SATS.saturating_sub(issued);
    let next = next_halving_height(height);
    let blocks = next - height;
    let interval = observed_interval_secs.unwrap_or(NOMINAL_BLOCK_SECS);
    let basis = if observed_interval_secs.is_some() {
        ProjectionBasis::ObservedInterval
    } else {
        ProjectionBasis::Nominal
    };
    SupplyReport {
        height,
        issued_sats: issued,
        remaining_sats: remaining,
        current_subsidy_sats: subsidy_at(height),
        halving_epoch: height / HALVING_INTERVAL,
        next_halving_height: next,
        blocks_to_halving: blocks,
        projected_halving_at: iso_utc(
            now_unix.saturating_add((blocks.saturating_mul(interval)) as i64),
        ),
        basis,
        methodology: METHODOLOGY,
    }
}

/// A supply report plus the observed-chain facts that anchor it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyView {
    pub report: SupplyReport,
    pub observed_height: u64,
    pub agreed_hash: Option<String>,
    pub agreement: String,
    pub observed_at: String,
}

impl SupplyView {
    /// Render the #btc-mainnet-alerts supply block.
    pub fn render(&self) -> String {
        let r = &self.report;
        let mut out = String::new();
        out.push_str("Q-SHIELD - BITCOIN SUPPLY INTELLIGENCE");
        out.push_str("\n\n");
        out.push_str("Network        : Bitcoin Mainnet\n");
        out.push_str(&format!("Observed height: {}\n", self.observed_height));
        if let Some(h) = &self.agreed_hash {
            out.push_str(&format!("Block hash     : {h}\n"));
        }
        out.push_str(&format!("Agreement      : {}\n\n", self.agreement));
        out.push_str(&format!(
            "Maximum supply     : {} BTC\n",
            format_btc(MAX_SUPPLY_SATS)
        ));
        out.push_str(&format!(
            "Issued supply      : {} BTC ({}%)\n",
            format_btc(r.issued_sats),
            percent(r.issued_sats, MAX_SUPPLY_SATS)
        ));
        out.push_str(&format!(
            "Remaining to issue : {} BTC ({}%)\n",
            format_btc(r.remaining_sats),
            percent(r.remaining_sats, MAX_SUPPLY_SATS)
        ));
        out.push_str(&format!(
            "Current subsidy    : {} BTC/block\n",
            format_btc(r.current_subsidy_sats)
        ));
        out.push_str(&format!("Halving epoch      : {}\n", r.halving_epoch));
        out.push_str(&format!(
            "Next halving       : block {}\n",
            r.next_halving_height
        ));
        out.push_str(&format!("Blocks remaining   : {}\n", r.blocks_to_halving));
        out.push_str(&format!(
            "Estimated date     : {} ({})\n\n",
            r.projected_halving_at,
            r.basis.label()
        ));
        out.push_str(&format!("Methodology        : {}\n", r.methodology));
        out.push_str("Lost coins are NOT subtracted: that quantity is not measurable.\n");
        out.push_str(&format!("Observed at        : {}\n", self.observed_at));
        out
    }
}
