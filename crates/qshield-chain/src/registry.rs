//! Network registry: the declarative list of every network Q-SHIELD monitors.
//!
//! The five P0 networks are always constructed. Any additional network can be added by
//! configuration (`QSHIELD_CHAIN_PROVIDERS` / [`ChainDescriptor`] entries) without touching code,
//! which is how the platform scales past 40 networks while keeping the read-only guarantee.

use crate::adapters::{
    AlgorandAdapter, BitcoinAdapter, ChainAdapter, EthereumAdapter, HealthReport, SolanaAdapter,
    TronAdapter,
};
use crate::http::Transport;
use serde::{Deserialize, Serialize};

/// Priority band. P0 is the first production milestone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Priority {
    P0,
    P1,
    P2,
}

/// One monitored network plus its read-only provider endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainDescriptor {
    pub network: String,
    pub family: String,
    pub chain_id: String,
    pub priority: Priority,
    pub providers: Vec<String>,
}

/// Registry-wide health snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkHealth {
    pub report: HealthReport,
    pub priority: Priority,
    pub family: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryReport {
    pub generated_at: String,
    pub networks: Vec<NetworkHealth>,
}

impl RegistryReport {
    pub fn reachable_count(&self) -> usize {
        self.networks
            .iter()
            .filter(|n| n.report.is_reachable())
            .count()
    }

    pub fn p0_all_reachable(&self) -> bool {
        self.networks
            .iter()
            .filter(|n| n.priority == Priority::P0)
            .all(|n| n.report.is_reachable())
    }

    pub fn total_outages(&self) -> Vec<&NetworkHealth> {
        self.networks
            .iter()
            .filter(|n| n.report.is_total_outage())
            .collect()
    }

    pub fn render_table(&self) -> String {
        let mut out = String::new();
        out.push_str("| network | family | priority | tip | providers ok/total | verification |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for n in &self.networks {
            let ok = n.report.successful().count();
            out.push_str(&format!(
                "| {} | {} | {:?} | {} | {}/{} | {:?} |\n",
                n.report.network,
                n.family,
                n.priority,
                n.report
                    .tip_height
                    .map(|h| h.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ok,
                n.report.providers.len(),
                n.report.verification
            ));
        }
        out
    }
}

/// The five P0 networks with their public read-only provider endpoints.
///
/// Every endpoint here is a public, unauthenticated read-only RPC. Nothing in this list can
/// broadcast a transaction: the corresponding adapters only ever issue allow-listed read methods.
pub fn default_registry() -> Vec<Box<dyn ChainAdapter>> {
    vec![
        Box::new(
            BitcoinAdapter::new("bitcoin-mainnet")
                .with_esplora("blockstream", "https://blockstream.info/api")
                .with_esplora("mempool-space", "https://mempool.space/api"),
        ),
        Box::new(
            EthereumAdapter::new("ethereum-mainnet", 1)
                .with_provider("publicnode", "https://ethereum-rpc.publicnode.com")
                .with_provider("drpc", "https://eth.drpc.org"),
        ),
        Box::new(
            TronAdapter::new("tron-mainnet")
                .with_provider("trongrid", "https://api.trongrid.io")
                .with_provider(
                    "tronscan",
                    "https://apilist.tronscanapi.com/api/block?sort=-number&limit=1&start=0",
                ),
        ),
        Box::new(
            SolanaAdapter::new("solana-mainnet")
                .with_provider("solana-labs", "https://api.mainnet-beta.solana.com")
                .with_provider("publicnode", "https://solana-rpc.publicnode.com"),
        ),
        Box::new(
            AlgorandAdapter::new("algorand-mainnet")
                .with_provider("algonode", "https://mainnet-api.algonode.cloud")
                .with_provider("algonode-indexer", "https://mainnet-idx.algonode.cloud"),
        ),
    ]
}

/// Probe every registered network and return the aggregated report.
pub fn probe_all(transport: &dyn Transport, observed_at: &str) -> RegistryReport {
    let priorities = [Priority::P0; 5];
    let families = ["bitcoin", "ethereum", "tron", "solana", "algorand"];
    let mut networks = Vec::new();
    for (idx, adapter) in default_registry().into_iter().enumerate() {
        networks.push(NetworkHealth {
            report: adapter.health(transport, observed_at),
            priority: priorities[idx],
            family: families[idx].to_string(),
        });
    }
    RegistryReport {
        generated_at: observed_at.to_string(),
        networks,
    }
}
