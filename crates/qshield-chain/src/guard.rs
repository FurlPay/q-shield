//! Read-only enforcement for every outbound RPC call.
//!
//! Q-SHIELD's mainnet monitoring is **read-only by construction**. This module holds the single
//! allow-list of RPC methods the platform is permitted to issue. Anything else — however it is
//! spelled — is rejected before a socket is ever opened.

use thiserror::Error;

/// Methods Q-SHIELD may call. Each one is a documented read operation on its chain.
pub const READ_ONLY_METHODS: &[&'static str] = &[
    // Bitcoin Core JSON-RPC (read).
    "getblockcount",
    "getbestblockhash",
    "getblockhash",
    "getblockheader",
    "getblockchaininfo",
    "getmempoolinfo",
    // Esplora / Electrs REST (read).
    "esplora:blocks/tip/height",
    "esplora:blocks/tip/hash",
    "esplora:block-height",
    // Ethereum-family JSON-RPC (read).
    "eth_blockNumber",
    "eth_chainId",
    "eth_getBlockByNumber",
    "eth_getBlockByHash",
    "eth_syncing",
    "net_version",
    "web3_clientVersion",
    // TRON HTTP API / TronGrid (read).
    "tron:wallet/getnowblock",
    "tron:wallet/getblockbynum",
    "tron:wallet/getnodeinfo",
    // Solana JSON-RPC (read).
    "getHealth",
    "getVersion",
    "getSlot",
    "getBlockHeight",
    "getLatestBlockhash",
    "getEpochInfo",
    // Algorand Algod v2 REST (read).
    "algo:v2/status",
    "algo:v2/status/wait-for-block-after",
    "algo:v2/blocks",
];

/// A method that would mutate chain state, key material, or infrastructure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("write attempt rejected: RPC method 'RPC_METHOD' is not on the read-only allow-list")]
pub struct WriteAttempt(pub String);

/// Raised when an adapter constructs a request that is not provably read-only.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReadOnlyViolation {
    #[error("write attempt rejected: RPC method '{0}' is not on the read-only allow-list")]
    WriteAttempt(String),
}

/// True only when `method` appears verbatim in [`READ_ONLY_METHODS`].
pub fn is_read_only_method(method: &str) -> bool {
    READ_ONLY_METHODS.contains(&method)
}

/// Fail-closed gate called by every adapter immediately before transport.
pub fn assert_read_only_method(method: &str) -> Result<(), WriteAttempt> {
    if is_read_only_method(method) {
        Ok(())
    } else {
        Err(WriteAttempt(method.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mutating_method_is_rejected() {
        for method in [
            "eth_sendRawTransaction",
            "eth_sendTransaction",
            "sendrawtransaction",
            "sendtoaddress",
            "signrawtransaction",
            "importprivkey",
            "dumpprivkey",
            "createrawtransaction",
            "wallet/triggersmartcontract",
            "wallet/broadcasttransaction",
        ] {
            assert!(!is_read_only_method(method), "method not allow-listed");
            assert!(assert_read_only_method(method).is_err());
        }
    }

    #[test]
    fn allow_list_is_case_exact() {
        assert!(assert_read_only_method("eth_blockNumber").is_ok());
        assert!(assert_read_only_method("ETH_BLOCKNUMBER").is_err());
        assert!(assert_read_only_method(" eth_blockNumber").is_err());
    }

    #[test]
    fn allow_list_contains_no_mutating_verbs() {
        for banned in [
            "send",
            "sign",
            "submit",
            "broadcast",
            "deploy",
            "import",
            "dump",
        ] {
            for method in READ_ONLY_METHODS {
                assert!(
                    !method.to_ascii_lowercase().contains(banned),
                    "allow-listed method contains a mutating verb"
                );
            }
        }
    }
}
