# Vulnerable dapp fixture

Deliberately vulnerable source used to prove the Q-SHIELD finding pipeline. It is
**not** production code and must never be deployed.

| File | Expected observations |
|---|---|
| `src/signing.ts` | secp256k1, Ed25519, `Math.random`, SHA-256 via Web Crypto |
| `src/session.ts` | ECDH/P-256, TLS ECDHE, RSA, SHA-1 |
| `contracts/Vault.sol` | `ecrecover`, EIP-712, Keccak |
| `wallet/derive.ts` | BIP-32/BIP-39, Taproot hint |
| `services/passkeys.ts` | WebAuthn/passkey (P-256) |

Every observation is an inventory hit, not a proven exploit. A release gate may
fail on severity alone, but the finding remains `discovered` and
`NOT_DEMONSTRATED` until a human or independent review produces evidence.
