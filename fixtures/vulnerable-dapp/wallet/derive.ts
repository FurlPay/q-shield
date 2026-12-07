// Deliberately vulnerable scan fixture. Not production code.
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";

const seed = mnemonicToSeedSync(process.env.MNEMONIC!);
const root = HDKey.fromMasterSeed(seed);

// QS-CRYPTO-022: BIP-32/BIP-39 derives secp256k1 keys.
export function deriveAccount(index: number) {
  return root.derive("m/44'/60'/0'/0/" + index);
}

// QS-CRYPTO-028: Taproot address handling.
export function taprootHint() {
  return "bc1p...";
}
