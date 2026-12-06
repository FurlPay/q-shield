// Deliberately vulnerable scan fixture. Not production code.
import { secp256k1 } from "@noble/curves/secp256k1";
import { ed25519 } from "@noble/curves/ed25519";

export function signOrder(message: Uint8Array, key: Uint8Array) {
  // QS-CRYPTO-001: secp256k1 ECDSA signature
  return secp256k1.sign(message, key);
}

export function signAttestation(message: Uint8Array, key: Uint8Array) {
  return ed25519.sign(message, key);
}

export function nonce() {
  // QS-CRYPTO-033: non-cryptographic randomness used for a security value
  return Math.floor(Math.random() * 1_000_000);
}

export async function digest(value: Uint8Array) {
  return crypto.subtle.digest("SHA-256", value);
}
