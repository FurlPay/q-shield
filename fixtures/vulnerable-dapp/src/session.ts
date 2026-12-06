// Deliberately vulnerable scan fixture. Not production code.
import { createECDH } from "node:crypto";

export function establishSession() {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh;
}

export const tlsCiphers = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";

export const envelope = {
  algorithm: "RSA-OAEP",
  keySize: 2048,
};

export const legacyDigest = (value: string) => {
  // Present-day weakness, not a quantum finding.
  return sha1(value);
};
