// Negative-control scan fixture. Not production code.
import { createCipheriv, randomBytes } from "node:crypto";

export function encrypt(plaintext: Buffer, key: Buffer) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    iv,
    ciphertext,
    tag: cipher.getAuthTag(),
  };
}

export function digest(value: Buffer) {
  return createHash("sha256").update(value).digest("hex");
}

// Post-quantum primitive names are inventory references only; the scanner does
// not prove the implementation is correct or hybridized.
export const pqcPlan = {
  kem: "ML-KEM-768",
  signature: "ML-DSA-65",
  hybrid: "X25519MLKEM768 (requires AND-combiner verification)",
};
