// Deliberately vulnerable scan fixture. Not production code.
import { generateRegistrationOptions, verifyRegistrationResponse } from "@simplewebauthn/server";

export async function registerPasskey(user: { id: string; name: string }) {
  // QS-CRYPTO-017: current passkeys sign with P-256/ES256.
  const options = await generateRegistrationOptions({
    rpName: "Fixture",
    rpID: "example.test",
    userID: user.id,
    userName: user.name,
  });
  return options;
}

export async function verifyPasskey(response: unknown) {
  return verifyRegistrationResponse({
    response: response as never,
    expectedChallenge: "fixture",
    expectedOrigin: "https://example.test",
    expectedRPID: "example.test",
  });
}
