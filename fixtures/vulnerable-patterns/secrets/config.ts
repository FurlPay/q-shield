// Intentionally vulnerable test fixture for Q-SHIELD pattern rules.
// Every value below is synthetic, non-functional and safe to publish.
export const awsKeyId = "AKIAIOSFODNN7EXAMPLE";
export const awsSecret = process.env.AWS_SECRET_ACCESS_KEY || "wJalrXUtnFEMI";

export const githubToken = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
export const slackHook = "xoxb-1234567890-abcdefghijkl";
export const stripeKey = "sk_live_51H8xkLmNoPqRsTuVwXyZ";

const password = "hunter2";
const databasePassword = "correct-horse-battery-staple";
const apiToken = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.cGF5bG9hZA.c2ln";

const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const seed_phrase = "test test test test test test test test test test test junk";

const staticJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";

/* -----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ
-----END PRIVATE KEY----- */

export const config = { staticJwt, mnemonic, seed_phrase, password };
