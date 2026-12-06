#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static void fail_openssl(const char *ctx) {
    fprintf(stderr, "OpenSSL error at %s:\n", ctx);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void bench_sig(const char *label, const char *alg, const char *curve,
                      const char *digest, int rounds) {
    const unsigned char msg[] = "FURLPAY-QSHIELD-AUTH-V1|btc|vault-01|seq=42|amount=125000000";
    size_t msg_len = sizeof(msg) - 1;

    EVP_PKEY *pkey = NULL;
    double t0 = now_us();
    for (int i = 0; i < rounds; i++) {
        if (pkey) { EVP_PKEY_free(pkey); pkey = NULL; }
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
        if (!kctx) fail_openssl(label);
        if (EVP_PKEY_keygen_init(kctx) <= 0) fail_openssl(label);
        if (curve && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, OBJ_sn2nid(curve)) <= 0)
            fail_openssl(label);
        if (EVP_PKEY_generate(kctx, &pkey) <= 0) fail_openssl(label);
        EVP_PKEY_CTX_free(kctx);
    }
    double keygen_us = (now_us() - t0) / rounds;

    size_t pk_len = 0, sk_len = 0;
    EVP_PKEY_get_raw_public_key(pkey, NULL, &pk_len);
    if (pk_len == 0) pk_len = (size_t)i2d_PUBKEY(pkey, NULL);
    EVP_PKEY_get_raw_private_key(pkey, NULL, &sk_len);

    size_t sig_len = 0;
    unsigned char *sig = NULL;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) fail_openssl(label);

    double t1 = now_us();
    for (int i = 0; i < rounds; i++) {
        free(sig);
        sig = NULL;
        sig_len = 0;
        if (EVP_DigestSignInit_ex(mctx, NULL, digest, NULL, NULL, pkey, NULL) <= 0)
            fail_openssl(label);
        if (EVP_DigestSign(mctx, NULL, &sig_len, msg, msg_len) <= 0)
            fail_openssl(label);
        sig = malloc(sig_len);
        if (!sig) exit(2);
        if (EVP_DigestSign(mctx, sig, &sig_len, msg, msg_len) <= 0)
            fail_openssl(label);
    }
    double sign_us = (now_us() - t1) / rounds;

    double t2 = now_us();
    for (int i = 0; i < rounds; i++) {
        if (EVP_DigestVerifyInit_ex(mctx, NULL, digest, NULL, NULL, pkey, NULL) <= 0)
            fail_openssl(label);
        if (EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len) != 1)
            fail_openssl(label);
    }
    double verify_us = (now_us() - t2) / rounds;

    /* Negative tamper check */
    unsigned char bad_msg[sizeof(msg)];
    memcpy(bad_msg, msg, sizeof(msg));
    bad_msg[0] ^= 0x01;
    if (EVP_DigestVerifyInit_ex(mctx, NULL, digest, NULL, NULL, pkey, NULL) <= 0)
        fail_openssl(label);
    if (EVP_DigestVerify(mctx, sig, sig_len, bad_msg, msg_len) == 1) {
        fprintf(stderr, "SECURITY FAILURE: tampered message verified for %s\n", label);
        exit(3);
    }

    printf("| %-24s | %7zu B | %7zu B | %9.1f us | %9.1f us | %9.1f us | tamper=REJECT |\n",
           label, pk_len, sig_len, keygen_us, sign_us, verify_us);

    free(sig);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
}

static void bench_composite(int rounds) {
    const unsigned char msg[] = "FURLPAY-QSHIELD-AUTH-V1|btc|vault-01|seq=42|amount=125000000";
    size_t msg_len = sizeof(msg) - 1;

    EVP_PKEY *ec = NULL, *mldsa = NULL;
    double t0 = now_us();
    for (int i = 0; i < rounds; i++) {
        EVP_PKEY_free(ec); EVP_PKEY_free(mldsa); ec = mldsa = NULL;
        EVP_PKEY_CTX *c1 = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY_keygen_init(c1);
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c1, OBJ_sn2nid("secp256k1"));
        EVP_PKEY_generate(c1, &ec);
        EVP_PKEY_CTX_free(c1);

        EVP_PKEY_CTX *c2 = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
        EVP_PKEY_keygen_init(c2);
        EVP_PKEY_generate(c2, &mldsa);
        EVP_PKEY_CTX_free(c2);
    }
    double keygen_us = (now_us() - t0) / rounds;

    size_t pk1 = (size_t)i2d_PUBKEY(ec, NULL), pk2 = 0;
    EVP_PKEY_get_raw_public_key(mldsa, NULL, &pk2);

    EVP_MD_CTX *ctx1 = EVP_MD_CTX_new(), *ctx2 = EVP_MD_CTX_new();
    unsigned char sig1[128], sig2[4096];
    size_t len1 = sizeof(sig1), len2 = sizeof(sig2);

    double t1 = now_us();
    for (int i = 0; i < rounds; i++) {
        len1 = sizeof(sig1); len2 = sizeof(sig2);
        if (EVP_DigestSignInit_ex(ctx1, NULL, "SHA256", NULL, NULL, ec, NULL) <= 0) fail_openssl("comp-s1");
        if (EVP_DigestSign(ctx1, sig1, &len1, msg, msg_len) <= 0) fail_openssl("comp-s1b");
        if (EVP_DigestSignInit_ex(ctx2, NULL, NULL, NULL, NULL, mldsa, NULL) <= 0) fail_openssl("comp-s2");
        if (EVP_DigestSign(ctx2, sig2, &len2, msg, msg_len) <= 0) fail_openssl("comp-s2b");
    }
    double sign_us = (now_us() - t1) / rounds;

    double t2 = now_us();
    for (int i = 0; i < rounds; i++) {
        if (EVP_DigestVerifyInit_ex(ctx1, NULL, "SHA256", NULL, NULL, ec, NULL) <= 0) fail_openssl("comp-v1");
        if (EVP_DigestVerify(ctx1, sig1, len1, msg, msg_len) != 1) fail_openssl("comp-v1b");
        if (EVP_DigestVerifyInit_ex(ctx2, NULL, NULL, NULL, NULL, mldsa, NULL) <= 0) fail_openssl("comp-v2");
        if (EVP_DigestVerify(ctx2, sig2, len2, msg, msg_len) != 1) fail_openssl("comp-v2b");
    }
    double verify_us = (now_us() - t2) / rounds;

    /* Tamper only one component -> composite AND-combiner MUST fail */
    sig1[len1 - 1] ^= 0xff;
    int v1 = (EVP_DigestVerifyInit_ex(ctx1, NULL, "SHA256", NULL, NULL, ec, NULL) > 0 &&
              EVP_DigestVerify(ctx1, sig1, len1, msg, msg_len) == 1);
    int v2 = (EVP_DigestVerifyInit_ex(ctx2, NULL, NULL, NULL, NULL, mldsa, NULL) > 0 &&
              EVP_DigestVerify(ctx2, sig2, len2, msg, msg_len) == 1);
    if (v1 && v2) {
        fprintf(stderr, "SECURITY FAILURE: corrupted composite accepted\n");
        exit(4);
    }

    printf("| %-24s | %7zu B | %7zu B | %9.1f us | %9.1f us | %9.1f us | tamper=REJECT |\n",
           "Hybrid ECDSA+ML-DSA-65", pk1 + pk2, len1 + len2, keygen_us, sign_us, verify_us);

    EVP_MD_CTX_free(ctx1); EVP_MD_CTX_free(ctx2);
    EVP_PKEY_free(ec); EVP_PKEY_free(mldsa);
}

static void bench_kem(const char *label, const char *alg, int rounds) {
    EVP_PKEY *pkey = NULL;
    double t0 = now_us();
    for (int i = 0; i < rounds; i++) {
        EVP_PKEY_free(pkey); pkey = NULL;
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
        if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_generate(kctx, &pkey) <= 0)
            fail_openssl(label);
        EVP_PKEY_CTX_free(kctx);
    }
    double keygen_us = (now_us() - t0) / rounds;

    size_t ct_len = 0, ss_len = 64;
    unsigned char ss1[64], ss2[64];
    unsigned char *ct = NULL;

    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    EVP_PKEY_encapsulate_init(ectx, NULL);
    EVP_PKEY_encapsulate(ectx, NULL, &ct_len, NULL, &ss_len);
    ct = malloc(ct_len);
    if (!ct) exit(2);

    double t1 = now_us();
    for (int i = 0; i < rounds; i++) {
        size_t cl = ct_len, sl = ss_len;
        if (EVP_PKEY_encapsulate_init(ectx, NULL) <= 0 ||
            EVP_PKEY_encapsulate(ectx, ct, &cl, ss1, &sl) <= 0)
            fail_openssl(label);
    }
    double encap_us = (now_us() - t1) / rounds;
    EVP_PKEY_CTX_free(ectx);

    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    double t2 = now_us();
    for (int i = 0; i < rounds; i++) {
        size_t sl = ss_len;
        if (EVP_PKEY_decapsulate_init(dctx, NULL) <= 0 ||
            EVP_PKEY_decapsulate(dctx, ss2, &sl, ct, ct_len) <= 0)
            fail_openssl(label);
        if (memcmp(ss1, ss2, ss_len) != 0) fail_openssl("kem_mismatch");
    }
    double decap_us = (now_us() - t2) / rounds;
    EVP_PKEY_CTX_free(dctx);

    printf("| %-24s | ct=%5zu B | ss=%4zu B | %9.1f us | %9.1f us | %9.1f us |\n",
           label, ct_len, ss_len, keygen_us, encap_us, decap_us);

    free(ct);
    EVP_PKEY_free(pkey);
}

int main(void) {
    printf("FurlPay Q-SHIELD Native C Benchmark (%s)\n\n", OpenSSL_version(OPENSSL_VERSION));
    printf("### Signature Benchmarks\n");
    printf("| %-24s | %9s | %9s | %12s | %12s | %12s | %-13s |\n",
           "Scheme", "PubKey", "Sig", "Keygen", "Sign", "Verify", "NegativeCheck");
    printf("|---|---:|---:|---:|---:|---:|---|\n");
    bench_sig("ECDSA secp256k1",   "EC",              "secp256k1", "SHA256", 500);
    bench_sig("Ed25519",           "ED25519",         NULL,        NULL,     500);
    bench_sig("ML-DSA-44",         "ML-DSA-44",       NULL,        NULL,     200);
    bench_sig("ML-DSA-65",         "ML-DSA-65",       NULL,        NULL,     200);
    bench_sig("ML-DSA-87",         "ML-DSA-87",       NULL,        NULL,     200);
    bench_sig("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", NULL,      NULL,     20);
    bench_sig("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", NULL,      NULL,     5);
    bench_composite(200);

    printf("\n### KEM Benchmarks\n");
    printf("| %-24s | %10s | %9s | %12s | %12s | %12s |\n",
           "KEM", "Ciphertext", "Shared", "Keygen", "Encap", "Decap");
    printf("|---|---:|---:|---:|---:|---:|\n");
    bench_kem("ML-KEM-512",      "ML-KEM-512",      300);
    bench_kem("ML-KEM-768",      "ML-KEM-768",      300);
    bench_kem("ML-KEM-1024",     "ML-KEM-1024",     300);
    bench_kem("X25519MLKEM768",  "X25519MLKEM768",  300);
    return 0;
}
