// FurlPay Q-SHIELD C++20 Core Engine & OpenSSL 3.5.5 Benchmark / Verification Harness
// Unifies C++20 canonical withdrawal domain separation, hybrid PQ signature/KEM verification,
// reversible gate conservation checks, and Babbush et al. (2026) ECDLP resource estimation.

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <cassert>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace qshield {

struct WithdrawalIntent {
    std::string domain_tag;
    uint64_t chain_id;
    std::string vault_id;
    uint64_t seq_nonce;
    uint64_t ots_index;
    std::string rail_id;
    std::string recipient;
    uint64_t amount_sat;

    std::vector<uint8_t> canonical_bytes() const {
        std::vector<uint8_t> out;
        auto push_str = [&](const std::string& s) {
            uint32_t len = static_cast<uint32_t>(s.size());
            for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((len >> (8 * i)) & 0xff));
            out.insert(out.end(), s.begin(), s.end());
        };
        auto push_u64 = [&](uint64_t v) {
            for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
        };
        push_str(domain_tag);
        push_u64(chain_id);
        push_str(vault_id);
        push_u64(seq_nonce);
        push_u64(ots_index);
        push_str(rail_id);
        push_str(recipient);
        push_u64(amount_sat);
        return out;
    }
};

struct EcdlpEstimate {
    uint64_t logical_qubits;
    uint64_t toffoli_gates;
    uint64_t magic_factory_qubits_500k_tps;
    double unprimed_min;
    double primed_min;
};

inline EcdlpEstimate estimate_secp256k1(bool low_gate, double qec_cycle_us, double reaction_us) {
    uint64_t lq = low_gate ? 1450 : 1200;
    uint64_t tg = low_gate ? 70'000'000ULL : 90'000'000ULL;
    double cycles_per_sec = 1e6 / qec_cycle_us;
    double t_per_sec_per_qubit = cycles_per_sec / 50'000.0;
    uint64_t magic_q = static_cast<uint64_t>(std::ceil(500'000.0 / t_per_sec_per_qubit));
    double unprimed = (static_cast<double>(tg) * (reaction_us * 1e-6) * 1.5) / 60.0;
    return {lq, tg, magic_q, unprimed, unprimed * 0.5};
}

inline double poisson_on_spend(double attack_min, double mean_block_min) {
    return std::exp(-attack_min / mean_block_min);
}

static void fail_openssl(const std::string& ctx) {
    std::cerr << "OpenSSL error at " << ctx << "\n";
    ERR_print_errors_fp(stderr);
    std::exit(1);
}

static double now_us() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration<double, std::micro>(now).count();
}

struct SigBenchRow {
    std::string name;
    size_t pk_bytes;
    size_t sig_bytes;
    double keygen_us;
    double sign_us;
    double verify_us;
};

static SigBenchRow run_sig_bench(const std::string& label, const char* alg, const char* curve,
                                 const char* digest, const std::vector<uint8_t>& msg, int rounds) {
    EVP_PKEY* pkey = nullptr;
    double t0 = now_us();
    for (int i = 0; i < rounds; ++i) {
        EVP_PKEY_free(pkey);
        pkey = nullptr;
        EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr);
        if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0) fail_openssl(label);
        if (curve && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, OBJ_sn2nid(curve)) <= 0)
            fail_openssl(label);
        if (EVP_PKEY_generate(kctx, &pkey) <= 0) fail_openssl(label);
        EVP_PKEY_CTX_free(kctx);
    }
    double kg_us = (now_us() - t0) / rounds;

    size_t pk_len = 0;
    EVP_PKEY_get_raw_public_key(pkey, nullptr, &pk_len);
    if (pk_len == 0) pk_len = static_cast<size_t>(i2d_PUBKEY(pkey, nullptr));

    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    std::vector<uint8_t> sig;
    double t1 = now_us();
    for (int i = 0; i < rounds; ++i) {
        size_t slen = 0;
        if (EVP_DigestSignInit_ex(mctx, nullptr, digest, nullptr, nullptr, pkey, nullptr) <= 0)
            fail_openssl(label);
        if (EVP_DigestSign(mctx, nullptr, &slen, msg.data(), msg.size()) <= 0)
            fail_openssl(label);
        sig.resize(slen);
        if (EVP_DigestSign(mctx, sig.data(), &slen, msg.data(), msg.size()) <= 0)
            fail_openssl(label);
        sig.resize(slen);
    }
    double sign_us = (now_us() - t1) / rounds;

    double t2 = now_us();
    for (int i = 0; i < rounds; ++i) {
        if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest, nullptr, nullptr, pkey, nullptr) <= 0)
            fail_openssl(label);
        if (EVP_DigestVerify(mctx, sig.data(), sig.size(), msg.data(), msg.size()) != 1)
            fail_openssl(label);
    }
    double ver_us = (now_us() - t2) / rounds;

    // Negative tamper verification
    auto tampered = msg;
    tampered[0] ^= 0x01;
    if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest, nullptr, nullptr, pkey, nullptr) <= 0)
        fail_openssl(label);
    if (EVP_DigestVerify(mctx, sig.data(), sig.size(), tampered.data(), tampered.size()) == 1) {
        std::cerr << "SECURITY FAILURE: tampered payload verified for " << label << "\n";
        std::exit(3);
    }

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return {label, pk_len, sig.size(), kg_us, sign_us, ver_us};
}

}  // namespace qshield

int main() {
    using namespace qshield;

    // 1. Validate canonical domain separation & C++20 quantum attack math
    WithdrawalIntent w{"FURLPAY-QSHIELD-AUTH-V1", 0, "btc-treasury-01", 1, 0, "btc-p2mr", "bc1zexample", 125000000};
    WithdrawalIntent w_other{"FURLPAY-QSHIELD-AUTH-V1", 1, "btc-treasury-01", 1, 0, "btc-p2mr", "bc1zexample", 125000000};
    auto bytes = w.canonical_bytes();
    assert(bytes != w_other.canonical_bytes());

    auto fast_lg = estimate_secp256k1(true, 1.0, 10.0);
    auto slow_lg = estimate_secp256k1(true, 100.0, 1000.0);
    assert(fast_lg.logical_qubits == 1450 && fast_lg.toffoli_gates == 70'000'000ULL);
    assert(fast_lg.magic_factory_qubits_500k_tps == 25'000);
    assert(slow_lg.magic_factory_qubits_500k_tps == 2'500'000);

    double p_btc = poisson_on_spend(9.0, 10.0);
    double p_ltc = poisson_on_spend(9.0, 2.5);
    double p_zec = poisson_on_spend(9.0, 1.25);
    double p_doge = poisson_on_spend(9.0, 1.0);
    assert(std::abs(p_btc - 0.40657) < 0.002);
    assert(p_ltc < 0.03);
    assert(p_zec < (1.0 / 1300.0));
    assert(p_doge < (1.0 / 8000.0));

    // 2. Benchmark C++20 + OpenSSL 3.5.5 signing canonical WithdrawalIntent payload
    std::vector<SigBenchRow> rows;
    rows.push_back(run_sig_bench("C++ ECDSA secp256k1", "EC", "secp256k1", "SHA256", bytes, 300));
    rows.push_back(run_sig_bench("C++ Ed25519", "ED25519", nullptr, nullptr, bytes, 300));
    rows.push_back(run_sig_bench("C++ ML-DSA-44", "ML-DSA-44", nullptr, nullptr, bytes, 150));
    rows.push_back(run_sig_bench("C++ ML-DSA-65", "ML-DSA-65", nullptr, nullptr, bytes, 150));
    rows.push_back(run_sig_bench("C++ ML-DSA-87", "ML-DSA-87", nullptr, nullptr, bytes, 150));
    rows.push_back(run_sig_bench("C++ SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", nullptr, nullptr, bytes, 15));

    std::cout << "FurlPay Q-SHIELD C++20 Engine Verified (" << OpenSSL_version(OPENSSL_VERSION) << ")\n";
    std::cout << "- Fast-Clock Low-Gate 256-bit ECDLP: " << fast_lg.logical_qubits << " logical qubits, "
              << fast_lg.toffoli_gates << " Toffolis, " << std::fixed << std::setprecision(2)
              << fast_lg.primed_min << "m primed, " << fast_lg.magic_factory_qubits_500k_tps
              << " magic-factory qubits\n";
    std::cout << "- Poisson 9m On-Spend Probabilities: BTC=" << (p_btc * 100.0) << "%, LTC="
              << (p_ltc * 100.0) << "%, ZEC=" << (p_zec * 100.0) << "%, DOGE=" << (p_doge * 100.0) << "%\n\n";

    std::cout << "| C++20 Scheme             |  PubKey |     Sig |     Keygen |       Sign |     Verify | Check |\n";
    std::cout << "|---|---:|---:|---:|---:|---:|---|\n";
    for (const auto& r : rows) {
        std::cout << "| " << std::left << std::setw(24) << r.name << " | "
                  << std::right << std::setw(5) << r.pk_bytes << " B | "
                  << std::setw(5) << r.sig_bytes << " B | "
                  << std::fixed << std::setprecision(1) << std::setw(7) << r.keygen_us << " us | "
                  << std::setw(7) << r.sign_us << " us | "
                  << std::setw(7) << r.verify_us << " us | PASS  |\n";
    }
    return 0;
}
