// FurlPay Q-SHIELD C++20 Global Statistical Benchmark Suite (OpenSSL 3.5.5)
// Runs N >= 30 independent timed iterations per primitive, computes median, p95, mean, stddev,
// 95% CI, throughput (ops/s), kernel peak RSS via getrusage(RUSAGE_SELF), and emits JSON
// directly into ../results/cpp_benchmarks.json.

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <sys/resource.h>
#include <sys/utsname.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace qbench {

struct StatRow {
    std::string division;
    std::string benchmark;
    std::string operation;
    size_t samples;
    size_t pubkey_bytes;
    size_t sig_or_ct_bytes;
    double min_us;
    double median_us;
    double p95_us;
    double mean_us;
    double stddev_us;
    double ci95_low_us;
    double ci95_high_us;
    double throughput_ops_s;
};

static double now_us() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration<double, std::micro>(now).count();
}

static void fail_openssl(const std::string& ctx) {
    std::cerr << "OpenSSL failure at " << ctx << "\n";
    ERR_print_errors_fp(stderr);
    std::exit(1);
}

static StatRow summarize(const std::string& div, const std::string& bench, const std::string& op,
                         size_t pk_b, size_t sig_b, std::vector<double> vals) {
    std::sort(vals.begin(), vals.end());
    size_t n = vals.size();
    double min_v = vals.front();
    double med = (n % 2 == 0) ? 0.5 * (vals[n / 2 - 1] + vals[n / 2]) : vals[n / 2];
    size_t p95_idx = std::min(n - 1, static_cast<size_t>(std::ceil(n * 0.95)) - 1);
    double p95 = vals[p95_idx];

    double sum = 0.0;
    for (double x : vals) sum += x;
    double mean = sum / static_cast<double>(n);

    double sq = 0.0;
    for (double x : vals) sq += (x - mean) * (x - mean);
    double sd = std::sqrt(sq / static_cast<double>(n - 1));
    double ci = 1.96 * sd / std::sqrt(static_cast<double>(n));
    double ops = mean > 0.0 ? (1e6 / mean) : 0.0;

    return {div, bench, op, n, pk_b, sig_b, min_v, med, p95, mean, sd,
            std::max(0.0, mean - ci), mean + ci, ops};
}

static void bench_sig(const std::string& label, const char* alg, const char* curve,
                      const char* digest, size_t samples, std::vector<StatRow>& out) {
    const unsigned char msg[] = "FURLPAY-QSHIELD-GLOBAL-BENCH-V1|withdrawal|canonical";
    const size_t msg_len = sizeof(msg) - 1;

    std::vector<double> kg_us, sg_us, vf_us;
    kg_us.reserve(samples);
    sg_us.reserve(samples);
    vf_us.reserve(samples);

    EVP_PKEY* last_pkey = nullptr;
    for (size_t i = 0; i < samples; ++i) {
        EVP_PKEY_free(last_pkey);
        last_pkey = nullptr;
        double t0 = now_us();
        EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr);
        if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0) fail_openssl(label);
        if (curve && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, OBJ_sn2nid(curve)) <= 0)
            fail_openssl(label);
        if (EVP_PKEY_generate(kctx, &last_pkey) <= 0) fail_openssl(label);
        EVP_PKEY_CTX_free(kctx);
        kg_us.push_back(now_us() - t0);
    }

    size_t pk_len = 0;
    EVP_PKEY_get_raw_public_key(last_pkey, nullptr, &pk_len);
    if (pk_len == 0) pk_len = static_cast<size_t>(i2d_PUBKEY(last_pkey, nullptr));

    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    std::vector<unsigned char> sig;
    for (size_t i = 0; i < samples; ++i) {
        double t0 = now_us();
        size_t slen = 0;
        if (EVP_DigestSignInit_ex(mctx, nullptr, digest, nullptr, nullptr, last_pkey, nullptr) <= 0)
            fail_openssl(label);
        if (EVP_DigestSign(mctx, nullptr, &slen, msg, msg_len) <= 0) fail_openssl(label);
        sig.resize(slen);
        if (EVP_DigestSign(mctx, sig.data(), &slen, msg, msg_len) <= 0) fail_openssl(label);
        sig.resize(slen);
        sg_us.push_back(now_us() - t0);
    }

    for (size_t i = 0; i < samples; ++i) {
        double t0 = now_us();
        if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest, nullptr, nullptr, last_pkey, nullptr) <= 0)
            fail_openssl(label);
        if (EVP_DigestVerify(mctx, sig.data(), sig.size(), msg, msg_len) != 1)
            fail_openssl(label);
        vf_us.push_back(now_us() - t0);
    }

    // Mandatory negative tamper test
    unsigned char bad[sizeof(msg)];
    std::memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 0x01;
    if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest, nullptr, nullptr, last_pkey, nullptr) <= 0)
        fail_openssl(label);
    if (EVP_DigestVerify(mctx, sig.data(), sig.size(), bad, msg_len) == 1) {
        std::cerr << "SECURITY FAILURE: tampered signature verified for " << label << "\n";
        std::exit(2);
    }

    out.push_back(summarize("Q-SHIELD-PQC", label, "keygen", pk_len, sig.size(), kg_us));
    out.push_back(summarize("Q-SHIELD-PQC", label, "sign", pk_len, sig.size(), sg_us));
    out.push_back(summarize("Q-SHIELD-PQC", label, "verify", pk_len, sig.size(), vf_us));

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(last_pkey);
}

static void bench_kem(const std::string& label, const char* alg, size_t samples, std::vector<StatRow>& out) {
    std::vector<double> kg_us, enc_us, dec_us;
    EVP_PKEY* pkey = nullptr;
    for (size_t i = 0; i < samples; ++i) {
        EVP_PKEY_free(pkey);
        pkey = nullptr;
        double t0 = now_us();
        EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr);
        if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_generate(kctx, &pkey) <= 0)
            fail_openssl(label);
        EVP_PKEY_CTX_free(kctx);
        kg_us.push_back(now_us() - t0);
    }

    size_t ct_len = 0, ss_len = 64;
    unsigned char ss1[64], ss2[64];
    EVP_PKEY_CTX* ectx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
    EVP_PKEY_encapsulate_init(ectx, nullptr);
    EVP_PKEY_encapsulate(ectx, nullptr, &ct_len, nullptr, &ss_len);
    std::vector<unsigned char> ct(ct_len);

    for (size_t i = 0; i < samples; ++i) {
        double t0 = now_us();
        size_t cl = ct_len, sl = ss_len;
        if (EVP_PKEY_encapsulate_init(ectx, nullptr) <= 0 ||
            EVP_PKEY_encapsulate(ectx, ct.data(), &cl, ss1, &sl) <= 0)
            fail_openssl(label);
        enc_us.push_back(now_us() - t0);
    }
    EVP_PKEY_CTX_free(ectx);

    EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
    for (size_t i = 0; i < samples; ++i) {
        double t0 = now_us();
        size_t sl = ss_len;
        if (EVP_PKEY_decapsulate_init(dctx, nullptr) <= 0 ||
            EVP_PKEY_decapsulate(dctx, ss2, &sl, ct.data(), ct_len) <= 0)
            fail_openssl(label);
        if (std::memcmp(ss1, ss2, ss_len) != 0) fail_openssl("kem_mismatch");
        dec_us.push_back(now_us() - t0);
    }
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pkey);

    out.push_back(summarize("Q-SHIELD-PQC", label, "keygen", ss_len, ct_len, kg_us));
    out.push_back(summarize("Q-SHIELD-PQC", label, "encap", ss_len, ct_len, enc_us));
    out.push_back(summarize("Q-SHIELD-PQC", label, "decap", ss_len, ct_len, dec_us));
}

}  // namespace qbench

int main() {
    using namespace qbench;
    std::vector<StatRow> rows;
    bench_sig("C++ ECDSA secp256k1", "EC", "secp256k1", "SHA256", 50, rows);
    bench_sig("C++ Ed25519", "ED25519", nullptr, nullptr, 50, rows);
    bench_sig("C++ ML-DSA-44", "ML-DSA-44", nullptr, nullptr, 50, rows);
    bench_sig("C++ ML-DSA-65", "ML-DSA-65", nullptr, nullptr, 50, rows);
    bench_sig("C++ ML-DSA-87", "ML-DSA-87", nullptr, nullptr, 50, rows);
    bench_sig("C++ SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", nullptr, nullptr, 30, rows);
    bench_kem("C++ ML-KEM-768", "ML-KEM-768", 50, rows);
    bench_kem("C++ X25519MLKEM768", "X25519MLKEM768", 50, rows);

    struct rusage ru {};
    getrusage(RUSAGE_SELF, &ru);
    long peak_rss_kb = ru.ru_maxrss;

    struct utsname un {};
    uname(&un);

    std::filesystem::path out_dir = "../results";
    std::filesystem::create_directories(out_dir);
    std::ofstream jf(out_dir / "cpp_benchmarks.json");
    jf << "{\n";
    jf << "  \"metadata\": {\n";
    jf << "    \"engine\": \"qshield_bench (C++20 / OpenSSL)\",\n";
    jf << "    \"openssl_version\": \"" << OpenSSL_version(OPENSSL_VERSION) << "\",\n";
    jf << "    \"os\": \"" << un.sysname << "\",\n";
    jf << "    \"arch\": \"" << un.machine << "\",\n";
    jf << "    \"compiler_flags\": \"-O3 -std=c++20 -Wall -Wextra -Werror\",\n";
    jf << "    \"peak_rss_kb\": " << peak_rss_kb << ",\n";
    jf << "    \"min_sample_policy\": 30\n";
    jf << "  },\n";
    jf << "  \"benchmarks\": [\n";
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        jf << std::fixed << std::setprecision(2);
        jf << "    {\"division\":\"" << r.division << "\",\"benchmark\":\"" << r.benchmark
           << "\",\"operation\":\"" << r.operation << "\",\"samples\":" << r.samples
           << ",\"pubkey_bytes\":" << r.pubkey_bytes
           << ",\"sig_or_ct_bytes\":" << r.sig_or_ct_bytes
           << ",\"min_us\":" << r.min_us << ",\"median_us\":" << r.median_us
           << ",\"p95_us\":" << r.p95_us << ",\"mean_us\":" << r.mean_us
           << ",\"stddev_us\":" << r.stddev_us << ",\"ci95_low_us\":" << r.ci95_low_us
           << ",\"ci95_high_us\":" << r.ci95_high_us
           << ",\"throughput_ops_s\":" << r.throughput_ops_s << "}";
        if (i + 1 < rows.size()) jf << ",";
        jf << "\n";
    }
    jf << "  ]\n}\n";
    jf.close();

    std::cout << "C++20 Statistical Suite Complete (" << OpenSSL_version(OPENSSL_VERSION)
              << ", Peak RSS = " << peak_rss_kb << " KB, N >= 30)\n\n";
    std::cout << "| C++20 Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |\n";
    std::cout << "|---|---|---:|---:|---:|---|---:|\n";
    for (const auto& r : rows) {
        std::cout << std::fixed << std::setprecision(1)
                  << "| " << r.benchmark << " | " << r.operation << " | " << r.samples
                  << " | " << r.median_us << " | " << r.p95_us
                  << " | [" << r.ci95_low_us << ", " << r.ci95_high_us << "] | "
                  << r.throughput_ops_s << " |\n";
    }
    return 0;
}
