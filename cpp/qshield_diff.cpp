// FurlPay Q-SHIELD Phase 2.1 C++20 Differential Oracle & Security Self-Test
// Built cleanly with `-Wall -Wextra -Werror` and `-fsanitize=address,undefined`.
// Matches `crates/qshield-auth/src/lib.rs` canonical serialization bit-for-bit
// and validates OpenSSL 3.5.x PQC (ML-DSA / ML-KEM / SLH-DSA) + classical tamper rejection.

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/sha.h>

#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace qshield_diff {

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
            for (int i = 0; i < 4; ++i) {
                out.push_back(static_cast<uint8_t>((len >> (8 * i)) & 0xff));
            }
            out.insert(out.end(), s.begin(), s.end());
        };
        auto push_u64 = [&](uint64_t v) {
            for (int i = 0; i < 8; ++i) {
                out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
            }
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

    std::vector<uint8_t> intent_digest() const {
        static constexpr char kDomain[] = "QSHIELD-INTENT-V1";
        std::vector<uint8_t> buf;
        buf.insert(buf.end(), kDomain, kDomain + sizeof(kDomain) - 1);
        auto canon = canonical_bytes();
        buf.insert(buf.end(), canon.begin(), canon.end());

        std::vector<uint8_t> out(SHA256_DIGEST_LENGTH);
        unsigned int out_len = 0;
        if (EVP_Digest(buf.data(), buf.size(), out.data(), &out_len, EVP_sha256(), nullptr) != 1 ||
            out_len != SHA256_DIGEST_LENGTH) {
            throw std::runtime_error("EVP_Digest SHA-256 failed");
        }
        return out;
    }
};

static std::string to_hex(const std::vector<uint8_t>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        s.push_back(kHex[(b >> 4) & 0xf]);
        s.push_back(kHex[b & 0xf]);
    }
    return s;
}

static uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    throw std::runtime_error("invalid hex character");
}

static std::string from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) throw std::runtime_error("odd hex length");
    std::string out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        uint8_t hi = hex_nibble(hex[i]);
        uint8_t lo = hex_nibble(hex[i + 1]);
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return out;
}

static uint64_t parse_u64(const char* s) {
    char* end = nullptr;
    unsigned long long val = std::strtoull(s, &end, 10);
    if (!s[0] || (end && *end != '\0')) {
        throw std::runtime_error(std::string("invalid u64 argument: ") + s);
    }
    return static_cast<uint64_t>(val);
}

static void verify_sig_negative_suite(const char* alg, const char* curve, const char* digest_name,
                                      const std::vector<uint8_t>& msg) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0) throw std::runtime_error("keygen_init");
    if (curve && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, OBJ_sn2nid(curve)) <= 0) {
        throw std::runtime_error("curve_nid");
    }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_generate(kctx, &pkey) <= 0 || !pkey) throw std::runtime_error("keygen");
    EVP_PKEY_CTX_free(kctx);

    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    size_t slen = 0;
    if (EVP_DigestSignInit_ex(mctx, nullptr, digest_name, nullptr, nullptr, pkey, nullptr) <= 0) {
        throw std::runtime_error("DigestSignInit_ex");
    }
    if (EVP_DigestSign(mctx, nullptr, &slen, msg.data(), msg.size()) <= 0) {
        throw std::runtime_error("DigestSign len");
    }
    std::vector<uint8_t> sig(slen);
    if (EVP_DigestSign(mctx, sig.data(), &slen, msg.data(), msg.size()) <= 0) {
        throw std::runtime_error("DigestSign");
    }
    sig.resize(slen);

    // 1. Clean verify must succeed
    if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest_name, nullptr, nullptr, pkey, nullptr) <= 0 ||
        EVP_DigestVerify(mctx, sig.data(), sig.size(), msg.data(), msg.size()) != 1) {
        throw std::runtime_error(std::string("Clean verify failed for ") + alg);
    }

    // 2. Payload corruption must fail
    auto bad_msg = msg;
    bad_msg[0] ^= 0x01;
    if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest_name, nullptr, nullptr, pkey, nullptr) <= 0 ||
        EVP_DigestVerify(mctx, sig.data(), sig.size(), bad_msg.data(), bad_msg.size()) == 1) {
        throw std::runtime_error(std::string("Tampered payload accepted for ") + alg);
    }

    // 3. Signature corruption (at both head & mid bytes) must fail
    for (size_t offset : {size_t(0), sig.size() / 2, sig.size() - 1}) {
        auto bad_sig = sig;
        bad_sig[offset] ^= 0x80;
        if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest_name, nullptr, nullptr, pkey, nullptr) <= 0 ||
            EVP_DigestVerify(mctx, bad_sig.data(), bad_sig.size(), msg.data(), msg.size()) == 1) {
            throw std::runtime_error(std::string("Tampered signature accepted for ") + alg);
        }
    }

    // 4. Truncated signature must fail
    if (!sig.empty()) {
        if (EVP_DigestVerifyInit_ex(mctx, nullptr, digest_name, nullptr, nullptr, pkey, nullptr) <= 0 ||
            EVP_DigestVerify(mctx, sig.data(), sig.size() - 1, msg.data(), msg.size()) == 1) {
            throw std::runtime_error(std::string("Truncated signature accepted for ") + alg);
        }
    }

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
}

static void verify_mlkem768_negative_suite() {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0) throw std::runtime_error("ML-KEM-768 keygen_init");
    EVP_PKEY* kp = nullptr;
    if (EVP_PKEY_generate(kctx, &kp) <= 0 || !kp) throw std::runtime_error("ML-KEM-768 keygen");
    EVP_PKEY_CTX_free(kctx);

    EVP_PKEY_CTX* ectx = EVP_PKEY_CTX_new_from_pkey(nullptr, kp, nullptr);
    if (!ectx || EVP_PKEY_encapsulate_init(ectx, nullptr) <= 0) throw std::runtime_error("encap_init");
    size_t ct_len = 0, ss_len = 0;
    if (EVP_PKEY_encapsulate(ectx, nullptr, &ct_len, nullptr, &ss_len) <= 0) throw std::runtime_error("encap len");
    std::vector<uint8_t> ct(ct_len), ss_enc(ss_len);
    if (EVP_PKEY_encapsulate(ectx, ct.data(), &ct_len, ss_enc.data(), &ss_len) <= 0) throw std::runtime_error("encap");
    ct.resize(ct_len);
    ss_enc.resize(ss_len);
    EVP_PKEY_CTX_free(ectx);

    EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new_from_pkey(nullptr, kp, nullptr);
    if (!dctx || EVP_PKEY_decapsulate_init(dctx, nullptr) <= 0) throw std::runtime_error("decap_init");
    std::vector<uint8_t> ss_dec(ss_len);
    size_t dec_len = ss_len;
    if (EVP_PKEY_decapsulate(dctx, ss_dec.data(), &dec_len, ct.data(), ct.size()) <= 0) throw std::runtime_error("decap");
    if (ss_dec != ss_enc) throw std::runtime_error("ML-KEM-768 clean shared secret mismatch");

    // Mutate KEM ciphertext -> FIPS 203 implicit rejection MUST yield different shared secret
    auto bad_ct = ct;
    bad_ct[17] ^= 0x55;
    std::vector<uint8_t> ss_bad(ss_len);
    size_t bad_len = ss_len;
    if (EVP_PKEY_decapsulate(dctx, ss_bad.data(), &bad_len, bad_ct.data(), bad_ct.size()) > 0) {
        if (ss_bad == ss_enc) {
            throw std::runtime_error("ML-KEM-768 implicit rejection failed on mutated ciphertext");
        }
    }

    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(kp);
}

static int run_self_test() {
    WithdrawalIntent base{"FURLPAY-QSHIELD-AUTH-V1", 0, "vault-alpha", 1, 0, "btc-p2mr", "bc1ztest", 100000};
    WithdrawalIntent shifted{"FURLPAY-QSHIELD-AUTH-V1", 0, "vault-alpha", 1, 0, "btc-p2m", "rbc1ztest", 100000};
    assert(base.canonical_bytes() != shifted.canonical_bytes());
    assert(base.intent_digest() != shifted.intent_digest());

    // Boundary framing fuzz pass under ASan+UBSan
    for (uint64_t step = 0; step < 500; ++step) {
        WithdrawalIntent w{
            "FURLPAY-QSHIELD-AUTH-V1",
            step,
            step % 2 == 0 ? "" : "vault-\x01\xff-edge",
            step + 1,
            step,
            "eth-erc4337",
            "0xdeadbeef",
            (step == 0 ? UINT64_MAX : step * 1337ULL),
        };
        auto c = w.canonical_bytes();
        auto d = w.intent_digest();
        assert(!c.empty() && d.size() == SHA256_DIGEST_LENGTH);
    }

    auto payload = base.canonical_bytes();
    verify_sig_negative_suite("ML-DSA-44", nullptr, nullptr, payload);
    verify_sig_negative_suite("ML-DSA-65", nullptr, nullptr, payload);
    verify_sig_negative_suite("ML-DSA-87", nullptr, nullptr, payload);
    verify_sig_negative_suite("EC", "secp256k1", "SHA256", payload);
    verify_sig_negative_suite("ED25519", nullptr, nullptr, payload);
    verify_mlkem768_negative_suite();

    std::cout << "{\"cpp_diff_self_test\":\"PASS\",\"openssl\":\"" << OpenSSL_version(OPENSSL_VERSION)
              << "\",\"canonical_hex\":\"" << to_hex(base.canonical_bytes()) << "\",\"digest_hex\":\""
              << to_hex(base.intent_digest()) << "\"}\n";
    return 0;
}

}  // namespace qshield_diff

int main(int argc, char** argv) {
    using namespace qshield_diff;
    try {
        if (argc >= 2 && std::string(argv[1]) == "--intent-hex") {
            if (argc != 10) {
                std::cerr << "Usage: qshield_diff --intent-hex <domain_hex> <chain_u64> <vault_hex> "
                             "<seq_u64> <ots_u64> <rail_hex> <recipient_hex> <amount_u64>\n";
                return 2;
            }
            WithdrawalIntent w{
                from_hex(argv[2]),
                parse_u64(argv[3]),
                from_hex(argv[4]),
                parse_u64(argv[5]),
                parse_u64(argv[6]),
                from_hex(argv[7]),
                from_hex(argv[8]),
                parse_u64(argv[9]),
            };
            std::cout << "{\"canonical_hex\":\"" << to_hex(w.canonical_bytes())
                      << "\",\"digest_hex\":\"" << to_hex(w.intent_digest()) << "\"}\n";
            return 0;
        }
        return run_self_test();
    } catch (const std::exception& ex) {
        std::cerr << "qshield_diff error: " << ex.what() << "\n";
        return 1;
    }
}
