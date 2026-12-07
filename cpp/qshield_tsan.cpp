// FurlPay Q-SHIELD C++20 ThreadSanitizer (-fsanitize=thread) Concurrency Test
// Verifies race-free mutex-protected monotonic OTS leaf consumption and concurrent
// OpenSSL 3.5.x ML-DSA-65 verification across worker threads.

#include <openssl/evp.h>

#include <atomic>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

struct SlotState {
    std::mutex mu;
    uint64_t next_seq{1};
    uint64_t next_ots{0};
    uint64_t capacity{16};
    std::set<uint64_t> consumed;

    bool try_reserve(uint64_t& out_seq, uint64_t& out_ots) {
        std::lock_guard<std::mutex> lk(mu);
        if (next_ots >= capacity) return false;
        if (!consumed.insert(next_ots).second) return false;
        out_seq = next_seq++;
        out_ots = next_ots++;
        return true;
    }
};

}  // namespace

int main() {
    SlotState state;
    std::atomic<uint64_t> accepted{0};
    std::atomic<uint64_t> rejected{0};
    std::mutex collect_mu;
    std::vector<uint64_t> observed_ots;
    std::vector<uint64_t> observed_seq;

    // Shared immutable ML-DSA-65 keypair & signature verified concurrently by all threads
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
    assert(kctx && EVP_PKEY_keygen_init(kctx) > 0);
    EVP_PKEY* pkey = nullptr;
    assert(EVP_PKEY_generate(kctx, &pkey) > 0 && pkey != nullptr);
    EVP_PKEY_CTX_free(kctx);

    const std::vector<uint8_t> msg{'Q', 'S', 'H', 'I', 'E', 'L', 'D', '-', 'T', 'S', 'A', 'N'};
    EVP_MD_CTX* sctx = EVP_MD_CTX_new();
    size_t slen = 0;
    assert(EVP_DigestSignInit_ex(sctx, nullptr, nullptr, nullptr, nullptr, pkey, nullptr) > 0);
    assert(EVP_DigestSign(sctx, nullptr, &slen, msg.data(), msg.size()) > 0);
    std::vector<uint8_t> sig(slen);
    assert(EVP_DigestSign(sctx, sig.data(), &slen, msg.data(), msg.size()) > 0);
    sig.resize(slen);
    EVP_MD_CTX_free(sctx);

    std::vector<std::thread> workers;
    constexpr int kThreads = 8;
    constexpr int kAttemptsPerThread = 4; // 32 total attempts vs 16 slots -> 16 ok, 16 oor
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            EVP_MD_CTX* vctx = EVP_MD_CTX_new();
            for (int j = 0; j < kAttemptsPerThread; ++j) {
                assert(EVP_DigestVerifyInit_ex(vctx, nullptr, nullptr, nullptr, nullptr, pkey, nullptr) > 0);
                assert(EVP_DigestVerify(vctx, sig.data(), sig.size(), msg.data(), msg.size()) == 1);
                uint64_t seq = 0, ots = 0;
                if (state.try_reserve(seq, ots)) {
                    accepted.fetch_add(1, std::memory_order_relaxed);
                    std::lock_guard<std::mutex> lk(collect_mu);
                    observed_seq.push_back(seq);
                    observed_ots.push_back(ots);
                } else {
                    rejected.fetch_add(1, std::memory_order_relaxed);
                }
            }
            EVP_MD_CTX_free(vctx);
            (void)t;
        });
    }
    for (auto& w : workers) w.join();
    EVP_PKEY_free(pkey);

    assert(accepted.load() == 16);
    assert(rejected.load() == 16);
    std::set<uint64_t> uniq_ots(observed_ots.begin(), observed_ots.end());
    std::set<uint64_t> uniq_seq(observed_seq.begin(), observed_seq.end());
    assert(uniq_ots.size() == 16 && uniq_seq.size() == 16);

    std::cout << "{\"cpp_tsan\":\"PASS\",\"threads\":8,\"accepted\":16,\"rejected\":16}\n";
    return 0;
}
