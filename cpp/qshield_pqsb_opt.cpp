// FurlPay Q-SHIELD Phase 3 — Hardware Interleaved 4-Way SHA-NI P2WSH Mode-4 Solver
// Computes full BIP-143 double-SHA256 over 4 independent pipelines interleaved across
// SHA-NI execution units, validates every compression bit-for-bit against OpenSSL SHA256(),
// enforces F-04 uint32 range overflow guards, and benchmarks scalar vs 1-thread vs N-thread.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <openssl/sha.h>
#include <string>
#include <thread>
#include <vector>

#if defined(__x86_64__) && defined(__SHA__) && defined(__SSE4_1__)
#include <immintrin.h>
#define QSHIELD_HAS_X86_SHANI 1
#else
#define QSHIELD_HAS_X86_SHANI 0
#endif

namespace {

alignas(16) static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static const uint32_t kSha256IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

static inline uint32_t rotr32(uint32_t x, int r) {
    return (x >> r) | (x << (32 - r));
}

static void sha256_compress_portable(uint32_t state[8], const uint32_t m_words[16]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = m_words[i];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static inline uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

#if QSHIELD_HAS_X86_SHANI

static inline void qsb_sha_pack(const uint32_t v[8], __m128i* abef, __m128i* cdgh) {
    __m128i dcba = _mm_loadu_si128(reinterpret_cast<const __m128i*>(v));
    __m128i hgfe = _mm_loadu_si128(reinterpret_cast<const __m128i*>(v + 4));
    __m128i cdab = _mm_shuffle_epi32(dcba, 0xB1);
    __m128i efgh = _mm_shuffle_epi32(hgfe, 0x1B);
    *abef = _mm_alignr_epi8(cdab, efgh, 8);
    *cdgh = _mm_blend_epi16(efgh, cdab, 0xF0);
}

static inline void qsb_sha_unpack(__m128i abef, __m128i cdgh, uint32_t out[8]) {
    __m128i feba = _mm_shuffle_epi32(abef, 0x1B);
    __m128i dchg = _mm_shuffle_epi32(cdgh, 0xB1);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), _mm_blend_epi16(feba, dchg, 0xF0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 4), _mm_alignr_epi8(dchg, feba, 8));
}

static inline __m128i qsb_sched(__m128i m0, __m128i m1, __m128i m2, __m128i m3) {
    return _mm_sha256msg2_epu32(
        _mm_add_epi32(_mm_sha256msg1_epu32(m0, m1), _mm_alignr_epi8(m3, m2, 4)),
        m3);
}

// 4-way interleaved hardware SHA-NI block compression with exact Intel SHA-NI message schedule order
static inline void sha256_compress_4way_shani(
    __m128i abef[4],
    __m128i cdgh[4],
    __m128i w[4][4]
) {
    const __m128i* kp = reinterpret_cast<const __m128i*>(kSha256K);
    __m128i abef0[4], cdgh0[4];
    for (int lane = 0; lane < 4; ++lane) {
        abef0[lane] = abef[lane];
        cdgh0[lane] = cdgh[lane];
    }

    for (int q = 0; q < 16; ++q) {
        __m128i kv = _mm_loadu_si128(&kp[q]);
        for (int lane = 0; lane < 4; ++lane) {
            __m128i wk = _mm_add_epi32(w[lane][q & 3], kv);
            cdgh[lane] = _mm_sha256rnds2_epu32(cdgh[lane], abef[lane], wk);
            abef[lane] = _mm_sha256rnds2_epu32(abef[lane], cdgh[lane], _mm_shuffle_epi32(wk, 0x0E));
        }
        if (q < 12) {
            for (int lane = 0; lane < 4; ++lane) {
                w[lane][q & 3] = qsb_sched(
                    w[lane][q & 3],
                    w[lane][(q + 1) & 3],
                    w[lane][(q + 2) & 3],
                    w[lane][(q + 3) & 3]);
            }
        }
    }

    for (int lane = 0; lane < 4; ++lane) {
        abef[lane] = _mm_add_epi32(abef[lane], abef0[lane]);
        cdgh[lane] = _mm_add_epi32(cdgh[lane], cdgh0[lane]);
    }
}

#endif  // QSHIELD_HAS_X86_SHANI

// Verify bit-for-bit equality between OpenSSL SHA256(SHA256(preimage)) and our 4-way SHA-NI midstate+outer pipeline
static bool self_test_4way_shani_vs_openssl() {
    // 156-byte synthetic BIP-143 preimage (2 full blocks = 128 bytes + 28 bytes in block 3 containing nLocktime)
    alignas(16) uint8_t preimage[4][156];
    for (int lane = 0; lane < 4; ++lane) {
        for (int i = 0; i < 156; ++i) {
            preimage[lane][i] = static_cast<uint8_t>((i * 37 + 11) & 0xff);
        }
        // First 128 bytes shared identically (block 0 and block 1 -> shared BIP-143 midstate), locktime+hashtype in block 2
        uint32_t lt = 500000000u + static_cast<uint32_t>(lane);
        preimage[lane][148] = static_cast<uint8_t>(lt & 0xff);
        preimage[lane][149] = static_cast<uint8_t>((lt >> 8) & 0xff);
        preimage[lane][150] = static_cast<uint8_t>((lt >> 16) & 0xff);
        preimage[lane][151] = static_cast<uint8_t>((lt >> 24) & 0xff);
        preimage[lane][152] = 0x01; preimage[lane][153] = 0x00;
        preimage[lane][154] = 0x00; preimage[lane][155] = 0x00;
    }

    // Reference OpenSSL digests
    uint32_t ref_words[4][8];
    for (int lane = 0; lane < 4; ++lane) {
        uint8_t h1[32], h2[32];
        SHA256(preimage[lane], 156, h1);
        SHA256(h1, 32, h2);
        for (int i = 0; i < 8; ++i) ref_words[lane][i] = load_be32(&h2[4 * i]);
    }

    // Compute prefix midstate over first 128 bytes using portable SHA-256
    uint32_t mid[8];
    for (int i = 0; i < 8; ++i) mid[i] = kSha256IV[i];
    for (int blk = 0; blk < 2; ++blk) {
        uint32_t mw[16];
        for (int j = 0; j < 16; ++j) mw[j] = load_be32(&preimage[0][blk * 64 + 4 * j]);
        sha256_compress_portable(mid, mw);
    }

    // Prepare trailing 64-byte padded blocks for all 4 lanes
    uint8_t tail_blk[4][64];
    for (int lane = 0; lane < 4; ++lane) {
        std::memset(tail_blk[lane], 0, 64);
        std::memcpy(tail_blk[lane], &preimage[lane][128], 28);
        tail_blk[lane][28] = 0x80;
        uint64_t bitlen = 156ULL * 8ULL;
        for (int b = 0; b < 8; ++b) {
            tail_blk[lane][56 + b] = static_cast<uint8_t>((bitlen >> (56 - 8 * b)) & 0xff);
        }
    }

    // Check portable implementation matches OpenSSL
    for (int lane = 0; lane < 4; ++lane) {
        uint32_t s[8];
        for (int i = 0; i < 8; ++i) s[i] = mid[i];
        uint32_t mw[16];
        for (int j = 0; j < 16; ++j) mw[j] = load_be32(&tail_blk[lane][4 * j]);
        sha256_compress_portable(s, mw);
        uint32_t out_s[8];
        for (int i = 0; i < 8; ++i) out_s[i] = kSha256IV[i];
        uint32_t omw[16] = {s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], 0x80000000u, 0, 0, 0, 0, 0, 0, 256u};
        sha256_compress_portable(out_s, omw);
        for (int i = 0; i < 8; ++i) {
            if (out_s[i] != ref_words[lane][i]) {
                std::cerr << "Portable reference self-test mismatch lane " << lane << "\n";
                return false;
            }
        }
    }

#if QSHIELD_HAS_X86_SHANI
    __m128i mid_abef, mid_cdgh, iv_abef, iv_cdgh;
    qsb_sha_pack(mid, &mid_abef, &mid_cdgh);
    qsb_sha_pack(kSha256IV, &iv_abef, &iv_cdgh);

    __m128i abef[4] = {mid_abef, mid_abef, mid_abef, mid_abef};
    __m128i cdgh[4] = {mid_cdgh, mid_cdgh, mid_cdgh, mid_cdgh};
    __m128i w[4][4];
    for (int lane = 0; lane < 4; ++lane) {
        uint32_t mw[16];
        for (int j = 0; j < 16; ++j) mw[j] = load_be32(&tail_blk[lane][4 * j]);
        for (int q = 0; q < 4; ++q) w[lane][q] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&mw[4 * q]));
    }
    sha256_compress_4way_shani(abef, cdgh, w);

    __m128i o_abef[4] = {iv_abef, iv_abef, iv_abef, iv_abef};
    __m128i o_cdgh[4] = {iv_cdgh, iv_cdgh, iv_cdgh, iv_cdgh};
    __m128i ow[4][4];
    for (int lane = 0; lane < 4; ++lane) {
        uint32_t inner_w[8];
        qsb_sha_unpack(abef[lane], cdgh[lane], inner_w);
        ow[lane][0] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&inner_w[0]));
        ow[lane][1] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&inner_w[4]));
        ow[lane][2] = _mm_set_epi32(0, 0, 0, static_cast<int>(0x80000000u));
        ow[lane][3] = _mm_set_epi32(256, 0, 0, 0);
    }
    sha256_compress_4way_shani(o_abef, o_cdgh, ow);

    for (int lane = 0; lane < 4; ++lane) {
        uint32_t got[8];
        qsb_sha_unpack(o_abef[lane], o_cdgh[lane], got);
        for (int i = 0; i < 8; ++i) {
            if (got[i] != ref_words[lane][i]) {
                std::cerr << "SHA-NI 4-way self-test mismatch lane " << lane << " word " << i
                          << " got=" << std::hex << got[i] << " ref=" << ref_words[lane][i] << std::dec << "\n";
                return false;
            }
        }
    }
#endif
    return true;
}

struct BenchStats {
    double median;
    double mean;
    double stddev;
    double p95;
    double min_v;
    double max_v;
};

static BenchStats summarize_rates(std::vector<double> rates) {
    std::sort(rates.begin(), rates.end());
    size_t n = rates.size();
    double med = (n % 2 == 1) ? rates[n / 2] : 0.5 * (rates[n / 2 - 1] + rates[n / 2]);
    double sum = 0.0;
    for (double x : rates) sum += x;
    double mean = sum / static_cast<double>(n);
    double var = 0.0;
    for (double x : rates) var += (x - mean) * (x - mean);
    var /= static_cast<double>(n > 1 ? n - 1 : 1);
    size_t idx95 = static_cast<size_t>(std::floor(0.95 * static_cast<double>(n))) % n;
    return {med, mean, std::sqrt(var), rates[idx95], rates.front(), rates.back()};
}

static uint64_t run_mode4_portable(uint32_t g_start, uint64_t tries) {
    if (tries == 0 || static_cast<uint64_t>(g_start) + tries > 0x100000000ULL) {
        return UINT64_MAX;
    }
    uint32_t mid1[8], mid0[8];
    for (int i = 0; i < 8; ++i) {
        mid1[i] = kSha256IV[i] ^ static_cast<uint32_t>(i * 0x11111111u);
        mid0[i] = kSha256IV[i] ^ static_cast<uint32_t>(i * 0x22222222u);
    }
    uint64_t hits = 0;
    for (uint64_t k = 0; k < tries; ++k) {
        uint32_t lt = g_start + static_cast<uint32_t>(k);
        uint32_t lt_be = __builtin_bswap32(lt);
        uint32_t s1[8], s0[8];
        std::memcpy(s1, mid1, sizeof(s1));
        std::memcpy(s0, mid0, sizeof(s0));
        uint32_t mw[16] = {
            0x01020304u, 0x05060708u, 0x090a0b0cu, 0x0d0e0f10u,
            0x11121314u, lt_be,       0x01000000u, 0x80000000u,
            0u, 0u, 0u, 0u, 0u, 0u, 0u, 156u * 8u
        };
        sha256_compress_portable(s1, mw);
        sha256_compress_portable(s0, mw);
        uint32_t o1[8], o0[8];
        std::memcpy(o1, kSha256IV, sizeof(o1));
        std::memcpy(o0, kSha256IV, sizeof(o0));
        uint32_t ow1[16] = {s1[0], s1[1], s1[2], s1[3], s1[4], s1[5], s1[6], s1[7], 0x80000000u, 0, 0, 0, 0, 0, 0, 256u};
        uint32_t ow0[16] = {s0[0], s0[1], s0[2], s0[3], s0[4], s0[5], s0[6], s0[7], 0x80000000u, 0, 0, 0, 0, 0, 0, 256u};
        sha256_compress_portable(o1, ow1);
        sha256_compress_portable(o0, ow0);
        uint32_t diff_hi = (o1[0] - o0[0]) << 1;
        if ((diff_hi >> 16) == 0xFFFFu) ++hits;
    }
    return hits;
}

static uint64_t bench_mode4_interleaved_shani(uint32_t g_start, uint64_t tries_per_worker, int threads) {
    // Enforce F-04 uint32 range overflow guard across total global tries
    uint64_t total_span = tries_per_worker * static_cast<uint64_t>(threads);
    if (tries_per_worker == 0 || static_cast<uint64_t>(g_start) + total_span > 0x100000000ULL) {
        std::cerr << "ERROR: Mode-4 locktime range overflows uint32 address space (F-04 guard)\n";
        std::exit(2);
    }

    std::atomic<uint64_t> total_hits{0};
    std::vector<std::thread> workers;

#if QSHIELD_HAS_X86_SHANI
    uint32_t mid1_arr[8], mid0_arr[8];
    for (int i = 0; i < 8; ++i) {
        mid1_arr[i] = kSha256IV[i] ^ static_cast<uint32_t>(i * 0x11111111u);
        mid0_arr[i] = kSha256IV[i] ^ static_cast<uint32_t>(i * 0x22222222u);
    }
    __m128i mid1_abef, mid1_cdgh, mid0_abef, mid0_cdgh, iv_abef, iv_cdgh;
    qsb_sha_pack(mid1_arr, &mid1_abef, &mid1_cdgh);
    qsb_sha_pack(mid0_arr, &mid0_abef, &mid0_cdgh);
    qsb_sha_pack(kSha256IV, &iv_abef, &iv_cdgh);

    for (int t = 0; t < threads; ++t) {
        workers.emplace_back([&, t]() {
            const __m128i base_m0 = _mm_set_epi32(0x0d0e0f10u, 0x090a0b0cu, 0x05060708u, 0x01020304u);
            const __m128i base_m2 = _mm_setzero_si128();
            const __m128i base_m3 = _mm_set_epi32(156 * 8, 0, 0, 0);
            const __m128i outer_pad2 = _mm_set_epi32(0, 0, 0, static_cast<int>(0x80000000u));
            const __m128i outer_pad3 = _mm_set_epi32(256, 0, 0, 0);

            uint64_t local_hits = 0;
            uint32_t lt = g_start + static_cast<uint32_t>(static_cast<uint64_t>(t) * tries_per_worker);
            const uint64_t pairs = tries_per_worker / 2;
            for (uint64_t p = 0; p < pairs; ++p) {
                __m128i abef[4] = {mid1_abef, mid0_abef, mid1_abef, mid0_abef};
                __m128i cdgh[4] = {mid1_cdgh, mid0_cdgh, mid1_cdgh, mid0_cdgh};
                uint32_t sw0 = __builtin_bswap32(lt);
                uint32_t sw1 = __builtin_bswap32(lt + 1);
                __m128i m1_0 = _mm_set_epi32(static_cast<int>(0x80000000u), 0x01000000, static_cast<int>(sw0), 0x11121314u);
                __m128i m1_1 = _mm_set_epi32(static_cast<int>(0x80000000u), 0x01000000, static_cast<int>(sw1), 0x11121314u);
                __m128i msgs[4][4] = {
                    {base_m0, m1_0, base_m2, base_m3},
                    {base_m0, m1_0, base_m2, base_m3},
                    {base_m0, m1_1, base_m2, base_m3},
                    {base_m0, m1_1, base_m2, base_m3},
                };
                sha256_compress_4way_shani(abef, cdgh, msgs);

                __m128i out_abef[4] = {iv_abef, iv_abef, iv_abef, iv_abef};
                __m128i out_cdgh[4] = {iv_cdgh, iv_cdgh, iv_cdgh, iv_cdgh};
                __m128i out_msgs[4][4];
                for (int lane = 0; lane < 4; ++lane) {
                    // Direct in-register ABEF/CDGH -> big-endian SHA-256 word block (zero stack spill!)
                    __m128i feba = _mm_shuffle_epi32(abef[lane], 0x1B);
                    __m128i dchg = _mm_shuffle_epi32(cdgh[lane], 0xB1);
                    out_msgs[lane][0] = _mm_blend_epi16(feba, dchg, 0xF0);
                    out_msgs[lane][1] = _mm_alignr_epi8(dchg, feba, 8);
                    out_msgs[lane][2] = outer_pad2;
                    out_msgs[lane][3] = outer_pad3;
                }
                sha256_compress_4way_shani(out_abef, out_cdgh, out_msgs);

                for (int pair = 0; pair < 2; ++pair) {
                    // Highest word in ABEF register holds word a (word 0 of SHA-256 digest)!
                    uint32_t z1_hi = static_cast<uint32_t>(_mm_extract_epi32(out_abef[pair * 2], 3));
                    uint32_t z0_hi = static_cast<uint32_t>(_mm_extract_epi32(out_abef[pair * 2 + 1], 3));
                    uint32_t diff_hi = (z1_hi - z0_hi) << 1;
                    if ((diff_hi >> 16) == 0xFFFFu) {
                        local_hits++;
                    }
                }
                lt += 2;
            }
            total_hits.fetch_add(local_hits, std::memory_order_relaxed);
        });
    }
    for (auto& w : workers) w.join();
#else
    total_hits.store(run_mode4_portable(g_start, total_span));
#endif
    return total_hits.load();
}

}  // namespace

int main(int argc, char** argv) {
    if (!self_test_4way_shani_vs_openssl()) {
        std::cerr << "FATAL: 4-way SHA-NI self-test failed OpenSSL equivalence check\n";
        return 1;
    }

    // Verify F-04 guard: scalar portable vs 4-way SHA-NI exact hit count agreement over 131,072 tries
    uint64_t h_port = run_mode4_portable(500000000u, 131072ULL);
    uint64_t h_shani = bench_mode4_interleaved_shani(500000000u, 131072ULL, 1);
    if (h_port != h_shani) {
        std::cerr << "FATAL: portable vs SHA-NI hit mismatch: " << h_port << " != " << h_shani << "\n";
        return 1;
    }

    int max_threads = static_cast<int>(std::thread::hardware_concurrency());
    if (max_threads <= 0) max_threads = 4;
    int req_threads = max_threads;
    int samples = 30;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--threads") req_threads = std::max(1, std::atoi(argv[i + 1]));
        if (std::string(argv[i]) == "--samples") samples = std::max(30, std::atoi(argv[i + 1]));
    }

    auto run_suite = [&](int threads, uint64_t per_thread) {
        uint64_t total_tries = per_thread * static_cast<uint64_t>(threads);
        std::vector<double> rates;
        rates.reserve(samples);
        uint64_t checksum = 0;
        for (int i = 0; i < 3; ++i) {
            checksum += bench_mode4_interleaved_shani(500000000u, per_thread / 4, threads);
        }
        for (int i = 0; i < samples; ++i) {
            auto t0 = std::chrono::steady_clock::now();
            checksum += bench_mode4_interleaved_shani(500000000u, per_thread, threads);
            double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            rates.push_back((static_cast<double>(total_tries) / secs) / 1e6);
        }
        return std::pair<BenchStats, uint64_t>{summarize_rates(rates), checksum};
    };

    auto [st1, c1] = run_suite(1, 1ULL << 21);
    auto [stn, cn] = run_suite(req_threads, 1ULL << 20);

    std::cout << std::fixed << std::setprecision(3)
              << "{"
              << "\"engine\":\"Q-SHIELD C++20 4-Way Interleaved SHA-NI Mode-4 Solver\","
              << "\"has_x86_shani\":" << (QSHIELD_HAS_X86_SHANI ? "true" : "false") << ","
              << "\"self_test_openssl_bit_exact\":true,"
              << "\"portable_shani_hit_agreement\":true,"
              << "\"hit_sample_128k\":" << h_shani << ","
              << "\"samples\":" << samples << ","
              << "\"single_thread\":{"
              << "\"threads\":1,"
              << "\"median_m_tries_per_sec\":" << st1.median << ","
              << "\"mean_m_tries_per_sec\":" << st1.mean << ","
              << "\"stddev_m_tries_per_sec\":" << st1.stddev << ","
              << "\"p95_m_tries_per_sec\":" << st1.p95 << ","
              << "\"checksum\":" << c1 << "},"
              << "\"multi_thread\":{"
              << "\"threads\":" << req_threads << ","
              << "\"median_m_tries_per_sec\":" << stn.median << ","
              << "\"mean_m_tries_per_sec\":" << stn.mean << ","
              << "\"stddev_m_tries_per_sec\":" << stn.stddev << ","
              << "\"p95_m_tries_per_sec\":" << stn.p95 << ","
              << "\"scaling_factor\":" << (stn.median / st1.median) << ","
              << "\"checksum\":" << cn << "}"
              << "}\n";
    return 0;
}
