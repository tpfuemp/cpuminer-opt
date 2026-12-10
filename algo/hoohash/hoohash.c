// HoohashV110 (PePePoW) proof-of-work, ported into cpuminer-opt.
//
// Algorithm + the FP math below are adapted verbatim (consensus-critical, must
// stay bit-identical) from the MIT-licensed reference:
//   github.com/MattF42/PePePow_multi-hashing  crypto/hoohash/hoohash.c
//   Copyright (c) 2024 Hoosat Oy
//   Copyright (c) 2024 PePe-core developers
//   Adapted from github.com/HoosatNetwork/hoohash commit 9634f114.
//
// FP DETERMINISM: the matrix multiply uses double-precision sin/cos/exp/sqrt
// with a NaN/Inf rejection loop. -ffast-math / -Ofast imply -ffinite-math-only,
// which folds isnan/isinf to false and breaks that loop -> a different (wrong)
// digest. cpuminer-opt uses one global CFLAGS (and -Ofast on ARM), so we pin
// strict FP for THIS translation unit only.
//
// FMA CONTRACTION MUST BE OFF. PePe-core builds this file with -ffp-contract=off
// -mno-fma, and real chain blocks only verify non-contracted: fusing a*b+c
// changes about two thirds of real-block digests. GCC < 14 ignores the STDC pragma, hence
// the GCC optimize pragma. KAT vectors 1..3 are contraction-sensitive real blocks.

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize ("no-fast-math", "fp-contract=off")
#endif
#if defined(__clang__)
#pragma clang fp contract(off)
#endif
#pragma STDC FP_CONTRACT OFF

#include "hoohash-gate.h"

#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include <math.h>

#include "algo/blake3/blake3.h"

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
#define PI 3.14159265358979323846
#define EPS 1e-9
#define COMPLEX_TRANSFORM_MULTIPLIER 0.000001

// xoshiro256** PRNG state
typedef struct {
    uint64_t s0;
    uint64_t s1;
    uint64_t s2;
    uint64_t s3;
} xoshiro_state;

// Safe memory read functions to avoid UB from unaligned access
static inline uint64_t read_uint64_le(const uint8_t *data) {
    uint64_t result = 0;
    for (int i = 0; i < 8; i++) {
        result |= ((uint64_t)data[i]) << (i * 8);
    }
    return result;
}

static inline uint32_t read_uint32_le(const uint8_t *data) {
    return ((uint32_t)data[0]) |
           ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

static inline uint32_t read_uint32_be(const uint8_t *data) {
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}

// xoshiro256** functions
static inline uint64_t rotl64(const uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static void xoshiro_init(xoshiro_state *state, const uint8_t *bytes) {
    state->s0 = read_uint64_le(&bytes[0]);
    state->s1 = read_uint64_le(&bytes[8]);
    state->s2 = read_uint64_le(&bytes[16]);
    state->s3 = read_uint64_le(&bytes[24]);
}

static uint64_t xoshiro_gen(xoshiro_state *x) {
    uint64_t res = rotl64(x->s0 + x->s3, 23) + x->s0;
    uint64_t t = x->s1 << 17;

    x->s2 ^= x->s0;
    x->s3 ^= x->s1;
    x->s1 ^= x->s2;
    x->s0 ^= x->s3;

    x->s2 ^= t;
    x->s3 = rotl64(x->s3, 45);

    return res;
}

// sin/cos/exp are consensus inputs (arguments reach ~1e17). PePe-core links
// OpenLibm 0.8.7; glibc gives the same digests, mingw-w64's libm does not. So
// Windows uses the vendored OpenLibm (algo/hoohash/openlibm, symbols renamed to
// hoo_olm_*); -DHOO_OPENLIBM selects it elsewhere, to verify it against glibc.
#if defined(_WIN32) || defined(HOO_OPENLIBM)
double hoo_olm_sin( double ), hoo_olm_cos( double ), hoo_olm_exp( double );
void hoo_olm_sincos( double, double *, double * );
#define HOO_SIN hoo_olm_sin
#define HOO_COS hoo_olm_cos
#define HOO_EXP hoo_olm_exp
#define HOO_LIBM_NAME "OpenLibm 0.8.7"
#define HOO_SIN_IS_OLM 1
#else
#define HOO_SIN sin
#define HOO_COS cos
#define HOO_EXP exp
#define HOO_LIBM_NAME "system libm"
#endif

// Complex nonlinear transformations
static double MediumComplexNonLinear(double x) {
#if defined(HOO_SIN_IS_OLM)
    // OpenLibm's sincos is bit-identical to its sin and cos (one shared
    // argument reduction); GCC does this merge itself for the system libm.
    double s, c;
    hoo_olm_sincos(x, &s, &c);
    return HOO_EXP(s + c);
#else
    return HOO_EXP(HOO_SIN(x) + HOO_COS(x));
#endif
}

static double IntermediateComplexNonLinear(double x) {
    if (fabs(x - PI / 2) < EPS || fabs(x - 3 * PI / 2) < EPS) {
        return 0; // Avoid singularity
    }
    return HOO_SIN(x) * HOO_SIN(x);
}

static double HighComplexNonLinear(double x) {
    return 1.0 / sqrt(fabs(x) + 1);
}

static double ComplexNonLinear(double x) {
    double transformFactorOne = (x * COMPLEX_TRANSFORM_MULTIPLIER) / 8.0 - floor((x * COMPLEX_TRANSFORM_MULTIPLIER) / 8.0);
    double transformFactorTwo = (x * COMPLEX_TRANSFORM_MULTIPLIER) / 4.0 - floor((x * COMPLEX_TRANSFORM_MULTIPLIER) / 4.0);

    if (transformFactorOne < 0.33) {
        if (transformFactorTwo < 0.25) {
            return MediumComplexNonLinear(x + (1 + transformFactorTwo));
        } else if (transformFactorTwo < 0.5) {
            return MediumComplexNonLinear(x - (1 + transformFactorTwo));
        } else if (transformFactorTwo < 0.75) {
            return MediumComplexNonLinear(x * (1 + transformFactorTwo));
        } else {
            return MediumComplexNonLinear(x / (1 + transformFactorTwo));
        }
    } else if (transformFactorOne < 0.66) {
        if (transformFactorTwo < 0.25) {
            return IntermediateComplexNonLinear(x + (1 + transformFactorTwo));
        } else if (transformFactorTwo < 0.5) {
            return IntermediateComplexNonLinear(x - (1 + transformFactorTwo));
        } else if (transformFactorTwo < 0.75) {
            return IntermediateComplexNonLinear(x * (1 + transformFactorTwo));
        } else {
            return IntermediateComplexNonLinear(x / (1 + transformFactorTwo));
        }
    } else {
        if (transformFactorTwo < 0.25) {
            return HighComplexNonLinear(x + (1 + transformFactorTwo));
        } else if (transformFactorTwo < 0.5) {
            return HighComplexNonLinear(x - (1 + transformFactorTwo));
        } else if (transformFactorTwo < 0.75) {
            return HighComplexNonLinear(x * (1 + transformFactorTwo));
        } else {
            return HighComplexNonLinear(x / (1 + transformFactorTwo));
        }
    }
}

// NOTE (consensus quirk, preserve verbatim): the rejection loop never recomputes
// `transformedValue`, so the finite path always returns value*1 and the NaN/Inf
// path always returns 0. Do not "fix" this.
static double SafeComplexTransform(double input) {
    double transformedValue;
    double rounds = 1;
    transformedValue = ComplexNonLinear(input);
    while (isnan(transformedValue) || isinf(transformedValue)) {
        input = input * 0.1;
        if (input <= 0.0000000000001) {
            return 0;
        }
        rounds++;
    }
    return transformedValue * rounds;
}

// Bumped after every matrix fill; per-thread tables derived from a matrix key on it.
static uint64_t hoo_mat_gen;

static void generateHoohashMatrix(const uint8_t *hash, double mat[64][64]) {
    xoshiro_state state;
    xoshiro_init(&state, hash);
    double normalize = 1000000.0;
    for (int i = 0; i < 64; i++) {
        for (int j = 0; j < 64; j++) {
            uint64_t val = xoshiro_gen(&state);
            uint32_t lower_4_bytes = val & 0xFFFFFFFF;
            mat[i][j] = (double)lower_4_bytes / (double)UINT32_MAX * normalize;
        }
    }
    __atomic_add_fetch(&hoo_mat_gen, 1, __ATOMIC_RELEASE);
}

static double TransformFactor(double x) {
    const double granularity = 1024.0;
    return x / granularity - floor(x / granularity);
}

static void ConvertBytesToUint32Array(uint32_t *H, const uint8_t *bytes) {
    for (int i = 0; i < 8; i++) {
        H[i] = read_uint32_be(&bytes[i * 4]);
    }
}

static void HoohashMatrixMultiplication(double mat[64][64], const uint8_t *hashBytes, uint8_t *output, uint64_t nonce) {
    uint8_t scaledValues[32] = {0};
    uint8_t vector[64] = {0};
    double product[64] = {0};
    uint8_t result[32] = {0};
    uint32_t H[8] = {0};

    ConvertBytesToUint32Array(H, hashBytes);
    double hashXor = (double)(H[0] ^ H[1] ^ H[2] ^ H[3] ^ H[4] ^ H[5] ^ H[6] ^ H[7]);
    double nonceMod = (double)(nonce & 0xFF);
    double divider = 0.0001;
    double multiplier = 1234;
    double sw = 0.0;

    for (int i = 0; i < 32; i++) {
        vector[2 * i] = hashBytes[i] >> 4;
        vector[2 * i + 1] = hashBytes[i] & 0x0F;
    }

    for (int i = 0; i < 64; i++) {
        for (int j = 0; j < 64; j++) {
            if (sw <= 0.02) {
                // v == 0 adds exactly +0.0 and leaves sw as is: skip the transform.
                if (vector[j]) {
                    double input = (mat[i][j] * hashXor * (double)vector[j] + nonceMod);
                    double output_val = SafeComplexTransform(input) * (double)vector[j] * multiplier;
                    product[i] += output_val;
                }
            } else {
                double output_val = mat[i][j] * divider * (double)vector[j];
                product[i] += output_val;
            }
            sw = TransformFactor(product[i]);
        }
    }

    for (int i = 0; i < 64; i += 2) {
        uint64_t pval = (uint64_t)product[i] + (uint64_t)product[i + 1];
        scaledValues[i / 2] = (uint8_t)(pval & 0xFF);
    }

    for (int i = 0; i < 32; i++) {
        result[i] = hashBytes[i] ^ scaledValues[i];
    }

    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, result, HOOHASH_HASH_SIZE);
    blake3_hasher_finalize(&hasher, output, HOOHASH_HASH_SIZE);
}

// Nonce batching: HOO_LANES nonces per call, run either as SIMD (HOO_SIMD, all
// lanes per instruction) or as a scalar interleave (independent chains filling
// the ~17-cycle product[i] -> sw -> branch dependency chain above). SIMD wins on
// both targets; the interleave is only for ARMv7, which has no FP64 in NEON.
//
// Either batched path adds a scalar-vs-N-way differential at registration, so a
// codegen divergence fails closed before a share is submitted. Defaults below,
// override with -DHOO_LANES=N / -DHOO_SIMD.
#ifndef HOO_LANES
#if defined(__AVX__)
#define HOO_LANES 4
#define HOO_SIMD  1
#elif defined(__SSE4_1__)       /* sse42 tiers: _mm_floor_pd needs SSE4.1 */
#define HOO_LANES 2
#define HOO_SIMD  1
#elif defined(__aarch64__)
#define HOO_LANES 2
#define HOO_SIMD  1
#elif defined(__arm__)          /* ARMv7 NEON has no FP64: interleave only */
#define HOO_LANES 4
#else
#define HOO_LANES 1
#endif
#endif

// SIMD across nonces. GCC vector extensions keep the scalar path's expression
// shapes and evaluation order, so each lane computes the scalar result (no
// contraction anywhere, see the top of the file); the registration
// differential proves it.
#if defined(HOO_SIMD) && HOO_LANES > 1

typedef double  hoo_vdf __attribute__((vector_size(HOO_LANES * 8)));
typedef int64_t hoo_vdi __attribute__((vector_size(HOO_LANES * 8)));

// floor() and "any lane set" must stay in vector registers: as element-wise loops
// over x[k] they look portable, but GCC spills the vector and scalarises the whole
// loop body (zero packed ops, scalar speed).
#if defined(__AVX512F__) && defined(__AVX512DQ__) && HOO_LANES == 8
#include <immintrin.h>
static inline hoo_vdf hoo_vfloor(hoo_vdf x)
{ return (hoo_vdf)_mm512_roundscale_pd((__m512d)x, 1); }   /* 1 = round down */
static inline int hoo_vany(hoo_vdi m)
{ return _mm512_movepi64_mask((__m512i)m) != 0; }

#elif defined(__AVX__) && HOO_LANES == 4
#include <immintrin.h>
static inline hoo_vdf hoo_vfloor(hoo_vdf x)
{ return (hoo_vdf)_mm256_floor_pd((__m256d)x); }
static inline int hoo_vany(hoo_vdi m)
{ return _mm256_movemask_pd((__m256d)m) != 0; }

#elif defined(__SSE4_1__) && HOO_LANES == 2
#include <smmintrin.h>
static inline hoo_vdf hoo_vfloor(hoo_vdf x)
{ return (hoo_vdf)_mm_floor_pd((__m128d)x); }
static inline int hoo_vany(hoo_vdi m)
{ return _mm_movemask_pd((__m128d)m) != 0; }

#elif defined(__aarch64__) && HOO_LANES == 2
#include <arm_neon.h>
static inline hoo_vdf hoo_vfloor(hoo_vdf x)
{ return (hoo_vdf)vrndmq_f64((float64x2_t)x); }
static inline int hoo_vany(hoo_vdi m)
{ return vmaxvq_u32(vreinterpretq_u32_s64((int64x2_t)m)) != 0; }

#else
#error "HOO_SIMD: no vector floor/any for this target+width; use the scalar path"
#endif

// Integer row accumulator in the SIMD kernel (HoohashMatrixMultiplicationVQ). Off
// on AVX without AVX2, which has no 256-bit integer ops (-32%). -DHOO_Q=0/1 overrides.
#ifndef HOO_Q
#if defined(__AVX__) && !defined(__AVX2__)
#define HOO_Q 0
#else
#define HOO_Q 1
#endif
#endif

// Per-matrix cheap-term table in the integer kernel: +6.8% all-core on aarch64, neutral
// all-core on x86 (7700K, 11700F). -DHOO_QTAB=0/1 overrides.
#ifndef HOO_QTAB
#if defined(__aarch64__)
#define HOO_QTAB 1
#else
#define HOO_QTAB 0
#endif
#endif

// Fixed-point heavy terms in the SIMD kernel. Off on aarch64 without HOO_Q, where
// glibc's sin/cos/exp win on an A76 (-3.4%); with HOO_Q it wins there too (libm
// calls spill the accumulator's vectors). -DHOO_FX=0/1 overrides.
#ifndef HOO_FX
#if defined(__aarch64__) && !HOO_Q
#define HOO_FX 0
#else
#define HOO_FX 1
#endif
#endif
#if HOO_FX
#ifdef HOO_FX_STATS
uint64_t hoo_fx_fallbacks, hoo_fx_lanes;
#endif
#include "hoohash-fx.h"

// SafeComplexTransform(input) * v * 1234 for the batched kernel. Medium and
// Intermediate terms use the fixed-point path and return a bound *eb on the
// distance to the reference's double; every other case is the reference itself
// (same expressions, *eb = 0). The caller falls back to the exact kernel when a
// decision lies within the accumulated bound, so digests stay bit-exact.
static inline double hoo_heavy_term(double input, double v, double *eb)
{
    const double multiplier = 1234;
    const double tf1 = (input * COMPLEX_TRANSFORM_MULTIPLIER) / 8.0 - floor((input * COMPLEX_TRANSFORM_MULTIPLIER) / 8.0);
    const double tf2 = (input * COMPLEX_TRANSFORM_MULTIPLIER) / 4.0 - floor((input * COMPLEX_TRANSFORM_MULTIPLIER) / 4.0);
    double y, t;
    if (tf2 < 0.25)      y = input + (1 + tf2);
    else if (tf2 < 0.5)  y = input - (1 + tf2);
    else if (tf2 < 0.75) y = input * (1 + tf2);
    else                 y = input / (1 + tf2);
    *eb = 0.0;
    if (tf1 < 0.66 && y >= 1048576.0) {
        int64_t s, c;
        if (fx_sincos_big(y, &s, &c)) {
            const uint32_t kv = (uint32_t)v * 1234u;
            double r;
            if (tf1 < 0.33) {          // exp(s + c) * kv = e * kv * 2^(k-31)
                int k;
                r = (double)(fx_exp(s + c, &k) * kv) * ldexp(1.0, k - 31);
                *eb = r * ((FX_EXP_REL + 2.0 * FX_SC_ERR) * 1.0001 + 1e-15);
            } else {                   // sin^2 * kv, |s^2 - sin^2| <= 2 FX_SC_ERR + 2^-31
                const uint64_t as = (uint64_t)(s < 0 ? -s : s);
                r = (double)(((as * as + 0x40000000ull) >> 31) * kv) * 0x1p-31;
                *eb = (double)kv * (2.0 * FX_SC_ERR + 0x1p-30 + 1e-15);
            }
#ifdef HOO_FX_TEST_ERR   // test hook: inject HOO_FX_TEST_ERR x the reported bound
            r += HOO_FX_TEST_ERR * *eb;
#endif
            return r;
        }
    }
    if (tf1 < 0.33)      t = MediumComplexNonLinear(y);
    else if (tf1 < 0.66) t = IntermediateComplexNonLinear(y);
    else                 t = HighComplexNonLinear(y);
    if (isnan(t) || isinf(t)) t = SafeComplexTransform(input);
    return t * v * multiplier;
}
#endif

static inline hoo_vdf hoo_vbcast(double x)
{
    hoo_vdf r;
    for (int k = 0; k < HOO_LANES; k++)
        r[k] = x;
    return r;                        /* loop-invariant, hoisted out of the loop */
}

#if HOO_Q
#if !HOO_FX && defined(HOO_FX_STATS)
uint64_t hoo_fx_fallbacks, hoo_fx_lanes;
#endif
// Integer row accumulator: P = prod * 2^40 in int64 lanes. Only prod mod 1024 (the
// sw decisions) and floor(prod) leave the multiply, and every term is >= 0, so P
// is monotone and < 2^63 (prod < 2^23). Each term is the reference's own double,
// rounded to the 2^-40 grid (<= 1 unit per step). The reference's add roundings are
// <= 64 * ulp(prod) / 2 <= P * 2^-47, so a lane whose decision or row-end floor lies
// within e = (P >> 46) + 128 (+ fixed-point bound) falls back to the exact kernel.
static void HoohashMatrixMultiplicationVQ(double mat[64][64],
        const uint8_t hashBytes[HOO_LANES][HOOHASH_HASH_SIZE],
        uint8_t output[HOO_LANES][HOOHASH_HASH_SIZE], const uint64_t *nonce)
{
    double _ALIGN(64) vecT[64][HOO_LANES];
    typedef uint64_t hoo_vdu __attribute__((vector_size(HOO_LANES * 8)));   // P >= 0: logical shift vectorizes
    hoo_vdf hashXor, nonceMod;
    const double divider = 0.0001;
#if !HOO_FX
    const double multiplier = 1234;
#endif
#if !HOO_QTAB
    const hoo_vdf scale = hoo_vbcast(0x1p40);
#endif
    const hoo_vdf magic = hoo_vbcast(0x1.8p52);
    const hoo_vdi magic_i = (hoo_vdi)magic;
    const hoo_vdi m50 = (hoo_vdi)hoo_vbcast(0.0) + ((1ll << 50) - 1);
    const hoo_vdi m40 = (hoo_vdi)hoo_vbcast(0.0) + ((1ll << 40) - 1);
    const int64_t tq = (int64_t)(0.02 * 1024.0 * 0x1p40);   // exact: 1024 * 2^40 is a power of 2
    const hoo_vdi thr = m50 * 0 + tq, zero = m50 * 0;
    hoo_vdi P = zero, amb = zero;
    int64_t prodq[HOO_LANES][64];

#if HOO_QTAB
    // a[i][j] = (mat[i][j] * divider) * 2^40, per matrix: the cheap term t * 2^40 is then
    // a * vec, bit-identical (scaling by 2^40 is exact in either order).
    static __thread double _ALIGN(64) atab[64][64];
    static __thread const void *atab_mat;
    static __thread uint64_t atab_gen;
    const uint64_t gen = __atomic_load_n(&hoo_mat_gen, __ATOMIC_ACQUIRE);
    if (atab_mat != (const void *)mat || atab_gen != gen) {
        for (int i = 0; i < 64; i++)
            for (int j = 0; j < 64; j++)
                atab[i][j] = (mat[i][j] * divider) * 0x1p40;
        atab_mat = mat;
        atab_gen = gen;
    }
#endif

    for (int l = 0; l < HOO_LANES; l++) {
        uint32_t H[8] = {0};
        ConvertBytesToUint32Array(H, hashBytes[l]);
        hashXor[l] = (double)(H[0] ^ H[1] ^ H[2] ^ H[3] ^ H[4] ^ H[5] ^ H[6] ^ H[7]);
        nonceMod[l] = (double)(nonce[l] & 0xFF);
        for (int i = 0; i < 32; i++) {
            vecT[2 * i][l] = (double)(hashBytes[l][i] >> 4);
            vecT[2 * i + 1][l] = (double)(hashBytes[l][i] & 0x0F);
        }
    }

    // wide = d within Ew of the heavy region [0, thr] (mod 2^50): a superset of the
    // heavy lanes and of every ambiguity window, so one compare drives the branch and
    // the exact check runs per lane inside it. Ew >= e for any P < 2^63.
    const int64_t m50s = (1ll << 50) - 1, cE = (1ll << 17) + 128;
    hoo_vdi d = zero, wide = zero - 1;    // sw = 0 at the start: every lane takes the heavy step
    for (int i = 0; i < 64; i++) {
        hoo_vdi ebq = zero;               // fixed-point bound, 2^-40 units
        hoo_vdi Ew = zero + cE, lim = thr + 2 * Ew;
        P = zero;
        for (int j = 0; j < 64; j++) {
            const double mv = mat[i][j];
            const hoo_vdf vec = *(const hoo_vdf *)vecT[j];
            /* cheap term: the reference's double t * 2^40, rounded exactly (t < 2048) */
#if HOO_QTAB
            const hoo_vdf t = hoo_vbcast(atab[i][j]) * vec;
#else
            const hoo_vdf t = hoo_vbcast(mv) * divider * vec * scale;
#endif
            hoo_vdi next = P + ((hoo_vdi)(t + magic) - magic_i);
#ifdef HOO_Q_TEST_ERR   // test hook: HOO_Q_TEST_ERR grid units of error per cheap step
            next += HOO_Q_TEST_ERR;
#endif

            if (__builtin_expect(hoo_vany(wide), 0)) {
                const hoo_vdi mask = (d <= thr);
                hoo_vdi slow = next;
                for (int l = 0; l < HOO_LANES; l++) {
                    if (!wide[l]) continue;
                    // this step's decision (d from P, j > 0; j == 0 was checked at row end)
                    if (j > 0 && P[l] != 0) {
                        const int64_t e = (int64_t)((uint64_t)P[l] >> 46) + 128 + ebq[l], x = d[l];
                        if ((x >= tq - e && x <= tq + e) || x <= e || x >= m50s - e)
                            amb[l] = -1;
                    }
                    if (!mask[l]) continue;
                    slow[l] = P[l];
                    if (vecT[j][l] == 0.0) continue;
                    double input = (mv * hashXor[l] * vecT[j][l] + nonceMod[l]);
#if HOO_FX
                    double e;
                    double r = hoo_heavy_term(input, vecT[j][l], &e);
                    if (e != 0.0) {
                        ebq[l] += (int64_t)(e * 0x1p40) + 1;
                        Ew[l] = cE + ebq[l];
                        lim[l] = tq + 2 * Ew[l];
                    }
#else
                    double r = SafeComplexTransform(input) * vecT[j][l] * multiplier;
#endif
                    slow[l] = P[l] + (int64_t)(r * 0x1p40 + 0.5);   // r >= 0, < 2^17
                }
                next = (slow & mask) | (next & ~mask);
            }
            P = next;
            d = P & m50;
            wide = (((d + Ew) & m50) <= lim);
        }
        {   // the row's last decision (used by the next row) and the row-end floor
            const hoo_vdi e = (hoo_vdi)((hoo_vdu)P >> 46) + 128 + ebq, f = P & m40;
            amb |= (P != zero) & (((d >= thr - e) & (d <= thr + e)) | (d <= e) | (d >= m50 - e)
                                  | (f <= e) | (f >= m40 - e));
        }
        for (int l = 0; l < HOO_LANES; l++)
            prodq[l][i] = P[l];
    }

    for (int l = 0; l < HOO_LANES; l++) {
        uint8_t result[32];
        for (int i = 0; i < 64; i += 2)
            result[i / 2] = hashBytes[l][i / 2]
                ^ (uint8_t)(((uint64_t)(prodq[l][i] >> 40) + (uint64_t)(prodq[l][i + 1] >> 40)) & 0xFF);
        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, result, HOOHASH_HASH_SIZE);
        blake3_hasher_finalize(&hasher, output[l], HOOHASH_HASH_SIZE);
#ifdef HOO_FX_TEST_NOFALLBACK
        amb[l] = 0;
#endif
        if (amb[l]) {
            HoohashMatrixMultiplication(mat, hashBytes[l], output[l], nonce[l]);
#ifdef HOO_FX_STATS
            hoo_fx_fallbacks++;
#endif
        }
#ifdef HOO_FX_STATS
        hoo_fx_lanes++;
#endif
    }
}
#endif   /* HOO_Q */

static void HoohashMatrixMultiplicationV(double mat[64][64],
        const uint8_t hashBytes[HOO_LANES][HOOHASH_HASH_SIZE],
        uint8_t output[HOO_LANES][HOOHASH_HASH_SIZE], const uint64_t *nonce)
{
#if HOO_Q
    HoohashMatrixMultiplicationVQ(mat, hashBytes, output, nonce);
    return;
#endif
    double _ALIGN(64) vecT[64][HOO_LANES];    /* transposed: lanes contiguous per j */
    uint8_t vector[HOO_LANES][64];
    double product[HOO_LANES][64];
    hoo_vdf hashXor, nonceMod, sw;
    const double divider = 0.0001;
#if !HOO_FX
    const double multiplier = 1234;
#endif
    const hoo_vdf granularity = hoo_vbcast(1024.0);
    const hoo_vdf thresh      = hoo_vbcast(0.02);
#if HOO_FX
    // Per-row bound on |prod - reference prod| (fixed-point terms), plus slack for
    // the double adds rounding differently after a term differs (prod < 2^23).
    const hoo_vdf zero = hoo_vbcast(0.0), slack = hoo_vbcast(0x1p-21);
    const hoo_vdf b_lo = hoo_vbcast(0.02 * 1024.0), b_hi = hoo_vbcast(1024.0);
    hoo_vdi amb = (hoo_vdi)zero;
#endif

    for (int l = 0; l < HOO_LANES; l++) {
        uint32_t H[8] = {0};
        ConvertBytesToUint32Array(H, hashBytes[l]);
        hashXor[l] = (double)(H[0] ^ H[1] ^ H[2] ^ H[3] ^ H[4] ^ H[5] ^ H[6] ^ H[7]);
        nonceMod[l] = (double)(nonce[l] & 0xFF);
        sw[l] = 0.0;
        for (int i = 0; i < 32; i++) {
            vector[l][2 * i] = hashBytes[l][i] >> 4;
            vector[l][2 * i + 1] = hashBytes[l][i] & 0x0F;
        }
        for (int j = 0; j < 64; j++)
            vecT[j][l] = (double)vector[l][j];
    }

    for (int i = 0; i < 64; i++) {
        hoo_vdf prod = hoo_vbcast(0.0);
#if HOO_FX
        hoo_vdf eb = zero;
        int fx_row = 0;
#endif
        for (int j = 0; j < 64; j++) {
            const double mv = mat[i][j];
            const hoo_vdf m = hoo_vbcast(mv);
            const hoo_vdf vec = *(const hoo_vdf *)vecT[j];
            const hoo_vdi mask = (sw <= thresh);

            /* cheap path, all lanes: same expression -> same fusion as scalar */
            hoo_vdf next = prod + m * divider * vec;

            if (__builtin_expect(hoo_vany(mask), 0)) {
                /* expensive lanes: scalar libm, expression for expression as the
                   reference. Blend finished products, never intermediates. */
                hoo_vdf slow = next;
                for (int l = 0; l < HOO_LANES; l++) {
                    /* v == 0: next[l] = prod + 0.0 is already exact */
                    if (!mask[l] || vecT[j][l] == 0.0) continue;
                    double p = prod[l];
                    double input = (mv * hashXor[l] * vecT[j][l] + nonceMod[l]);
#if HOO_FX
                    double e;
                    p += hoo_heavy_term(input, vecT[j][l], &e);
                    if (e != 0.0) { eb[l] += e; fx_row = 1; }
#else
                    p += SafeComplexTransform(input) * vecT[j][l] * multiplier;
#endif
                    slow[l] = p;
                }
                next = (hoo_vdf)(((hoo_vdi)slow & mask) | ((hoo_vdi)next & ~mask));
            }

            prod = next;
            sw = prod / granularity - hoo_vfloor(prod / granularity);
#if HOO_FX
            if (fx_row) {   // sw <= 0.02 decision (and the mod-1024 wrap) within the bound
                const hoo_vdf d = sw * granularity, es = eb + slack;
                amb |= (eb > zero) & (((d >= b_lo - es) & (d <= b_lo + es)) | (d <= es) | (d >= b_hi - es));
            }
#endif
        }
#if HOO_FX
        if (fx_row) {       // row-end floor within the bound
            const hoo_vdf f = prod - hoo_vfloor(prod), es = eb + slack;
            amb |= (eb > zero) & ((f <= es) | (f >= hoo_vbcast(1.0) - es));
        }
#endif
        for (int l = 0; l < HOO_LANES; l++)
            product[l][i] = prod[l];
    }

    for (int l = 0; l < HOO_LANES; l++) {
        uint8_t scaledValues[32] = {0};
        uint8_t result[32] = {0};

        for (int i = 0; i < 64; i += 2) {
            uint64_t pval = (uint64_t)product[l][i] + (uint64_t)product[l][i + 1];
            scaledValues[i / 2] = (uint8_t)(pval & 0xFF);
        }
        for (int i = 0; i < 32; i++)
            result[i] = hashBytes[l][i] ^ scaledValues[i];

        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, result, HOOHASH_HASH_SIZE);
        blake3_hasher_finalize(&hasher, output[l], HOOHASH_HASH_SIZE);
#if HOO_FX
#ifdef HOO_FX_TEST_NOFALLBACK
        amb[l] = 0;
#endif
        if (amb[l]) {       // too close to call: the exact scalar kernel decides
            HoohashMatrixMultiplication(mat, hashBytes[l], output[l], nonce[l]);
#ifdef HOO_FX_STATS
            hoo_fx_fallbacks++;
#endif
        }
#ifdef HOO_FX_STATS
        hoo_fx_lanes++;
#endif
#endif
    }
}
#endif   /* HOO_SIMD */

#if HOO_LANES > 1

static void HoohashMatrixMultiplicationN(double mat[64][64],
        const uint8_t hashBytes[HOO_LANES][HOOHASH_HASH_SIZE],
        uint8_t output[HOO_LANES][HOOHASH_HASH_SIZE], const uint64_t *nonce)
{
    uint8_t vector[HOO_LANES][64];
    double product[HOO_LANES][64];
    double hashXor[HOO_LANES], nonceMod[HOO_LANES], sw[HOO_LANES];
    const double divider = 0.0001;
    const double multiplier = 1234;

    for (int l = 0; l < HOO_LANES; l++) {
        uint32_t H[8] = {0};
        ConvertBytesToUint32Array(H, hashBytes[l]);
        hashXor[l] = (double)(H[0] ^ H[1] ^ H[2] ^ H[3] ^ H[4] ^ H[5] ^ H[6] ^ H[7]);
        nonceMod[l] = (double)(nonce[l] & 0xFF);
        sw[l] = 0.0;
        for (int i = 0; i < 64; i++)
            product[l][i] = 0.0;
        for (int i = 0; i < 32; i++) {
            vector[l][2 * i] = hashBytes[l][i] >> 4;
            vector[l][2 * i + 1] = hashBytes[l][i] & 0x0F;
        }
    }

    for (int i = 0; i < 64; i++) {
        for (int j = 0; j < 64; j++) {
            const double m = mat[i][j];   /* shared by all lanes */
            for (int l = 0; l < HOO_LANES; l++) {
                if (sw[l] <= 0.02) {
                    if (vector[l][j]) {   /* v == 0 adds +0.0: skip */
                        double input = (m * hashXor[l] * (double)vector[l][j] + nonceMod[l]);
                        double output_val = SafeComplexTransform(input) * (double)vector[l][j] * multiplier;
                        product[l][i] += output_val;
                    }
                } else {
                    double output_val = m * divider * (double)vector[l][j];
                    product[l][i] += output_val;
                }
                sw[l] = TransformFactor(product[l][i]);
            }
        }
    }

    for (int l = 0; l < HOO_LANES; l++) {
        uint8_t scaledValues[32] = {0};
        uint8_t result[32] = {0};

        for (int i = 0; i < 64; i += 2) {
            uint64_t pval = (uint64_t)product[l][i] + (uint64_t)product[l][i + 1];
            scaledValues[i / 2] = (uint8_t)(pval & 0xFF);
        }
        for (int i = 0; i < 32; i++)
            result[i] = hashBytes[l][i] ^ scaledValues[i];

        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, result, HOOHASH_HASH_SIZE);
        blake3_hasher_finalize(&hasher, output[l], HOOHASH_HASH_SIZE);
    }
}
#endif   /* HOO_LANES > 1 */

// The two halves of the hash over an 80-byte header:
//   hoohash_matrix_gen()  JOB-CONSTANT -- matrixSeed = BLAKE3(header80 with nNonce
//     zeroed) -> 64x64 double matrix. Depends only on bytes 0..75 (the PePePoW
//     consensus change made the matrix nonce-independent), so scanhash builds it
//     once per call rather than once per nonce: ~22% of the per-nonce cost, and
//     bit-exact since it is the same values computed once instead of N times.
//   hoohashv110_core()    NONCE-DEPENDENT -- firstPass = BLAKE3(full header), then
//     the matrix multiply.
static void hoohash_matrix_gen(const uint8_t *data, double mat[64][64])
{
    blake3_hasher hasher;
    uint8_t matrixSeed[HOOHASH_HASH_SIZE];
    uint8_t masked_header[80] = {0};   /* nNonce (4B @ offset 76) stays zero */

    memcpy(masked_header, data, 76);

    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, masked_header, 80);
    blake3_hasher_finalize(&hasher, matrixSeed, HOOHASH_HASH_SIZE);

    generateHoohashMatrix(matrixSeed, mat);
}

// BLAKE3 of an 80-byte pre-image whose first `fixed` bytes (>= 64) repeat across
// calls: block 0 is compressed once per thread and reused while those bytes match.
// One chunk, so the CV stack is never used. -DHOO_B3PRE=0 hashes in full.
#ifndef HOO_B3PRE
#define HOO_B3PRE 1
#endif
static inline void hoo_blake3_80(const uint8_t *buf, size_t fixed, uint8_t out[HOOHASH_HASH_SIZE])
{
    blake3_hasher h;
#if HOO_B3PRE
    static __thread uint8_t pre[80];
    static __thread size_t pre_len;
    static __thread blake3_hasher snap;
    if (pre_len != fixed || memcmp(pre, buf, fixed)) {
        blake3_hasher_init(&snap);
        blake3_hasher_update(&snap, buf, fixed);
        memcpy(pre, buf, fixed);
        pre_len = fixed;
    }
    memcpy(&h, &snap, offsetof(blake3_hasher, cv_stack));
    blake3_hasher_update(&h, buf + fixed, 80 - fixed);
#else
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, buf, 80);
#endif
    blake3_hasher_finalize(&h, out, HOOHASH_HASH_SIZE);
}

static void hoohashv110_core(const uint8_t *data, double mat[64][64],
                             uint8_t output[HOOHASH_HASH_SIZE])
{
    blake3_hasher hasher;
    uint8_t firstPass[HOOHASH_HASH_SIZE];

    // First BLAKE3 pass on the full 80-byte header (nonce included).
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, data, 80);
    blake3_hasher_finalize(&hasher, firstPass, HOOHASH_HASH_SIZE);

    // Bitcoin/Dash-style header: nonce is 4 bytes at offset 76, little-endian.
    const uint64_t nonce = (uint64_t)read_uint32_le(data + 76);

    HoohashMatrixMultiplication(mat, firstPass, output, nonce);
}

#if HOO_LANES > 1
// HOO_LANES headers sharing one matrix (they differ only in nNonce, which the
// matrix seed masks away). Mirrors hoohashv110_core() per lane.
static void hoohashv110_core_lanes(const uint8_t data[HOO_LANES][80], double mat[64][64],
                                   uint8_t output[HOO_LANES][HOOHASH_HASH_SIZE])
{
    uint8_t firstPass[HOO_LANES][HOOHASH_HASH_SIZE];
    uint64_t nonce[HOO_LANES];

    for (int l = 0; l < HOO_LANES; l++) {
        hoo_blake3_80(data[l], 76, firstPass[l]);   // nonce is bytes 76..79
        nonce[l] = (uint64_t)read_uint32_le(data[l] + 76);
    }

#ifdef HOO_SIMD
    HoohashMatrixMultiplicationV(mat, firstPass, output, nonce);
#else
    HoohashMatrixMultiplicationN(mat, firstPass, output, nonce);
#endif
}
#endif   /* HOO_LANES > 1 */

// cpuminer entry point: `input` is the 80-byte serialized header. Standalone
// (self-test / gate->hash) path, so it pays for its own matrix.
int hoohashv110_hash( void *output, const void *input, int thr_id )
{
    double mat[64][64];

    (void)thr_id;
    hoohash_matrix_gen( (const uint8_t*)input, mat );
    hoohashv110_core( (const uint8_t*)input, mat, (uint8_t*)output );
    return 1;
}

// ---------------------------------------------------------------------------
// Known-answer self-test.
//
// sin/cos/exp arguments reach ~1e16, where libm argument reduction is not
// portable: the digest depends on the libm. PePe-core links OpenLibm 0.8.7 on
// every platform; glibc agrees on every real block checked so far, mingw-w64's
// libm does not, hence HOO_SIN/HOO_COS/HOO_EXP above.
//
// Vectors (hoohash-kat.h): [0] a synthetic anchor header, [1..3] real PePePoW
// mainnet blocks whose digest is the block hash. [1..3] are contraction-sensitive,
// so they also fail closed if FMA contraction creeps back in.
// Defines HOOHASH_KAT_COUNT, hoohashv110_kat_input[][80], _kat_expected[][32].
#include "hoohash-kat.h"

bool hoohashv110_self_test( void )
{
   for ( int v = 0; v < HOOHASH_KAT_COUNT; v++ )
   {
      uint8_t hash[32];
      hoohashv110_hash( hash, hoohashv110_kat_input[v], 0 );

      if ( memcmp( hash, hoohashv110_kat_expected[v], 32 ) != 0 )
      {
         char got[65], exp[65];
         for ( int i = 0; i < 32; i++ )
         {
            sprintf( got + i * 2, "%02x", hash[i] );
            sprintf( exp + i * 2, "%02x", hoohashv110_kat_expected[v][i] );
         }
         applog( LOG_ERR, "HoohashV110 self-test FAILED at vector %d "
                          "(FP/consensus mismatch)", v );
         applog( LOG_ERR, "  got:      %s", got );
         applog( LOG_ERR, "  expected: %s", exp );
         return false;
      }
   }

#if HOO_LANES > 1
   // The batched path scanhash uses must reproduce the scalar path byte for byte.
   // A few dozen hashes, and it catches a codegen divergence (e.g. different FMA
   // contraction in the wider loop) before a share is submitted.
   uint8_t hdr[HOO_LANES][80], want[HOO_LANES][32], got[HOO_LANES][32];
   double mat[64][64];

   for ( int g = 0; g < 4; g++ )
   {
      for ( int l = 0; l < HOO_LANES; l++ )
      {
         uint32_t n = 1 + g * HOO_LANES + l;
         memcpy( hdr[l], hoohashv110_kat_input[0], 80 );
         hdr[l][76] =   n         & 0xff;
         hdr[l][77] = ( n >>  8 ) & 0xff;
         hdr[l][78] = ( n >> 16 ) & 0xff;
         hdr[l][79] = ( n >> 24 ) & 0xff;
         hoohashv110_hash( want[l], hdr[l], 0 );
      }

      hoohash_matrix_gen( hdr[0], mat );          // lanes share bytes 0..75
      hoohashv110_core_lanes( (const uint8_t (*)[80])hdr, mat, got );

      for ( int l = 0; l < HOO_LANES; l++ )
         if ( memcmp( want[l], got[l], 32 ) != 0 )
         {
            applog( LOG_ERR, "HoohashV110 %d-way differential FAILED: group %d lane %d",
                    HOO_LANES, g, l );
            return false;
         }
   }

   applog( LOG_NOTICE,
           "HoohashV110 self-test PASSED (%d/%d KAT vectors + %d-way differential, %s)",
           HOOHASH_KAT_COUNT, HOOHASH_KAT_COUNT, HOO_LANES, HOO_LIBM_NAME );
#else
   applog( LOG_NOTICE, "HoohashV110 self-test PASSED (%d/%d KAT vectors, %s)",
           HOOHASH_KAT_COUNT, HOOHASH_KAT_COUNT, HOO_LIBM_NAME );
#endif
   return true;
}

// ---------------------------------------------------------------------------
// scanhash
//
// CONSENSUS byte order — VERIFIED against a real PePePoW block (height ~0x4734dd,
// 2026-06-28; see scratchpad/verify_block.c + fulltest_harness.c):
//   * Input:  be32enc the 19 header words + nonce. Combined with the standard
//     stratum work-builder (std_build_block_header), this reconstructs the
//     daemon's raw 80-byte serialization byte-for-byte (e.g. version word
//     0x00400020 -> bytes 00 40 00 20). The winning nonce only validates with
//     this exact input.
//   * Output: HoohashV110 (Hoosat/Kaspa-family) compares the digest as a
//     BIG-ENDIAN 256-bit number (byte 0 = MSB) — the OPPOSITE of Bitcoin's
//     reversed convention. cpuminer's valid_hash treats the digest as
//     little-endian uint32 words (word 7 = MSB), so we byte-REVERSE the digest
//     before valid_hash / submit. (Proven: the real block's winning nonce lands
//     under target only after this reversal; a tampered nonce fails.)
// ---------------------------------------------------------------------------
int scanhash_hoohashv110( struct work *work, uint32_t max_nonce,
                          uint64_t *hashes_done, struct thr_info *mythr )
{
   uint32_t _ALIGN(64) hashbe[8];
   uint32_t _ALIGN(64) edata[HOO_LANES][20];
   uint8_t  _ALIGN(64) digest[HOO_LANES][HOOHASH_HASH_SIZE];
   double   _ALIGN(64) mat[64][64];   // 32 KB, job-constant (see hoohash_matrix_gen)
   /* HOO_LANES == 1 keeps the plain scalar loop -- see the note above it. */
   uint32_t *pdata = work->data;
   uint32_t *ptarget = work->target;
   const uint32_t first_nonce = pdata[19];
   const uint32_t last_nonce = max_nonce - HOO_LANES;
   const uint32_t targ32 = ptarget[7];
   const int thr_id = mythr->id;
   uint32_t n = first_nonce;
   volatile uint8_t *restart = &( work_restart[thr_id].restart );
   const bool bench = opt_benchmark;

   for ( int i = 0; i < 19; i++ )
      be32enc( &edata[0][i], pdata[i] );
   for ( int l = 1; l < HOO_LANES; l++ )
      memcpy( edata[l], edata[0], 76 );

   // The matrix seed masks the nonce away, so the matrix is constant for this
   // entire nonce range -- build it once here, not once per nonce.
   hoohash_matrix_gen( (const uint8_t*)edata[0], mat );

   do
   {
      for ( int l = 0; l < HOO_LANES; l++ )
         be32enc( &edata[l][19], n + l );

#if HOO_LANES > 1
      hoohashv110_core_lanes( (const uint8_t (*)[80])edata, mat, digest );
#else
      hoohashv110_core( (const uint8_t*)edata[0], mat, digest[0] );
#endif

      for ( int l = 0; l < HOO_LANES; l++ )
      {
         // The digest is big-endian, so its most significant word is bytes 0..3.
         // valid_hash can only pass if that word is under target, so test it
         // before paying for the full byte reversal.
         if ( unlikely( be32dec( digest[l] ) <= targ32 ) )
         {
            // Big-endian digest -> little-endian words for cpuminer's comparator.
            for ( int i = 0; i < 32; i++ )
               ( (uint8_t*)hashbe )[i] = digest[l][31 - i];

            if ( valid_hash( hashbe, ptarget ) && !bench )
            {
               pdata[19] = n + l;
               submit_solution( work, hashbe, mythr );
            }
         }
      }
      n += HOO_LANES;
   } while ( n < last_nonce && !(*restart) );

   pdata[19] = n;
   *hashes_done = n - first_nonce;
   return 0;
}

bool register_hoohashv110_algo( algo_gate_t *gate )
{
   if ( !hoohashv110_self_test() )
   {
      applog( LOG_ERR, "HoohashV110 self-test failed" );
      return false;
   }
   gate->scanhash      = (void*)&scanhash_hoohashv110;
   gate->hash          = (void*)&hoohashv110_hash;
   gate->optimizations = SSE2_OPT | AVX2_OPT | NEON_OPT;
   // Plain 256-bit-output hash: standard Bitcoin difficulty scale (0xffff base).
   // (A 256.0 factor would make targetdiff 256x too easy -> pool rejects shares
   // as "low difficulty"; see the skydoge port notes.)
   opt_target_factor   = 1.0;
   return true;
}

// ---------------------------------------------------------------------------
// Hoosat Network (HTN), -a hoosat (HTND consensus/utils/pow/pow.go):
//   matrix = generateHoohashMatrix(prePow), prePow sent by the pool
//   pow    = MatrixMultiplication(matrix, BLAKE3(prePow|ts|32 zero|nonce), nonce)
// pow is compared little-endian, so unlike PEPEPOW it is neither reversed
// nor converted before the target check or the submit.
#include "hoosat-stratum.h"

// Defines HOOSAT_KAT_COUNT and hoosat_kat[]: real HTND mainnet vectors.
#include "hoohash-kat-htn.h"

// pd = work->data words 0..9 (prePow, ts); one digest per lane.
static void hoosat_hash_lanes( double mat[64][64], const uint32_t *pd,
                               const uint64_t nonce[HOO_LANES],
                               uint8_t out[HOO_LANES][HOOHASH_HASH_SIZE] )
{
   uint8_t buf[80], fp[HOO_LANES][HOOHASH_HASH_SIZE];

   memcpy( buf, pd, 32 );
   for ( int i = 0; i < 4; i++ )
   {
      buf[32 + i] = (uint8_t)( pd[HOOSAT_TS_WORD]     >> ( 8 * i ) );
      buf[36 + i] = (uint8_t)( pd[HOOSAT_TS_WORD + 1] >> ( 8 * i ) );
   }
   memset( buf + 40, 0, 32 );

   for ( int l = 0; l < HOO_LANES; l++ )
   {
      for ( int i = 0; i < 8; i++ )
         buf[72 + i] = (uint8_t)( nonce[l] >> ( 8 * i ) );
      hoo_blake3_80( buf, 72, fp[l] );   // nonce is bytes 72..79
   }

#if HOO_LANES == 1
   HoohashMatrixMultiplication( mat, fp[0], out[0], nonce[0] );
#elif defined(HOO_SIMD)
   HoohashMatrixMultiplicationV( mat, (const uint8_t (*)[HOOHASH_HASH_SIZE])fp, out, nonce );
#else
   HoohashMatrixMultiplicationN( mat, (const uint8_t (*)[HOOHASH_HASH_SIZE])fp, out, nonce );
#endif
}

static void hoosat_kat_data( uint32_t pd[10], int v )
{
   memcpy( pd, hoosat_kat[v].prepow, 32 );
   pd[HOOSAT_TS_WORD]     = (uint32_t)  hoosat_kat[v].ts;
   pd[HOOSAT_TS_WORD + 1] = (uint32_t)( (uint64_t)hoosat_kat[v].ts >> 32 );
}

bool hoosat_self_test( void )
{
   static double mat[64][64];   // 32 KB, registration only
   uint32_t pd[10];
   uint64_t nonce[HOO_LANES];
   uint8_t got[HOO_LANES][HOOHASH_HASH_SIZE];

   for ( int v = 0; v < HOOSAT_KAT_COUNT; v++ )
   {
      hoosat_kat_data( pd, v );
      generateHoohashMatrix( (const uint8_t*)pd, mat );
      for ( int l = 0; l < HOO_LANES; l++ )
         nonce[l] = hoosat_kat[v].nonce;
      hoosat_hash_lanes( mat, pd, nonce, got );
      for ( int l = 0; l < HOO_LANES; l++ )
         if ( memcmp( got[l], hoosat_kat[v].pow, 32 ) )
         {
            char g[65], e[65];
            for ( int i = 0; i < 32; i++ )
            {
               sprintf( g + 2*i, "%02x", got[l][i] );
               sprintf( e + 2*i, "%02x", hoosat_kat[v].pow[i] );
            }
            applog( LOG_ERR, "Hoosat self-test FAILED at vector %d lane %d "
                             "(FP/consensus mismatch)", v, l );
            applog( LOG_ERR, "  got:      %s", g );
            applog( LOG_ERR, "  expected: %s", e );
            return false;
         }
   }

   // Negative: one high nonce bit flipped must change the digest.
   hoosat_kat_data( pd, 0 );
   generateHoohashMatrix( (const uint8_t*)pd, mat );
   for ( int l = 0; l < HOO_LANES; l++ )
      nonce[l] = hoosat_kat[0].nonce ^ ( 1ULL << 40 );
   hoosat_hash_lanes( mat, pd, nonce, got );
   if ( !memcmp( got[0], hoosat_kat[0].pow, 32 ) )
   {
      applog( LOG_ERR, "Hoosat self-test FAILED: a flipped nonce bit kept the digest" );
      return false;
   }

#if HOO_LANES > 1
   // Batched vs scalar on distinct nonces >= 2^63.
   for ( int g = 0; g < 4; g++ )
   {
      uint8_t want[HOOHASH_HASH_SIZE];
      for ( int l = 0; l < HOO_LANES; l++ )
         nonce[l] = hoosat_kat[1].nonce + 0x100000001ULL * ( g * HOO_LANES + l + 1 );
      hoosat_hash_lanes( mat, pd, nonce, got );
      for ( int l = 0; l < HOO_LANES; l++ )
      {
         uint8_t buf[80], fp[HOOHASH_HASH_SIZE];
         blake3_hasher hasher;
         memcpy( buf, hoosat_kat[0].prepow, 32 );
         for ( int i = 0; i < 8; i++ )
         {
            buf[32 + i] = (uint8_t)( (uint64_t)hoosat_kat[0].ts >> ( 8 * i ) );
            buf[72 + i] = (uint8_t)( nonce[l] >> ( 8 * i ) );
         }
         memset( buf + 40, 0, 32 );
         blake3_hasher_init( &hasher );
         blake3_hasher_update( &hasher, buf, 80 );
         blake3_hasher_finalize( &hasher, fp, HOOHASH_HASH_SIZE );
         HoohashMatrixMultiplication( mat, fp, want, nonce[l] );
         if ( memcmp( want, got[l], 32 ) )
         {
            applog( LOG_ERR, "Hoosat %d-way differential FAILED: group %d lane %d",
                    HOO_LANES, g, l );
            return false;
         }
      }
   }
#endif

   applog( LOG_NOTICE, "Hoosat self-test PASSED (%d/%d HTND vectors, "
           "%d-way, %s)", HOOSAT_KAT_COUNT, HOOSAT_KAT_COUNT, HOO_LANES,
           HOO_LIBM_NAME );
   return true;
}

int scanhash_hoosat( struct work *work, uint32_t max_nonce,
                     uint64_t *hashes_done, struct thr_info *mythr )
{
   uint32_t _ALIGN(64) hash[8];
   uint8_t  _ALIGN(64) digest[HOO_LANES][HOOHASH_HASH_SIZE];
   double   _ALIGN(64) mat[64][64];   // 32 KB, job-constant
   uint64_t nonce[HOO_LANES];
   uint32_t *pdata = work->data;
   uint32_t *ptarget = work->target;
   const uint32_t first_nonce = pdata[19];
   const uint32_t last_nonce = max_nonce - HOO_LANES;
   const uint32_t targ32 = ptarget[7];
   const uint64_t hi = (uint64_t)pdata[HOOSAT_NONCE_HI] << 32;
   const int thr_id = mythr->id;
   uint32_t n = first_nonce;
   volatile uint8_t *restart = &( work_restart[thr_id].restart );
   const bool bench = opt_benchmark;

   // --benchmark: an all-zero prePow gives a zero matrix and a cheap path
   // (~2.7x too fast), so hash a real vector's job instead.
   if ( unlikely( bench && !work->hoosat_work ) )
      hoosat_kat_data( pdata, 0 );

   generateHoohashMatrix( (const uint8_t*)pdata, mat );

   do
   {
      for ( int l = 0; l < HOO_LANES; l++ )
         nonce[l] = hi | (uint32_t)( n + l );
      hoosat_hash_lanes( mat, pdata, nonce, digest );

      for ( int l = 0; l < HOO_LANES; l++ )
         // LE value: the most significant word is bytes 28..31.
         if ( unlikely( le32dec( digest[l] + 28 ) <= targ32 ) )
         {
            memcpy( hash, digest[l], 32 );
            if ( valid_hash( hash, ptarget ) && !bench )
            {
               pdata[19] = n + l;
               memcpy( work->hoosat_pow, digest[l], 32 );
               submit_solution( work, hash, mythr );
            }
         }
      n += HOO_LANES;
   } while ( n < last_nonce && !(*restart) );

   pdata[19] = n;
   *hashes_done = n - first_nonce;
   return 0;
}

bool register_hoosat_algo( algo_gate_t *gate )
{
   if ( !hoosat_self_test() )
   {
      applog( LOG_ERR, "Hoosat self-test failed" );
      return false;
   }
   gate->scanhash              = (void*)&scanhash_hoosat;
   gate->build_stratum_request = (void*)&hoosat_build_stratum_request;
   gate->optimizations         = SSE2_OPT | AVX2_OPT | NEON_OPT;
   // Target set exactly by hoosat_diff_to_target (2^224/diff).
   opt_target_factor           = 1.0;
   return true;
}
