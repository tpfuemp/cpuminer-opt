// Fixed-point sin/cos/exp for the HoohashV110 heavy term, with error bounds.
// Payne-Hanek reduction (one 96-bit 4/pi window per exponent), Q31 Taylor sin/cos,
// exp via a 2^(i/64) table and a degree-5 polynomial. Q32 = u32 * 2^-32 in [0,1),
// Q31 = value * 2^-31. Integer only: no rounding mode or libm dependence.
#ifndef HOOHASH_FX_H__
#define HOOHASH_FX_H__
#include <stdint.h>
#include <string.h>
#include "hoohash-fx-consts.h"

// Max |fixed sin/cos - true| incl. reduction truncation, and max relative error of
// fx_exp, both measured exhaustively over their fixed-point domains and rounded up.
#define FX_SC_ERR  1.0e-9
#define FX_EXP_REL 1.5e-9

static inline uint32_t fx_mh(uint32_t a, uint32_t b)   // round(a*b / 2^32)
{
   return (uint32_t)(((uint64_t)a * b + 0x80000000ull) >> 32);
}

// round(p * x / 2^32) for signed p, |p| <= 2^31 (one 64-bit multiply)
static inline int64_t fx_smh(int64_t p, uint32_t x)
{
   return (p * (int64_t)x + 0x80000000ll) >> 32;
}

// sin/cos of t = u * pi/4, u in Q32 [0,1). Results in Q31 (C may be exactly 2^31).
// Taylor through t^11 / t^12, Horner in t^2 with folded signed Q31 coefficients.
static inline void fx_sincos_q32(uint32_t u, uint32_t *S, uint32_t *C)
{
   const uint32_t t = fx_mh(u, FX_PI4_Q32);
   const uint32_t t2 = fx_mh(t, t);
   int64_t a = FX_SIN_C5;
   a = FX_SIN_C4 + fx_smh(a, t2);
   a = FX_SIN_C3 + fx_smh(a, t2);
   a = FX_SIN_C2 + fx_smh(a, t2);
   a = FX_SIN_C1 + fx_smh(a, t2);
   a = FX_SIN_C0 + fx_smh(a, t2);
   *S = (uint32_t)fx_smh(a, t);
   int64_t b = FX_COS_C6;
   b = FX_COS_C5 + fx_smh(b, t2);
   b = FX_COS_C4 + fx_smh(b, t2);
   b = FX_COS_C3 + fx_smh(b, t2);
   b = FX_COS_C2 + fx_smh(b, t2);
   b = FX_COS_C1 + fx_smh(b, t2);
   *C = (uint32_t)(FX_COS_C0 + fx_smh(b, t2));
}

// y = m * 2^(ex-52), y > 0, ex in [FX_EXP_LO, FX_EXP_HI]. sin(y), cos(y) in signed Q31.
// Returns 0 outside the table or on the octant edge (f == 0, odd j).
static inline int fx_sincos_big(double y, int64_t *s, int64_t *c)
{
   uint64_t bits;
   memcpy(&bits, &y, 8);
   const int ex = (int)(bits >> 52) - 1023;
   if (ex < FX_EXP_LO || ex > FX_EXP_HI) return 0;
   const uint64_t m = (bits & 0xFFFFFFFFFFFFFull) | (1ull << 52);
   const uint32_t m0 = (uint32_t)m, m1 = (uint32_t)(m >> 32);
   const uint32_t *w = c_fx_w[ex - FX_EXP_LO];
   const uint64_t p00 = (uint64_t)m0 * w[0], p01 = (uint64_t)m0 * w[1], p10 = (uint64_t)m1 * w[0];
   const uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
   const uint32_t top = (uint32_t)(p01 >> 32) + (uint32_t)(p10 >> 32) + m0 * w[2] + m1 * w[1]
                      + (uint32_t)(mid >> 32);
   uint32_t j = top >> 29;
   const uint32_t f = (top << 3) | ((uint32_t)mid >> 29);
   uint32_t u; int neg = 0;
   if (j & 1) {
      if (f == 0) return 0;
      u = 0u - f; neg = 1; j = (j + 1) & 7;
   } else u = f;
   uint32_t S, C;
   fx_sincos_q32(u, &S, &C);
   const int64_t sr = neg ? -(int64_t)S : (int64_t)S, cr = (int64_t)C;
   switch (j) {
   case 0:  *s = sr;  *c = cr;  break;
   case 2:  *s = cr;  *c = -sr; break;
   case 4:  *s = -sr; *c = -cr; break;
   default: *s = -cr; *c = sr;  break;
   }
   return 1;
}

// exp(z), z signed Q31 (|z| <= ~1.42). Returns e (Q31, in [1, 2.03)) and k: exp = e * 2^k.
// z * log2(e) = k + i/64 + h: 2^(i/64) from the table times 2^h.
static inline uint64_t fx_exp(int64_t z, int *k)
{
   const int64_t w = (z * (int64_t)FX_LOG2E_Q30) >> 30;
   *k = (int)(w >> 31);
   const uint32_t g = (uint32_t)(w & 0x7FFFFFFF);
   const uint32_t i = g >> 25;
   const uint32_t h = (g & 0x1FFFFFFu) << 1;
   // 2^h, h in [0, 2^-6): degree-4 Horner with ln2^k / k! folded into the coefficients
   int64_t a = FX_EXP2_C4;
   a = FX_EXP2_C3 + fx_smh(a, h);
   a = FX_EXP2_C2 + fx_smh(a, h);
   a = FX_EXP2_C1 + fx_smh(a, h);
   a = FX_EXP2_C0 + fx_smh(a, h);
   return ((uint64_t)c_fx_exp2[i] * a + 0x40000000ull) >> 31;
}

#endif
