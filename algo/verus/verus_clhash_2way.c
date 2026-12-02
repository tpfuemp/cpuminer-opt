/* Two nonces' clhash, the 32 iterations interleaved so one lane's stalls are
 * filled with the other lane's work. Body #included from verus_clhash_iter.h,
 * shared verbatim with the single-lane path. Enabled by VRS_LANES in
 * verus-gate.c, which carries the measurements. */
#include "verus-simd.h"
#if defined(VERUS_HAVE_SIMD)

#include "verus_clhash.h"
#include <string.h>

/* v23 is a literal in both wrappers below: 2.2 and 2.3 each get their own
 * loop with no per-round branch. */
static inline __attribute__((always_inline))
void verusclhash_2way_loop( void *random0, const unsigned char buf0[64],
                            void *random1, const unsigned char buf1[64],
                            uint64_t keymask,
                            uint32_t *fixrand0, uint32_t *fixrandex0,
                            u128 *g_prand0, u128 *g_prandex0,
                            uint32_t *fixrand1, uint32_t *fixrandex1,
                            u128 *g_prand1, u128 *g_prandex1,
                            uint64_t out[2], const bool v23 )
{
   __m128i *rs0 = (__m128i*)random0;
   __m128i *rs1 = (__m128i*)random1;
   const __m128i *b0 = (const __m128i*)buf0;
   const __m128i *b1 = (const __m128i*)buf1;

   const __m128i pbuf_copy0[4] = { _mm_xor_si128( b0[0], b0[2] ),
                                   _mm_xor_si128( b0[1], b0[3] ), b0[2], b0[3] };
   const __m128i pbuf_copy1[4] = { _mm_xor_si128( b1[0], b1[2] ),
                                   _mm_xor_si128( b1[1], b1[3] ), b1[2], b1[3] };
   /* 2.3 step lane pairs, see verus_clhash_iter.h */
   const __m128i x03_0 = _mm_xor_si128( pbuf_copy0[0], pbuf_copy0[3] );
   const __m128i x12_0 = _mm_xor_si128( pbuf_copy0[1], pbuf_copy0[2] );
   const __m128i x03_1 = _mm_xor_si128( pbuf_copy1[0], pbuf_copy1[3] );
   const __m128i x12_1 = _mm_xor_si128( pbuf_copy1[1], pbuf_copy1[2] );

   __m128i acc0 = _mm_load_si128( rs0 + ( keymask + 2 ) );
   __m128i acc1 = _mm_load_si128( rs1 + ( keymask + 2 ) );

   /* each block supplies the names verus_clhash_iter.h reads, as plain locals */
   for ( int64_t i = 0; i < 32; i++ )
   {
      {
         __m128i *randomsource     = rs0;
         const uint64_t keyMask    = keymask;
         const __m128i *pbuf_copy  = pbuf_copy0;
         const __m128i x03         = x03_0;
         const __m128i x12         = x12_0;
         uint32_t *fixrand         = fixrand0;
         uint32_t *fixrandex       = fixrandex0;
         u128 *g_prand             = g_prand0;
         u128 *g_prandex           = g_prandex0;
         __m128i acc               = acc0;
#        include "verus_clhash_iter.h"
         acc0 = acc;
      }
      {
         __m128i *randomsource     = rs1;
         const uint64_t keyMask    = keymask;
         const __m128i *pbuf_copy  = pbuf_copy1;
         const __m128i x03         = x03_1;
         const __m128i x12         = x12_1;
         uint32_t *fixrand         = fixrand1;
         uint32_t *fixrandex       = fixrandex1;
         u128 *g_prand             = g_prand1;
         u128 *g_prandex           = g_prandex1;
         __m128i acc               = acc1;
#        include "verus_clhash_iter.h"
         acc1 = acc;
      }
   }

   out[0] = precompReduction64( _mm_xor_si128( acc0, lazyLengthHash( 1024, 64 ) ) );
   out[1] = precompReduction64( _mm_xor_si128( acc1, lazyLengthHash( 1024, 64 ) ) );
}

void verusclhash_2way( void *random0, const unsigned char buf0[64],
                       void *random1, const unsigned char buf1[64],
                       uint64_t keymask,
                       uint32_t *fixrand0, uint32_t *fixrandex0,
                       u128 *g_prand0, u128 *g_prandex0,
                       uint32_t *fixrand1, uint32_t *fixrandex1,
                       u128 *g_prand1, u128 *g_prandex1,
                       uint64_t out[2] )
{
   verusclhash_2way_loop( random0, buf0, random1, buf1, keymask,
                          fixrand0, fixrandex0, g_prand0, g_prandex0,
                          fixrand1, fixrandex1, g_prand1, g_prandex1, out, false );
}

void verusclhash_2way_v2_3( void *random0, const unsigned char buf0[64],
                            void *random1, const unsigned char buf1[64],
                            uint64_t keymask,
                            uint32_t *fixrand0, uint32_t *fixrandex0,
                            u128 *g_prand0, u128 *g_prandex0,
                            uint32_t *fixrand1, uint32_t *fixrandex1,
                            u128 *g_prand1, u128 *g_prandex1,
                            uint64_t out[2] )
{
   verusclhash_2way_loop( random0, buf0, random1, buf1, keymask,
                          fixrand0, fixrandex0, g_prand0, g_prandex0,
                          fixrand1, fixrandex1, g_prand1, g_prandex1, out, true );
}

#endif /* VERUS_HAVE_SIMD */
