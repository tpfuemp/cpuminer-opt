/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Written after fdcxhash.cpp of github.com/fdcx-chain/fdcx-hash (MPL-2.0),
 * itself Iron Fish's FishHash. Copyright (c) 2026 FearDC Team for the FDCX
 * changes there. See VENDOR.md. */

#include "fdcxhash.h"
#include "algo/blake3/blake3.h"

#include <string.h>

const uint8_t fdcx_seed[32] =
{ 0xcf, 0xde, 0x72, 0x9a, 0xae, 0x51, 0xeb, 0x6c,
  0xf3, 0xf1, 0x4a, 0x10, 0xaa, 0x7e, 0xa4, 0x82,
  0xbb, 0x31, 0x86, 0x80, 0xf6, 0xde, 0x7a, 0x58,
  0x7c, 0x95, 0x42, 0xcf, 0x64, 0x44, 0x0b, 0xb4 };

#define FNV_PRIME       0x01000193u
#define ITEM_PARENTS    512
#define ACCESSES        32
#define CACHE_ROUNDS    3

#define AI static inline __attribute__ ((always_inline))

/* All words are little endian, as is every platform this builds for. */
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "fdcxhash: big endian is not supported"
#endif

AI uint32_t fnv1( uint32_t u, uint32_t v ) { return ( u * FNV_PRIME ) ^ v; }

/* ---------------------------------------------------------------- keccak */

/* Keccak-512 with the original 0x01 padding. The shared keccak512 follows
 * hard_coded_eb and cannot be used. */

static const uint64_t keccak_rc[24] =
{
   0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
   0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
   0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
   0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
   0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
   0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
   0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
   0x8000000000008080, 0x0000000080000001, 0x8000000080008008
};

#define ROL64( x, n )  ( ( (x) << (n) ) | ( (x) >> ( 64 - (n) ) ) )

/* One body for one state in uint64_t and for several in a vector type. */
#define KECCAK_F1600( T, a ) \
do { \
   for ( int r_ = 0; r_ < 24; r_++ ) \
   { \
      T c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20]; \
      T c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21]; \
      T c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22]; \
      T c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23]; \
      T c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24]; \
      T d0 = c4 ^ ROL64( c1, 1 ), d1 = c0 ^ ROL64( c2, 1 ); \
      T d2 = c1 ^ ROL64( c3, 1 ), d3 = c2 ^ ROL64( c4, 1 ); \
      T d4 = c3 ^ ROL64( c0, 1 ); \
      T b0  = a[ 0] ^ d0,               b1  = ROL64( a[ 6] ^ d1, 44 ); \
      T b2  = ROL64( a[12] ^ d2, 43 ),  b3  = ROL64( a[18] ^ d3, 21 ); \
      T b4  = ROL64( a[24] ^ d4, 14 ),  b5  = ROL64( a[ 3] ^ d3, 28 ); \
      T b6  = ROL64( a[ 9] ^ d4, 20 ),  b7  = ROL64( a[10] ^ d0,  3 ); \
      T b8  = ROL64( a[16] ^ d1, 45 ),  b9  = ROL64( a[22] ^ d2, 61 ); \
      T b10 = ROL64( a[ 1] ^ d1,  1 ),  b11 = ROL64( a[ 7] ^ d2,  6 ); \
      T b12 = ROL64( a[13] ^ d3, 25 ),  b13 = ROL64( a[19] ^ d4,  8 ); \
      T b14 = ROL64( a[20] ^ d0, 18 ),  b15 = ROL64( a[ 4] ^ d4, 27 ); \
      T b16 = ROL64( a[ 5] ^ d0, 36 ),  b17 = ROL64( a[11] ^ d1, 10 ); \
      T b18 = ROL64( a[17] ^ d2, 15 ),  b19 = ROL64( a[23] ^ d3, 56 ); \
      T b20 = ROL64( a[ 2] ^ d2, 62 ),  b21 = ROL64( a[ 8] ^ d3, 55 ); \
      T b22 = ROL64( a[14] ^ d4, 39 ),  b23 = ROL64( a[15] ^ d0, 41 ); \
      T b24 = ROL64( a[21] ^ d1,  2 ); \
      a[ 0] = b0  ^ ( ~b1  & b2  ) ^ keccak_rc[ r_ ]; \
      a[ 1] = b1  ^ ( ~b2  & b3  );  a[ 2] = b2  ^ ( ~b3  & b4  ); \
      a[ 3] = b3  ^ ( ~b4  & b0  );  a[ 4] = b4  ^ ( ~b0  & b1  ); \
      a[ 5] = b5  ^ ( ~b6  & b7  );  a[ 6] = b6  ^ ( ~b7  & b8  ); \
      a[ 7] = b7  ^ ( ~b8  & b9  );  a[ 8] = b8  ^ ( ~b9  & b5  ); \
      a[ 9] = b9  ^ ( ~b5  & b6  );  a[10] = b10 ^ ( ~b11 & b12 ); \
      a[11] = b11 ^ ( ~b12 & b13 );  a[12] = b12 ^ ( ~b13 & b14 ); \
      a[13] = b13 ^ ( ~b14 & b10 );  a[14] = b14 ^ ( ~b10 & b11 ); \
      a[15] = b15 ^ ( ~b16 & b17 );  a[16] = b16 ^ ( ~b17 & b18 ); \
      a[17] = b17 ^ ( ~b18 & b19 );  a[18] = b18 ^ ( ~b19 & b15 ); \
      a[19] = b19 ^ ( ~b15 & b16 );  a[20] = b20 ^ ( ~b21 & b22 ); \
      a[21] = b21 ^ ( ~b22 & b23 );  a[22] = b22 ^ ( ~b23 & b24 ); \
      a[23] = b23 ^ ( ~b24 & b20 );  a[24] = b24 ^ ( ~b20 & b21 ); \
   } \
} while (0)

/* Keccak-512 of `words` 64-bit words, 4 or 8 (one 72-byte block). */
static void keccak512( uint64_t out[8], const uint64_t *in, int words )
{
   uint64_t a[25] = { 0 };
   memcpy( a, in, 8 * words );
   a[ words ] ^= 0x01;
   a[8] ^= 0x8000000000000000;
   KECCAK_F1600( uint64_t, a );
   memcpy( out, a, 64 );
}

/* Keccak-512 in place over n 64-byte items. */
#if defined(__AVX512F__)
#define KW 8
#elif defined(__AVX2__)
#define KW 4
#else
#define KW 1
#endif

static void keccak512_items( fdcx_h512 *it, int n )
{
#if KW > 1
   typedef uint64_t kv __attribute__ ((vector_size( 8 * KW )));
   for ( ; n >= KW; n -= KW, it += KW )
   {
      kv a[25];
      memset( a, 0, sizeof a );
      for ( int i = 0; i < 8; i++ )
         for ( int l = 0; l < KW; l++ ) a[i][l] = it[l].w64[i];
      a[8] = a[8] ^ 0x8000000000000001;
      KECCAK_F1600( kv, a );
      for ( int i = 0; i < 8; i++ )
         for ( int l = 0; l < KW; l++ ) it[l].w64[i] = a[i][l];
   }
#endif
   for ( ; n > 0; n--, it++ )
      keccak512( it->w64, it->w64, 8 );
}

/* ------------------------------------------------------ cache and dataset */

void fdcx_build_cache( fdcx_h512 *cache )
{
   uint64_t seed[4];
   memcpy( seed, fdcx_seed, 32 );
   keccak512( cache[0].w64, seed, 4 );
   for ( uint32_t i = 1; i < FDCX_CACHE_ITEMS; i++ )
      keccak512( cache[i].w64, cache[i-1].w64, 8 );

   for ( int q = 0; q < CACHE_ROUNDS; q++ )
      for ( uint32_t i = 0; i < FDCX_CACHE_ITEMS; i++ )
      {
         const fdcx_h512 *v = &cache[ cache[i].w32[0] % FDCX_CACHE_ITEMS ];
         const fdcx_h512 *w = &cache[ i ? i - 1 : FDCX_CACHE_ITEMS - 1 ];
         fdcx_h512 x;
         for ( int k = 0; k < 8; k++ ) x.w64[k] = v->w64[k] ^ w->w64[k];
         keccak512( cache[i].w64, x.w64, 8 );
      }
}

/* An item is two halves of 512 dependent cache reads. All halves advance
 * together and prefetch the next parent right after mixing. */
AI void build_items( const fdcx_h512 *cache, uint32_t first, fdcx_h1024 *out,
                     const int items )
{
   const int H = 2 * items;
   fdcx_h512 mix[ 2 * FDCX_BUILD_ITEMS ] __attribute__ ((aligned (64)));
   uint32_t p[ 2 * FDCX_BUILD_ITEMS ];
   const uint32_t s0 = 2 * first;

   for ( int k = 0; k < H; k++ )
   {
      mix[k] = cache[ ( s0 + k ) % FDCX_CACHE_ITEMS ];
      mix[k].w32[0] ^= s0 + k;
   }
   keccak512_items( mix, H );

#define PARENT( k, r ) \
   p[k] = fnv1( ( s0 + k ) ^ (r), mix[k].w32[ (r) & 15 ] ) % FDCX_CACHE_ITEMS; \
   __builtin_prefetch( &cache[ p[k] ] )

   for ( int k = 0; k < H; k++ ) { PARENT( k, 0 ); }
   for ( uint32_t r = 1; r <= ITEM_PARENTS; r++ )
      for ( int k = 0; k < H; k++ )
      {
         const fdcx_h512 *c = &cache[ p[k] ];
         for ( int j = 0; j < 16; j++ )
            mix[k].w32[j] = fnv1( mix[k].w32[j], c->w32[j] );
         if ( r < ITEM_PARENTS ) { PARENT( k, r ); }
      }
#undef PARENT
   keccak512_items( mix, H );
   memcpy( out, mix, items * sizeof *out );
}

void fdcx_build_items( const fdcx_h512 *cache, uint32_t first,
                       fdcx_h1024 out[ FDCX_BUILD_ITEMS ] )
{ build_items( cache, first, out, FDCX_BUILD_ITEMS ); }

static void build_item( const fdcx_h512 *cache, uint32_t n, fdcx_h1024 *out )
{ build_items( cache, n, out, 1 ); }

/* ----------------------------------------------------------------- kernel */

AI void mix_round( fdcx_h1024 *restrict m, const fdcx_h1024 *restrict f0,
                   const fdcx_h1024 *restrict f1, const fdcx_h1024 *restrict f2 )
{
   fdcx_h1024 a, b;
   for ( int j = 0; j < 32; j++ )
      a.w32[j] = fnv1( m->w32[j], f1->w32[j] );
   for ( int j = 0; j < 16; j++ )
      b.w64[j] = m->w64[j] ^ f2->w64[j];
   for ( int j = 0; j < 16; j++ )
      m->w64[j] = f0->w64[j] * a.w64[j] + b.w64[j];
}

AI void mix_fold( uint32_t out[8], const fdcx_h1024 *m )
{
   for ( int i = 0; i < 8; i++ )
      out[i] = fnv1( fnv1( fnv1( m->w32[4*i], m->w32[4*i+1] ),
                           m->w32[4*i+2] ), m->w32[4*i+3] );
}

void fdcx_hash( uint8_t out[32], const void *in, size_t len,
                const fdcx_h512 *cache, const fdcx_h1024 *dataset )
{
   struct { fdcx_h512 seed; uint32_t fold[8]; } fin;
   fdcx_h1024 m, it[3];
   blake3_hasher h;

   blake3_hasher_init( &h );
   blake3_hasher_update( &h, in, len );
   blake3_hasher_finalize( &h, fin.seed.b, 64 );
   m.h[0] = m.h[1] = fin.seed;

   for ( int i = 0; i < ACCESSES; i++ )
   {
      for ( int k = 0; k < 3; k++ )
      {
         const uint32_t p = m.w32[ 4*k ] % FDCX_DATASET_ITEMS;
         if ( dataset )
            it[k] = dataset[p];
         else
            build_item( cache, p, &it[k] );
      }
      mix_round( &m, &it[0], &it[1], &it[2] );
   }
   mix_fold( fin.fold, &m );

   blake3_hasher_init( &h );
   blake3_hasher_update( &h, &fin, 96 );
   blake3_hasher_finalize( &h, out, 32 );
}

/* ------------------------------------------------------------ BLAKE3 lanes */

typedef uint32_t bv __attribute__ ((vector_size( 4 * FDCX_LANES )));

enum { B3_CHUNK_START = 1, B3_CHUNK_END = 2, B3_ROOT = 8 };

static const uint32_t b3_iv[8] =
{ 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };

static const uint8_t b3_perm[7][16] =
{
   {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
   {  2,  6,  3, 10,  7,  0,  4, 13,  1, 11, 12,  5,  9, 14, 15,  8 },
   {  3,  4, 10, 12, 13,  2,  7, 14,  6,  5,  9,  0, 11, 15,  8,  1 },
   { 10,  7, 12,  9, 14,  3, 13, 15,  4,  0, 11,  2,  5,  8,  1,  6 },
   { 12, 13,  9, 11, 15, 10, 14,  8,  7,  2,  5,  3,  0,  1,  6,  4 },
   {  9, 14, 11,  5,  8, 12, 15,  1, 13,  3,  0, 10,  2,  6,  4,  7 },
   { 11, 15,  5,  0,  1,  9,  8,  6, 14, 10,  2, 12,  3,  4,  7, 13 }
};

#define ROR32( x, n )  ( ( (x) >> (n) ) | ( (x) << ( 32 - (n) ) ) )
#define B3_G( a, b, c, d, x, y ) \
do { \
   v[a] = v[a] + v[b] + (x);  v[d] = v[d] ^ v[a];  v[d] = ROR32( v[d], 16 ); \
   v[c] = v[c] + v[d];        v[b] = v[b] ^ v[c];  v[b] = ROR32( v[b], 12 ); \
   v[a] = v[a] + v[b] + (y);  v[d] = v[d] ^ v[a];  v[d] = ROR32( v[d], 8 ); \
   v[c] = v[c] + v[d];        v[b] = v[b] ^ v[c];  v[b] = ROR32( v[b], 7 ); \
} while (0)

AI bv bv_set1( uint32_t x ) { return x - (bv){ 0 }; }

/* One compression per lane. out[0..7] is the chaining value or the first 32
 * output bytes; full also gives out[8..15], the rest of a 64-byte output. */
AI void b3_compress( bv *out, const bv cv[8], const bv m[16], uint32_t len,
                     uint32_t flags, bool full )
{
   bv v[16];
   for ( int i = 0; i < 8; i++ ) v[i] = cv[i];
   for ( int i = 0; i < 4; i++ ) v[ 8 + i ] = bv_set1( b3_iv[i] );
   v[12] = v[13] = bv_set1( 0 );
   v[14] = bv_set1( len );
   v[15] = bv_set1( flags );
#pragma GCC unroll 7
   for ( int r = 0; r < 7; r++ )
   {
      const uint8_t *s = b3_perm[r];
      B3_G( 0, 4,  8, 12, m[ s[ 0] ], m[ s[ 1] ] );
      B3_G( 1, 5,  9, 13, m[ s[ 2] ], m[ s[ 3] ] );
      B3_G( 2, 6, 10, 14, m[ s[ 4] ], m[ s[ 5] ] );
      B3_G( 3, 7, 11, 15, m[ s[ 6] ], m[ s[ 7] ] );
      B3_G( 0, 5, 10, 15, m[ s[ 8] ], m[ s[ 9] ] );
      B3_G( 1, 6, 11, 12, m[ s[10] ], m[ s[11] ] );
      B3_G( 2, 7,  8, 13, m[ s[12] ], m[ s[13] ] );
      B3_G( 3, 4,  9, 14, m[ s[14] ], m[ s[15] ] );
   }
   if ( full )
      for ( int i = 0; i < 8; i++ ) out[ 8 + i ] = v[ 8 + i ] ^ cv[i];
   for ( int i = 0; i < 8; i++ ) out[i] = v[i] ^ v[ 8 + i ];
}

/* ------------------------------------------------------------------ lanes */

void fdcx_prehash( uint32_t mid[8], const uint8_t header[80] )
{
   uint32_t w[16];
   bv m[16], cv[8], out[8];
   memcpy( w, header, 64 );
   for ( int i = 0; i < 16; i++ ) m[i] = bv_set1( w[i] );
   for ( int i = 0; i < 8; i++ )  cv[i] = bv_set1( b3_iv[i] );
   b3_compress( out, cv, m, 64, B3_CHUNK_START, false );
   for ( int i = 0; i < 8; i++ )  mid[i] = out[i][0];
}

void fdcx_hash_lanes( uint32_t out[ FDCX_LANES ][8], const uint32_t mid[8],
                      const uint8_t header[80], uint32_t nonce,
                      const fdcx_h1024 *dataset )
{
   fdcx_h1024 mix[ FDCX_LANES ] __attribute__ ((aligned (64)));
   uint32_t   p[ FDCX_LANES ][3];
   uint32_t   tail[3];
   bv         m[16], cv[8], seed[16], r[8];

   memcpy( tail, header + 64, 12 );
   for ( int i = 0; i < 3; i++ )  m[i] = bv_set1( tail[i] );
   /* header bytes 76..79 hold the nonce as a little endian word */
   for ( int l = 0; l < FDCX_LANES; l++ )  m[3][l] = nonce + l;
   for ( int i = 4; i < 16; i++ ) m[i] = bv_set1( 0 );
   for ( int i = 0; i < 8; i++ )  cv[i] = bv_set1( mid[i] );
   b3_compress( seed, cv, m, 16, B3_CHUNK_END | B3_ROOT, true );

   for ( int l = 0; l < FDCX_LANES; l++ )
      for ( int i = 0; i < 16; i++ )
         mix[l].w32[i] = mix[l].w32[ 16 + i ] = seed[i][l];

#define FETCH( l ) \
   for ( int k = 0; k < 3; k++ ) \
   { \
      p[l][k] = mix[l].w32[ 4*k ] % FDCX_DATASET_ITEMS; \
      __builtin_prefetch( dataset[ p[l][k] ].b, 0, FDCX_PREFETCH ); \
      __builtin_prefetch( dataset[ p[l][k] ].b + 64, 0, FDCX_PREFETCH ); \
   }

   for ( int l = 0; l < FDCX_LANES; l++ ) { FETCH( l ) }
   for ( int i = 0; i < ACCESSES; i++ )
      for ( int l = 0; l < FDCX_LANES; l++ )
      {
         mix_round( &mix[l], &dataset[ p[l][0] ], &dataset[ p[l][1] ],
                    &dataset[ p[l][2] ] );
         if ( i < ACCESSES - 1 ) { FETCH( l ) }
      }
#undef FETCH

   for ( int i = 0; i < 8; i++ )  cv[i] = bv_set1( b3_iv[i] );
   b3_compress( r, cv, seed, 64, B3_CHUNK_START, false );
   for ( int l = 0; l < FDCX_LANES; l++ )
   {
      uint32_t f[8];
      mix_fold( f, &mix[l] );
      for ( int i = 0; i < 8; i++ ) m[i][l] = f[i];
   }
   for ( int i = 8; i < 16; i++ ) m[i] = bv_set1( 0 );
   b3_compress( cv, r, m, 32, B3_CHUNK_END | B3_ROOT, false );
   for ( int l = 0; l < FDCX_LANES; l++ )
      for ( int i = 0; i < 8; i++ ) out[l][i] = cv[i][l];
}
