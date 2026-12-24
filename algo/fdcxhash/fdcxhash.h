#ifndef FDCXHASH_H__
#define FDCXHASH_H__ 1

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* FDCXHash, the PoW of FearDC (FDCX): FishHash with its own cache seed. */

#define FDCX_CACHE_ITEMS    1179641u
#define FDCX_DATASET_ITEMS  37748717u

typedef union { uint64_t w64[ 8]; uint32_t w32[16]; uint8_t b[ 64]; } fdcx_h512;
typedef union { uint64_t w64[16]; uint32_t w32[32]; uint8_t b[128];
                fdcx_h512 h[2]; } fdcx_h1024;

#define FDCX_CACHE_BYTES    ( (size_t)FDCX_CACHE_ITEMS * sizeof(fdcx_h512) )
#define FDCX_DATASET_BYTES  ( (uint64_t)FDCX_DATASET_ITEMS * sizeof(fdcx_h1024) )

/* Nonces hashed together, one BLAKE3 vector lane each. */
#ifndef FDCX_LANES
#if defined(__AVX2__)
#define FDCX_LANES 8
#else
#define FDCX_LANES 4
#endif
#endif

/* Dataset items built together, the fastest batch per platform. */
#ifndef FDCX_BUILD_ITEMS
#if defined(__x86_64__)
#define FDCX_BUILD_ITEMS 32
#else
#define FDCX_BUILD_ITEMS 8
#endif
#endif

/* Prefetch locality: 0 is faster on Rocket Lake, slower on Kaby Lake. */
#ifndef FDCX_PREFETCH
#if defined(__AVX512F__)
#define FDCX_PREFETCH 0
#else
#define FDCX_PREFETCH 3
#endif
#endif

extern const uint8_t fdcx_seed[32];

void fdcx_build_cache( fdcx_h512 *cache );
void fdcx_build_items( const fdcx_h512 *cache, uint32_t first,
                       fdcx_h1024 out[ FDCX_BUILD_ITEMS ] );

/* One hash. dataset == NULL computes the items from the cache (slow). */
void fdcx_hash( uint8_t out[32], const void *in, size_t len,
                const fdcx_h512 *cache, const fdcx_h1024 *dataset );

/* BLAKE3 state after the first 64 header bytes, constant for a job. */
void fdcx_prehash( uint32_t mid[8], const uint8_t header[80] );
/* FDCX_LANES hashes of the header with nonce, nonce + 1, ... */
void fdcx_hash_lanes( uint32_t out[ FDCX_LANES ][8], const uint32_t mid[8],
                      const uint8_t header[80], uint32_t nonce,
                      const fdcx_h1024 *dataset );

#endif
