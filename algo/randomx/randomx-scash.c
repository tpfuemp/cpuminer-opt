/* RandomX for Scash: a bitcoin-style chain, so none of the Monero wire applies.
 *
 *   header112  = 80-byte block header || 32 zero bytes (the hashRandomX field)
 *   rx         = RandomX( header112 )
 *   commitment = blake2b-256( header112 || rx )      <- compared with the target
 *   key        = sha256d( "Scash/RandomX/Epoch/<nTime / 604800>" )
 *
 * Work arrives over the bitcoin stratum with the nonce at the usual word 19. The
 * dataset key is not on the wire: it follows from nTime and changes weekly.
 *
 * Consensus source: src/pow.cpp and src/kernel/chainparams.cpp of the commit
 * named in config/scash.h.
 */

#include <stdio.h>
#include <string.h>

#include "miner.h"
#include "algo-gate-api.h"
#include "randomx-gate.h"
#include "randomx-core.h"
#include "algo/sha/sha256d.h"

#define SCASH_HEADER_LEN      112
#define SCASH_EPOCH_SECONDS   ( 7 * 24 * 60 * 60 )

static void scash_seed( unsigned char seed[32], uint32_t ntime )
{
   char s[48];
   const int len = snprintf( s, sizeof s, "Scash/RandomX/Epoch/%u",
                             (unsigned)( ntime / SCASH_EPOCH_SECONDS ) );
   sha256d( seed, s, len );
}

void rx_scash_job_seed( unsigned char seed[32], const unsigned char *ntime )
{
   /* mining.notify sends ntime as big endian hex. */
   scash_seed( seed, be32dec( ntime ) );
}

/* work->data[17] holds nTime byte-swapped; see std_build_block_header. */
static inline uint32_t scash_work_ntime( const struct work *work )
{
   return bswap_32( work->data[ STD_NTIME_INDEX ] );
}

int scanhash_randomx_scash( struct work *work, uint32_t max_nonce,
                            uint64_t *hashes_done, struct thr_info *mythr )
{
   const int thr_id = mythr->id;
   uint32_t *pdata = work->data;
   /* `header` belongs to the hash in flight, `next` to the one being started. */
   uint32_t header[ SCASH_HEADER_LEN / 4 ] __attribute__ ((aligned (16)));
   uint32_t next  [ SCASH_HEADER_LEN / 4 ] __attribute__ ((aligned (16)));
   unsigned char hash[32]       __attribute__ ((aligned (16)));
   unsigned char commitment[32] __attribute__ ((aligned (16)));
   unsigned char seed[32];
   randomx_vm *vm;
   uint32_t n = pdata[ STD_NONCE_INDEX ];
   uint64_t done = 0;
   bool found = false;

   *hashes_done = 0;
   scash_seed( seed, scash_work_ntime( work ) );

   if ( opt_benchmark && !thr_id && !rx_seed_update( seed ) )
   {
      applog( LOG_ERR, "%s: could not build the benchmark dataset",
              algo_names[ opt_algo ] );
      usleep( 100000 );
      return 0;
   }

   /* Checked without the read lock; see rx_reseed_pending in randomx-vm.c. */
   if ( unlikely( rx_reseed_is_pending() ) )
   {
      usleep( 5000 );
      return 0;
   }

   rx_read_lock();

   /* Around the weekly key change a thread can still hold work of the old
    * epoch. Against the new dataset it would only yield wrong hashes. */
   vm = rx_seed_is_current( seed ) ? rx_vm_get( thr_id ) : NULL;
   if ( !vm )
   {
      rx_read_unlock();
      usleep( 20000 );
      return 0;
   }

   for ( int i = 0; i < STD_NONCE_INDEX; i++ )
      be32enc( header + i, pdata[i] );
   memset( header + STD_NONCE_INDEX, 0,
           sizeof header - STD_NONCE_INDEX * sizeof *header );
   memcpy( next, header, sizeof next );

   /* Batched: calculate_hash_next returns the digest of the PREVIOUS input. */
   be32enc( header + STD_NONCE_INDEX, n );
   rx_core->calculate_hash_first( vm, header, SCASH_HEADER_LEN );

   for ( ;; )
   {
      const bool last = n + 1 >= max_nonce || work_restart[ thr_id ].restart;

      if ( last )
         rx_core->calculate_hash_last( vm, hash );
      else
      {
         be32enc( next + STD_NONCE_INDEX, n + 1 );
         rx_core->calculate_hash_next( vm, next, SCASH_HEADER_LEN, hash );
      }
      done++;

      randomx_calculate_commitment( header, SCASH_HEADER_LEN, hash,
                                    commitment );
      if ( unlikely( valid_hash( commitment, work->target )
                     && !opt_benchmark ) )
      {
         found = true;
         break;
      }

      n++;
      if ( last )
         break;
      header[ STD_NONCE_INDEX ] = next[ STD_NONCE_INDEX ];
   }

   if ( found )
   {
      /* One extra hash per share turns a wrong nonce/digest pairing into a
       * logged error instead of a session of rejects. */
      unsigned char verify[32] __attribute__ ((aligned (16)));
      rx_core->calculate_hash( vm, header, SCASH_HEADER_LEN, verify );
      done++;
      if ( unlikely( memcmp( verify, hash, 32 ) != 0 ) )
      {
         applog( LOG_ERR, "%s: share self-check FAILED for nonce %08x -- not "
                          "submitting. This is a driver bug, please report it.",
                 algo_names[ opt_algo ], n );
         found = false;
      }
   }

   /* On a hit this is the winning nonce, which submit reads and
    * std_get_new_work steps past. */
   pdata[ STD_NONCE_INDEX ] = n;
   rx_read_unlock();
   *hashes_done = done;

   if ( found && !submit_solution( work, commitment, mythr ) )
      applog( LOG_WARNING, "%s: failed to submit solution",
              algo_names[ opt_algo ] );
   return 0;
}

/* ------------------------------------------------------------- self-test */

/* Mainnet genesis block: header fields, RandomX hash and nBits as hardcoded in
 * chainparams.cpp. Covers the epoch key, the salt, the 112-byte input and the
 * commitment, all under the chain's own values. uint256 literals there are
 * byte-reversed; the ones here are in memory order. */
bool rx_variant_scash_vectors( void )
{
   static const uint32_t ntime = 1708650456, nbits = 0x1e0fffff,
                         nonce = 20076863;
   static const char merkle_hex[] =
      "c62664cb430ef1061c9d1d8f607ca312fefc9996d413d273ee4782fdfa907b2f";
   static const char want_hex[] =
      "018d93624bd03d15f6dc3d4b54a1442318f94c46018b94a8e3262815e050c433";
   unsigned char header[ SCASH_HEADER_LEN ] = { 0 };
   unsigned char seed[32], want[32], hash[32] = { 0 };
   uint32_t commitment[8], target[8] = { 0 };
   randomx_cache *cache;
   randomx_vm *vm;

   le32enc( header, 1 );
   if ( !hex2bin( header + 36, merkle_hex, 32 )
        || !hex2bin( want, want_hex, 32 ) )
      return false;
   le32enc( header + 68, ntime );
   le32enc( header + 72, nbits );
   le32enc( header + 76, nonce );
   scash_seed( seed, ntime );

   cache = rx_core->alloc_cache( rx_core->get_flags()
                                 & ( RANDOMX_FLAG_JIT | RANDOMX_FLAG_ARGON2 ) );
   if ( !cache )
   {
      applog( LOG_ERR, "RandomX rx/scash: vector check cache alloc failed" );
      return false;
   }
   rx_core->init_cache( cache, seed, 32 );
   vm = rx_core->create_vm( RANDOMX_FLAG_DEFAULT, cache, NULL );
   if ( vm )
   {
      rx_core->calculate_hash( vm, header, sizeof header, hash );
      rx_core->destroy_vm( vm );
   }
   rx_core->release_cache( cache );

   if ( !vm || memcmp( hash, want, 32 ) )
   {
      applog( LOG_ERR, "RandomX rx/scash: genesis block hash MISMATCH" );
      return false;
   }

   randomx_calculate_commitment( header, sizeof header, hash, commitment );
   target[7] = ( nbits & 0xffffff ) >> 8;      /* exponent 0x1e */
   target[6] = nbits << 24;
   if ( !valid_hash( commitment, target ) )
   {
      applog( LOG_ERR, "RandomX rx/scash: genesis commitment misses its target" );
      return false;
   }
   applog( LOG_INFO, "RandomX rx/scash: genesis block verified" );
   return true;
}
