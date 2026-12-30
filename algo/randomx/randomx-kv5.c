/* RandomX for Kvanta5 (KV5), on the bitcoin stratum.
 *
 *   hash = RandomX V2( 80-byte block header )     <- compared with the target
 *   key  = seedhash, the mining.notify parameter after job_clean
 */

#include <stdio.h>
#include <string.h>

#include "miner.h"
#include "algo-gate-api.h"
#include "randomx-gate.h"
#include "randomx-core.h"

#define KV5_HEADER_LEN 80

int scanhash_randomx_kv5( struct work *work, uint32_t max_nonce,
                          uint64_t *hashes_done, struct thr_info *mythr )
{
   const int thr_id = mythr->id;
   uint32_t *pdata = work->data;
   /* `header` belongs to the hash in flight, `next` to the one being started. */
   uint32_t header[ KV5_HEADER_LEN / 4 ] __attribute__ ((aligned (16)));
   uint32_t next  [ KV5_HEADER_LEN / 4 ] __attribute__ ((aligned (16)));
   unsigned char hash[32] __attribute__ ((aligned (16)));
   unsigned char seed[32];
   randomx_vm *vm;
   uint32_t n = pdata[ STD_NONCE_INDEX ];
   uint64_t done = 0;
   bool found = false;

   *hashes_done = 0;
   /* All zeros under --benchmark, which is a valid key too. */
   memcpy( seed, work->rx_seed_hash, 32 );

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

   /* Around a seed change a thread can still hold work of the old seed. */
   vm = rx_seed_is_current( seed ) ? rx_vm_get( thr_id ) : NULL;
   if ( !vm )
   {
      rx_read_unlock();
      usleep( 20000 );
      return 0;
   }

   for ( int i = 0; i < STD_NONCE_INDEX; i++ )
      be32enc( header + i, pdata[i] );
   memcpy( next, header, sizeof next );

   /* Batched: calculate_hash_next returns the digest of the PREVIOUS input. */
   be32enc( header + STD_NONCE_INDEX, n );
   rx_core->calculate_hash_first( vm, header, KV5_HEADER_LEN );

   for ( ;; )
   {
      const bool last = n + 1 >= max_nonce || work_restart[ thr_id ].restart;

      if ( last )
         rx_core->calculate_hash_last( vm, hash );
      else
      {
         be32enc( next + STD_NONCE_INDEX, n + 1 );
         rx_core->calculate_hash_next( vm, next, KV5_HEADER_LEN, hash );
      }
      done++;

      if ( unlikely( valid_hash( hash, work->target ) && !opt_benchmark ) )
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
      rx_core->calculate_hash( vm, header, KV5_HEADER_LEN, verify );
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

   if ( found && !submit_solution( work, hash, mythr ) )
      applog( LOG_WARNING, "%s: failed to submit solution",
              algo_names[ opt_algo ] );
   return 0;
}

/* ------------------------------------------------------------- self-test */

/* Vectors from Kvanta5-Core, src/test/randomx_tests.cpp. Also run on the JIT,
 * because the rx/0 self-test does not cover its V2 code. */
bool rx_variant_kv5_vectors( void )
{
   static const char key[] = "test key 000";
   static const struct { const char *in, *want; } vec[] =
   {
      { "This is a test",
        "ff94ab4633ba71cf4fb650a54d63b1beaa7f18d52cb315ae526a555e4a6ac533" },
      { "Lorem ipsum dolor sit amet",
        "6a7156430f85b42134c9e4b4a270fadc63fcb1189da5bb4a33d7a7d385b2c3dc" },
   };
   const randomx_flags rt = rx_core->get_flags();
   const randomx_flags vm_flags[2] =
      { RANDOMX_FLAG_V2, ( rt & ~RANDOMX_FLAG_FULL_MEM ) | RANDOMX_FLAG_V2 };
   randomx_cache *cache;
   bool ok = true;

   cache = rx_core->alloc_cache( rt & ( RANDOMX_FLAG_JIT
                                        | RANDOMX_FLAG_ARGON2 ) );
   if ( !cache )
   {
      applog( LOG_ERR, "RandomX rx/kv5: vector check cache alloc failed" );
      return false;
   }
   rx_core->init_cache( cache, key, sizeof key - 1 );

   for ( int m = 0; m < 2; m++ )
   {
      const char *name = !m ? "interpreter"
                       : ( rt & RANDOMX_FLAG_JIT ) ? "JIT" : "mining VM";
      randomx_vm *vm = rx_core->create_vm( vm_flags[m], cache, NULL );
      if ( !vm )
      {
         /* No executable memory: rx_vm_get() then mines without the JIT. */
         applog( m ? LOG_WARNING : LOG_ERR,
                 "RandomX rx/kv5: could not create the %s", name );
         ok = ok && m;
         continue;
      }
      for ( size_t i = 0; i < sizeof vec / sizeof *vec; i++ )
      {
         unsigned char want[32], hash[32];
         rx_core->calculate_hash( vm, vec[i].in, strlen( vec[i].in ), hash );
         if ( !hex2bin( want, vec[i].want, 32 ) || memcmp( hash, want, 32 ) )
         {
            applog( LOG_ERR, "RandomX rx/kv5: vector %d MISMATCH (%s)",
                    (int)i + 1, name );
            ok = false;
         }
      }
      rx_core->destroy_vm( vm );
   }
   rx_core->release_cache( cache );

   if ( ok )
      applog( LOG_INFO, "RandomX rx/kv5: Kvanta5 vectors verified" );
   return ok;
}
