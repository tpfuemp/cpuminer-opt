#include "fdcxhash-gate.h"
#include "fdcxhash-kat.h"
#include "algo/randomx/randomx-gate.h"

#include <string.h>
#include <unistd.h>

const char *fdcxhash_self_test( const fdcx_h512 *cache )
{
   uint8_t hdr[80], out[32];
   for ( size_t i = 0; i < FDCXHASH_NUM_KATS; i++ )
   {
      fdcx_hash( out, fdcxhash_kats[i].header, 80, cache, NULL );
      if ( memcmp( out, fdcxhash_kats[i].digest, 32 ) )
         return fdcxhash_kats[i].name;
   }
   memcpy( hdr, fdcxhash_kats[0].header, 80 );
   hdr[76] ^= 1;
   fdcx_hash( out, hdr, 80, cache, NULL );
   if ( !memcmp( out, fdcxhash_kats[0].digest, 32 ) )
      return "a flipped nonce bit gave the same digest";
   return NULL;
}

/* The lane kernel needs the dataset, so its check runs once that is ready. */
static bool lanes_ok( const fdcx_h1024 *ds )
{
   uint32_t _ALIGN(64) out[ FDCX_LANES ][8];
   uint32_t mid[8], nonce;
   uint8_t  hdr[80], ref[32];
   for ( size_t i = 0; i < FDCXHASH_NUM_KATS; i++ )
   {
      memcpy( hdr, fdcxhash_kats[i].header, 80 );
      fdcx_prehash( mid, hdr );
      nonce = le32dec( hdr + 76 ) - (uint32_t)i;    /* found in lane i */
      fdcx_hash_lanes( out, mid, hdr, nonce, ds );
      if ( memcmp( out[i], fdcxhash_kats[i].digest, 32 ) ) return false;
      for ( int l = 0; l < FDCX_LANES; l++ )
      {
         le32enc( hdr + 76, nonce + l );
         fdcx_hash( ref, hdr, 80, NULL, ds );
         if ( memcmp( out[l], ref, 32 ) ) return false;
      }
   }
   return true;
}

static __thread bool lanes_checked = false;

int scanhash_fdcxhash( struct work *work, uint32_t max_nonce,
                       uint64_t *hashes_done, struct thr_info *mythr )
{
   uint32_t _ALIGN(64) hash[ FDCX_LANES ][8];
   uint32_t _ALIGN(64) edata[20];
   uint32_t mid[8];
   uint32_t *pdata = work->data;
   const uint32_t *ptarget = work->target;
   const uint32_t first_nonce = pdata[19];
   const int thr_id = mythr->id;
   const bool bench = opt_benchmark;
   volatile uint8_t *restart = &( work_restart[ thr_id ].restart );
   const fdcx_h1024 *ds = fdcx_dataset_get();
   uint64_t n = first_nonce;

   *hashes_done = 0;
   if ( unlikely( !ds ) )
   {
      /* Return now and then for the time limit. */
      for ( int i = 0; i < 100 && !*restart && !( ds = fdcx_dataset_get() ); i++ )
      {
         if ( fdcx_dataset_failed() ) proper_exit( 1 );
         usleep( 20000 );
      }
      return 0;
   }
   if ( unlikely( !lanes_checked ) )
   {
      if ( !lanes_ok( ds ) )
      {
         applog( LOG_ERR, "fdcxhash: thread %d computes wrong hashes, "
                          "not mining", thr_id );
         proper_exit( 1 );
      }
      lanes_checked = true;
   }

   v128_bswap32_80( edata, pdata );           /* header as it is hashed */
   fdcx_prehash( mid, (const uint8_t*) edata );
   do
   {
      fdcx_hash_lanes( hash, mid, (const uint8_t*) edata, (uint32_t)n, ds );
      for ( int l = 0; l < FDCX_LANES; l++ )
         /* the last batch may pass max_nonce */
         if ( unlikely( valid_hash( hash[l], ptarget ) && !bench
                        && n + l < max_nonce ) )
         {
            /* back to stratum byte order */
            pdata[19] = bswap_32( (uint32_t)n + l );
            submit_solution( work, hash[l], mythr );
         }
      n += FDCX_LANES;
   } while ( likely( n < max_nonce && !*restart ) );

   *hashes_done = n - first_nonce;
   pdata[19] = n < max_nonce ? (uint32_t)n : max_nonce;
   return 0;
}

static bool fdcxhash_thread_init( int thr_id )
{
   (void)thr_id;
   lanes_checked = false;
   return fdcx_dataset_start( opt_n_threads, opt_data_file );
}

static void fdcxhash_thread_free( int thr_id ) { (void)thr_id; }

static void fdcxhash_hash80( void *out, const void *in )
{ fdcx_hash( (uint8_t*) out, in, 80, fdcx_cache_get(), NULL ); }

bool register_fdcxhash_algo( algo_gate_t *gate )
{
   gate->scanhash          = (void*)&scanhash_fdcxhash;
   gate->hash              = (void*)&fdcxhash_hash80;
   gate->miner_thread_init = (void*)&fdcxhash_thread_init;
   gate->miner_thread_free = (void*)&fdcxhash_thread_free;
   gate->optimizations     = SSE2_OPT | AVX2_OPT | AVX512_OPT | NEON_OPT;
   opt_target_factor = 1.0;

   if ( !fdcx_dataset_fits( rx_vm_dataset_bytes(), algo_register_error,
                            sizeof algo_register_error ) )
   {
      applog( LOG_ERR, "%s", algo_register_error );
      return false;
   }
   const fdcx_h512 *cache = fdcx_cache_get();
   if ( !cache )
   {
      applog( LOG_ERR, "fdcxhash: could not allocate the light cache" );
      return false;
   }
   const char *failed = fdcxhash_self_test( cache );
   if ( failed )
   {
      applog( LOG_ERR, "fdcxhash: self-test failed: %s", failed );
      return false;
   }
   /* Two datasets do not fit into most machines. */
   rx_vm_release_dataset();

   if ( !opt_data_file )
      applog( LOG_INFO, "fdcxhash: the dataset takes minutes to build; with "
              "--data-file=FILE it is saved (4.8 GB) and later starts load it" );
   return true;
}
