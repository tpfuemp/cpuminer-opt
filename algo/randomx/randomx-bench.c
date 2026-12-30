/* In-process measurement of every RandomX core this build contains.
 *
 * A live-pool hashrate swings about 20% from run to run, far too noisy to
 * compare drivers, thread counts or builds. Here the dataset is built once and
 * everything is timed against it, with no stratum, job churn or affinity in
 * the way. That also means a sweep winner is a hint to confirm on a pool: the
 * miner has a stratum thread and pins its threads, this does not.
 *
 * Every core goes through the table in randomx-core.h, as in the miner. Before
 * anything is timed, a fixed nonce set is hashed with both drivers and has to
 * agree. Its checksum is printed: two builds of one algo must print the same
 * one, otherwise their speeds are not comparable.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* pthread_setaffinity_np */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#if defined(__linux__)
#include <sched.h>
#include <sys/prctl.h>
#endif

#include "randomx-core.h"
#include "randomx-bench.h"
#include "randomx/configuration.h"   /* RANDOMX_PROGRAM_SIZE_V2 */
#include "config/sfx.h"
#include "config/scash.h"
#include "config/kv5.h"
#if defined(RANDOMX_HAVE_PANTHERA_CORE)
#include "config/panthera-seed.h"
#include "algo/yespower/yespower.h"
#include "algo/k12/KangarooTwelve.h"
#endif

/* The stock core's salt, replaced at run time by the salt-only variants. */
extern const unsigned char *randomx_argon_salt;
extern unsigned int         randomx_argon_salt_len;

#define BENCH_MAX_INPUT    144
#define CHECK_NONCES 16

typedef struct
{
   const char      *algo;
   const rx_core_t *core;
   const char      *salt;          /* NULL = the core's own */
   unsigned         salt_len;
   unsigned         input_len;
   unsigned         nonce_offset;
   bool             commitment;    /* hashed again before the target test */
   randomx_flags    vm_flags;      /* that get_flags() does not report */
} bench_algo_t;

/* Cleared by --normal-pages and --thp: no reserved huge pages. */
static randomx_flags large_flag = RANDOMX_FLAG_LARGE_PAGES;

static const char *small_pages = "NORMAL PAGES";

void rx_bench_normal_pages( bool transparent )
{
   large_flag = RANDOMX_FLAG_DEFAULT;
   if ( transparent )
      small_pages = "transparent huge pages if granted";
#if defined(PR_SET_THP_DISABLE)
   else
      prctl( PR_SET_THP_DISABLE, 1, 0, 0, 0 );
#endif
}

#define SALT( s ) s, (unsigned)( sizeof( s ) - 1 )

/* Input sizes are those the miner hashes: a Monero blob is 76 bytes, Scala's
 * is 140, scash hashes an 80-byte header padded to 112, kv5 the plain header. */
static const bench_algo_t algos[] =
{
   { "randomx",       &rx_core_stock, NULL, 0,                         76, 39, false },
   { "randomx-sfx",   &rx_core_stock, SALT( RANDOMX_ARGON_SALT_SFX ),  76, 39, false },
   { "randomx-scash", &rx_core_stock, SALT( RANDOMX_ARGON_SALT_SCASH ), 112, 76, true },
   { "randomx-kv5",   &rx_core_stock, SALT( RANDOMX_ARGON_SALT_KV5 ),  80, 76, false,
                      RANDOMX_FLAG_V2 },
#if defined(RANDOMX_HAVE_WOW_CORE)
   { "randomx-wow",   &rx_core_wow,   NULL, 0,                         76, 39, false },
#endif
#if defined(RANDOMX_HAVE_GRAFT_CORE)
   { "randomx-graft", &rx_core_graft, NULL, 0,                         76, 39, false },
#endif
#if defined(RANDOMX_HAVE_ARQ_CORE)
   { "randomx-arq",   &rx_core_arq,   NULL, 0,                         76, 39, false },
#endif
#if defined(RANDOMX_HAVE_PANTHERA_CORE)
   { "panthera",      &rx_core_panthera, NULL, 0,                     140, 39, false },
#endif
};

enum { N_ALGOS = (int)( sizeof algos / sizeof algos[0] ) };

static const char bench_key[] = "cpuminer randomx bench key";

/* ---------------------------------------------------------------- helpers */

static double now( void )
{
   struct timespec t;
   clock_gettime( CLOCK_MONOTONIC, &t );
   return (double)t.tv_sec + 1e-9 * (double)t.tv_nsec;
}

static void make_input( const bench_algo_t *a, uint8_t *in )
{
   unsigned i;
   for ( i = 0; i < a->input_len; i++ )
      in[i] = (uint8_t)( 0x10 + i * 7 );
}

static void set_nonce( const bench_algo_t *a, uint8_t *in, uint32_t n )
{
   uint8_t *p = in + a->nonce_offset;
   p[0] = (uint8_t)n;           p[1] = (uint8_t)( n >> 8 );
   p[2] = (uint8_t)( n >> 16 ); p[3] = (uint8_t)( n >> 24 );
}

/* What the miner does with a digest before it can compare it to the target. */
static void finish( const bench_algo_t *a, uint8_t *in, uint32_t n,
                    uint8_t hash[32] )
{
   uint8_t com[32];
   if ( !a->commitment )
      return;
   set_nonce( a, in, n );
   randomx_calculate_commitment( in, a->input_len, hash, com );
   memcpy( hash, com, 32 );
}

/* FNV-1a. Order dependent, so a nonce paired with the wrong digest shows. */
static uint64_t mix( uint64_t h, const uint8_t hash[32] )
{
   int i;
   for ( i = 0; i < 32; i++ )
      h = ( h ^ hash[i] ) * 0x100000001b3ULL;
   return h;
}

#define MIX_INIT 0xcbf29ce484222325ULL

static uint64_t run_oneshot( const bench_algo_t *a, randomx_vm *vm,
                             uint32_t base, int nonces )
{
   uint8_t in[ BENCH_MAX_INPUT ], hash[32];
   uint64_t sum = MIX_INIT;
   int i;

   make_input( a, in );
   for ( i = 0; i < nonces; i++ )
   {
      set_nonce( a, in, base + (uint32_t)i );
      a->core->calculate_hash( vm, in, a->input_len, hash );
      finish( a, in, base + (uint32_t)i, hash );
      sum = mix( sum, hash );
   }
   return sum;
}

/* calculate_hash_next returns the digest of the input before the one given. */
static uint64_t run_batched( const bench_algo_t *a, randomx_vm *vm,
                             uint32_t base, int nonces )
{
   uint8_t in[ BENCH_MAX_INPUT ], prev[ BENCH_MAX_INPUT ], hash[32];
   uint64_t sum = MIX_INIT;
   int i;

   make_input( a, in );
   make_input( a, prev );
   set_nonce( a, in, base );
   a->core->calculate_hash_first( vm, in, a->input_len );
   for ( i = 1; i < nonces; i++ )
   {
      set_nonce( a, in, base + (uint32_t)i );
      a->core->calculate_hash_next( vm, in, a->input_len, hash );
      finish( a, prev, base + (uint32_t)i - 1, hash );
      sum = mix( sum, hash );
   }
   a->core->calculate_hash_last( vm, hash );
   finish( a, prev, base + (uint32_t)nonces - 1, hash );
   return mix( sum, hash );
}

/* ------------------------------------------------- cache, dataset, salt */

typedef struct
{
   randomx_flags    flags;     /* for the VMs */
   randomx_cache   *cache;
   randomx_dataset *dataset;
   bool             large;     /* cache and dataset both on large pages */
} bench_mem_t;

static const unsigned char *stock_salt;
static unsigned int         stock_salt_len;

static void apply_salt( const bench_algo_t *a )
{
   if ( !stock_salt )
   {
      stock_salt     = randomx_argon_salt;
      stock_salt_len = randomx_argon_salt_len;
   }
   randomx_argon_salt     = a->salt ? (const unsigned char *)a->salt
                                    : stock_salt;
   randomx_argon_salt_len = a->salt ? a->salt_len : stock_salt_len;
}

struct init_range
{
   const rx_core_t *core;
   bench_mem_t     *m;
   unsigned long    start, count;
};

static void *init_worker( void *arg )
{
   struct init_range *r = (struct init_range *)arg;
   r->core->init_dataset( r->m->dataset, r->m->cache, r->start, r->count );
   return NULL;
}

static void mem_free( const bench_algo_t *a, bench_mem_t *m )
{
   if ( m->dataset ) a->core->release_dataset( m->dataset );
   if ( m->cache )   a->core->release_cache( m->cache );
   memset( m, 0, sizeof *m );
}

/* Cache, plus the dataset when `threads` is not 0. */
static bool mem_init( const bench_algo_t *a, bench_mem_t *m, int threads )
{
   const rx_core_t *core = a->core;
   const randomx_flags rt = core->get_flags();
   const randomx_flags cf = rt & ( RANDOMX_FLAG_JIT | RANDOMX_FLAG_ARGON2 );
   struct init_range *ranges;
   pthread_t *tids;
   unsigned long count, per;
   double t0;
   int i, started = 0;

   memset( m, 0, sizeof *m );
   apply_salt( a );
   m->flags = ( rt & ~RANDOMX_FLAG_V2 ) | a->vm_flags;
   m->large = large_flag != RANDOMX_FLAG_DEFAULT;

   m->cache = core->alloc_cache( cf | large_flag );
   if ( !m->cache )
   {
      m->large = false;
      m->cache = core->alloc_cache( cf );
   }
   if ( !m->cache )
   {
      printf( "%s: cache allocation failed\n", a->algo );
      return false;
   }
   core->init_cache( m->cache, bench_key, sizeof bench_key - 1 );
   if ( !threads )
      return true;

   m->flags |= RANDOMX_FLAG_FULL_MEM;
   m->dataset = core->alloc_dataset( large_flag );
   if ( !m->dataset )
   {
      m->large = false;
      m->dataset = core->alloc_dataset( RANDOMX_FLAG_DEFAULT );
   }
   tids   = (pthread_t *)calloc( (size_t)threads, sizeof *tids );
   ranges = (struct init_range *)calloc( (size_t)threads, sizeof *ranges );
   count  = core->dataset_item_count();
   if ( !m->dataset || !tids || !ranges )
   {
      printf( "%s: dataset allocation failed (%lu MiB)\n", a->algo,
              count / 16384 );
      free( tids );
      free( ranges );
      mem_free( a, m );
      return false;
   }

   t0  = now();
   per = count / (unsigned long)threads;
   for ( i = 0; i < threads; i++ )
   {
      ranges[i].core  = core;
      ranges[i].m     = m;
      ranges[i].start = per * (unsigned long)i;
      ranges[i].count = i == threads - 1 ? count - ranges[i].start : per;
      if ( pthread_create( &tids[i], NULL, init_worker, &ranges[i] ) )
         break;
      started++;
   }
   /* Whatever could not be started runs here: a partly built dataset still
    * hashes, only wrongly. */
   if ( started < threads )
      core->init_dataset( m->dataset, m->cache, per * (unsigned long)started,
                          count - per * (unsigned long)started );
   for ( i = 0; i < started; i++ )
      pthread_join( tids[i], NULL );
   free( tids );
   free( ranges );
   printf( "%s: dataset %lu MiB built in %.1f s on %d threads\n", a->algo,
           count / 16384, now() - t0, threads );
   return true;
}

static randomx_vm *vm_create( const bench_algo_t *a, const bench_mem_t *m,
                              int *large )
{
   randomx_vm *vm = a->core->create_vm( m->flags | large_flag,
                                        m->cache, m->dataset );
   if ( vm )
      *large += large_flag != RANDOMX_FLAG_DEFAULT;
   else
      vm = a->core->create_vm( m->flags, m->cache, m->dataset );
   return vm;
}

static void print_config( const bench_algo_t *a, const bench_mem_t *m )
{
   const rx_core_t *c = a->core;
   printf( "%s: core %s, scratchpad %lu KiB, %lu x %lu x %lu, %s, %s, %s\n",
           a->algo, c->name, c->scratchpad_size() / 1024, c->program_count(),
           c->program_iterations(),
           ( a->vm_flags & RANDOMX_FLAG_V2 )
              ? (unsigned long)RANDOMX_PROGRAM_SIZE_V2 : c->program_size(),
           ( m->flags & RANDOMX_FLAG_JIT ) ? "JIT" : "INTERPRETER",
           ( m->flags & RANDOMX_FLAG_HARD_AES ) ? "hard AES" : "SOFT AES",
           m->large ? "large pages" : small_pages );
}

static bool drivers_agree( const bench_algo_t *a, randomx_vm *vm )
{
   const uint64_t one = run_oneshot( a, vm, 0, CHECK_NONCES );
   const uint64_t bat = run_batched( a, vm, 0, CHECK_NONCES );
   if ( one != bat )
   {
      printf( "%s: FAIL, one-shot %016llx and batched %016llx differ\n",
              a->algo, (unsigned long long)one, (unsigned long long)bat );
      return false;
   }
   printf( "%s: digest checksum %016llx (%d nonces, both drivers)\n", a->algo,
           (unsigned long long)one, CHECK_NONCES );
   return true;
}

/* Nonces that take about `seconds` on this VM. */
static int calibrate( const bench_algo_t *a, randomx_vm *vm, double seconds )
{
   int n = CHECK_NONCES;
   for ( ;; )
   {
      const double t0 = now();
      double el;
      run_batched( a, vm, 0, n );
      el = now() - t0;
      if ( el > 0.2 || n > ( 1 << 24 ) )
      {
         n = (int)( (double)n * seconds / el );
         return n < CHECK_NONCES ? CHECK_NONCES : n;
      }
      n *= 2;
   }
}

/* --------------------------------------------------------- interpreter check */

static int check_one( const bench_algo_t *a )
{
   bench_mem_t m;
   randomx_vm *ref = NULL, *vm = NULL;
   uint64_t want, one, bat;
   int large = 0, rc = 1;

   if ( !mem_init( a, &m, 0 ) )
      return 1;
   ref = a->core->create_vm( a->vm_flags, m.cache, NULL );
   vm  = vm_create( a, &m, &large );
   if ( !ref || !vm )
      printf( "%s: FAIL, could not create a VM\n", a->algo );
   else
   {
      want = run_oneshot( a, ref, 0, CHECK_NONCES );
      one  = run_oneshot( a, vm,  0, CHECK_NONCES );
      bat  = run_batched( a, vm,  0, CHECK_NONCES );
      rc   = !( want == one && want == bat );
      printf( "%-14s %s  interpreter %016llx  %s/%s %016llx  batched %016llx\n",
              a->algo, rc ? "FAIL" : "ok  ", (unsigned long long)want,
              ( m.flags & RANDOMX_FLAG_JIT ) ? "JIT" : "interpreter",
              ( m.flags & RANDOMX_FLAG_HARD_AES ) ? "hard AES" : "soft AES",
              (unsigned long long)one, (unsigned long long)bat );
   }
   if ( vm )  a->core->destroy_vm( vm );
   if ( ref ) a->core->destroy_vm( ref );
   mem_free( a, &m );
   return rc;
}

#if defined(RANDOMX_HAVE_PANTHERA_CORE)
/* The interpreter and the JIT share the seed hook, so check_one cannot see a
 * wrong one. Compare it with the reference yespower on chained seeds. */
static int check_panthera_seed( void )
{
   static const yespower_params_t params = { YESPOWER_1_0, 2048, 8, NULL, 0 };
   enum { SEEDS = 64 };
   uint8_t got[64] __attribute__ ((aligned (64)));
   uint8_t ref[64] __attribute__ ((aligned (64)));
   int i, k, rc = 0;

   for ( i = 0; i < 64; i++ )
      got[i] = (uint8_t)( i * 37 + 1 );
   for ( k = 0; k < SEEDS && !rc; k++ )
   {
      got[ 32 + k % 32 ] ^= (uint8_t)( k + 1 );
      memcpy( ref, got, 64 );
      randomx_panthera_seed( got, 64 );
      rc = yespower_tls_ref( ref, 64, &params, (yespower_binary_t *)ref, 0 )
           != 1;
      KangarooTwelve( ref, 64, ref, 32, 0, 0 );
      rc |= memcmp( got, ref, 64 ) != 0;
   }
   printf( "panthera seed  %s  %d seeds against the reference yespower\n",
           rc ? "FAIL" : "ok  ", k );
   randomx_panthera_seed_free();
   return rc;
}
#endif

/* ----------------------------------------------------------- driver A/B */

static int bench_one( const bench_algo_t *a, int nonces, int init_threads )
{
   bench_mem_t m;
   randomx_vm *vm;
   double best[2] = { 1e30, 1e30 };
   int large = 0, k, rc = 1;

   if ( !mem_init( a, &m, init_threads ) )
      return 1;
   vm = vm_create( a, &m, &large );
   if ( !vm )
      printf( "%s: VM creation failed\n", a->algo );
   else if ( drivers_agree( a, vm ) )
   {
      m.large = m.large && large;
      print_config( a, &m );
      if ( nonces <= 0 )
         nonces = calibrate( a, vm, 2.0 );

      /* A B B A, keeping the minimum: the order cancels drift, and
       * interference can only make a run slower. */
      for ( k = 0; k < 4; k++ )
      {
         const int arm = k == 1 || k == 2;
         const double t0 = now();
         double el;
         if ( arm ) run_batched( a, vm, 0, nonces );
         else       run_oneshot( a, vm, 0, nonces );
         el = now() - t0;
         if ( el < best[ arm ] ) best[ arm ] = el;
      }
      printf( "%s: 1 thread, %d nonces, ABBA, best of 2\n", a->algo, nonces );
      printf( "  one-shot : %10.2f h/s\n", nonces / best[0] );
      printf( "  batched  : %10.2f h/s  (%.4fx)\n", nonces / best[1],
              best[0] / best[1] );
      rc = 0;
   }
   if ( vm ) a->core->destroy_vm( vm );
   mem_free( a, &m );
   return rc;
}

/* --------------------------------------------------------- thread sweep */

struct sweep_thr
{
   pthread_t           tid;
   const bench_algo_t *a;
   randomx_vm         *vm;
   uint32_t            base;
   int                 nonces;
   pthread_barrier_t  *gate;
   int                *stop;
   int                 cpu;       /* -1 = not pinned */
   double              rate;
};

static void *sweep_worker( void *arg )
{
   struct sweep_thr *t = (struct sweep_thr *)arg;
   const bench_algo_t *a = t->a;
   uint8_t in[ BENCH_MAX_INPUT ], prev[ BENCH_MAX_INPUT ], hash[32];
   uint32_t n = t->base;
   int done = 0;
   double t0;

#if defined(__linux__) && !defined(__ANDROID__)
   if ( t->cpu >= 0 )
   {
      cpu_set_t set;
      CPU_ZERO( &set );
      CPU_SET( t->cpu, &set );
      if ( pthread_setaffinity_np( pthread_self(), sizeof set, &set ) )
         printf( "could not pin to cpu %d\n", t->cpu );
   }
#endif
   make_input( a, in );
   make_input( a, prev );
   pthread_barrier_wait( t->gate );
   t0 = now();
   set_nonce( a, in, n );
   a->core->calculate_hash_first( t->vm, in, a->input_len );
   while ( ++done < t->nonces && !__atomic_load_n( t->stop, __ATOMIC_RELAXED ) )
   {
      set_nonce( a, in, ++n );
      a->core->calculate_hash_next( t->vm, in, a->input_len, hash );
      finish( a, prev, n - 1, hash );
   }
   a->core->calculate_hash_last( t->vm, hash );
   finish( a, prev, n, hash );
   t->rate = done / ( now() - t0 );
   __atomic_store_n( t->stop, 1, __ATOMIC_RELAXED );
#if defined(RANDOMX_HAVE_PANTHERA_CORE)
   randomx_panthera_seed_free();
#endif
   return NULL;
}

/* Hashes per second for one point, 0 if it could not run. The first thread to
 * finish its nonces stops the others and the threads' own rates are added:
 * with equal work and one clock, big.LITTLE would be timed by its slow cores
 * while the fast ones sit idle. */
static double sweep_point( const bench_algo_t *a, randomx_vm **vms, int threads,
                           int nonces, const int *cpus )
{
   struct sweep_thr *th = (struct sweep_thr *)calloc( (size_t)threads,
                                                      sizeof *th );
   pthread_barrier_t gate;
   double hs = 0.;
   int i, stop = 0;

   if ( !th )
      return 0.;
   pthread_barrier_init( &gate, NULL, (unsigned)threads + 1 );
   for ( i = 0; i < threads; i++ )
   {
      th[i].a      = a;
      th[i].vm     = vms[i];
      th[i].base   = (uint32_t)i * 0x01000000u;   /* disjoint, as the miner */
      th[i].nonces = nonces;
      th[i].gate   = &gate;
      th[i].stop   = &stop;
      th[i].cpu    = cpus ? cpus[i] : -1;
      if ( pthread_create( &th[i].tid, NULL, sweep_worker, &th[i] ) )
      {
         /* The started threads wait on the gate and cannot be released. */
         printf( "%s: could not start %d threads\n", a->algo, threads );
         exit( 1 );
      }
   }
   pthread_barrier_wait( &gate );
   for ( i = 0; i < threads; i++ )
   {
      pthread_join( th[i].tid, NULL );
      hs += th[i].rate;
   }
   pthread_barrier_destroy( &gate );
   free( th );
   return hs;
}

static int sweep_one( const bench_algo_t *a, int nonces, int maxthreads,
                      int init_threads, const int *cpus )
{
   static const int ladder[] = { 1, 2, 3, 4, 6, 8, 10, 12, 14, 16, 20, 24, 32 };
   enum { NLAD = (int)( sizeof ladder / sizeof ladder[0] ) };
   double best[ NLAD ] = { 0. };
   randomx_vm *vms[32] = { NULL };
   bench_mem_t m;
   double hs1 = 0.;
   int large = 0, points = 0, i, rc = 1;

   if ( maxthreads > 32 ) maxthreads = 32;
   while ( points < NLAD && ladder[ points ] <= maxthreads ) points++;
   maxthreads = ladder[ points - 1 ];

   if ( !mem_init( a, &m, init_threads ) )
      return 1;
   for ( i = 0; i < maxthreads; i++ )
      if ( !( vms[i] = vm_create( a, &m, &large ) ) )
      {
         printf( "%s: VM creation failed at thread %d\n", a->algo, i );
         goto done;
      }
   if ( !drivers_agree( a, vms[0] ) )
      goto done;
   if ( large != maxthreads )
      m.large = false;
   print_config( a, &m );
   if ( nonces <= 0 )
      nonces = calibrate( a, vms[0], 1.0 );

   /* Warm up, then walk the ladder up and back down and keep the best rate per
    * point. One ascending pass would run the low points on a cool cpu and the
    * high ones on a hot one, which can fake superlinear scaling. */
   (void)sweep_point( a, vms, maxthreads, nonces, cpus );
   for ( i = 0; i < 2 * points; i++ )
   {
      const int p = i < points ? i : 2 * points - 1 - i;
      const double hs = sweep_point( a, vms, ladder[p], nonces, cpus );
      if ( hs > best[p] )
         best[p] = hs;
   }

   printf( "%s: thread sweep, up to %d nonces per thread, %s", a->algo,
           nonces, cpus ? "on cpus" : "not pinned" );
   for ( i = 0; cpus && i < maxthreads; i++ )
      printf( " %d", cpus[i] );
   printf( "\n" );
   printf( "  thr        h/s    h/s/thr   vs 1 thr  efficiency\n" );
   rc = 0;
   for ( i = 0; i < points; i++ )
   {
      const int t = ladder[i];
      double hs;
      if ( best[i] <= 0. )
      {
         printf( "  %3d   (failed)\n", t );
         rc = 1;
         continue;
      }
      hs = best[i];
      if ( t == 1 ) hs1 = hs;
      printf( "  %3d %10.2f %10.2f", t, hs, hs / t );
      if ( hs1 > 0. )
         printf( "   %7.2fx  %8.0f%%", hs / hs1, 100. * hs / hs1 / t );
      printf( "\n" );
   }

done:
   for ( i = 0; i < maxthreads; i++ )
      if ( vms[i] ) a->core->destroy_vm( vms[i] );
   mem_free( a, &m );
   return rc;
}

/* ------------------------------------------------------------ entry points */

static int default_init_threads( int n )
{
   long cpus;
   if ( n > 0 )
      return n;
#if defined(_WIN32)
   cpus = pthread_num_processors_np();
#else
   cpus = sysconf( _SC_NPROCESSORS_ONLN );
#endif
   return cpus > 1 ? (int)( cpus / 2 ) : 1;
}

/* Runs `stmt` for each selected algo, with `a` pointing at it. */
#define FOR_SELECTED( name, stmt )                                             \
   do {                                                                        \
      const bool all = !strcmp( name, "all" );                                 \
      int k_, hit = 0, bad = 0;                                                \
      for ( k_ = 0; k_ < N_ALGOS; k_++ )                                       \
      {                                                                        \
         const bench_algo_t *a = &algos[k_];                                   \
         if ( !all && strcmp( name, a->algo ) ) continue;                      \
         hit++;                                                                \
         bad += ( stmt ) != 0;                                                 \
         fflush( stdout );                                                     \
      }                                                                        \
      if ( !hit ) return unknown_algo( name );                                 \
      return bad ? 1 : 0;                                                      \
   } while ( 0 )

static int unknown_algo( const char *name )
{
   int i;
   printf( "unknown algo \"%s\"; this build has: all", name );
   for ( i = 0; i < N_ALGOS; i++ )
      printf( ", %s", algos[i].algo );
   printf( "\n" );
   return 2;
}

int rx_bench_check( const char *algo )
{
   int seed_bad = 0;
#if defined(RANDOMX_HAVE_PANTHERA_CORE)
   if ( !strcmp( algo, "all" ) || !strcmp( algo, "panthera" ) )
      seed_bad = check_panthera_seed();
#endif
   FOR_SELECTED( algo, check_one( a ) || seed_bad );
}

int rx_bench_drivers( const char *algo, int nonces, int init_threads )
{
   init_threads = default_init_threads( init_threads );
   FOR_SELECTED( algo, bench_one( a, nonces, init_threads ) );
}

int rx_bench_sweep( const char *algo, int nonces, int maxthreads,
                    int init_threads, const int *cpus )
{
   init_threads = default_init_threads( init_threads );
   if ( maxthreads <= 0 ) maxthreads = 8;
   FOR_SELECTED( algo, sweep_one( a, nonces, maxthreads, init_threads,
                                  cpus ) );
}
