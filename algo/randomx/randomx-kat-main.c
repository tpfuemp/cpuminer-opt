/* `make check` driver for the RandomX known-answer tests.
 *
 * Thin on purpose: the vectors and the checks live in randomx-kat.c, which is
 * also compiled into cpuminer so the algo gate can run the quick subset at
 * startup. Keeping main() in its own file avoids compiling randomx-kat.c twice
 * with different macros -- which is the kind of arrangement that ends up
 * testing a different build from the one that ships.
 *
 * --bench and --sweep are measurement modes; see randomx-bench.c.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#include "randomx-bench.h"
#include "algo/yespower/yespower.h"

/* yespower-opt.c refers to these two, which live in cpuminer proper. Neither is
 * used by panthera's seed hook, the only caller here. */
struct work_restart;
struct work_restart *work_restart = NULL;
__thread sha256_context sha256_prehash_ctx;

int  rx_kat_full( int full );
bool rx_kat_selftest( void );

/* The number after option `*i`, or `def` when the next word is not one. */
static int opt_num( int argc, char **argv, int *i, int def )
{
   if ( *i + 1 < argc && argv[ *i + 1 ][0] >= '0' && argv[ *i + 1 ][0] <= '9' )
      return atoi( argv[ ++*i ] );
   return def;
}

/* Parses "4,5,0" into cpus[]; the number of entries, or 0 if malformed. */
static int parse_cpus( const char *s, int *cpus, int max )
{
   int n = 0;
   while ( n < max )
   {
      char *end;
      const long v = strtol( s, &end, 10 );
      if ( end == s || v < 0 || v > 1023 )
         return 0;
      cpus[ n++ ] = (int)v;
      if ( !*end )
         return n;
      if ( *end != ',' )
         return 0;
      s = end + 1;
   }
   return 0;
}

int main( int argc, char **argv )
{
   int full = 0, selftest_only = 0, cores_only = 0, bench = 0, i, rc;
   int bench_n = 0, sweep_thr = 0, sweep_n = 0, init_thr = 0;
   int cpus[32], ncpus = 0;
   const char *algo = NULL;

   for ( i = 1; i < argc; i++ )
   {
      if ( !strcmp( argv[i], "--full" ) )
         full = 1;
      else if ( !strcmp( argv[i], "--selftest" ) )
         selftest_only = 1;
      else if ( !strcmp( argv[i], "--cores" ) )
         cores_only = 1;
      else if ( !strcmp( argv[i], "--algo" ) && i + 1 < argc )
         algo = argv[ ++i ];
      else if ( !strcmp( argv[i], "--init-threads" ) )
         init_thr = opt_num( argc, argv, &i, 0 );
      else if ( !strcmp( argv[i], "--pin" ) )
      {
         for ( ncpus = 0; ncpus < 32; ncpus++ )
            cpus[ ncpus ] = ncpus;
      }
      else if ( !strcmp( argv[i], "--cpus" ) && i + 1 < argc
                && ( ncpus = parse_cpus( argv[ i + 1 ], cpus, 32 ) ) )
         i++;
      else if ( !strcmp( argv[i], "--normal-pages" ) )
         rx_bench_normal_pages( false );
      else if ( !strcmp( argv[i], "--thp" ) )
         rx_bench_normal_pages( true );
      else if ( !strcmp( argv[i], "--bench" ) )
      {
         bench = 1;
         bench_n = opt_num( argc, argv, &i, 0 );
      }
      else if ( !strcmp( argv[i], "--sweep" ) )
      {
         sweep_thr = opt_num( argc, argv, &i, 8 );
         sweep_n   = opt_num( argc, argv, &i, 0 );
      }
      else
      {
         fprintf( stderr,
            "usage: %s [--full] [--selftest]\n"
            "       %s --cores [--algo NAME|all]\n"
            "       %s --bench [NONCES] [--algo NAME|all] [--init-threads N]\n"
            "       %s --sweep [MAXTHREADS [NONCES]] [--algo NAME|all] "
            "[--init-threads N] [--pin | --cpus LIST]\n"
            "--pin binds thread N to cpu N, the miner's default (Linux only).\n"
            "--cpus 4,5,0,1 binds thread N to the Nth entry instead.\n"
            "--normal-pages measures without huge pages.\n"
            "--thp measures with transparent instead of reserved huge pages.\n"
            "NAME is a cpuminer algo name (default randomx; all for --cores).\n"
            "Without NONCES the count is calibrated to the core's speed.\n",
            argv[0], argv[0], argv[0], argv[0] );
         return 2;
      }
   }

   if ( sweep_thr && ncpus && sweep_thr > ncpus )
      sweep_thr = ncpus;
   if ( sweep_thr )
      return rx_bench_sweep( algo ? algo : "randomx", sweep_n, sweep_thr,
                             init_thr, ncpus ? cpus : NULL );

   if ( bench )
      return rx_bench_drivers( algo ? algo : "randomx", bench_n, init_thr );

   if ( cores_only )
      return rx_bench_check( algo ? algo : "all" );

   if ( selftest_only )
   {
      bool ok = rx_kat_selftest();
      printf( "RANDOMX SELFTEST: %s\n", ok ? "PASS" : "FAIL" );
      return ok ? 0 : 1;
   }

   rc = rx_kat_full( full );

   printf( "\nevery core against its own interpreter:\n" );
   i = rx_bench_check( "all" );
   printf( "RANDOMX CORES: %s\n", i ? "FAIL" : "PASS" );
   return rc || i;
}
