/* FDCXHash dataset: memory, threaded build, optional file. The content depends
 * only on the coin's constants, so a file stays valid. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* sched_setaffinity, MAP_HUGETLB */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/time.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#endif
#if defined(__linux__)
#include <sched.h>
#include <fcntl.h>
#endif

#include "miner.h"
#include "fdcxhash-gate.h"

#define MiB               ( 1024. * 1024. )
#define GiB               ( 1024. * 1024. * 1024. )
#define HUGE_2M           ( (size_t)2 << 20 )
#define ROUND_2M( x )     ( ( (size_t)(x) + HUGE_2M - 1 ) & ~( HUGE_2M - 1 ) )
/* Left free for the rest of the system. */
#define RAM_MARGIN        ( (uint64_t)256 << 20 )
#define MAX_BUILD_THREADS 256

/* ----------------------------------------------------------------- memory */

typedef struct { void *p; size_t size, huge; } big_mem_t;

#if defined(__linux__) && defined(MAP_HUGETLB)
static uint64_t huge_free_bytes( void )
{
   FILE *f = fopen( "/proc/meminfo", "r" );
   char line[128];
   unsigned long long nfree = 0, rsvd = 0, kb = 0;
   if ( !f ) return 0;
   while ( fgets( line, sizeof line, f ) )
   {
      sscanf( line, "HugePages_Free: %llu", &nfree );
      sscanf( line, "HugePages_Rsvd: %llu", &rsvd );
      sscanf( line, "Hugepagesize: %llu kB", &kb );
   }
   fclose( f );
   /* 2 MiB pages only. */
   return kb == 2048 && nfree > rsvd ? ( nfree - rsvd ) * HUGE_2M : 0;
}
#else
static uint64_t huge_free_bytes( void ) { return 0; }
#endif

/* Reserved huge pages as far as they go, transparent ones for the rest. */
static bool big_alloc( big_mem_t *m, size_t bytes )
{
   m->size = ROUND_2M( bytes );
   m->huge = 0;
#if defined(_WIN32)
   const size_t lp = GetLargePageMinimum();
   HANDLE tok;
   m->p = NULL;
   if ( lp && OpenProcessToken( GetCurrentProcess(),
                                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok ) )
   {
      TOKEN_PRIVILEGES tp;
      tp.PrivilegeCount = 1;
      tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      if ( LookupPrivilegeValue( NULL, "SeLockMemoryPrivilege",
                                 &tp.Privileges[0].Luid )
           && AdjustTokenPrivileges( tok, FALSE, &tp, 0, NULL, NULL )
           && GetLastError() == ERROR_SUCCESS )
      {
         const size_t sz = ( bytes + lp - 1 ) / lp * lp;
         m->p = VirtualAlloc( NULL, sz, MEM_COMMIT | MEM_RESERVE
                                        | MEM_LARGE_PAGES, PAGE_READWRITE );
         if ( m->p ) m->huge = m->size;
      }
      CloseHandle( tok );
   }
   if ( !m->p )
      m->p = VirtualAlloc( NULL, m->size, MEM_COMMIT | MEM_RESERVE,
                           PAGE_READWRITE );
   return m->p != NULL;
#else
   /* Reserve addresses with slack, then trim to a 2 MiB boundary. */
   uint8_t *raw = (uint8_t*) mmap( NULL, m->size + HUGE_2M, PROT_NONE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
   if ( raw == MAP_FAILED ) { m->p = NULL; return false; }
   uint8_t *base = (uint8_t*) ROUND_2M( raw );
   if ( base > raw ) munmap( raw, base - raw );
   if ( raw + HUGE_2M > base ) munmap( base + m->size, raw + HUGE_2M - base );

#if defined(__linux__) && defined(MAP_HUGETLB)
   /* Reserved here, touched by the build threads. */
   size_t want = huge_free_bytes();
   if ( want > m->size ) want = m->size;
   if ( want )
   {
      if ( mmap( base, want, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED
                 | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0 ) != MAP_FAILED )
         m->huge = want;
   }
#endif
   if ( m->huge < m->size )
   {
      uint8_t *rest = base + m->huge;
      if ( mmap( rest, m->size - m->huge, PROT_READ | PROT_WRITE, MAP_PRIVATE
                 | MAP_FIXED | MAP_ANONYMOUS, -1, 0 ) == MAP_FAILED )
      {
         munmap( base, m->size );
         m->p = NULL;
         return false;
      }
#if defined(MADV_HUGEPAGE)
      madvise( rest, m->size - m->huge, MADV_HUGEPAGE );
#endif
   }
   m->p = base;
   return true;
#endif
}

static void big_free( big_mem_t *m )
{
   if ( !m->p ) return;
#if defined(_WIN32)
   VirtualFree( m->p, 0, MEM_RELEASE );
#else
   munmap( m->p, m->size );
#endif
   m->p = NULL;
}

static void huge_hint( const big_mem_t *m )
{
   if ( m->huge >= m->size / 2 ) return;
#if defined(_WIN32)
   applog( LOG_INFO, "fdcxhash: running without large pages. They need the user "
           "right \"Lock pages in memory\" and administrator rights." );
#elif defined(__linux__)
   char s[80] = "";
   FILE *f = fopen( "/sys/kernel/mm/transparent_hugepage/enabled", "r" );
   if ( f )
   {
      if ( !fgets( s, sizeof s, f ) ) s[0] = 0;
      fclose( f );
   }
   if ( !s[0] || strstr( s, "[never]" ) )
      applog( LOG_WARNING, "fdcxhash: no huge pages, this can halve the speed. As root: "
              "sysctl -w vm.nr_hugepages=%u", (unsigned)( m->size / HUGE_2M ) );
#endif
}

/* ------------------------------------------------------------------ state */

static pthread_mutex_t ds_lock = PTHREAD_MUTEX_INITIALIZER;
static big_mem_t  ds_cache, ds_mem;
static pthread_t  ds_thread;
static bool       ds_started;
static int        ds_nthreads;
static char      *ds_file;

enum { DS_NONE, DS_BUSY, DS_READY, DS_FAILED };
static int ds_state = DS_NONE;       /* atomic */
static int ds_stop  = 0;             /* atomic */

static bool stopped( void )
{ return __atomic_load_n( &ds_stop, __ATOMIC_RELAXED ); }

const fdcx_h1024 *fdcx_dataset_get( void )
{
   return __atomic_load_n( &ds_state, __ATOMIC_ACQUIRE ) == DS_READY
          ? (const fdcx_h1024*) ds_mem.p : NULL;
}

bool fdcx_dataset_failed( void )
{ return __atomic_load_n( &ds_state, __ATOMIC_ACQUIRE ) == DS_FAILED; }

static double seconds( void )
{
   struct timeval t;
   gettimeofday( &t, NULL );
   return t.tv_sec + t.tv_usec * 1e-6;
}

const fdcx_h512 *fdcx_cache_get( void )
{
   pthread_mutex_lock( &ds_lock );
   if ( !ds_cache.p && big_alloc( &ds_cache, FDCX_CACHE_BYTES ) )
      fdcx_build_cache( (fdcx_h512*) ds_cache.p );
   pthread_mutex_unlock( &ds_lock );
   return (const fdcx_h512*) ds_cache.p;
}

bool fdcx_dataset_fits( uint64_t reclaimable, char *err, size_t errlen )
{
   if ( sizeof(void*) < 8 )
   {
      snprintf( err, errlen, "fdcxhash needs a 64-bit build" );
      return false;
   }
   if ( ds_mem.p ) return true;

   uint64_t need = ROUND_2M( FDCX_DATASET_BYTES ), avail, huge;
   huge  = huge_free_bytes();
   need -= huge < need ? huge : need;
   avail = available_system_memory();
   if ( !avail ) return true;       /* unknown, let the allocation decide */
   avail += reclaimable;
   if ( !need || avail >= need + RAM_MARGIN ) return true;

   snprintf( err, errlen, "fdcxhash needs %.1f GB for its dataset but only "
             "%.1f GB is free", ( need + RAM_MARGIN + huge ) / GiB,
             ( avail + huge ) / GiB );
   return false;
}

/* ----------------------------------------------------------------- blocks */

/* Work unit of building, loading, saving and checksumming. */
#define BLOCK_ITEMS   ( (uint32_t)1 << 18 )                  /* 32 MiB */
#define NBLOCKS       ( ( FDCX_DATASET_ITEMS + BLOCK_ITEMS - 1 ) / BLOCK_ITEMS )
#define BLOCK_BYTES   ( (size_t)BLOCK_ITEMS * sizeof(fdcx_h1024) )

static uint32_t block_items( uint32_t b )
{
   const uint32_t left = FDCX_DATASET_ITEMS - b * BLOCK_ITEMS;
   return left < BLOCK_ITEMS ? left : BLOCK_ITEMS;
}

static fdcx_h1024 *block_ptr( uint32_t b )
{ return (fdcx_h1024*) ds_mem.p + (size_t)b * BLOCK_ITEMS; }

/* Finds damaged files; not cryptographic. */
static uint64_t block_sum( uint32_t b )
{
   const uint64_t *w = block_ptr( b )->w64;
   const size_t n = (size_t)block_items( b ) * 16;
   uint64_t s[16], r = b + 1;
   for ( int i = 0; i < 16; i++ ) s[i] = i + 1;
   for ( size_t k = 0; k < n; k += 16 )
      for ( int i = 0; i < 16; i++ )
      {
         s[i] ^= w[ k + i ];
         s[i]  = ( s[i] + ( s[i] << 21 ) ) ^ ( s[i] >> 29 );
      }
   for ( int i = 0; i < 16; i++ )
      r = ( r ^ s[i] ^ ( r >> 32 ) ) * 0x9E3779B97F4A7C15ull;
   return r;
}

typedef struct
{
   char     magic[16];
   uint8_t  seed[32];
   uint32_t items, item_bytes, block_items, blocks;
   uint64_t sum[ NBLOCKS ];
   uint64_t head_sum;
} file_head_t;

#define FILE_MAGIC   "FDCXHASH-DS-1\n"
#define FILE_DATA    4096                    /* offset of the first item */

typedef char file_head_fits[ sizeof(file_head_t) <= FILE_DATA ? 1 : -1 ];

static uint64_t head_sum( const file_head_t *h )
{
   const uint8_t *p = (const uint8_t*) h;
   uint64_t s = 0xcbf29ce484222325ull;
   for ( size_t i = 0; i < offsetof( file_head_t, head_sum ); i++ )
      s = ( s ^ p[i] ) * 0x100000001b3ull;
   return s;
}

static int file_seek( FILE *f, uint64_t off )
{
#if defined(_WIN32)
   return _fseeki64( f, (long long) off, SEEK_SET );
#else
   return fseeko( f, (off_t) off, SEEK_SET );
#endif
}

struct job
{
   enum { JOB_BUILD, JOB_LOAD, JOB_SUM } kind;
   const char *file;
   uint64_t   *sum;                 /* expected (load) or result (sum) */
   uint32_t    next, done;          /* atomic */
   int         bad;                 /* atomic */
   double      t0;
};

/* Progress every 10 seconds, by whichever thread gets there. */
static void job_progress( struct job *j )
{
   static double last;
   static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
   const uint32_t done = __atomic_add_fetch( &j->done, 1, __ATOMIC_RELAXED );
   const double now = seconds();
   if ( j->kind == JOB_SUM || pthread_mutex_trylock( &lk ) ) return;
   if ( last < j->t0 ) last = j->t0;
   if ( now - last >= 10. && done < NBLOCKS )
   {
      last = now;
      applog( LOG_INFO, "fdcxhash: %s dataset, %u%%, %.0f s left",
              j->kind == JOB_BUILD ? "building" : "loading",
              100 * done / NBLOCKS,
              ( now - j->t0 ) * ( NBLOCKS - done ) / done );
   }
   pthread_mutex_unlock( &lk );
}

static bool block_build( uint32_t b )
{
   fdcx_h1024 *out = block_ptr( b );
   const uint32_t first = b * BLOCK_ITEMS, n = block_items( b );
   const fdcx_h512 *cache = (const fdcx_h512*) ds_cache.p;
   uint32_t i = 0;
   for ( ; i + FDCX_BUILD_ITEMS <= n; i += FDCX_BUILD_ITEMS )
   {
      if ( !( i & 0xfff ) && stopped() ) return false;
      fdcx_build_items( cache, first + i, out + i );
   }
   if ( i < n )
   {
      fdcx_h1024 t[ FDCX_BUILD_ITEMS ];
      fdcx_build_items( cache, first + i, t );
      memcpy( out + i, t, ( n - i ) * sizeof t[0] );
   }
   return true;
}

static void *job_thread( void *arg )
{
   struct job *j = (struct job*) arg;
   FILE *f = NULL;
   uint32_t b;

#if defined(__linux__)
   /* Helpers inherit the one-cpu mask of a miner thread; use the main one. */
   cpu_set_t set;
   if ( !sched_getaffinity( getpid(), sizeof set, &set ) )
      sched_setaffinity( 0, sizeof set, &set );
#endif
   if ( j->kind == JOB_LOAD && !( f = fopen( j->file, "rb" ) ) )
   {
      __atomic_store_n( &j->bad, 1, __ATOMIC_RELAXED );
      return NULL;
   }
   while ( !stopped() && !__atomic_load_n( &j->bad, __ATOMIC_RELAXED )
           && ( b = __atomic_fetch_add( &j->next, 1, __ATOMIC_RELAXED ) )
              < NBLOCKS )
   {
      bool ok = true;
      switch ( j->kind )
      {
         case JOB_BUILD: ok = block_build( b );         break;
         case JOB_SUM:   j->sum[b] = block_sum( b );    break;
         case JOB_LOAD:
            ok = !file_seek( f, FILE_DATA + (uint64_t)b * BLOCK_BYTES )
                 && fread( block_ptr( b ), sizeof(fdcx_h1024),
                           block_items( b ), f ) == block_items( b )
                 && block_sum( b ) == j->sum[b];
            break;
      }
      if ( !ok ) { __atomic_store_n( &j->bad, 1, __ATOMIC_RELAXED ); break; }
      job_progress( j );
   }
   if ( f )
   {
#if defined(__linux__)
      /* Drop the page cache copy. */
      posix_fadvise( fileno( f ), 0, 0, POSIX_FADV_DONTNEED );
#endif
      fclose( f );
   }
   return NULL;
}

/* Blocks come from a counter, so any number of threads finishes the job. */
static bool run_job( struct job *j )
{
   pthread_t t[ MAX_BUILD_THREADS ];
   int n = 0;
   j->next = j->done = 0;
   j->bad  = 0;
   j->t0   = seconds();
   while ( n < ds_nthreads - 1 && n < MAX_BUILD_THREADS
           && !pthread_create( &t[n], NULL, job_thread, j ) ) n++;
   job_thread( j );
   while ( n > 0 ) pthread_join( t[ --n ], NULL );
   return !j->bad && !stopped() && j->done == NBLOCKS;
}

/* ------------------------------------------------------------------- file */

typedef enum { FILE_NONE, FILE_OK, FILE_DAMAGED, FILE_FOREIGN } file_state_t;

static file_state_t load_file( const char *path )
{
   file_head_t *h = (file_head_t*) malloc( sizeof *h );
   FILE *f = fopen( path, "rb" );
   file_state_t rc = FILE_FOREIGN;
   if ( !f || !h )
   {
      const int e = errno;
      if ( f ) fclose( f );
      free( h );
      /* Exists but unreadable: leave it alone. */
      return !f && e != ENOENT ? FILE_FOREIGN : FILE_NONE;
   }
   const bool got = fread( h, sizeof *h, 1, f ) == 1;
   fclose( f );
   if ( got && !memcmp( h->magic, FILE_MAGIC, sizeof FILE_MAGIC )
        && !memcmp( h->seed, fdcx_seed, 32 ) )
   {
      rc = FILE_DAMAGED;
      if ( h->items == FDCX_DATASET_ITEMS && h->blocks == NBLOCKS
           && h->block_items == BLOCK_ITEMS
           && h->item_bytes == sizeof(fdcx_h1024) && h->head_sum == head_sum( h ) )
      {
         struct job j = { .kind = JOB_LOAD, .file = path, .sum = h->sum };
         applog( LOG_INFO, "fdcxhash: loading dataset from %s", path );
         if ( run_job( &j ) ) rc = FILE_OK;
      }
   }
   free( h );
   return rc;
}

static bool save_file( const char *path )
{
   const size_t len = strlen( path ) + 5;
   char *tmp = (char*) malloc( len );
   file_head_t *h = (file_head_t*) calloc( 1, FILE_DATA );
   FILE *f = NULL;
   bool ok = false;
   int  e = 0;
   if ( !tmp || !h ) goto out;

   snprintf( tmp, len, "%s.tmp", path );
   memcpy( h->magic, FILE_MAGIC, sizeof FILE_MAGIC );
   memcpy( h->seed, fdcx_seed, 32 );
   h->items       = FDCX_DATASET_ITEMS;
   h->item_bytes  = sizeof(fdcx_h1024);
   h->block_items = BLOCK_ITEMS;
   h->blocks      = NBLOCKS;
   struct job j   = { .kind = JOB_SUM, .sum = h->sum };
   if ( !run_job( &j ) ) goto out;
   h->head_sum    = head_sum( h );

   errno = 0;
   if ( !( f = fopen( tmp, "wb" ) ) ) { e = errno; goto out; }
   ok = fwrite( h, FILE_DATA, 1, f ) == 1;
   for ( uint32_t b = 0; ok && b < NBLOCKS && !stopped(); b++ )
   {
      ok = fwrite( block_ptr( b ), sizeof(fdcx_h1024), block_items( b ), f )
           == block_items( b );
#if defined(__linux__)
      /* Write back as we go to limit dirty pages. */
      if ( ok && !fflush( f ) )
      {
         fdatasync( fileno( f ) );
         posix_fadvise( fileno( f ), 0, 0, POSIX_FADV_DONTNEED );
      }
#endif
   }
   if ( !ok ) e = errno;
   if ( fclose( f ) && ok ) { e = errno; ok = false; }
   ok = ok && !stopped();
   if ( ok )
   {
#if defined(_WIN32)
      remove( path );               /* rename does not replace there */
#endif
      if ( rename( tmp, path ) ) { e = errno; ok = false; }
   }
   if ( !ok ) remove( tmp );

out:
   if ( !ok && !stopped() )
      applog( LOG_WARNING, "fdcxhash: dataset not saved to %s: %s", path,
              e ? strerror( e ) : "out of memory" );
   free( h );
   free( tmp );
   return ok;
}

/* ------------------------------------------------------------- background */

/* The dataset must give the same hashes as the cache. */
static bool dataset_check( void )
{
   const fdcx_h512  *cache = (const fdcx_h512*)  ds_cache.p;
   const fdcx_h1024 *ds    = (const fdcx_h1024*) ds_mem.p;
   for ( int i = 0; i < 8; i++ )
   {
      uint8_t hdr[80], a[32], b[32];
      for ( int k = 0; k < 80; k++ ) hdr[k] = (uint8_t)( 131 * i + 7 * k + 1 );
      fdcx_hash( a, hdr, 80, cache, NULL );
      fdcx_hash( b, hdr, 80, cache, ds );
      if ( memcmp( a, b, 32 ) ) return false;
   }
   return true;
}

static void *ds_main( void *arg )
{
   (void)arg;
   file_state_t fs = FILE_NONE;
   double t0 = seconds();
   bool ok = false;

   if ( ds_file )
   {
      fs = load_file( ds_file );
      if ( fs == FILE_OK && !( ok = dataset_check() ) ) fs = FILE_DAMAGED;
      if ( stopped() ) return NULL;
      if ( ok )
         applog( LOG_NOTICE, "fdcxhash: dataset loaded in %.1f s",
                 seconds() - t0 );
      else if ( fs == FILE_DAMAGED )
         applog( LOG_WARNING, "fdcxhash: %s is damaged or incomplete, "
                              "building it again", ds_file );
      else if ( fs == FILE_FOREIGN )
         applog( LOG_WARNING, "fdcxhash: %s is not a readable FDCX dataset; it "
                              "is left alone and nothing will be saved", ds_file );
   }
   if ( !ok )
   {
      struct job j = { .kind = JOB_BUILD };
      t0 = seconds();
      applog( LOG_NOTICE, "fdcxhash: building the %.2f GB dataset with %d "
              "threads, mining starts when it is done",
              FDCX_DATASET_BYTES / 1e9, ds_nthreads );
      ok = run_job( &j );
      if ( stopped() ) return NULL;
      ok = ok && dataset_check();
      if ( ok )
         applog( LOG_NOTICE, "fdcxhash: dataset built in %.1f s",
                 seconds() - t0 );
   }
   if ( !ok )
   {
      applog( LOG_ERR, "fdcxhash: the dataset differs from the cache, not "
                       "mining. Check the memory of this machine." );
      __atomic_store_n( &ds_state, DS_FAILED, __ATOMIC_RELEASE );
      return NULL;
   }
   __atomic_store_n( &ds_state, DS_READY, __ATOMIC_RELEASE );

   if ( ds_file && ( fs == FILE_NONE || fs == FILE_DAMAGED ) )
   {
      t0 = seconds();
      if ( save_file( ds_file ) )
         applog( LOG_NOTICE, "fdcxhash: dataset saved to %s in %.0f s",
                 ds_file, seconds() - t0 );
   }
   return NULL;
}

bool fdcx_dataset_start( int nthreads, const char *file )
{
   bool ok = true;
   if ( !fdcx_cache_get() ) return false;
   pthread_mutex_lock( &ds_lock );
   if ( !ds_started )
   {
      ok = ds_mem.p || big_alloc( &ds_mem, FDCX_DATASET_BYTES );
      if ( ok )
      {
         applog( LOG_INFO, "fdcxhash: dataset memory %.2f GB, %.0f%% in "
                 "reserved huge pages", ds_mem.size / 1e9,
                 100. * ds_mem.huge / ds_mem.size );
         huge_hint( &ds_mem );
         ds_nthreads = nthreads > 0 ? nthreads : 1;
         ds_file     = file && *file ? strdup( file ) : NULL;
         __atomic_store_n( &ds_stop, 0, __ATOMIC_RELAXED );
         __atomic_store_n( &ds_state, DS_BUSY, __ATOMIC_RELEASE );
         ok = !pthread_create( &ds_thread, NULL, ds_main, NULL );
         ds_started = ok;
      }
      if ( !ok )
         applog( LOG_ERR, "fdcxhash: could not allocate the %.2f GB dataset",
                 FDCX_DATASET_BYTES / 1e9 );
   }
   pthread_mutex_unlock( &ds_lock );
   return ok;
}

void fdcx_dataset_release( void )
{
   pthread_mutex_lock( &ds_lock );
   if ( ds_started )
   {
      __atomic_store_n( &ds_stop, 1, __ATOMIC_RELAXED );
      pthread_join( ds_thread, NULL );
      ds_started = false;
   }
   __atomic_store_n( &ds_state, DS_NONE, __ATOMIC_RELEASE );
   big_free( &ds_mem );
   big_free( &ds_cache );
   free( ds_file );
   ds_file = NULL;
   pthread_mutex_unlock( &ds_lock );
}
