/* Hoosat Network (HTN) stratum, htn-stratum-bridge dialect:
 *   <- set_extranonce [hex]           optional, no "mining." prefix
 *   <- mining.set_difficulty [diff]   share target = 2^224 / diff
 *   <- mining.notify [job_id, [4 x u64 LE], ts_ms], id = job id
 *      (or [job_id, "<80 hex>"], also accepted)
 *   -> mining.submit [worker, job_id, "<nonce 16 hex>", "<pow 64 hex>"]
 * No coinbase or extranonce2: the miner varies a 64-bit nonce whose top bytes
 * are the extranonce.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <time.h>
#include <unistd.h>
#include "hoosat-stratum.h"

/* -------------------------------------------------------------- JSON */

char *hoosat_quote_big_ints( const char *s )
{
   const size_t n = strlen( s );
   char *o = (char*) malloc( 2 * n + 1 );
   size_t k = 0;
   bool instr = false, esc = false;

   if ( !o ) return NULL;
   for ( size_t i = 0; i < n; i++ )
   {
      const char c = s[i];
      if ( instr )
      {
         o[k++] = c;
         if ( esc ) esc = false;
         else if ( c == '\\' ) esc = true;
         else if ( c == '"' ) instr = false;
         continue;
      }
      if ( c == '"' ) { instr = true; o[k++] = c; continue; }
      const bool tok_start = ( i == 0 )
          || !( isdigit( (unsigned char)s[i-1] ) || s[i-1] == '-'
             || s[i-1] == '.' || s[i-1] == 'e' || s[i-1] == 'E'
             || s[i-1] == '+' );
      if ( isdigit( (unsigned char)c ) && tok_start )
      {
         size_t j = i;
         while ( j < n && isdigit( (unsigned char)s[j] ) ) j++;
         if ( j - i >= 19
              && ( j >= n || ( s[j] != '.' && s[j] != 'e' && s[j] != 'E' ) ) )
         {
            o[k++] = '"';
            memcpy( o + k, s + i, j - i );
            k += j - i;
            o[k++] = '"';
            i = j - 1;
            continue;
         }
      }
      o[k++] = c;
   }
   o[k] = '\0';
   return o;
}

/* One u64 from a JSON integer or a decimal string (as quoted above). */
static bool hoosat_json_u64( json_t *v, uint64_t *out )
{
   if ( json_is_integer( v ) )
   {
      json_int_t x = json_integer_value( v );
      if ( x < 0 ) return false;
      *out = (uint64_t)x;
      return true;
   }
   const char *t = json_string_value( v );
   if ( !t || !*t ) return false;
   char *end = NULL;
   *out = strtoull( t, &end, 10 );
   return end && *end == '\0';
}

/* ---------------------------------------------------------- extranonce */

void hoosat_subscribe_reset( struct stratum_ctx *sctx )
{
   pthread_mutex_lock( &sctx->work_lock );
   free( sctx->xnonce1 );
   sctx->xnonce1 = NULL;
   sctx->xnonce1_size = 0;
   sctx->xnonce2_size = 0;
   pthread_mutex_unlock( &sctx->work_lock );
}

/* set_extranonce [hex]: the top bytes of every 64-bit nonce this session. They
 * must fit the nonce's high word, so at most 4 bytes. */
bool hoosat_set_extranonce( struct stratum_ctx *sctx, json_t *params )
{
   const char *x = json_string_value( json_array_get( params, 0 ) );
   char buf[12];
   size_t len;

   if ( !x )
   {
      applog( LOG_ERR, "Hoosat: set_extranonce without a hex string" );
      return false;
   }
   if ( !strncmp( x, "0x", 2 ) ) x += 2;
   len = strlen( x );
   if ( len > 8 || ( len && strspn( x, "0123456789abcdefABCDEF" ) != len ) )
   {
      applog( LOG_ERR, "Hoosat: unsupported extranonce \"%s\" (at most 4 bytes)", x );
      return false;
   }
   /* an odd-length extranonce is a number: left-pad to whole bytes */
   snprintf( buf, sizeof buf, "%s%s", ( len & 1 ) ? "0" : "", x );
   len = strlen( buf ) / 2;

   pthread_mutex_lock( &sctx->work_lock );
   free( sctx->xnonce1 );
   sctx->xnonce1 = len ? (uchar*) calloc( 1, len ) : NULL;
   sctx->xnonce1_size = sctx->xnonce1 ? len : 0;
   if ( sctx->xnonce1 )
      hex2bin( sctx->xnonce1, buf, len );
   sctx->xnonce2_size = 0;
   pthread_mutex_unlock( &sctx->work_lock );

   if ( !opt_quiet )
      applog( LOG_INFO, "Hoosat extranonce 0x%s (%u bytes)", buf, (unsigned)len );
   return true;
}

/* -------------------------------------------------------------- notify */

bool hoosat_stratum_notify( struct stratum_ctx *sctx, json_t *params )
{
   json_t *jid = json_array_get( params, 0 );
   json_t *jh  = json_array_get( params, 1 );
   char idbuf[32];
   const char *job_id = json_string_value( jid );
   uint8_t prepow[32];
   uint64_t ts = 0;

   if ( !job_id && json_is_integer( jid ) )
   {
      snprintf( idbuf, sizeof idbuf, "%lld", (long long)json_integer_value( jid ) );
      job_id = idbuf;
   }
   if ( !job_id || !jh )
   {
      applog( LOG_ERR, "Hoosat notify: expected [job_id, header, timestamp]" );
      return false;
   }
   if ( json_is_array( jh ) )
   {
      if ( json_array_size( jh ) != 4
           || !hoosat_json_u64( json_array_get( params, 2 ), &ts ) )
      {
         applog( LOG_ERR, "Hoosat notify: expected 4 header words and a timestamp" );
         return false;
      }
      for ( int k = 0; k < 4; k++ )
      {
         uint64_t w;
         if ( !hoosat_json_u64( json_array_get( jh, k ), &w ) )
         {
            applog( LOG_ERR, "Hoosat notify: header word %d is not a u64", k );
            return false;
         }
         for ( int b = 0; b < 8; b++ )
            prepow[ 8*k + b ] = (uint8_t)( w >> ( 8*b ) );
      }
   }
   else
   {
      /* 64 hex of the hash bytes in order, then the timestamp's LE bytes */
      const char *hx = json_string_value( jh );
      uint8_t tsle[8];
      if ( !hx || strlen( hx ) != 80 || !hex2bin( prepow, hx, 32 )
           || !hex2bin( tsle, hx + 64, 8 ) )
      {
         applog( LOG_ERR, "Hoosat notify: invalid header" );
         return false;
      }
      for ( int b = 0; b < 8; b++ )
         ts |= (uint64_t)tsle[b] << ( 8*b );
   }

   pthread_mutex_lock( &sctx->work_lock );
   free( sctx->job.job_id );
   sctx->job.job_id = strdup( job_id );
   memcpy( sctx->job.hoosat_prepow, prepow, 32 );
   sctx->job.hoosat_ts  = (int64_t)ts;
   sctx->job.hoosat_job = true;
   sctx->job.rx_job     = false;
   sctx->job.clean      = true;
   sctx->job.diff       = sctx->next_diff;
   sctx->block_height   = 0;          /* not in the notify */
   pthread_mutex_unlock( &sctx->work_lock );
   return true;
}

/* -------------------------------------------------------------- target */

void hoosat_diff_to_target( uint32_t *target, double diff )
{
   uint64_t w[4] = { 0, 0, 0, 0 };
   double v;

   if ( !( diff > 0.0 ) ) diff = 1.0;
   v = ldexp( 1.0, 224 ) / diff;
   if ( v >= ldexp( 1.0, 255 ) )
      w[0] = w[1] = w[2] = w[3] = ~0ULL;
   else if ( v < ldexp( 1.0, 64 ) )
      w[0] = (uint64_t)v;
   else
   {
      const int e = ilogb( v );                         /* 64 <= e < 255 */
      const uint64_t m = (uint64_t)ldexp( v, 63 - e );  /* exact, <= 53 bits */
      const int sh = e - 63, q = sh / 64, r = sh % 64;
      w[q] = m << r;
      if ( r && q + 1 < 4 ) w[q+1] = m >> ( 64 - r );
   }
   for ( int i = 0; i < 4; i++ )                        /* minus one */
      if ( w[i]-- ) break;
   for ( int i = 0; i < 4; i++ )
   {
      target[ 2*i ]     = (uint32_t)w[i];
      target[ 2*i + 1 ] = (uint32_t)( w[i] >> 32 );
   }
}

/* ------------------------------------------------------------ gen work */

/* Nonce high-word bits below the extranonce: random per process, so rigs
 * sharing a worker name do not scan the same nonces. */
static uint32_t hoosat_nonce_salt( void )
{
   static uint32_t salt;
   static bool have;
   if ( !have )
   {
      uint64_t x = (uint64_t)time( NULL ) ^ ( (uint64_t)getpid() << 32 )
                 ^ (uint64_t)(uintptr_t)&x ^ (uint64_t)clock();
      x += 0x9e3779b97f4a7c15ULL;                       /* splitmix64 */
      x = ( x ^ ( x >> 30 ) ) * 0xbf58476d1ce4e5b9ULL;
      x = ( x ^ ( x >> 27 ) ) * 0x94d049bb133111ebULL;
      salt = (uint32_t)( x ^ ( x >> 31 ) );
      have = true;
   }
   return salt;
}

void hoosat_stratum_gen_work( struct stratum_ctx *sctx, struct work *g_work )
{
   uint32_t hi = hoosat_nonce_salt();
   const size_t xn = sctx->xnonce1_size;

   if ( sctx->xnonce1 && xn > 0 && xn <= 4 )
   {
      uint32_t pre = 0;
      for ( size_t i = 0; i < xn; i++ )
         pre = ( pre << 8 ) | sctx->xnonce1[i];
      if ( xn == 4 )
         hi = pre;
      else
      {
         const int bits = 8 * (int)xn;
         hi = ( pre << ( 32 - bits ) ) | ( hi & ( 0xffffffffU >> bits ) );
      }
   }

   g_work->hoosat_work = true;
   memset( g_work->data, 0, sizeof g_work->data );
   memcpy( g_work->data, sctx->job.hoosat_prepow, 32 );
   g_work->data[ HOOSAT_TS_WORD     ] = (uint32_t)  sctx->job.hoosat_ts;
   g_work->data[ HOOSAT_TS_WORD + 1 ] = (uint32_t)( (uint64_t)sctx->job.hoosat_ts >> 32 );
   g_work->data[ HOOSAT_NONCE_HI    ] = hi;
   g_work->xnonce2_len = 0;

   hoosat_diff_to_target( g_work->target, g_work->targetdiff );
   net_diff = 0.;   /* no nbits in an HTN job */
}

/* -------------------------------------------------------------- submit */

void hoosat_build_stratum_request( char *req, struct work *work,
                                   struct stratum_ctx *sctx )
{
   static int seq = 4;   /* the shared response handler ignores ids below 4 */
   char powstr[65];
   const uint64_t nonce = ( (uint64_t)work->data[ HOOSAT_NONCE_HI ] << 32 )
                        | work->data[ HOOSAT_NONCE_HI + 1 ];
   (void)sctx;

   bin2hex( powstr, work->hoosat_pow, 32 );   /* raw digest bytes, unreversed */
   snprintf( req, JSON_BUF_LEN,
      "{\"id\": %d, \"method\": \"mining.submit\", "
      "\"params\": [\"%s\", \"%s\", \"%016llx\", \"%s\"]}",
      seq++, rpc_user, work->job_id, (unsigned long long)nonce, powstr );
   if ( seq > 1000000 ) seq = 4;
}
