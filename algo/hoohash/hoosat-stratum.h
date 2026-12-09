#ifndef HOOSAT_STRATUM_H__
#define HOOSAT_STRATUM_H__ 1

// Hoosat Network (HTN): HoohashV110 over the pool-sent pre-PoW hash, spoken
// through htn-stratum-bridge (a Kaspa-bridge dialect). See hoosat-stratum.c.

#include "miner.h"

// work->data layout for -a hoosat (32-bit words, host order):
//   0..7   prePow (raw bytes)        8..9  timestamp, int64 ms, LE
//   18     nonce bits 63..32 (extranonce on top, then per-process random)
//   19     nonce bits 31..0 (the per-thread scan range)
// Words 0..18 are the 76 bytes std_get_new_work compares, so a new job
// (prePow, ts or high nonce word) resets the scan range.
#define HOOSAT_TS_WORD      8
#define HOOSAT_NONCE_HI     18

// Rewrites bare JSON integers of 19+ digits as strings (jansson 2.6 rejects
// values above 2^63). Returns a malloc'd copy.
char *hoosat_quote_big_ints( const char *s );

bool hoosat_set_extranonce( struct stratum_ctx *sctx, json_t *params );
bool hoosat_stratum_notify( struct stratum_ctx *sctx, json_t *params );
void hoosat_subscribe_reset( struct stratum_ctx *sctx );

// target = 2^224 / diff as the bridge computes it (53-bit), minus one.
void hoosat_diff_to_target( uint32_t *target, double diff );

// Caller holds sctx->work_lock and g_work_lock (see stratum_gen_work).
void hoosat_stratum_gen_work( struct stratum_ctx *sctx, struct work *g_work );

void hoosat_build_stratum_request( char *req, struct work *work,
                                   struct stratum_ctx *sctx );

#endif
