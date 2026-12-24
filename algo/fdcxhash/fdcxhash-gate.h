#ifndef FDCXHASH_GATE_H__
#define FDCXHASH_GATE_H__ 1

#include "algo-gate-api.h"
#include "fdcxhash.h"

/* The 4.5 GiB dataset, loaded or built by a background thread. */

/* The light cache, built on first use. NULL when out of memory. */
const fdcx_h512 *fdcx_cache_get( void );
/* False, with the reason in err, when the dataset cannot fit now. */
bool fdcx_dataset_fits( uint64_t reclaimable, char *err, size_t errlen );
/* Allocate and start the background thread. Idempotent. */
bool fdcx_dataset_start( int nthreads, const char *file );
/* The finished dataset, or NULL while it is being prepared or has failed. */
const fdcx_h1024 *fdcx_dataset_get( void );
bool fdcx_dataset_failed( void );
/* Stop a running build and free everything. No thread may be hashing. */
void fdcx_dataset_release( void );

const char *fdcxhash_self_test( const fdcx_h512 *cache );
int scanhash_fdcxhash( struct work *work, uint32_t max_nonce,
                       uint64_t *hashes_done, struct thr_info *mythr );
bool register_fdcxhash_algo( algo_gate_t *gate );

#endif
