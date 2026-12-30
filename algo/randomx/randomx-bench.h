/* Measurement and cross-check modes of the randomx-kat test program. Not
 * linked into cpuminer. */

#ifndef RANDOMX_BENCH_H
#define RANDOMX_BENCH_H

#include <stdbool.h>

/* `algo` is a cpuminer --algo name, or "all". `init_threads` builds the
 * dataset; 0 picks half the cpus. All return 0 on success, 1 on failure and
 * 2 for an unknown algo. */

/* Every core: JIT and batched digests against its own interpreter. Light mode,
 * so no dataset. */
int rx_bench_check( const char *algo );

/* One-shot vs batched driver on one thread, ABBA, best of two. `nonces` <= 0
 * calibrates to about two seconds per arm. */
int rx_bench_drivers( const char *algo, int nonces, int init_threads );

/* Thread-count sweep. `nonces` is per thread; <= 0 calibrates to about one
 * second on one thread. Thread N is bound to cpus[N] (Linux only); NULL leaves
 * placement to the scheduler, otherwise `maxthreads` entries are needed. */
int rx_bench_sweep( const char *algo, int nonces, int maxthreads,
                    int init_threads, const int *cpus );

/* Do not use reserved huge pages; transparent ones only if asked for. */
void rx_bench_normal_pages( bool transparent );

#endif /* RANDOMX_BENCH_H */
