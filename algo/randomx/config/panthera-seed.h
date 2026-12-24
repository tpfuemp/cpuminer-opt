/* Panthera's seed stage, algo/randomx/panthera-seed.c. Apart from panthera.h
 * because that one also redefines the core's constants. */
#ifndef RANDOMX_PANTHERA_SEED_H
#define RANDOMX_PANTHERA_SEED_H

#include <stddef.h>

void randomx_panthera_seed( void *seed, size_t len );
void randomx_panthera_seed_free( void );

#endif
