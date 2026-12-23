/* RandomX-Scash (Satoshi Cash) -- "rx/scash", zpool's "randomSCASH".
 *
 * Tier 1: the only difference from rx/0 is the argon2 salt, applied at RUNTIME
 * on the stock core (randomx-variant.c). What the coin hashes, and what it
 * compares with the target, does differ -- see randomx-scash.c.
 *
 * Constants from the consensus source:
 *   ScashNetworkCommunity/scash, commit 1d6ba4d45b7608bcfb0899866a99325382189ae7
 *   depends/packages/randomx.mk (tevador/RandomX v1.2.1) and
 *   depends/patches/randomx/custom_configuration.patch
 *
 * Not named RANDOMX_ARGON_SALT, for the reason given in config/sfx.h.
 */

#ifndef CPUMINER_RANDOMX_CONFIG_SCASH_H
#define CPUMINER_RANDOMX_CONFIG_SCASH_H

#define RANDOMX_ARGON_SALT_SCASH "RandomX-Scash\x01"

#endif
