// Force-included (-include) into every vendored OpenLibm file, see Makefile.am.
// Keeps the vendored sources byte-identical to upstream while:
//  - renaming every symbol they define, so a static link can never pick them
//    for, or shadow, the system libm's sin/floor/ldexp used by other algos;
//  - pinning strict, non-contracted FP regardless of the global CFLAGS
//    (-Ofast on ARM, -march with FMA on x86), like PePe-core's non-FMA x86-64;
//  - dropping OLM_DLLEXPORT, which on Windows would export them from the exe.
#ifndef HOO_OLM_PRELUDE_H
#define HOO_OLM_PRELUDE_H

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize ("no-fast-math", "fp-contract=off")
#endif
#if defined(__clang__)
#pragma clang fp contract(off)
#endif

#define OPENLIBM_DEFS_H_ 1
#define OLM_DLLEXPORT

// cdefs-compat.h takes these when defined: no aliases (ldexp, sinl, ...) at all.
// Renaming an alias cannot work, its target is stringized before expansion.
#define __strong_reference(sym, alias)
#define __weak_reference(sym, alias)

#define sin                 hoo_olm_sin
#define cos                 hoo_olm_cos
#define sincos              hoo_olm_sincos
#define exp                 hoo_olm_exp
#define floor               hoo_olm_floor
#define scalbn              hoo_olm_scalbn
#define __kernel_sin        hoo_olm_kernel_sin
#define __kernel_cos        hoo_olm_kernel_cos
#define __kernel_rem_pio2   hoo_olm_kernel_rem_pio2
#define __ieee754_rem_pio2  hoo_olm_ieee754_rem_pio2

#endif
