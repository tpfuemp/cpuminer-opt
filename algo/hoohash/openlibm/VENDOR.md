# OpenLibm subset for hoohashv110

Source: https://github.com/JuliaMath/openlibm tag `v0.8.7`, tarball
`v0.8.7.tar.gz`, sha256
`e328a1d59b94748b111e022bca6a9d2fc0481fb57d23c87d90f394b559d4f062`. That is the
version and hash PePe-core pins (`depends/packages/openlibm.mk`) and links for
hoohash on every release target.

Licence: `LICENSE.md` (FreeBSD msun / FDLIBM notices, BSD/ISC, MIT). Each source
file keeps its own notice.

## What is here

- `src/`: `s_sin.c s_cos.c s_sincos.c k_sin.c k_cos.c e_rem_pio2.c k_rem_pio2.c
  e_exp.c s_scalbn.c s_floor.c` (the closure of sin, cos, sincos and exp) and
  all of upstream's `src/*.h`.
- `include/`: all of upstream's `include/*.h`.

Every file is byte-identical to the tarball. Do not edit them; adjust
`../hoo-olm-prelude.h` or the `libhoohash_olm.a` flags in `Makefile.am`.

## How it is built

`libhoohash_olm.a` (Makefile.am) compiles each file with
`-include ../hoo-olm-prelude.h`, which renames every defined symbol to
`hoo_olm_*`, disables the alias macros, drops `OLM_DLLEXPORT` and pins
`no-fast-math` / `fp-contract=off`. Only `copysign` (exact everywhere) still
comes from the system libm. `hoohash.c` calls these on `_WIN32`, or anywhere
with `-DHOO_OPENLIBM`.

## Re-sync

Copy the same file list from the new tag, then verify all of the following
before shipping:

1. `nm` of the library shows only `hoo_olm_*` definitions.
2. 0 `vfmadd`/`fmadd` instructions in the library objects.
3. Real-block KATs pass on Windows and in a `-DHOO_OPENLIBM` Linux build.
4. The digests still match PePe-core's pinned version.
