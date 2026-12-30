# Vendored RandomX core

**Upstream:** https://github.com/tevador/RandomX
**Commit:** `7c761cf007c758056dcb6eb438a32f780f81bdbd` (2026-08-07)
**Vendored:** upstream `src/` copied flat to `algo/randomx/randomx/`, no path rewriting
**License:** BSD-3-Clause (`randomx/LICENSE`), combines freely with cpuminer-opt's
GPLv2-or-later. No file here originates from xmrig.

Upstream is self-contained: it brings its own argon2, blake2b, CPU feature detection and
virtual-memory/W^X layer, so no shim code was needed.

## Dropped from upstream `src/`

- **RISC-V:** `aes_hash_rv64_*`, `jit_compiler_rv64*`, `cpu_rv64.S`, `tests/riscv64_*.s` --
  no RISC-V target in this tree.
- **`assembly_generator_x86.{cpp,hpp}`:** used only by upstream's `randomx-codegen` dev tool;
  nothing in the mining path includes it.
- **`tests/`, `CMakeLists.txt`, `vcxproj/`, `doc/`:** build and dev scaffolding. The test
  vectors were transcribed into `randomx-kat.c`, which cites the upstream line numbers.

Everything else is byte-identical to upstream, except for the edits listed below.

## Editing the vendored files

Allowed for measured speedups. Keep each change small and list it here, because every one turns
a re-sync into a merge. `randomx-kat --cores` must pass before and after with the same checksums.

Current edits, marked `cpuminer:` in the C++ file:

- `jit_compiler_a64_static.S` (main loop) and `emitMemLoadFP()` in `jit_compiler_a64.cpp`: the
  32-bit integer pairs are loaded and widened in the vector unit (`ldr d` + `sxtl`) instead of
  `ldpsw` + 2x `ins`. +5 to 6% on a Cortex-A76.
- `generateProgram()` in `jit_compiler_a64.cpp`: the instruction cache flush skips the unused part
  of the instruction buffer.
- `h_FSWAP_R()` in `jit_compiler_a64.cpp`: one `ext` instead of three element moves.
- `emitAddWrapped()` in `jit_compiler_a64.cpp/.hpp`: a scratchpad offset just below the mask size is
  subtracted with one instruction instead of added with two.
- `hashAndFillAes1Rx4()` in `aes_hash.cpp`, aarch64 only: the scratchpad data is the key operand of
  the next `aese`/`aesd`, which saves the separate XOR. These three together: +1.3 to 1.5%.
- V2 F/E mix in `jit_compiler_a64_static.S`: the same key folding, with each `aese`/`aesmc` pair
  adjacent. RandomX V2 only: +3.7% on one Cortex-A76, about +2% with all cores of an RK3588S.
- `jit_scheduler_a64.hpp` (ours, not vendored) and its calls in `jit_compiler_a64.cpp/.hpp`: reorders
  the VM instructions for in-order cores such as the Cortex-A55, chosen at run time. Temporary
  registers rotate between x20, x10 and x19 for it.
- `AlignedAllocator::allocMemory()` in `allocator.cpp`, Linux only: buffers of 256 KiB and more are
  2 MiB aligned and ask for transparent huge pages. +50% on an i7-7700K (rx/0, 4 threads) when no
  huge pages are reserved.

Scoped compiler flags and warning suppressions still belong in `Makefile.am`
(`librandomx*_a_CFLAGS`), following the `libcurvehash_secp256k1.a` precedent.

## Re-sync procedure

```sh
git clone --depth 1 https://github.com/tevador/RandomX
cd RandomX && mkdir build && cd build
cmake -DARCH=native .. && make -j4 && ./randomx-tests   # must pass before you trust it
```

Then copy the file list from `Makefile.am`'s `librandomx_a_SOURCES` and re-run `make check`
here. Re-verify the hex test vectors in `randomx-kat.c` against upstream's `src/tests/tests.cpp`
programmatically rather than by eye -- note upstream's `test_f` key is 32 bytes on the page but
its **key size is 31**, because upstream's helper passes `sizeof(array) - 1`.

## Build notes

- **Do not add `-maes` or a fixed `-march`.** `HAVE_AES` in `intrin_portable.h` degrades to 0
  when `__AES__` / `__ARM_FEATURE_AES` is absent, and there is a portable path for
  `!defined(__SSE2__)` as well, so the core compiles on every ISA tier this tree builds and
  low tiers correctly fall back to soft AES. Inheriting each tier's own flags is what makes a
  build match the CPU it targets.
- **aarch64 needs `-DHAVE_HWCAP`.** `cpu.cpp` gates its ARM AES detection on
  `#if defined(HWCAP_AES)`, which only exists once `<asm/hwcap.h>` has been included, and that
  include sits behind `HAVE_HWCAP`. Without it the hardware-AES path is compiled and then never
  selected. Set from `configure`'s `asm/hwcap.h` check.
- **`randomx_get_flags()` cannot tell "not compiled in" from "CPU lacks it"**, because it ANDs
  the compile-time answer with runtime CPUID. `randomx-buildinfo.cpp` reports the compile-time
  half and must stay inside `librandomx.a` so it sees the library's own flags.
- `librandomx.a` does not link alone: `dataset.cpp` calls
  `randomx_argon2_impl_{ssse3,avx2}()` unconditionally, and the two satellite libraries define
  them (returning NULL when their ISA was not compiled in).
