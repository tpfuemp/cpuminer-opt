# fdcxhash

**Coin:** FearDC (FDCX)
**Algorithm name:** `fdcxhash`
**Family:** FishHash (Iron Fish) with a seed of its own: memory-hard, fixed dataset

```
./cpuminer -a fdcxhash -o stratum+tcp://<pool>:<port> -u <address>.<worker> -p x \
           --data-file fdcx.dat
```

---

## Dataset and start time

Every hash reads a table of 4.83 GB in RAM. It is built at each start unless
`--data-file FILE` is given: then it is saved once and loaded from there.

| Machine, 8 threads | Build | Load from file |
|---|---|---|
| i7-11700F | 93 s | 2 to 4 s (file still in the disk cache) |
| NanoPi R6S (RK3588S) | 148 s | not measured |

- Mining starts as soon as the table is ready; the file is written afterwards.
- The table never changes, so the file stays valid. It is the same on all platforms and can be
  copied to other machines.
- It belongs to FDCX only. Other FishHash coins use another seed; their files are refused, and
  a file that is not an FDCX dataset is never overwritten.
- The file carries checksums. A damaged file is noticed while loading and written anew.
- An interrupted save can leave `FILE.tmp` behind. It may be deleted.

## Memory

4.6 GiB free, whatever the number of threads. With less the miner refuses to start, or answers
409 when switched to this algorithm over the REST API. 32-bit builds are not supported.

Huge pages matter on Linux: an RK3588S does 0.81 MH/s without and 1.43 MH/s with them.

- Linux: used automatically when transparent huge pages are set to `madvise` or `always`, the
  usual default. Otherwise `sysctl -w vm.nr_hugepages=2304`.
- Windows: works well without (see below). Large pages are used when the user has the right
  "Lock pages in memory" and the miner runs as administrator; their effect is not measured.

## Expected speed

| Machine | Threads | Hash rate |
|---|---|---|
| i7-11700F, Windows, AVX-512 build, no large pages | 8 | 1.45 to 1.55 MH/s |
| i7-11700F, Linux under WSL | 8 | 1.0 to 1.3 MH/s |
| NanoPi R6S (RK3588S) | 8 | 1.44 MH/s |

Memory is the limit, not the cores: each hash reads 12 KB in 96 random places. Faster RAM helps
more than a faster CPU. GPUs are far ahead.

## Algorithm

```
seed   = BLAKE3( header80 ), 64 bytes
mix    = seed || seed
32 x:    f0, f1, f2 = dataset[ mix32[0] ], dataset[ mix32[4] ], dataset[ mix32[8] ]   (mod 37748717)
         f1  = ( mix32 * 0x01000193 ) ^ f1
         f2  = mix ^ f2
         mix = f0 * f1 + f2                              (64-bit words)
digest = BLAKE3( seed || fnv-fold( mix ) ), 32 bytes
```

The dataset has 37,748,717 items of 128 bytes, computed from a 72 MiB cache as in ethash (512
parents, original Keccak padding). There are no epochs and no random programs.

Header, merkle root, stratum and share difficulty are Bitcoin's. The block id is the sha256d of
the header, not this hash.

## Correctness

At startup the miner recomputes three mainnet blocks from the cache. When the dataset is ready it
is compared with the cache, and each thread checks its hash code on the same blocks. It refuses
to mine on any difference.
