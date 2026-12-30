# RandomX for Kvanta5

**Coin:** Kvanta5 (KV5)
**Algorithm name:** `randomx-kv5` (aliases: `rx/kv5`, `randomkv5`)
**Family:** RandomX V2, salt-only variant on a Bitcoin-style stratum

```
./cpuminer -a randomx-kv5 -o stratum+tcp://<pool>:<port> -u <wallet> -p x
```

---

## Overview

RandomX V2 with a different argon2 salt (`Kvanta5-RandomX-v2`). The V2 flag
changes the programs the VM runs (384 instructions instead of 256, among others), so
every hash differs from rx/0. The dataset has the same 2 GB structure.

The block header is the ordinary 80-byte Bitcoin header, and there is no
commitment step:

```
rx = RandomX( seedhash, header80 )
```

**The RandomX hash itself is compared with the target.** Scash extends the
header with 32 zero bytes and blake2b-commits the result; KV5 does neither.

## Dataset key

The pool sends the key with the job: `mining.notify` carries a tenth parameter,
`seedhash`, the 32-byte RandomX seed in raw byte order. It changes every 2048
blocks, and mining pauses for some seconds while the dataset is rebuilt.

## Stratum

Ordinary Bitcoin stratum (`mining.subscribe`, `mining.authorize`,
`mining.notify`, five-parameter `mining.submit`). Pools that offer KV5 over the
Monero-style `login` protocol are not supported, and neither is solo mining.

## Memory

Same as rx/0: 2080 MiB dataset, 256 MiB cache, 2 MiB per thread. Huge pages
matter. On Linux the miner uses reserved ones if there are any, else transparent ones; it prints
the exact `sysctl` command when it gets neither.

## Correctness

The startup self-test hashes the known-answer vectors from Kvanta5-Core
(`kvanta5_randomx_v2_known_answer`) with both the interpreter and the JIT. The miner
refuses to start if a digest differs.
