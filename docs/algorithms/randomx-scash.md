# RandomX for Scash

**Coin:** Satoshi Cash (SCASH)
**Algorithm name:** `randomx-scash` (aliases: `rx/scash`, `randomscash`)
**Family:** RandomX, salt-only variant with a Bitcoin-style block header

```
./cpuminer -a randomx-scash -o stratum+tcp://<pool>:<port> -u <wallet> -p x
```

---

## Overview

The RandomX engine is unmodified rx/0; only the argon2 salt differs
(`RandomX-Scash\x01`). What surrounds it is Bitcoin, not Monero:

```
header112  = 80-byte block header || 32 zero bytes
rx         = RandomX( key, header112 )
commitment = blake2b-256( header112 || rx )
```

The 32 zero bytes are the header's `hashRandomX` field, which a found block carries
filled in. **The commitment, not the RandomX hash, is compared with the target.**

## Dataset key

```
epoch = nTime / 604800                               (one week)
key   = sha256d( "Scash/RandomX/Epoch/<epoch>" )
```

The key is not sent by the pool; the miner derives it from the job's `ntime`. Once a
week it changes and mining pauses for some seconds while the dataset is rebuilt.

## Stratum

Ordinary Bitcoin stratum (`mining.subscribe`, `mining.notify`, five-parameter
`mining.submit`). Pools that offer Scash over the Monero-style `login` protocol are not
supported, and neither is solo mining.

## Memory

Same as rx/0: 2080 MiB dataset, 256 MiB cache, 2 MiB per thread. Huge pages matter. On
Linux the miner uses reserved ones if there are any, else transparent ones; it prints the exact
`sysctl` command when it gets neither.

## Correctness

The startup self-test recomputes the Scash mainnet genesis block: its RandomX hash must
match the value in the chain parameters and its commitment must meet the block's target.
