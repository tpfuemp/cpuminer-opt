# fdcxhash: provenance

Source: <https://github.com/fdcx-chain/fdcx-hash>, `fdcxhash.cpp`, MPL-2.0, itself
derived from Iron Fish's FishHash (<https://github.com/iron-fish/fish-hash>).

`fdcxhash.c` is a rewrite in C after that file and keeps its license header. The
other files here are new and carry the license of this repository.

| Here | Upstream | Relation |
|---|---|---|
| `fdcx_seed` | `seed` | Same bytes |
| `fdcx_build_cache` | `build_light_cache` | Same algorithm |
| `fdcx_build_items` | `calculate_dataset_item` | Several items advance together |
| `fdcx_hash` | `hash` / `fishhash_kernel` | Same algorithm, plain C |
| `fdcx_hash_lanes` | none | Several nonces at once, own BLAKE3 lanes |
| Keccak-512 | its `keccak.c` | Own code, 64-byte input only, 0x01 padding |
| BLAKE3 | its bundled copy | `algo/blake3/` of this tree |

Left out: hashing without the dataset (only the self-test does that) and
building dataset items while mining.
