/*
 * cpuminer: instruction scheduling for in-order aarch64 cores.
 *
 * Reorders the generated VM instructions in one pass: each one goes into the
 * earliest cycle in which its inputs are ready and an issue slot is free.
 * Branches, branch targets and rounding mode changes are never crossed, loads
 * never move across a store. Out-of-order cores lose speed and skip this.
 */

#pragma once

#include <cstdint>
#include <cstring>
#include <initializer_list>
#if defined(__linux__)
#include <sys/auxv.h>
#endif

namespace randomx {

	/* Is the calling thread on an in-order core? */
	static inline bool onInOrderCore() {
#if defined(__linux__)
		constexpr unsigned long hwcapCpuid = 1ul << 11;
		if (!(getauxval(AT_HWCAP) & hwcapCpuid))
			return false;
		uint64_t midr;
		__asm__ volatile("mrs %0, S3_0_C0_C0_0" : "=r"(midr)); // emulated by the kernel
		if ((midr >> 24 & 0xff) != 0x41)
			return false;
		switch (midr >> 4 & 0xfff) {
		case 0xd02: // Cortex-A34
		case 0xd03: // Cortex-A53
		case 0xd04: // Cortex-A35
		case 0xd05: // Cortex-A55
		case 0xd46: // Cortex-A510
		case 0xd80: // Cortex-A520
			return true;
		}
#endif
		return false;
	}

	class SchedulerA64 {
	public:
		/* Reorder n instructions. Bit i of "targets": something branches to i. */
		static void run(uint32_t* code, uint32_t n, const uint64_t* targets) {
			static const Table tab;
			constexpr uint32_t Cycles = 128;
			struct Reg { uint32_t ready, used; };

			uint32_t slot[Cycles][2];
			uint8_t busy[Cycles + 1];
			Reg reg[NoReg + 1];
			memset(slot, 0, sizeof(slot));
			memset(busy, 0, sizeof(busy));
			memset(reg, 0, sizeof(reg));

			uint32_t begin = 0, start = 1, lastLoad = 0, lastStore = 0;

			while (begin < n) {
				uint32_t pos = begin, firstFree = 0, top = 0;
				bool literals = false;

				for (; pos < n; ++pos) {
					const uint32_t ins = code[pos];
					const uint32_t type = tab.type[ins >> 21];
					if (type == Barrier || (pos != begin && (targets[pos / 64] >> (pos % 64) & 1)))
						break;

					const uint64_t c = tab.desc[type];
					const uint32_t d = (ins & c & 31) + (c >> 8 & 127);
					const uint32_t a = (ins >> 5 & (uint32_t)(c >> 16) & 31) + (c >> 24 & 127);
					const uint32_t b = (ins >> 16 & (uint32_t)(c >> 32) & 31) + (c >> 40 & 127);

					uint32_t t = start + firstFree;
					t = later(t, reg[a].ready);
					t = later(t, reg[b].ready);
					t = later(t, reg[d].ready);
					t = later(t, reg[d].used);

					const uint32_t unit = c >> 52 & 14;
					if (unit == Mem) {
						t = later(t, lastStore);
						if (c & Store)
							t = later(t, lastLoad);
					}

					uint32_t s = t - start;
					while (s < Cycles && (busy[s] & (unit | Full)))
						++s;
					if (s >= Cycles)
						break;

					const uint32_t second = busy[s] & 1;
					if (c & Literal) {
						// pc relative: keep the target, fixed up below
						slot[s][second] = moveLiteral(ins, pos);
						literals = true;
					}
					else
						slot[s][second] = ins;
					busy[s] |= unit | 1 | second << 7;

					while (busy[firstFree] & Full)
						++firstFree;
					top = later(top, s);
					t = start + s;

					if (unit == Mem) {
						if (c & Store)
							lastStore = t;
						else
							lastLoad = later(lastLoad, t);
					}
					reg[a].used = later(reg[a].used, t);
					reg[b].used = later(reg[b].used, t);
					reg[d].used = t;
					reg[d].ready = t + (c >> 48 & 15);
				}

				if (pos == begin) {
					++begin;
					continue;
				}

				uint32_t* out = code + begin;
				for (uint32_t s = 0; s <= top; ++s) {
					const uint32_t x = slot[s][0], y = slot[s][1];
					slot[s][0] = slot[s][1] = 0;
					busy[s] = 0;
					if (x) *out++ = x;
					if (y) *out++ = y;
				}
				if (literals)
					for (uint32_t i = begin; i < pos; ++i)
						if (tab.desc[tab.type[code[i] >> 21]] & Literal)
							code[i] = moveLiteral(code[i], 0 - i);

				start += top + 1;
				begin = pos;
			}
		}

	private:
		static constexpr uint32_t Barrier = 0;
		static constexpr uint32_t NoReg = 64;
		static constexpr uint32_t Alu = 0, Mul = 2, Mem = 4, Fp = 8, Full = 128;
		static constexpr uint64_t Store = 1ull << 60, Literal = 1ull << 61;

		static uint32_t later(uint32_t x, uint32_t y) { return x > y ? x : y; }

		static uint32_t moveLiteral(uint32_t ins, uint32_t by) {
			return (ins & 0xff00001f) | (((ins >> 5) + by) & 0x7ffff) << 5;
		}

		/* Instruction types by their top 11 bits. Unknown ones are barriers.
		 * Bits 0-15 destination, 16-31 first and 32-47 second source, each as
		 * field mask and first register (x0 = 0, v0 = 32); 48 latency, 52 unit. */
		struct Table {
			uint8_t type[2048];
			uint64_t desc[16];

			static constexpr uint64_t X = 31, V = 31 | 32 << 8, None = NoReg << 8;

			static constexpr uint64_t make(uint64_t d, uint64_t a, uint64_t b, uint64_t latency, uint64_t unit) {
				return d | a << 16 | b << 32 | latency << 48 | unit << 52;
			}

			Table() {
				memset(type, Barrier, sizeof(type));
				memset(desc, 0, sizeof(desc));
				uint32_t id = Barrier;
				auto add = [&](uint64_t d, std::initializer_list<uint32_t> list) {
					desc[++id] = d;
					for (uint32_t ins : list)
						type[ins >> 21] = id;
				};
				// add, sub, eor, mov, ror, ror imm
				add(make(X, X, X, 1, Alu), { 0x8B000000, 0xCB000000, 0xCA000000, 0xAA000000, 0x9AC00000, 0x93C00000 });
				// mul, smulh, umulh
				add(make(X, X, X, 3, Mul), { 0x9B000000 });
				add(make(X, X, X, 4, Mul), { 0x9B400000, 0x9BC00000 });
				// add, sub, and, tst with immediate
				add(make(X, X, None, 1, Alu), { 0x91000000, 0x91200000, 0x91400000, 0x91600000, 0xD1000000, 0xD1200000,
					0x92400000, 0x92600000, 0xF2400000, 0xF2600000 });
				// movn, movz, movk
				add(make(X, None, None, 1, Alu), { 0x92800000, 0x92A00000, 0xD2800000, 0xD2A00000, 0xF2800000, 0xF2A00000 });
				// ldr literal
				add(make(X, None, None, 3, Mem) | Literal, { 0x58000000, 0x58200000, 0x58400000, 0x58600000,
					0x58800000, 0x58A00000, 0x58C00000, 0x58E00000 });
				// ldr x, ldr d, str x (its data register counts as destination)
				add(make(X, None, X, 3, Mem), { 0xF8600000 });
				add(make(V, None, X, 3, Mem), { 0xFC600000 });
				add(make(X, None, X, 0, Mem) | Store, { 0xF8200000 });
				// smov, umov from a literal register, which never changes
				add(make(X, None, None, 3, Fp), { 0x4E000000, 0x0E000000 });
				// fadd and scvtf, fsub, fmul and fdiv
				add(make(V, V, V, 4, Fp), { 0x4E600000, 0x4EE00000, 0x6E600000 });
				// bif and fsqrt, eor, ext, sxtl
				add(make(V, V, V, 2, Fp), { 0x6EE00000, 0x6E200000, 0x6E000000, 0x0F200000 });
			}
		};
	};
}
