// SPDX-License-Identifier: MIT
// Concrete scalar LSE operations over the reference interpreter's memory.
// A single instruction is atomic; this interpreter does not schedule threads.
module ir

pub fn intrinsic_values_with_memory(site &IntrinsicSite, args &[]u64, address u64, options EvalOptions, immutable &ConstMemory, mut memory map[u64]u8, mut stores []StoreEvent, mut trace EvalTrace) ![]u64 {
	if site.name != 'arm64_atomic_rmw' {
		return intrinsic_values(site, args, address, options, mut trace)
	}
	if site.pure || args.len != 6 || args[1] > 9 || args[2] !in [u64(8), 16, 32, 64] || args[3] > 3 || site.result_bits != [int(args[2])] {
		return error('malformed arm64_atomic_rmw intrinsic')
	}
	pointer := args[0]
	bits := int(args[2])
	bytes := bits / 8
	if pointer & u64(bytes - 1) != 0 || pointer > ~u64(0) - u64(bytes - 1) {
		return error('unaligned AArch64 atomic access')
	}
	mut old := u64(0)
	for byte in 0 .. bytes {
		at := pointer + u64(byte)
		value := memory[at] or {
			if fixed := immutable.read_constant(at, 8) {
				u8(fixed)
			} else if options.unknown_memory {
				u8(oracle_mix(options.seed ^ at))
			} else {
				return error('unmapped atomic read at 0x${at:x}')
			}
		}
		old |= u64(value) << (8 * byte)
	}
	operand := args[4] & width_mask(bits)
	mut write := true
	mut next := match args[1] {
		0 { old + operand }
		1 { old & ~operand }
		2 { old ^ operand }
		3 { old | operand }
		4 {
			if sign_extend(old, bits) > sign_extend(operand, bits) { old } else { operand }
		}
		5 {
			if sign_extend(old, bits) < sign_extend(operand, bits) { old } else { operand }
		}
		6 {
			if old > operand { old } else { operand }
		}
		7 {
			if old < operand { old } else { operand }
		}
		8 { operand }
		else {
			write = old == (args[5] & width_mask(bits))
			operand
		}
	}
	next &= width_mask(bits)
	if trace.enabled {
		trace.events << EvalEvent{ kind: .intrinsic, address: address, detail: site.name.clone(), values: args.clone() }
	}
	trace.effects++
	if write {
		for byte in 0 .. bytes { memory[pointer + u64(byte)] = u8(next >> (8 * byte)) }
		stores << StoreEvent{ address: pointer, value: next, bits: bits }
		if trace.enabled {
			trace.events << EvalEvent{ kind: .store, address: address, target: pointer, value: next, bits: bits }
		}
	}
	return [old]
}
