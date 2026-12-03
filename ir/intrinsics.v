// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Explicit named opaque operations, with exact portable models where available.
module ir

// An available concrete model is not a claim that arbitrary operands are valid.
// The ARM atomic model is evaluated with memory by both reference interpreters.
pub fn intrinsic_has_model(name &string) bool {
	return x87_intrinsic(name) || *name in ['pdep', 'pext', 'crc32_8', 'crc32_16', 'crc32_32',
		'crc32_64', 'pshufb', 'pclmulqdq', 'arm64_atomic_rmw']
}

fn intrinsic_name_hash(name &string) u64 {
	mut hash := u64(0xcbf29ce484222325)
	for index in 0 .. name.len { hash = (hash ^ u64((*name)[index])) * u64(0x100000001b3) }
	return hash
}

fn intrinsic_hash(f &Function, site &IntrinsicSite) u64 {
	mut hash := intrinsic_name_hash(&site.name)
	for value in site.args { hash = mix_cse(hash, u64(f.resolve_value(value) + 1)) }
	for bits in site.result_bits { hash = mix_cse(hash, u64(bits)) }
	return hash
}

fn same_intrinsic(f &Function, a &IntrinsicSite, b &IntrinsicSite) bool {
	if !a.pure || !b.pure || a.name != b.name || a.result_bits != b.result_bits || a.args.len != b.args.len {
		return false
	}
	for index, value in a.args {
		if f.resolve_value(value) != f.resolve_value(b.args[index]) { return false }
	}
	return true
}

// eval_intrinsic evaluates the pure bit operations whose semantics fit a small
// portable model. Other named operations remain opaque unless an oracle is used.
pub fn eval_intrinsic(name &string, args &[]u64) ?[]u64 {
	if x87_intrinsic(name) { return eval_x87(name, args) }
	if *name in ['pdep', 'pext'] && args.len == 2 {
		mut mask := args[1]
		mut result := u64(0)
		mut bit := u64(1)
		for mask != 0 {
			lowest := mask & (u64(0) - mask)
			if *name == 'pdep' {
				if args[0] & bit != 0 { result |= lowest }
			} else {
				if args[0] & lowest != 0 { result |= bit }
			}
			mask &= mask - 1
			bit <<= 1
		}
		return [result]
	}
	if name.starts_with('crc32_') && args.len == 2 {
		bits := match *name {
			'crc32_8' { 8 }
			'crc32_16' { 16 }
			'crc32_32' { 32 }
			'crc32_64' { 64 }
			else { return none }
		}
		mut crc := u32(args[0])
		for bit in 0 .. bits {
			low := (crc ^ u32(args[1] >> bit)) & 1
			crc >>= 1
			if low != 0 { crc ^= u32(0x82f63b78) }
		}
		return [u64(crc)]
	}
	if *name == 'pshufb' && args.len == 4 {
		mut result := []u64{len: 2}
		for byte in 0 .. 16 {
			control := u8(args[2 + byte / 8] >> ((byte % 8) * 8))
			if control & 0x80 != 0 { continue }
			index := int(control & 15)
			selected := u8(args[index / 8] >> ((index % 8) * 8))
			result[byte / 8] |= u64(selected) << ((byte % 8) * 8)
		}
		return result
	}
	if *name == 'pclmulqdq' && args.len == 5 {
		a := args[int(args[4] & 1)]
		b := args[2 + int((args[4] >> 4) & 1)]
		mut low := u64(0)
		mut high := u64(0)
		for bit in 0 .. 64 {
			if b & (u64(1) << bit) == 0 { continue }
			low ^= a << bit
			if bit > 0 { high ^= a >> (64 - bit) }
		}
		return [low, high]
	}
	return none
}

// Shared by the IR and AST reference interpreters. Impure calls consume one
// effect index and record their explicit operand list; pure calls do neither.
pub fn intrinsic_values(site &IntrinsicSite, args &[]u64, address u64, options EvalOptions, mut trace EvalTrace) ![]u64 {
	if exact := eval_intrinsic(&site.name, args) {
		if exact.len != site.result_bits.len {
			return error('intrinsic model result count differs')
		}
		return exact
	}
	if x87_intrinsic(&site.name) {
		return error('intrinsic ${site.name} has malformed operands or an unsupported x87 control mode')
	}
	if !options.model_effects { return error('intrinsic ${site.name} needs an execution model') }
	mut hash := oracle_combine(options.seed, intrinsic_name_hash(&site.name))
	if !site.pure { hash = oracle_combine(hash, trace.effects) }
	for value in *args { hash = oracle_combine(hash, value) }
	mut results := []u64{cap: site.result_bits.len}
	for index, bits in site.result_bits {
		results << oracle_combine(hash, u64(index)) & width_mask(bits)
	}
	if !site.pure {
		if trace.enabled {
			trace.events << EvalEvent{ kind: .intrinsic, address: address, detail: site.name.clone(), values: (*args).clone() }
		}
		trace.effects++
	}
	return results
}
