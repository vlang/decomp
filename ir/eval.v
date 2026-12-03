// SPDX-License-Identifier: MIT
module ir

pub fn width_mask(bits int) u64 {
	return if bits >= 64 {
		~u64(0)
	} else if bits <= 0 {
		u64(0)
	} else {
		(u64(1) << bits) - 1
	}
}

pub fn sign_extend(value u64, bits int) i64 {
	if bits <= 0 || bits >= 64 { return i64(value) }
	shift := 64 - bits
	return i64(value << shift) >> shift
}

fn truth(value bool) u64 {
	return if value { u64(1) } else { u64(0) }
}

// eval_scalar is shared by the interpreter and constant folder. Integer divide
// errors are preserved, including MIN / -1 for both quotient and remainder.
pub fn eval_scalar(op Op, bits int, a u64, b u64, c u64, a_bits int, b_bits int, imm u64) !u64 {
	if bits < 1 || bits > 64 || a_bits < 1 || a_bits > 64 {
		return error('scalar evaluation requires widths between 1 and 64 bits')
	}
	mask := width_mask(bits)
	mut value := u64(0)
	match op {
		.copy, .zext, .trunc { value = a }
		.sext { value = u64(sign_extend(a, a_bits)) }
		.add { value = a + b }
		.sub { value = a - b }
		.mul { value = a * b }
		.mul_hi_u, .mul_hi_s {
			// Four 32-bit limbs work for every result width, not just 32/64.
			alo := a & 0xffffffff
			ahi := a >> 32
			blo := b & 0xffffffff
			bhi := b >> 32
			lo := alo * blo
			mid := ahi * blo + (lo >> 32)
			carry := (mid & 0xffffffff) + alo * bhi
			high := ahi * bhi + (mid >> 32) + (carry >> 32)
			value = if bits == 64 { high } else { ((a * b) >> bits) | (high << (64 - bits)) }
			if op == .mul_hi_s {
				if sign_extend(a, bits) < 0 { value -= b }
				if sign_extend(b, bits) < 0 { value -= a }
			}
		}
		.fadd, .fsub, .fmul, .fdiv, .fsqrt { value = eval_float(op, bits, a, b)! }
		.ffma { value = eval_float_fma(bits, a, b, c)! }
		.fround { value = eval_float_round(bits, a, int(imm))! }
		.feq, .flt, .fle, .funordered { value = eval_float(op, a_bits, a, b)! }
		.sitofp, .fconvert, .fptosi_trunc, .fptosi_round {
			value = eval_float_convert(op, bits, a, a_bits)!
		}
		.udiv, .urem {
			if b == 0 { return error('integer divide error') }
			value = if op == .udiv { a / b } else { a % b }
		}
		.sdiv, .srem {
			x := sign_extend(a, bits)
			y := sign_extend(b, bits)
			if y == 0 || (y == -1 && x == sign_extend(u64(1) << (bits - 1), bits)) {
				return error('integer divide error')
			}
			value = u64(if op == .sdiv { x / y } else { x % y })
		}
		.udiv_wide, .urem_wide, .sdiv_wide, .srem_wide {
			quotient, remainder := divide_wide(a, b, c, bits, op in [.sdiv_wide, .srem_wide])!
			value = if op in [.udiv_wide, .sdiv_wide] { quotient } else { remainder }
		}
		.band { value = a & b }
		.bor { value = a | b }
		.bxor { value = a ^ b }
		.shl { value = if b >= u64(bits) { u64(0) } else { a << b } }
		.lshr { value = if b >= u64(bits) { u64(0) } else { a >> b } }
		.ashr {
			value = u64(sign_extend(a, bits) >> if b >= u64(bits) { u64(bits - 1) } else { b })
		}
		.rol, .ror {
			n := int(b % u64(bits))
			if n == 0 {
				value = a
			} else {
				left := if op == .rol { n } else { bits - n }
				value = (a << left) | (a >> (bits - left))
			}
		}
		.umin { value = if a < b { a } else { b } }
		.umax { value = if a > b { a } else { b } }
		.smin { value = if sign_extend(a, bits) < sign_extend(b, bits) { a } else { b } }
		.smax { value = if sign_extend(a, bits) > sign_extend(b, bits) { a } else { b } }
		.neg { value = u64(0) - a }
		.bit_not { value = ~a }
		.eq { value = truth(a == b) }
		.ne { value = truth(a != b) }
		.ult { value = truth(a < b) }
		.ule { value = truth(a <= b) }
		.ugt { value = truth(a > b) }
		.uge { value = truth(a >= b) }
		.slt { value = truth(sign_extend(a, a_bits) < sign_extend(b, a_bits)) }
		.sle { value = truth(sign_extend(a, a_bits) <= sign_extend(b, a_bits)) }
		.sgt { value = truth(sign_extend(a, a_bits) > sign_extend(b, a_bits)) }
		.sge { value = truth(sign_extend(a, a_bits) >= sign_extend(b, a_bits)) }
		.extract { value = if imm >= 64 { u64(0) } else { a >> imm } }
		.insert {
			field := if imm >= 64 { u64(0) } else { width_mask(b_bits) << imm }
			value = (a & ~field) | (if imm >= 64 { u64(0) } else { b << imm } & field)
		}
		.concat { value = (if b_bits >= 64 { u64(0) } else { a << b_bits }) | b }
		.select { value = if a & 1 != 0 { b } else { c } }
		.add_carry {
			if a_bits == 64 {
				value = truth(a + b < a || a + b + (c & 1) < a + b)
			} else {
				value = ((a + b + (c & 1)) >> a_bits) & 1
			}
		}
		.sub_borrow { value = truth(a < b || (a == b && c & 1 != 0)) }
		.add_overflow { value = (~(a ^ b) & (a ^ (a + b + (c & 1)))) >> (a_bits - 1) & 1 }
		.sub_overflow { value = ((a ^ b) & (a ^ (a - b - (c & 1)))) >> (a_bits - 1) & 1 }
		.bswap {
			for i in 0 .. bits / 8 { value = (value << 8) | ((a >> (8 * i)) & 0xff) }
		}
		.ctz {
			value = u64(bits)
			for i in 0 .. bits {
				if (a >> i) & 1 != 0 {
					value = u64(i)
					break
				}
			}
		}
		.clz {
			value = u64(bits)
			for i in 0 .. bits {
				if (a >> (bits - 1 - i)) & 1 != 0 {
					value = u64(i)
					break
				}
			}
		}
		.popcount {
			for i in 0 .. a_bits { value += (a >> i) & 1 }
		}
		.parity {
			mut count := 0
			for i in 0 .. 8 { count += int((a >> i) & 1) }
			value = truth(count % 2 == 0)
		}
		else { return error('operation ${op} has no scalar evaluation') }
	}
	return value & mask
}

// divide_wide divides a 2*bits numerator by a bits-wide divisor. The restoring
// division uses two limbs, including for 128/64, and checks quotient fit before
// returning either the quotient or remainder as required by x86 DIV/IDIV.
pub fn divide_wide(high u64, low u64, divisor u64, bits int, signed bool) !(u64, u64) {
	if bits < 1 || bits > 64 { return error('invalid division width') }
	mask := width_mask(bits)
	mut hi := high & mask
	mut lo := low & mask
	mut den := divisor & mask
	if den == 0 { return error('integer divide error') }
	numerator_negative := signed && hi & (u64(1) << (bits - 1)) != 0
	divisor_negative := signed && den & (u64(1) << (bits - 1)) != 0
	if numerator_negative {
		lo = (u64(0) - lo) & mask
		hi = (~hi + if lo == 0 { u64(1) } else { u64(0) }) & mask
	}
	if divisor_negative { den = (u64(0) - den) & mask }
	if hi >= den { return error('integer quotient overflow') }
	mut remainder := hi
	mut quotient := u64(0)
	for bit := bits - 1; bit >= 0; bit-- {
		carry := (remainder >> (bits - 1)) & 1
		remainder = ((remainder << 1) | ((lo >> bit) & 1)) & mask
		if carry != 0 || remainder >= den {
			remainder = (remainder - den) & mask
			quotient |= u64(1) << bit
		}
	}
	if signed {
		negative := numerator_negative != divisor_negative
		limit := (u64(1) << (bits - 1)) - if negative { u64(0) } else { u64(1) }
		if quotient > limit { return error('integer quotient overflow') }
		if negative { quotient = (u64(0) - quotient) & mask }
		if numerator_negative { remainder = (u64(0) - remainder) & mask }
	}
	return quotient, remainder
}

pub struct EvalResult {
pub:
	return_value        u64
	registers           []u64
	undefined_registers []bool
	memory              map[u64]u8
	steps               int
	stores              []StoreEvent
}

pub struct StoreEvent {
pub:
	address u64
	value   u64
	bits    int
}

// evaluate executes register-form or simplified IR. Unknown effects, undefined
// inputs and external calls return errors; the interpreter never guesses them.
pub struct EvalOptions {
pub:
	seed           u64 = 1
	unknown_memory bool
	sample_undef   bool
	model_effects  bool
	scribble       bool
	scribble_skip  [register_count]bool
	// Restore explicitly seeded immutable bytes after each modelled effect.
	restore_initial_memory bool
}

pub fn evaluate(f &Function, registers &[]u64, memory &map[u64]u8, max_steps int) !EvalResult {
	return evaluate_with(f, registers, memory, max_steps, EvalOptions{})
}

pub fn evaluate_with(f &Function, registers &[]u64, memory &map[u64]u8, max_steps int, options EvalOptions) !EvalResult {
	immutable := ConstMemory(EmptyConstMemory{})
	return evaluate_with_memory(f, registers, memory, max_steps, options, &immutable)
}

// evaluate_with_memory consults immutable loader-final bytes only when the
// explicit mutable memory map has no byte at the address.
pub fn evaluate_with_memory(f &Function, registers &[]u64, memory &map[u64]u8, max_steps int, options EvalOptions, immutable &ConstMemory) !EvalResult {
	verify(f)!
	mut trace := EvalTrace{}
	return evaluate_recorded(f, registers, memory, max_steps, options, immutable, mut trace)
}

fn evaluate_recorded(f &Function, registers &[]u64, memory &map[u64]u8, max_steps int, options EvalOptions, immutable &ConstMemory, mut trace EvalTrace) !EvalResult {
	mut regs := (*registers).clone()
	if regs.len < register_count { regs << []u64{len: register_count - regs.len} }
	mut mem := (*memory).clone()
	mut values := []u64{len: f.insts.len}
	mut defined := []bool{len: f.insts.len}
	mut poison := []bool{len: f.insts.len}
	mut reg_poison := []bool{len: regs.len}
	mut stores := []StoreEvent{}
	mut local_values := []u64{len: f.local_bits.len}
	mut local_defined := []bool{len: f.local_bits.len}
	mut local_poison := []bool{len: f.local_bits.len}
	mut intrinsic_results := [][]u64{len: f.insts.len}
	mut block := f.entry
	mut predecessor := -1
	mut steps := 0
	for {
		if steps >= max_steps { return error('interpreter step limit exceeded') }
		// Phi assignments are simultaneous. A loop may exchange two values;
		// writing one before reading the other would destroy the old iteration.
		mut phi_ids := []int{}
		mut phi_values := []u64{}
		mut phi_poison := []bool{}
		for id in f.blocks[block].instructions {
			inst := f.insts[id]
			if inst.op != .phi { continue }
			mut incoming := -1
			for input in f.phis[int(inst.imm)].inputs {
				if input.pred == predecessor {
					incoming = input.value
					break
				}
			}
			if incoming < 0 || !defined[incoming] {
				return error('phi v${id} has no defined incoming value from block ${predecessor}')
			}
			phi_ids << id
			phi_values << values[incoming]
			phi_poison << poison[incoming]
		}
		for i, id in phi_ids {
			values[id] = phi_values[i]
			poison[id] = phi_poison[i]
			defined[id] = true
		}
		for id in f.blocks[block].instructions {
			inst := f.insts[id]
			if inst.op in [.nop, .phi] { continue }
			steps++
			trace.steps = steps
			if steps > max_steps { return error('interpreter step limit exceeded') }
			for j in 0 .. inst.op.arity() {
				operand := inst.operand(j)
				if !defined[operand] { return error('value ${operand} is undefined on this path') }
			}
			a := if inst.a >= 0 { values[inst.a] } else { u64(0) }
			b := if inst.b >= 0 { values[inst.b] } else { u64(0) }
			c := if inst.c >= 0 { values[inst.c] } else { u64(0) }
			pa := inst.a >= 0 && poison[inst.a]
			pb := inst.b >= 0 && poison[inst.b]
			pc := inst.c >= 0 && poison[inst.c]
			poison[id] = false
			match inst.op {
				.constant { values[id] = inst.imm & width_mask(inst.bits) }
				.entry_reg {
					values[id] = (if inst.reg < registers.len {
						(*registers)[inst.reg]
					} else {
						u64(0)
					}) & width_mask(inst.bits)
				}
				.copy_in {
					local := int(inst.imm)
					if !local_defined[local] {
						return error('unthreaded local ${local} is undefined')
					}
					values[id] = local_values[local]
					poison[id] = local_poison[local]
				}
				.copy_out {
					local := int(inst.imm)
					local_values[local] = a
					local_poison[local] = pa
					local_defined[local] = true
				}
				.get_reg {
					values[id] = regs[inst.reg] & width_mask(inst.bits)
					poison[id] = reg_poison[inst.reg]
				}
				.set_reg {
					regs[inst.reg] = a & width_mask(inst.bits)
					reg_poison[inst.reg] = pa
				}
				.load {
					if pa { return error('undefined value used as a load address') }
					mut value := u64(0)
					// A relocation-resolved pointer may only be available as one
					// exact-width read. Explicit stores still override individual bytes.
					mut fixed_value := u64(0)
					mut fixed_whole := false
					if fixed := immutable.read_constant(a, inst.bits) {
						fixed_value = fixed
						fixed_whole = true
					}
					for j in 0 .. (inst.bits + 7) / 8 {
						byte := mem[a + u64(j)] or {
							if fixed_whole {
								u8(fixed_value >> (8 * j))
							} else if fixed := immutable.read_constant(a + u64(j), 8) {
								u8(fixed)
							} else if options.unknown_memory {
								u8(oracle_mix(options.seed ^ (a + u64(j))))
							} else {
								return error('unmapped read at 0x${(a + u64(j)):x}')
							}
						}
						value |= u64(byte) << (8 * j)
					}
					values[id] = value & width_mask(inst.bits)
				}
				.store {
					if pa || pb { return error('undefined value used by a store') }
					for j in 0 .. (inst.bits + 7) / 8 { mem[a + u64(j)] = u8(b >> (8 * j)) }
					stores << StoreEvent{a, b & width_mask(inst.bits), inst.bits}
					if trace.enabled {
						trace.events << EvalEvent{ kind: .store, address: inst.address, target: a, value: b & width_mask(inst.bits), bits: inst.bits }
					}
				}
				.trap_if {
					if pa { return error('undefined trap condition') }
					if a != 0 { return error('explicit trap at 0x${inst.address:x}') }
				}
				.undef {
					if options.sample_undef {
						key := if inst.undef_kind == .clobber {
							u64(inst.reg + 1) ^ u64(0x40e37ad85d137ad9)
						} else {
							inst.address ^ u64(inst.undef_kind)
						}
						values[id] = oracle_mix(options.seed ^ key) & width_mask(inst.bits)
					} else {
						poison[id] = true
					}
				}
				.unknown {
					if !options.model_effects {
						return error('unknown effect: ${f.effects[int(inst.imm)].name}')
					}
					site := &f.effects[int(inst.imm)]
					event := unknown_event(f, site, &regs, &values, &defined, &poison, &reg_poison, inst.address)!
					clobbers := []int{}
					oracle_effect(&event, &site.writes, &clobbers, site.writes_memory, options, immutable, memory, mut trace, mut regs, mut reg_poison, mut mem)
				}
				.call {
					if !options.model_effects { return error('external calls need a call model') }
					site := &f.calls[int(inst.imm)]
					event := call_event(f, site, &values, &defined, &poison, inst.address)!
					writes := site.written_registers(f.abi)
					oracle_effect(&event, &writes, &site.clobbers, site.writes_memory, options, immutable, memory, mut trace, mut regs, mut reg_poison, mut mem)
					values[id] = regs[site.effective_result_register(f.abi)] & width_mask(inst.bits)
					if site.no_return { return error('call does not return') }
				}
				.intrinsic {
					site := &f.intrinsics[int(inst.imm)]
					mut args := []u64{cap: site.args.len}
					for arg in site.args {
						if !defined[arg] || poison[arg] {
							return error('intrinsic operand is undefined')
						}
						args << values[arg]
					}
					intrinsic_results[id] = intrinsic_values_with_memory(site, &args, inst.address, options, immutable, mut mem, mut stores, mut trace)!
				}
				.intrinsic_result {
					if int(inst.imm) >= intrinsic_results[inst.a].len {
						return error('intrinsic result is undefined')
					}
					values[id] = intrinsic_results[inst.a][int(inst.imm)] & width_mask(inst.bits)
				}
				else {
					a_bits := if inst.a >= 0 { f.insts[inst.a].bits } else { inst.bits }
					b_bits := if inst.b >= 0 { f.insts[inst.b].bits } else { inst.bits }
					poison[id] = if inst.op == .select {
						pa || (if a & 1 != 0 { pb } else { pc })
					} else {
						pa || pb || pc
					}
					if poison[id] && inst.op.may_trap() {
						return error('undefined operand may cause an arithmetic trap')
					}
					if !poison[id] {
						values[id] = eval_scalar(inst.op, inst.bits, a, b, c, a_bits, b_bits, inst.imm)!
					}
				}
			}
			defined[id] = inst.op.has_value()
		}
		term := f.blocks[block].term
		match term.kind {
			.jump {
				predecessor = block
				block = term.target
			}
			.branch {
				if !defined[term.cond] { return error('branch condition is undefined') }
				if poison[term.cond] { return error('branch consumes an undefined value') }
				predecessor = block
				block = if values[term.cond] & 1 != 0 { term.target } else { term.other }
			}
			.ret {
				if term.value >= 0 && !defined[term.value] {
					return error('return value is undefined')
				}
				if (term.value >= 0 && poison[term.value]) || (term.value < 0 && reg_poison[result_register(f.abi)]) {
					return error('return consumes an undefined value')
				}
				value := if term.value >= 0 {
					values[term.value]
				} else {
					regs[result_register(f.abi)]
				}
				if trace.enabled {
					trace.events << end_event(f, block, .return_event, 0, value, &regs, &values, &defined, &poison, &reg_poison)!
				}
				return EvalResult{value, regs, reg_poison, mem, steps, stores}
			}
			.tail_call, .indirect_jump {
				if !options.model_effects { return error('cannot execute ${term.kind} terminator') }
				if term.value >= 0 && (!defined[term.value] || poison[term.value]) {
					return error('exit target is undefined')
				}
				target := if term.value >= 0 { values[term.value] } else { term.target_address }
				kind := if term.kind == .tail_call {
					EvalEventKind.tail_call
				} else {
					EvalEventKind.indirect_jump
				}
				if trace.enabled {
					trace.events << end_event(f, block, kind, target, 0, &regs, &values, &defined, &poison, &reg_poison)!
				}
				return EvalResult{0, regs, reg_poison, mem, steps, stores}
			}
			else { return error('cannot execute ${term.kind} terminator') }
		}
		steps++
		trace.steps = steps
	}
	return error('no return reached')
}

// Stable hash oracle used by equivalence checking and synthetic memory.
fn oracle_mix(value u64) u64 {
	mut z := value
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}
