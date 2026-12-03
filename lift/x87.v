// SPDX-License-Identifier: MIT
// The eight physical x87 registers retain their full explicit-integer-bit
// significand and sign/exponent. TOP and tags select logical ST(i); arithmetic
// uses the exact portable ext80 intrinsics, including precision/rounding control.
module lift

import ir
import x86

struct X87Value {
	sig   int
	se    int
	empty int = -1
}

fn x87_stack_register(reg x86.Register) bool {
	return int(reg) >= int(x86.Register.st0) && int(reg) <= int(x86.Register.st7)
}

fn x87_top(mut f ir.Function, block int, address u64) int {
	sw := read_root(mut f, block, x86.root_fpsw, 16, address)
	return f.append(block, ir.Inst{ op: .extract, bits: 3, a: sw, imm: 11, address: address })
}

fn x87_index(mut f ir.Function, block int, logical int, address u64) int {
	top := fit(mut f, block, x87_top(mut f, block, address), 16, false, address)
	sum := binary(mut f, block, .add, top, constant(mut f, block, u64(logical), 16, address), 16, address)
	return binary(mut f, block, .band, sum, constant(mut f, block, 7, 16, address), 16, address)
}

fn x87_set_top(mut f ir.Function, block int, top int, address u64) {
	sw := read_root(mut f, block, x86.root_fpsw, 16, address)
	value := f.append(block, ir.Inst{ op: .insert, bits: 16, a: sw, b: fit(mut f, block, top, 3, false, address), imm: 11, address: address })
	set_root(mut f, block, x86.root_fpsw, value, 16, address)
}

fn x87_tag(mut f ir.Function, block int, physical int, address u64) int {
	tags := read_root(mut f, block, x86.root_fptw, 16, address)
	shift := binary(mut f, block, .shl, physical, constant(mut f, block, 1, 16, address), 16, address)
	value := binary(mut f, block, .lshr, tags, shift, 16, address)
	return fit(mut f, block, value, 2, false, address)
}

fn x87_set_tag(mut f ir.Function, block int, physical int, tag int, address u64) {
	shift := binary(mut f, block, .shl, physical, constant(mut f, block, 1, 16, address), 16, address)
	mask := binary(mut f, block, .shl, constant(mut f, block, 3, 16, address), shift, 16, address)
	old := read_root(mut f, block, x86.root_fptw, 16, address)
	cleared := binary(mut f, block, .band, old, unary(mut f, block, .bit_not, mask, 16, address), 16, address)
	value := binary(mut f, block, .shl, fit(mut f, block, tag, 16, false, address), shift, 16, address)
	set_root(mut f, block, x86.root_fptw, binary(mut f, block, .bor, cleared, value, 16, address), 16, address)
}

fn x87_raw_value(mut f ir.Function, block int, physical int, address u64) X87Value {
	mut sig := read_root(mut f, block, x86.root_fpr0, 64, address)
	mut se := read_root(mut f, block, x86.root_fpr0h, 16, address)
	for index in 1 .. 8 {
		pick := binary(mut f, block, .eq, physical, constant(mut f, block, u64(index), 16, address), 1, address)
		sig = select_value(mut f, block, pick, read_root(mut f, block, x86.root_fpr0 + index, 64, address), sig, 64, address)
		se = select_value(mut f, block, pick, read_root(mut f, block, x86.root_fpr0h + index, 16, address), se, 16, address)
	}
	return X87Value{ sig: sig, se: se }
}

fn x87_stack_fault(mut f ir.Function, block int, fault int, overflow bool, address u64) {
	cw := read_root(mut f, block, x86.root_fpcw, 16, address)
	unmasked := binary(mut f, block, .eq, binary(mut f, block, .band, cw, constant(mut f, block, 1, 16, address), 16, address), constant(mut f, block, 0, 16, address), 1, address)
	extra := select_value(mut f, block, unmasked, constant(mut f, block, 0x8080, 16, address), constant(mut f, block, 0, 16, address), 16, address)
	old := read_root(mut f, block, x86.root_fpsw, 16, address)
	cleared := binary(mut f, block, .band, old, constant(mut f, block, 0xfdff, 16, address), 16, address)
	raised := binary(mut f, block, .bor, extra, constant(mut f, block, if overflow {
		0x241
	} else {
		0x41
	}, 16, address), 16, address)
	updated := binary(mut f, block, .bor, cleared, raised, 16, address)
	set_root(mut f, block, x86.root_fpsw, select_value(mut f, block, fault, updated, old, 16, address), 16, address)
	trap := binary(mut f, block, .band, fault, unmasked, 1, address)
	f.append(block, ir.Inst{ op: .trap_if, bits: 0, a: trap, address: address })
}

fn x87_indefinite_if(mut f ir.Function, block int, value X87Value, bad int, address u64) X87Value {
	return X87Value{
		sig:   select_value(mut f, block, bad, constant(mut f, block, 0xc000000000000000, 64, address), value.sig, 64, address)
		se:    select_value(mut f, block, bad, constant(mut f, block, 0xffff, 16, address), value.se, 16, address)
		empty: bad
	}
}

fn x87_read_stack(mut f ir.Function, block int, logical int, address u64) X87Value {
	physical := x87_index(mut f, block, logical, address)
	empty := binary(mut f, block, .eq, x87_tag(mut f, block, physical, address), constant(mut f, block, 3, 2, address), 1, address)
	x87_stack_fault(mut f, block, empty, false, address)
	return x87_indefinite_if(mut f, block, x87_raw_value(mut f, block, physical, address), empty, address)
}

fn x87_write_physical(mut f ir.Function, block int, physical int, value X87Value, address u64) {
	for index in 0 .. 8 {
		pick := binary(mut f, block, .eq, physical, constant(mut f, block, u64(index), 16, address), 1, address)
		old_sig := read_root(mut f, block, x86.root_fpr0 + index, 64, address)
		old_se := read_root(mut f, block, x86.root_fpr0h + index, 16, address)
		set_root(mut f, block, x86.root_fpr0 + index, select_value(mut f, block, pick, value.sig, old_sig, 64, address), 64, address)
		set_root(mut f, block, x86.root_fpr0h + index, select_value(mut f, block, pick, value.se, old_se, 16, address), 16, address)
	}
	tag := emit_intrinsic(mut f, block, 'x87_classify', [value.sig, value.se], [2], true, address)[0]
	x87_set_tag(mut f, block, physical, tag, address)
}

fn x87_write_stack(mut f ir.Function, block int, logical int, value X87Value, address u64) {
	x87_write_physical(mut f, block, x87_index(mut f, block, logical, address), value, address)
}

fn x87_push(mut f ir.Function, block int, value X87Value, address u64) {
	physical := x87_index(mut f, block, 7, address)
	full := binary(mut f, block, .ne, x87_tag(mut f, block, physical, address), constant(mut f, block, 3, 2, address), 1, address)
	x87_stack_fault(mut f, block, full, true, address)
	result := x87_indefinite_if(mut f, block, value, full, address)
	x87_set_top(mut f, block, physical, address)
	x87_write_physical(mut f, block, physical, result, address)
}

fn x87_pop(mut f ir.Function, block int, address u64) {
	physical := x87_index(mut f, block, 0, address)
	x87_set_tag(mut f, block, physical, constant(mut f, block, 3, 2, address), address)
	next := binary(mut f, block, .add, physical, constant(mut f, block, 1, 16, address), 16, address)
	x87_set_top(mut f, block, next, address)
}

fn x87_status(mut f ir.Function, block int, status int, address u64) {
	old := read_root(mut f, block, x86.root_fpsw, 16, address)
	cleared := binary(mut f, block, .band, old, constant(mut f, block, 0xfdff, 16, address), 16, address)
	set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .bor, cleared, status, 16, address), 16, address)
	unmasked := binary(mut f, block, .band, status, constant(mut f, block, 0x80, 16, address), 16, address)
	bad := binary(mut f, block, .ne, unmasked, constant(mut f, block, 0, 16, address), 1, address)
	f.append(block, ir.Inst{ op: .trap_if, bits: 0, a: bad, address: address })
}

fn x87_wait(mut f ir.Function, block int, address u64) {
	sw := read_root(mut f, block, x86.root_fpsw, 16, address)
	cw := read_root(mut f, block, x86.root_fpcw, 16, address)
	unmasked := binary(mut f, block, .band, sw, unary(mut f, block, .bit_not, cw, 16, address), 16, address)
	pending := binary(mut f, block, .band, unmasked, constant(mut f, block, 0x3f, 16, address), 16, address)
	bad := binary(mut f, block, .ne, pending, constant(mut f, block, 0, 16, address), 1, address)
	f.append(block, ir.Inst{ op: .trap_if, bits: 0, a: bad, address: address })
}

fn x87_read_operand(mut f ir.Function, block int, op &x86.Operand, integer bool, pushing bool, address u64) X87Value {
	if op.kind == .reg {
		return x87_read_stack(mut f, block, int(op.reg) - int(x86.Register.st0), address)
	}
	if op.width == 80 {
		pointer := memory_address(mut f, block, op, address)
		sig := unary(mut f, block, .load, pointer, 64, address)
		hi := binary(mut f, block, .add, pointer, constant(mut f, block, 8, 64, address), 64, address)
		return X87Value{ sig: sig, se: unary(mut f, block, .load, hi, 16, address) }
	}
	bits := read_operand(mut f, block, op, op.width, address)
	cw := read_root(mut f, block, x86.root_fpcw, 16, address)
	values := emit_intrinsic(mut f, block, 'x87_from_${if integer { 'i' } else { 'f' }}${op.width}', [
		bits,
		cw,
	], [64, 16, 16], true, address)
	status := if pushing {
		// Stack invalid has priority over denormal/NaN conversion exceptions.
		// The memory access still occurs; only the lower-priority FP status is
		// suppressed when the push will produce the stack-indefinite result.
		target := x87_index(mut f, block, 7, address)
		full := binary(mut f, block, .ne, x87_tag(mut f, block, target, address), constant(mut f, block, 3, 2, address), 1, address)
		select_value(mut f, block, full, constant(mut f, block, 0, 16, address), values[2], 16, address)
	} else {
		values[2]
	}
	x87_status(mut f, block, status, address)
	return X87Value{ sig: values[0], se: values[1] }
}

fn x87_store_operand(mut f ir.Function, block int, op &x86.Operand, value X87Value, integer bool, truncate bool, address u64) {
	if op.kind == .reg {
		x87_write_stack(mut f, block, int(op.reg) - int(x86.Register.st0), value, address)
		return
	}
	if op.width == 80 {
		pointer := memory_address(mut f, block, op, address)
		binary(mut f, block, .store, pointer, value.sig, 64, address)
		hi := binary(mut f, block, .add, pointer, constant(mut f, block, 8, 64, address), 64, address)
		binary(mut f, block, .store, hi, value.se, 16, address)
		return
	}
	cw := read_root(mut f, block, x86.root_fpcw, 16, address)
	name := 'x87_${if truncate { 'trunc' } else { 'to' }}_${if integer { 'i' } else { 'f' }}${op.width}'
	values := emit_intrinsic(mut f, block, name, [value.sig, value.se, cw], [op.width, 16], true, address)
	x87_status(mut f, block, values[1], address)
	write_operand(mut f, block, op, values[0], address)
}

fn lift_x87(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.encoding != .legacy || ins.locked || ins.rep || ins.repne { return false }
	name := &ins.mnemonic
	if *name !in ['fld', 'fild', 'fst', 'fstp', 'fist', 'fistp', 'fisttp', 'fldz', 'fld1', 'fadd',
		'faddp', 'fiadd', 'fsub', 'fsubp', 'fisub', 'fsubr', 'fsubrp', 'fisubr', 'fmul', 'fmulp',
		'fimul', 'fdiv', 'fdivp', 'fidiv', 'fdivr', 'fdivrp', 'fidivr', 'fsqrt', 'frndint', 'fscale',
		'fprem', 'fprem1', 'fchs', 'fabs', 'fxch', 'fcom', 'fcomp', 'fcompp', 'fucom', 'fucomp',
		'fucompp', 'fcomi', 'fcomip', 'fucomi', 'fucomip', 'ficom', 'ficomp', 'ftst', 'ffree',
		'ffreep', 'fincstp', 'fdecstp', 'fnstcw', 'fldcw', 'fnstsw', 'fnclex', 'fninit', 'fnop',
		'fwait'] {
		return false
	}
	address := ins.address
	// Reject unexpected decoder forms before emitting any state changes.
	for op in ins.operands {
		if !op.visible { continue }
		if *name in ['fnstcw', 'fldcw', 'fnstsw'] {
			if op.width != 16 || op.kind !in [.reg, .memory] { return false }
		} else if !(op.kind == .reg && x87_stack_register(op.reg)) && !(op.kind == .memory && op.width in [
			16,
			32,
			64,
			80,
		]) {
			return false
		}
	}
	if *name == 'fninit' {
		set_root(mut f, block, x86.root_fpcw, constant(mut f, block, 0x37f, 16, address), 16, address)
		set_root(mut f, block, x86.root_fpsw, constant(mut f, block, 0, 16, address), 16, address)
		set_root(mut f, block, x86.root_fptw, constant(mut f, block, 0xffff, 16, address), 16, address)
		return true
	}
	if *name == 'fnclex' {
		sw := read_root(mut f, block, x86.root_fpsw, 16, address)
		set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .band, sw, constant(mut f, block, 0x7f00, 16, address), 16, address), 16, address)
		return true
	}
	if *name in ['fnstcw', 'fnstsw'] {
		if ins.visible_count != 1 { return false }
		value := read_root(mut f, block, if *name == 'fnstcw' {
			x86.root_fpcw
		} else {
			x86.root_fpsw
		}, 16, address)
		write_operand(mut f, block, &ins.operands[0], value, address)
		return true
	}
	x87_wait(mut f, block, address)
	if *name in ['fnop', 'fwait'] { return true }
	if *name == 'fldcw' {
		set_root(mut f, block, x86.root_fpcw, read_operand(mut f, block, &ins.operands[0], 16, address), 16, address)
		return true
	}
	// The handled non-control instructions clear C1 unless a stack overflow or
	// rounded result subsequently sets it. Undefined condition bits are retained.
	sw := read_root(mut f, block, x86.root_fpsw, 16, address)
	set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .band, sw, constant(mut f, block, 0xfdff, 16, address), 16, address), 16, address)
	if *name in ['fldz', 'fld1'] {
		x87_push(mut f, block, X87Value{
			sig: constant(mut f, block, if *name == 'fld1' {
				u64(0x8000000000000000)
			} else {
				0
			}, 64, address)
			se:  constant(mut f, block, if *name == 'fld1' { 0x3fff } else { 0 }, 16, address)
		}, address)
		return true
	}
	if *name in ['fld', 'fild'] {
		value := x87_read_operand(mut f, block, &ins.operands[0], *name == 'fild', true, address)
		x87_push(mut f, block, value, address)
		return true
	}
	if *name in ['fst', 'fstp', 'fist', 'fistp', 'fisttp'] {
		value := x87_read_stack(mut f, block, 0, address)
		x87_store_operand(mut f, block, &ins.operands[0], value, name.starts_with('fi'), *name == 'fisttp', address)
		if name.ends_with('p') { x87_pop(mut f, block, address) }
		return true
	}
	if *name in ['ffree', 'ffreep'] {
		index := int(ins.operands[0].reg) - int(x86.Register.st0)
		x87_set_tag(mut f, block, x87_index(mut f, block, index, address), constant(mut f, block, 3, 2, address), address)
		if *name == 'ffreep' { x87_pop(mut f, block, address) }
		return true
	}
	if *name in ['fincstp', 'fdecstp'] {
		x87_set_top(mut f, block, x87_index(mut f, block, if *name == 'fincstp' { 1 } else { 7 }, address), address)
		return true
	}
	if *name == 'fxch' {
		index := if ins.visible_count == 0 {
			1
		} else {
			int(ins.operands[0].reg) - int(x86.Register.st0)
		}
		a := x87_read_stack(mut f, block, 0, address)
		b := x87_read_stack(mut f, block, index, address)
		bad := binary(mut f, block, .bor, a.empty, b.empty, 1, address)
		x87_write_stack(mut f, block, 0, x87_indefinite_if(mut f, block, b, bad, address), address)
		x87_write_stack(mut f, block, index, x87_indefinite_if(mut f, block, a, bad, address), address)
		return true
	}
	if *name in ['fchs', 'fabs'] {
		old := x87_read_stack(mut f, block, 0, address)
		se := binary(mut f, block, if *name == 'fchs' { ir.Op.bxor } else { ir.Op.band }, old.se, constant(mut f, block, if *name == 'fchs' {
			0x8000
		} else {
			0x7fff
		}, 16, address), 16, address)
		x87_write_stack(mut f, block, 0, x87_indefinite_if(mut f, block, X87Value{ sig: old.sig, se: se }, old.empty, address), address)
		return true
	}
	if *name in ['fcom', 'fcomp', 'fcompp', 'fucom', 'fucomp', 'fucompp', 'fcomi', 'fcomip', 'fucomi',
		'fucomip', 'ficom', 'ficomp', 'ftst'] {
		a := x87_read_stack(mut f, block, 0, address)
		b := if *name == 'ftst' {
			X87Value{ sig: constant(mut f, block, 0, 64, address), se: constant(mut f, block, 0, 16, address) }
		} else if ins.visible_count == 0 {
			x87_read_stack(mut f, block, 1, address)
		} else {
			x87_read_operand(mut f, block, &ins.operands[ins.visible_count - 1], name.starts_with('fi'), false, address)
		}
		cw := read_root(mut f, block, x86.root_fpcw, 16, address)
		quiet := constant(mut f, block, if name.starts_with('fu') { 1 } else { 0 }, 1, address)
		values := emit_intrinsic(mut f, block, 'x87_compare', [a.sig, a.se, b.sig, b.se, cw, quiet], [
			16,
			16,
		], true, address)
		x87_status(mut f, block, values[1], address)
		if name.contains('comi') {
			for index, bit in [8, 10, 14] {
				flag := f.append(block, ir.Inst{ op: .extract, bits: 1, a: values[0], imm: u64(bit), address: address })
				set_root(mut f, block, [x86.root_cf, x86.root_pf, x86.root_zf][index], flag, 1, address)
			}
			for flag in [x86.root_af, x86.root_sf, x86.root_of] {
				set_root(mut f, block, flag, constant(mut f, block, 0, 1, address), 1, address)
			}
		} else {
			old := read_root(mut f, block, x86.root_fpsw, 16, address)
			cleared := binary(mut f, block, .band, old, constant(mut f, block, 0xbaff, 16, address), 16, address)
			set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .bor, cleared, values[0], 16, address), 16, address)
		}
		if name.ends_with('p') { x87_pop(mut f, block, address) }
		if name.ends_with('pp') { x87_pop(mut f, block, address) }
		return true
	}
	if *name in ['fsqrt', 'frndint', 'fscale', 'fprem', 'fprem1'] {
		old := x87_read_stack(mut f, block, 0, address)
		cw := read_root(mut f, block, x86.root_fpcw, 16, address)
		binary_op := *name in ['fscale', 'fprem', 'fprem1']
		mut args := [old.sig, old.se]
		if binary_op {
			other := x87_read_stack(mut f, block, 1, address)
			args << other.sig
			args << other.se
		}
		args << cw
		op := match *name {
			'fsqrt' { 'x87_sqrt' }
			'frndint' { 'x87_round' }
			'fscale' { 'x87_scale' }
			'fprem' { 'x87_prem' }
			else { 'x87_prem1' }
		}
		values := emit_intrinsic(mut f, block, op, args, [64, 16, 16], true, address)
		if *name in ['fprem', 'fprem1'] {
			status := read_root(mut f, block, x86.root_fpsw, 16, address)
			set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .band, status, constant(mut f, block, 0xbaff, 16, address), 16, address), 16, address)
		}
		x87_status(mut f, block, values[2], address)
		x87_write_stack(mut f, block, 0, X87Value{ sig: values[0], se: values[1] }, address)
		return true
	}
	// Two-register forms explicitly name the destination; memory forms operate
	// on ST(0). The decoder distinguishes reverse subtract/divide mnemonics.
	destination := if ins.visible_count == 2 {
		int(ins.operands[0].reg) - int(x86.Register.st0)
	} else {
		0
	}
	a := x87_read_stack(mut f, block, destination, address)
	b := x87_read_operand(mut f, block, &ins.operands[ins.visible_count - 1], name.starts_with('fi'), false, address)
	reverse := name.contains('subr') || name.contains('divr')
	left := if reverse { b } else { a }
	right := if reverse { a } else { b }
	cw := read_root(mut f, block, x86.root_fpcw, 16, address)
	op := if name.contains('add') {
		'add'
	} else if name.contains('sub') {
		'sub'
	} else if name.contains('mul') {
		'mul'
	} else {
		'div'
	}
	values := emit_intrinsic(mut f, block, 'x87_${op}', [left.sig, left.se, right.sig, right.se,
		cw], [64, 16, 16], true, address)
	x87_status(mut f, block, values[2], address)
	x87_write_stack(mut f, block, destination, X87Value{ sig: values[0], se: values[1] }, address)
	if name.ends_with('p') { x87_pop(mut f, block, address) }
	return true
}
