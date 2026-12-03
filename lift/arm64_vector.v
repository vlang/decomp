// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn arm64_read_vector(mut f ir.Function, block int, reg x86.Register, bits int, address u64) []int {
	mut lanes := []int{cap: bits / 64}
	for lane in 0 .. bits / 64 { lanes << read_root(mut f, block, reg.root() + lane, 64, address) }
	return lanes
}

fn arm64_write_vector(mut f ir.Function, block int, reg x86.Register, lanes &[]int, bits int, address u64) {
	for lane in 0 .. bits / 64 {
		set_root(mut f, block, reg.root() + lane, (*lanes)[lane], 64, address)
	}
	if bits == 64 {
		set_root(mut f, block, reg.root() + 1, constant(mut f, block, 0, 64, address), 64, address)
	}
}

fn lift_arm64_vector(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.visible_count < 2 { return false }
	if ins.mnemonic == 'eor3' {
		if ins.visible_count != 4 || ins.operands.len != 4 || ins.word & 0xffe08000 != 0xce000000 {
			return false
		}
		for operand in ins.operands {
			if operand.kind != .reg || operand.width != 128 || int(operand.reg) < int(x86.Register.q0) || int(operand.reg) > int(x86.Register.q31) {
				return false
			}
		}
		// All six source limbs must be read before either destination write:
		// the destination can alias any or all of the three source registers.
		a := arm64_read_vector(mut f, block, ins.operands[1].reg, 128, ins.address)
		b := arm64_read_vector(mut f, block, ins.operands[2].reg, 128, ins.address)
		c := arm64_read_vector(mut f, block, ins.operands[3].reg, 128, ins.address)
		mut lanes := []int{}
		for lane in 0 .. 2 {
			pair := binary(mut f, block, .bxor, a[lane], b[lane], 64, ins.address)
			lanes << binary(mut f, block, .bxor, pair, c[lane], 64, ins.address)
		}
		arm64_write_vector(mut f, block, ins.operands[0].reg, &lanes, 128, ins.address)
		return true
	}
	if ins.mnemonic == 'dup' && ins.word & 0xffe0fc00 == 0x5e000400 {
		if ins.visible_count != 3 { return false }
		dst := &ins.operands[0]
		source := arm64_read_vector(mut f, block, ins.operands[1].reg, 128, ins.address)
		value := vector_element(mut f, block, &source, int(ins.operands[2].immediate), dst.width, ins.address)
		arm64_write_register(mut f, block, dst.reg, value, ins.address)
		return true
	}
	if ins.word & 0x10000000 != 0 { return false }
	if arm64_vector_widen_reduce(mut f, block, ins) { return true }
	if arm64_vector_immediate(mut f, block, ins) { return true }
	if arm64_vector_permute(mut f, block, ins) { return true }
	if arm64_vector_table(mut f, block, ins) { return true }
	if ins.mnemonic in ['dup', 'umov', 'smov', 'ins'] {
		return arm64_vector_copy(mut f, block, ins)
	}
	dst := &ins.operands[0]
	bits := dst.width
	if dst.kind != .reg || dst.reg.root() < x86.arm_v0 || bits !in [64, 128] { return false }
	src := &ins.operands[1]
	if src.kind != .reg || src.reg.root() < x86.arm_v0 { return false }
	name := &ins.mnemonic
	address := ins.address
	if *name == 'not' && ins.visible_count == 2 {
		a := arm64_read_vector(mut f, block, src.reg, bits, address)
		mut lanes := []int{}
		for value in a { lanes << unary(mut f, block, .bit_not, value, 64, address) }
		arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
		return true
	}
	if ins.visible_count < 3 || ins.operands[2].kind != .reg || ins.operands[2].reg.root() < x86.arm_v0 {
		return false
	}
	if *name == 'ext' && ins.visible_count == 4 {
		offset := int(ins.operands[3].immediate)
		if offset >= bits / 8 { return false }
		mut joined := arm64_read_vector(mut f, block, src.reg, bits, address)
		joined << arm64_read_vector(mut f, block, ins.operands[2].reg, bits, address)
		mut bytes := []int{}
		for i in 0 .. bits / 8 {
			bytes << vector_element(mut f, block, &joined, i + offset, 8, address)
		}
		lanes := join_vector_elements(mut f, block, &bytes, 8, address)
		arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
		return true
	}
	if ins.visible_count != 3 { return false }
	bitwise := *name in ['and', 'orr', 'eor', 'bic', 'orn', 'bsl', 'bit', 'bif']
	integer := *name in ['add', 'sub', 'mul', 'cmhi', 'cmgt', 'cmhs', 'cmge', 'cmeq', 'cmtst',
		'smax', 'smin', 'umax', 'umin']
	floating := *name in ['fadd', 'fsub', 'fmul', 'fdiv', 'fmax', 'fmin', 'fmaxnm', 'fminnm', 'fcmeq',
		'fcmgt', 'fcmge']
	if !bitwise && !integer && !floating { return false }
	element_bits := if bitwise {
		64
	} else if floating {
		if ins.word & 0x00400000 != 0 { 64 } else { 32 }
	} else {
		8 << int((ins.word >> 22) & 3)
	}
	if element_bits > bits { return false }
	a := arm64_read_vector(mut f, block, src.reg, bits, address)
	b := arm64_read_vector(mut f, block, ins.operands[2].reg, bits, address)
	old := if *name in ['bsl', 'bit', 'bif'] {
		arm64_read_vector(mut f, block, dst.reg, bits, address)
	} else {
		[]int{}
	}
	mut values := []int{}
	for i in 0 .. bits / element_bits {
		x := vector_element(mut f, block, &a, i, element_bits, address)
		mut y := vector_element(mut f, block, &b, i, element_bits, address)
		mut value := -1
		if *name in ['bsl', 'bit', 'bif'] {
			previous := old[i]
			mask := if *name == 'bsl' { previous } else { y }
			yes := if *name == 'bif' { previous } else { x }
			no := if *name == 'bsl' {
				y
			} else if *name == 'bif' {
				x
			} else {
				previous
			}
			selected := binary(mut f, block, .band, mask, yes, 64, address)
			unselected := binary(mut f, block, .band, unary(mut f, block, .bit_not, mask, 64, address), no, 64, address)
			value = binary(mut f, block, .bor, selected, unselected, 64, address)
		} else if *name in ['fmax', 'fmin', 'fmaxnm', 'fminnm'] {
			value = arm64_float_minmax(mut f, block, x, y, element_bits, name.starts_with('fmin'), name.ends_with('nm'), address)
		} else {
			if *name in ['bic', 'orn'] {
				y = unary(mut f, block, .bit_not, y, element_bits, address)
			}
			op := match *name {
				'add' { ir.Op.add }
				'sub' { ir.Op.sub }
				'mul' { ir.Op.mul }
				'and', 'bic', 'cmtst' { ir.Op.band }
				'orr', 'orn' { ir.Op.bor }
				'eor' { ir.Op.bxor }
				'cmhi' { ir.Op.ugt }
				'cmgt' { ir.Op.sgt }
				'cmhs' { ir.Op.uge }
				'cmge' { ir.Op.sge }
				'cmeq' { ir.Op.eq }
				'smax' { ir.Op.smax }
				'smin' { ir.Op.smin }
				'umax' { ir.Op.umax }
				'umin' { ir.Op.umin }
				'fadd' { ir.Op.fadd }
				'fsub' { ir.Op.fsub }
				'fmul' { ir.Op.fmul }
				'fdiv' { ir.Op.fdiv }
				'fcmeq' { ir.Op.feq }
				'fcmgt' { ir.Op.flt }
				else { ir.Op.fle }
			}
			compare := *name in ['cmhi', 'cmgt', 'cmhs', 'cmge', 'cmeq', 'fcmeq', 'fcmgt', 'fcmge']
			value = if *name in ['fcmgt', 'fcmge'] {
				binary(mut f, block, op, y, x, 1, address)
			} else {
				binary(mut f, block, op, x, y, if compare { 1 } else { element_bits }, address)
			}
			if op in [.fadd, .fsub, .fmul, .fdiv] {
				inputs := [x, y]
				value = arm64_float_nan_result(mut f, block, value, &inputs, element_bits, address)
				value = arm64_float_typed_result(mut f, block, value, element_bits, address)
			}
			if *name == 'cmtst' {
				value = binary(mut f, block, .ne, value, constant(mut f, block, 0, element_bits, address), 1, address)
			}
			if compare || *name == 'cmtst' {
				value = unary(mut f, block, .neg, fit(mut f, block, value, element_bits, false, address), element_bits, address)
			}
		}
		values << value
	}
	lanes := join_vector_elements(mut f, block, &values, element_bits, address)
	arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
	return true
}

fn arm64_vector_widen_reduce(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.mnemonic !in ['addv', 'sshll', 'sshll2', 'ushll', 'ushll2'] { return false }
	if ins.visible_count < 2 { return false }
	dst := &ins.operands[0]
	src := &ins.operands[1]
	if dst.kind != .reg || src.kind != .reg || src.width !in [64, 128] { return false }
	address := ins.address
	if ins.mnemonic == 'addv' {
		bits := dst.width
		if bits !in [8, 16, 32] || (bits == 32 && src.width != 128) { return false }
		source := arm64_read_vector(mut f, block, src.reg, src.width, address)
		mut sum := constant(mut f, block, 0, bits, address)
		for index in 0 .. src.width / bits {
			value := vector_element(mut f, block, &source, index, bits, address)
			sum = binary(mut f, block, .add, sum, value, bits, address)
		}
		arm64_write_register(mut f, block, dst.reg, sum, address)
		return true
	}
	if ins.visible_count != 3 || ins.operands[2].kind != .imm || dst.width != 128 { return false }
	immh := (ins.word >> 19) & 15
	mut bits := 0
	for bit in 0 .. 3 { if immh & (u32(1) << bit) != 0 { bits = 8 << bit } }
	if bits == 0 || immh & 8 != 0 || ins.operands[2].immediate >= u64(bits) { return false }
	if src.width != if ins.mnemonic.ends_with('2') { 128 } else { 64 } { return false }
	// Capture the source before any write: widening instructions commonly
	// overwrite the register containing their low or high source half.
	source := arm64_read_vector(mut f, block, src.reg, src.width, address)
	shift := constant(mut f, block, ins.operands[2].immediate, 2 * bits, address)
	start := if ins.mnemonic.ends_with('2') { 64 / bits } else { 0 }
	mut values := []int{}
	for index in 0 .. 64 / bits {
		value := vector_element(mut f, block, &source, start + index, bits, address)
		wide := fit(mut f, block, value, 2 * bits, ins.mnemonic.starts_with('s'), address)
		values << binary(mut f, block, .shl, wide, shift, 2 * bits, address)
	}
	lanes := join_vector_elements(mut f, block, &values, 2 * bits, address)
	arm64_write_vector(mut f, block, dst.reg, &lanes, 128, address)
	return true
}

fn arm64_vector_permute(mut f ir.Function, block int, ins &x86.Instruction) bool {
	name := &ins.mnemonic
	if *name !in ['zip1', 'zip2', 'uzp1', 'uzp2', 'trn1', 'trn2', 'rev16', 'rev32', 'rev64', 'cnt'] {
		return false
	}
	dst := &ins.operands[0]
	bits := dst.width
	if bits !in [64, 128] || dst.kind != .reg || dst.reg.root() < x86.arm_v0 { return false }
	shuffle := *name in ['zip1', 'zip2', 'uzp1', 'uzp2', 'trn1', 'trn2']
	if ins.visible_count != if shuffle { 3 } else { 2 } { return false }
	if ins.operands[1].kind != .reg || ins.operands[1].reg.root() < x86.arm_v0 { return false }
	if shuffle && (ins.operands[2].kind != .reg || ins.operands[2].reg.root() < x86.arm_v0) {
		return false
	}
	element_bits := if *name == 'cnt' { 8 } else { 8 << int((ins.word >> 22) & 3) }
	count := bits / element_bits
	if count < 1 || (shuffle && count < 2) { return false }
	address := ins.address
	a := arm64_read_vector(mut f, block, ins.operands[1].reg, bits, address)
	b := if shuffle {
		arm64_read_vector(mut f, block, ins.operands[2].reg, bits, address)
	} else {
		[]int{}
	}
	mut values := []int{}
	for i in 0 .. count {
		mut index := i
		mut second := false
		if name.starts_with('zip') {
			index = i / 2 + if *name == 'zip2' { count / 2 } else { 0 }
			second = i & 1 != 0
		} else if name.starts_with('trn') {
			index = (i / 2) * 2 + if *name == 'trn2' { 1 } else { 0 }
			second = i & 1 != 0
		} else if name.starts_with('uzp') {
			index = (i % (count / 2)) * 2 + if *name == 'uzp2' { 1 } else { 0 }
			second = i >= count / 2
		} else if name.starts_with('rev') {
			group_bits := if *name == 'rev16' {
				16
			} else if *name == 'rev32' {
				32
			} else {
				64
			}
			group := group_bits / element_bits
			if group < 2 { return false }
			index = (i / group) * group + group - 1 - i % group
		}
		mut value := if second {
			vector_element(mut f, block, &b, index, element_bits, address)
		} else {
			vector_element(mut f, block, &a, index, element_bits, address)
		}
		if *name == 'cnt' { value = unary(mut f, block, .popcount, value, 8, address) }
		values << value
	}
	lanes := join_vector_elements(mut f, block, &values, element_bits, address)
	arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
	return true
}

fn arm64_vector_table(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.mnemonic !in ['tbl', 'tbx'] { return false }
	dst := &ins.operands[0]
	bits := dst.width
	if dst.kind != .reg || dst.reg.root() < x86.arm_v0 || bits !in [64, 128] { return false }
	address := ins.address
	count := int((ins.word >> 13) & 3) + 1
	first := int((ins.word >> 5) & 31)
	indices_root := x86.arm_v0 + 2 * int((ins.word >> 16) & 31)
	mut table := []int{}
	for number in 0 .. count {
		root := x86.arm_v0 + 2 * ((first + number) % 32)
		table << read_root(mut f, block, root, 64, address)
		table << read_root(mut f, block, root + 1, 64, address)
	}
	mut indices := []int{}
	for lane in 0 .. bits / 64 {
		indices << read_root(mut f, block, indices_root + lane, 64, address)
	}
	old := if ins.mnemonic == 'tbx' {
		arm64_read_vector(mut f, block, dst.reg, bits, address)
	} else {
		[]int{}
	}
	mut values := []int{}
	for i in 0 .. bits / 8 {
		index := vector_element(mut f, block, &indices, i, 8, address)
		mut value := if ins.mnemonic == 'tbx' {
			vector_element(mut f, block, &old, i, 8, address)
		} else {
			constant(mut f, block, 0, 8, address)
		}
		for position in 0 .. count * 16 {
			entry := vector_element(mut f, block, &table, position, 8, address)
			matches := binary(mut f, block, .eq, index, constant(mut f, block, u64(position), 8, address), 1, address)
			value = select_value(mut f, block, matches, entry, value, 8, address)
		}
		values << value
	}
	lanes := join_vector_elements(mut f, block, &values, 8, address)
	arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
	return true
}

fn arm64_vector_immediate(mut f ir.Function, block int, ins &x86.Instruction) bool {
	dst := &ins.operands[0]
	bits := dst.width
	if dst.kind != .reg || dst.reg.root() < x86.arm_v0 || bits !in [64, 128] { return false }
	address := ins.address
	if ins.visible_count == 2 && ins.operands[1].kind == .imm && ins.mnemonic in [
		'movi',
		'mvni',
		'fmov',
		'orr',
		'bic',
	] {
		mut value := ins.operands[1].immediate
		if ins.mnemonic in ['mvni', 'bic'] { value = ~value }
		imm := constant(mut f, block, value, 64, address)
		mut lanes := []int{}
		for lane in 0 .. bits / 64 {
			if ins.mnemonic in ['orr', 'bic'] {
				old := read_root(mut f, block, dst.reg.root() + lane, 64, address)
				lanes << binary(mut f, block, if ins.mnemonic == 'orr' {
					ir.Op.bor
				} else {
					ir.Op.band
				}, old, imm, 64, address)
			} else {
				lanes << imm
			}
		}
		arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
		return true
	}
	if ins.mnemonic !in ['shl', 'sshr', 'ushr', 'sli', 'sri'] || ins.visible_count != 3 || ins.operands[1].kind != .reg || ins.operands[2].kind != .imm {
		return false
	}
	immh := (ins.word >> 19) & 15
	if immh == 0 { return false }
	mut size := 0
	for i in 0 .. 4 { if immh & (u32(1) << i) != 0 { size = i } }
	element_bits := 8 << size
	shift := int(ins.operands[2].immediate)
	if element_bits > bits || shift > element_bits { return false }
	a := arm64_read_vector(mut f, block, ins.operands[1].reg, bits, address)
	old := if ins.mnemonic in ['sli', 'sri'] {
		arm64_read_vector(mut f, block, dst.reg, bits, address)
	} else {
		[]int{}
	}
	mut values := []int{}
	for i in 0 .. bits / element_bits {
		x := vector_element(mut f, block, &a, i, element_bits, address)
		op := match ins.mnemonic {
			'shl', 'sli' { ir.Op.shl }
			'sshr' { ir.Op.ashr }
			else { ir.Op.lshr }
		}
		mut value := binary(mut f, block, op, x, constant(mut f, block, u64(shift), element_bits, address), element_bits, address)
		if ins.mnemonic in ['sli', 'sri'] {
			preserved := if ins.mnemonic == 'sli' {
				ir.width_mask(shift)
			} else {
				ir.width_mask(element_bits) ^ ir.width_mask(element_bits - shift)
			}
			previous := vector_element(mut f, block, &old, i, element_bits, address)
			keep := binary(mut f, block, .band, previous, constant(mut f, block, preserved, element_bits, address), element_bits, address)
			value = binary(mut f, block, .bor, value, keep, element_bits, address)
		}
		values << value
	}
	lanes := join_vector_elements(mut f, block, &values, element_bits, address)
	arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
	return true
}

fn arm64_vector_copy(mut f ir.Function, block int, ins &x86.Instruction) bool {
	imm5 := (ins.word >> 16) & 31
	if imm5 == 0 { return false }
	mut size := 0
	for size < 4 && imm5 & (u32(1) << size) == 0 { size++ }
	if size > 3 { return false }
	element_bits := 8 << size
	address := ins.address
	dst := &ins.operands[0]
	src := &ins.operands[1]
	if dst.kind != .reg || src.kind != .reg { return false }
	if ins.mnemonic in ['umov', 'smov'] {
		if ins.visible_count != 3 { return false }
		a := arm64_read_vector(mut f, block, src.reg, 128, address)
		index := int(ins.operands[2].immediate)
		if index >= 128 / element_bits { return false }
		value := vector_element(mut f, block, &a, index, element_bits, address)
		arm64_write_register(mut f, block, dst.reg, fit(mut f, block, value, dst.width, ins.mnemonic == 'smov', address), address)
		return true
	}
	if ins.mnemonic == 'dup' {
		bits := dst.width
		if bits !in [64, 128] || element_bits > bits { return false }
		value := if src.reg.root() < x86.arm_v0 {
			fit(mut f, block, arm64_read_register(mut f, block, src.reg, address), element_bits, false, address)
		} else {
			if ins.visible_count != 3 { return false }
			a := arm64_read_vector(mut f, block, src.reg, 128, address)
			index := int(ins.operands[2].immediate)
			if index >= 128 / element_bits { return false }
			vector_element(mut f, block, &a, index, element_bits, address)
		}
		values := []int{len: bits / element_bits, init: value}
		lanes := join_vector_elements(mut f, block, &values, element_bits, address)
		arm64_write_vector(mut f, block, dst.reg, &lanes, bits, address)
		return true
	}
	if ins.mnemonic == 'ins' {
		if ins.visible_count < 3 { return false }
		index := int(ins.operands[2].immediate)
		if index >= 128 / element_bits { return false }
		mut lanes := arm64_read_vector(mut f, block, dst.reg, 128, address)
		value := if src.reg.root() < x86.arm_v0 {
			fit(mut f, block, arm64_read_register(mut f, block, src.reg, address), element_bits, false, address)
		} else {
			if ins.visible_count != 4 { return false }
			a := arm64_read_vector(mut f, block, src.reg, 128, address)
			from := int(ins.operands[3].immediate)
			if from >= 128 / element_bits { return false }
			vector_element(mut f, block, &a, from, element_bits, address)
		}
		lane := index * element_bits / 64
		lanes[lane] = f.append(block, ir.Inst{ op: .insert, bits: 64, a: lanes[lane], b: value, imm: u64(index * element_bits % 64), address: address })
		arm64_write_vector(mut f, block, dst.reg, &lanes, 128, address)
		return true
	}
	return false
}
