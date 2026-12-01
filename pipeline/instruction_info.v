// SPDX-License-Identifier: MIT
module pipeline

import arm64
import discover
import x86

pub struct InstructionOperandInfo {
pub:
	kind           string
	width          int
	access         string
	value          string
	visible        bool
	memory_address string
}

pub struct InstructionInfo {
pub:
	address             string
	function_address    string
	name                string
	text                string
	mnemonic            string
	hex                 string
	length              int
	file_offset         string
	encoding            string
	condition           string
	flow                string
	target              string
	target_location     LocationMatch
	fallthrough         string
	previous            string
	next                string
	operands            []InstructionOperandInfo
	reads               []string
	writes              []string
	flags_undefined     u32
	reads_memory        bool
	writes_memory       bool
	address_width       int
	operand_width       int
	prefixes            []string
	immediate_offset    int
	immediate_size      int
	displacement_offset int
	displacement_size   int
	unsupported         bool
}

fn operand_access(op &x86.Operand) string {
	if op.kind == .memory && op.mem.address_only { return 'Address only' }
	mut access := []string{}
	if op.read { access << if op.conditional_read { 'Conditional read' } else { 'Read' } }
	if op.write { access << if op.conditional_write { 'Conditional write' } else { 'Write' } }
	return access.join(' / ')
}

fn instruction_register(reg x86.Register) string {
	return if reg == .arm_sp { 'sp' } else { reg.str() }
}

fn memory_operand_value(mem &x86.Memory) string {
	mut components := []string{}
	if mem.segment != .none { components << 'segment ${mem.segment}' }
	if mem.base != .none { components << 'base ${instruction_register(mem.base)}' }
	if mem.index != .none {
		components << 'index ${instruction_register(mem.index)}'
		if mem.scale > 1 { components << 'scale ${mem.scale}' }
		if mem.index_extend != .none { components << '${mem.index_extend}' }
		if mem.index_shift != 0 { components << 'shift ${mem.index_shift}' }
	}
	if mem.displacement != 0 { components << 'displacement ${mem.displacement}' }
	if mem.has_absolute {
		components << 'address 0x${mem.absolute:x}'
	} else if mem.has_constant_offset {
		components << 'offset 0x${mem.absolute:x}'
	}
	if mem.writeback { components << if mem.post_index { 'post-indexed' } else { 'writeback' } }
	return components.join(' · ')
}

fn operand_value(op &x86.Operand) string {
	mut value := match op.kind {
		.reg { instruction_register(op.reg) }
		.imm {
			if op.is_signed { '${i64(op.immediate)}' } else { '0x${op.immediate:x}' }
		}
		.memory { memory_operand_value(&op.mem) }
		else { '' }
	}
	if op.is_relative { value += ' (relative)' }
	if op.shift_kind != .none { value += ' · ${op.shift_kind} ${op.shift}' }
	if op.extend != .none { value += ' · ${op.extend}' }
	return value
}

fn (s &Session) instruction_operands(ins &x86.Instruction) []InstructionOperandInfo {
	mut operands := []InstructionOperandInfo{cap: ins.operands.len}
	for op in ins.operands {
		operands << InstructionOperandInfo{
			kind:           op.kind.str()
			width:          op.width
			access:         operand_access(&op)
			value:          operand_value(&op)
			visible:        op.visible
			memory_address: if op.kind == .memory && op.mem.has_absolute && s.img.mapping_at(op.mem.absolute) != none {
				'0x${op.mem.absolute:x}'
			} else {
				''
			}
		}
	}
	return operands
}

fn instruction_neighbor(f &discover.Function, slot InstructionSlot, step int) string {
	positions := &f.blocks[slot.block].instructions
	adjacent := slot.position + step
	if adjacent >= 0 && adjacent < positions.len {
		return '0x${f.instructions[(*positions)[adjacent]].address:x}'
	}
	for block := slot.block + step; block >= 0 && block < f.blocks.len; block += step {
		ids := &f.blocks[block].instructions
		if ids.len == 0 { continue }
		id := if step < 0 { ids.last() } else { (*ids)[0] }
		return '0x${f.instructions[id].address:x}'
	}
	return ''
}

// Inspect only decoded starts present in the disassembly. The optional
// function entry disambiguates a shared instruction between listings.
pub fn (s &Session) instruction_info(address u64, function_address ?u64) !InstructionInfo {
	index := if entry := function_address {
		s.program.function_at(entry) or { return error('No function starts at 0x${entry:x}.') }
	} else {
		s.instruction_owner(address) or { return error('No decoded instruction starts at 0x${address:x}.') }
	}
	f := &s.program.functions[index]
	slot := disassembly_instruction(f, address) or {
		return error('No decoded instruction starts at 0x${address:x} in this function.')
	}
	ins := &f.instructions[f.blocks[slot.block].instructions[slot.position]]
	bytes := s.img.bytes_at(address, u64(ins.length))!
	target := if ins.has_target { '0x${ins.target:x}' } else { '' }
	empty := ''
	location := if ins.has_target {
		s.location_at(ins.target, &empty) or { LocationMatch{} }
	} else {
		LocationMatch{}
	}
	mut prefixes := []string{}
	if ins.locked { prefixes << 'LOCK' }
	if ins.rep { prefixes << 'REP' }
	if ins.repne { prefixes << 'REPNE' }
	return InstructionInfo{
		address:             '0x${address:x}'
		function_address:    '0x${f.address:x}'
		name:                f.name.clone()
		text:                ins.text.clone()
		mnemonic:            ins.mnemonic.clone()
		hex:                 bytes.hex()
		length:              ins.length
		file_offset:         if offset := s.img.file_offset(address) { '0x${offset:x}' } else { '' }
		encoding:            if ins.is_arm64 { 'A64' } else { ins.encoding.str() }
		condition:           if ins.is_arm64 && ins.arm_condition >= 0 {
			arm64.condition_name(ins.arm_condition)
		} else {
			''
		}
		flow:                ins.flow.str()
		target:              target
		target_location:     location
		fallthrough:         if !ins.arm_unknown && ins.flow in [.next, .conditional_jump, .call,
			.indirect_call] {
			'0x${ins.next_address():x}'
		} else {
			''
		}
		previous:            instruction_neighbor(f, slot, -1)
		next:                instruction_neighbor(f, slot, 1)
		operands:            s.instruction_operands(ins)
		reads:               if ins.arm_unknown {
			[]string{}
		} else {
			ins.read_regs.roots().map(x86.root_name(it))
		}
		writes:              if ins.arm_unknown {
			[]string{}
		} else {
			ins.write_regs.roots().map(x86.root_name(it))
		}
		flags_undefined:     ins.flags_undefined
		reads_memory:        !ins.arm_unknown && ins.reads_memory
		writes_memory:       !ins.arm_unknown && ins.writes_memory
		address_width:       ins.address_width
		operand_width:       ins.operand_width
		prefixes:            prefixes
		immediate_offset:    ins.immediate_offset
		immediate_size:      ins.immediate_size
		displacement_offset: ins.displacement_offset
		displacement_size:   ins.displacement_size
		unsupported:         ins.arm_unknown
	}
}
