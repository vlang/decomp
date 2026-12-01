// SPDX-License-Identifier: MIT
// fd-discover/x86.rs: instruction-level discovery evidence.
module discover

import image
import x86

struct TrackedConstant {
	known  bool
	value  u64
	origin u64
}

struct CursorFacts {
mut:
	constants           [3]TrackedConstant
	loaded_reg          int = -1
	loaded_slot         u64
	call_slot           u64
	call_target         u64
	arm_values          [31]TrackedConstant
	arm_slots           [31]u64
	arm_reference       u64
	arm_reference_width int
	arm_reference_kind  int
}

fn (mut c CursorFacts) observe(ins &x86.Instruction) {
	if ins.is_arm64 {
		c.observe_arm64(ins)
		return
	}
	c.call_slot = 0
	if ins.flow in [.indirect_call, .indirect_jump] && ins.visible_count > 0 && ins.operands[0].kind == .reg && ins.operands[0].reg.root() == c.loaded_reg {
		c.call_slot = c.loaded_slot
	}
	if ins.flow in [.call, .indirect_call, .jump, .conditional_jump, .indirect_jump, .ret] {
		return
	}
	if ins.mnemonic == 'mov' && ins.visible_count == 2 && ins.operands[0].kind == .reg && ins.operands[0].reg.width() == 64 && ins.operands[1].kind == .memory && ins.operands[1].mem.has_absolute {
		c.loaded_reg = ins.operands[0].reg.root()
		c.loaded_slot = ins.operands[1].mem.absolute
	} else if c.loaded_reg >= 0 && ins.write_regs.contains(c.loaded_reg) {
		c.loaded_reg = -1
	}
	root := if ins.visible_count > 0 && ins.operands[0].kind == .reg {
		ins.operands[0].reg.root()
	} else {
		-1
	}
	if ins.mnemonic in ['mov', 'xor', 'or'] && root >= 0 && root < 3 && ins.visible_count >= 2 {
		dst := ins.operands[0].reg
		src := ins.operands[1]
		mut value := TrackedConstant{}
		if dst.width() in [32, 64] {
			if ins.mnemonic == 'mov' {
				if src.kind == .imm {
					value = TrackedConstant{ known: true, value: src.immediate & low_mask(dst.width()), origin: ins.address }
				}
				if src.kind == .reg && src.reg.width() == dst.width() && src.reg.root() >= 0 && src.reg.root() < 3 {
					value = c.constants[src.reg.root()]
				}
			} else if ins.mnemonic == 'xor' && src.kind == .reg && src.reg == dst {
				value = TrackedConstant{ known: true, origin: ins.address }
			} else if ins.mnemonic == 'or' && dst.width() == 64 && src.kind == .imm && src.immediate == ~u64(0) {
				value = TrackedConstant{ known: true, value: ~u64(0), origin: ins.address }
			}
		}
		c.constants[root] = value
		return
	}
	if ins.mnemonic in ['lea', 'movzx', 'movsx', 'movsxd', 'xor', 'or', 'and', 'add', 'sub', 'mov'] {
		if root >= 0 && root < 3 { c.constants[root] = TrackedConstant{} }
	} else if ins.mnemonic !in ['cmp', 'test', 'push', 'nop', 'endbr64'] {
		c.constants = [3]TrackedConstant{}
	}
}

fn system_import(img &image.Image, index int) bool {
	if index < 0 || index >= img.imports.len { return false }
	library := img.imports[index].library.to_lower()
	return library.len == 0 || library.starts_with('kernel32') || library.starts_with('kernelbase') || library.starts_with('api-ms-win-core-')
}

fn (c &CursorFacts) argument_noreturn(img &image.Image, index int) u64 {
	if !system_import(img, index) { return 0 }
	name := &img.imports[index].name
	if *name == 'RaiseException' && c.constants[2].known && c.constants[2].value & 1 != 0 {
		return c.constants[2].origin
	}
	if *name == 'TerminateProcess' && c.constants[1].known && c.constants[1].value == ~u64(0) {
		return c.constants[1].origin
	}
	return 0
}

fn (mut c CursorFacts) after_call(img &image.Image, index int, address u64) {
	if img.arch == .aarch64 {
		for reg in 0 .. 19 {
			c.arm_values[reg] = TrackedConstant{}
			c.arm_slots[reg] = 0
		}
		c.arm_values[30] = TrackedConstant{}
		c.arm_slots[30] = 0
		return
	}
	c.constants = [3]TrackedConstant{}
	c.loaded_reg = -1
	if system_import(img, index) && img.imports[index].name == 'GetCurrentProcess' {
		c.constants[0] = TrackedConstant{ known: true, value: ~u64(0), origin: address }
	}
}

fn suspicious(ins &x86.Instruction, relaxed bool) bool {
	if ins.is_arm64 {
		return ins.arm_unknown || ins.mnemonic in ['unknown', '.inst', 'udf'] || ins.flow == .stop
	}
	if ins.mnemonic in ['in', 'out', 'insb', 'insw', 'insd', 'outsb', 'outsw', 'outsd', 'hlt',
		'cli', 'sti', 'iret', 'iretd', 'iretq', 'retf', 'lgdt', 'lidt', 'lldt', 'ltr', 'lmsw',
		'clts', 'invlpg', 'invd', 'wbinvd', 'wrmsr', 'rdmsr', 'sysret', 'sysretq', 'sysexit', 'sysexitq',
		'swapgs', 'vmcall', 'vmlaunch', 'vmresume', 'vmxoff', 'vmmcall', 'int', 'into', 'int1'] {
		return true
	}
	if ins.mnemonic == 'mov' {
		for op in ins.operands {
			if op.kind == .reg && (op.reg in [.cs, .ss, .ds, .es, .fs, .gs] || op.reg.str().starts_with('cr') || op.reg.str().starts_with('dr')) {
				return true
			}
		}
	}
	if ins.mnemonic == 'add' && ins.length == 2 && ins.visible_count == 2 && ins.operands[0].kind == .memory && ins.operands[1].width == 8 && ins.operands[0].mem.displacement == 0 {
		return !relaxed || (ins.operands[0].mem.base == .rax && ins.operands[0].mem.index == .none && ins.operands[1].reg == .al)
	}
	return false
}

fn padding_len(img &image.Image, address u64, end u64) int {
	if address >= end { return 0 }
	if img.arch == .aarch64 {
		if address & 3 != 0 || end - address < 4 { return 0 }
		word := img.read_u32(address) or { return 0 }
		return if word == 0 || word == 0xd503201f || word & 0xffe0001f == 0xd4200000 {
			4
		} else {
			0
		}
	}
	first := img.read_u8(address) or { return 0 }
	if first in [u8(0xcc), 0] {
		mut n := 1
		for address + u64(n) < end && (img.read_u8(address + u64(n)) or { u8(1) }) == first { n++ }
		return n
	}
	if first == 0x90 { return 1 }
	ins := decode_at(img, address) or { return 0 }
	if ins.next_address() > end { return 0 }
	if ins.mnemonic in ['nop', 'ud2'] { return ins.length }
	if ins.mnemonic == 'lea' && ins.visible_count == 2 && ins.operands[0].kind == .reg && ins.operands[0].reg.width() == 64 {
		mem := ins.operands[1].mem
		if mem.base == ins.operands[0].reg && mem.index == .none && mem.displacement == 0 {
			return ins.length
		}
	}
	return 0
}

fn hotpatch_nop(img &image.Image, address u64) bool {
	if img.arch == .aarch64 { return false }
	return (img.read_u8(address) or { u8(0) }) == 0x66 && (img.read_u8(address + 1) or { u8(0) }) == 0x90
}

fn trap_returns(ins &x86.Instruction) bool { return ins.mnemonic in ['int3', 'int1', 'hlt'] }
