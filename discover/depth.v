// SPDX-License-Identifier: MIT
// fd-discover/depth.rs and x86.rs: forward must-analysis of stack depth.
module discover

import x86

enum StackKind {
	grow
	pop_frame
	set_frame
	from_frame
	leave
	enter
	clobber_frame
	set_scratch
	from_scratch
	clobber_scratch
	lost
	anchor
}

struct StackOp {
	kind StackKind
	n    i32
}

struct StackEvent {
	address u64
	op      StackOp
}

struct DepthState {
mut:
	sp      i32 = unknown_depth
	fp      i32 = unknown_depth
	scratch i32 = unknown_depth
}

fn depth_add(depth i32, delta i64) i32 {
	if depth == unknown_depth { return unknown_depth }
	n := i64(depth) + delta
	if n <= i64(unknown_depth) || n > 2147483647 { return unknown_depth }
	return i32(n)
}

fn (mut s DepthState) apply(op StackOp) {
	match op.kind {
		.grow { s.sp = depth_add(s.sp, op.n) }
		.pop_frame {
			s.sp = depth_add(s.sp, op.n)
			s.fp = unknown_depth
		}
		.set_frame { s.fp = depth_add(s.sp, -i64(op.n)) }
		.from_frame { s.sp = depth_add(s.fp, -i64(op.n)) }
		.leave {
			s.sp = depth_add(s.fp, -8)
			s.fp = unknown_depth
		}
		.enter {
			s.fp = depth_add(s.sp, 8)
			s.sp = depth_add(s.fp, op.n)
		}
		.clobber_frame { s.fp = unknown_depth }
		.set_scratch { s.scratch = depth_add(s.sp, -i64(op.n)) }
		.from_scratch { s.sp = s.scratch }
		.clobber_scratch { s.scratch = unknown_depth }
		.lost {
			s.sp = unknown_depth
			s.scratch = unknown_depth
		}
		.anchor {
			if s.sp == unknown_depth {
				s.sp = op.n
			} else if s.sp != op.n {
				s.sp = unknown_depth
			}
		}
	}
}

fn (a DepthState) meet(b DepthState) DepthState {
	return DepthState{
		sp: if a.sp == b.sp { a.sp } else { unknown_depth }
		fp: if a.fp == b.fp {
			a.fp
		} else {
			unknown_depth
		}
	}
}

struct StackScratch {
mut:
	known bool
}

fn stack_op(ins &x86.Instruction, mut scratch StackScratch) ?StackOp {
	if ins.is_arm64 { return arm64_stack_op(ins) }
	if ins.visible_count > 1 && ins.operands[0].kind == .reg && ins.operands[0].reg == .r11 && ins.mnemonic == 'lea' {
		m := ins.operands[1].mem
		if m.base == .rsp && m.index == .none && m.displacement >= -2147483648 && m.displacement <= 2147483647 {
			scratch.known = true
			return StackOp{ kind: .set_scratch, n: i32(m.displacement) }
		}
	}
	if ins.flow in [.call, .indirect_call] {
		if scratch.known {
			scratch.known = false
			return StackOp{ kind: .clobber_scratch }
		}
		return none
	}
	if ins.flow in [.jump, .conditional_jump, .indirect_jump, .ret] { return none }
	if scratch.known && ins.write_regs.contains(11) {
		scratch.known = false
		return StackOp{
			kind: if ins.write_regs.contains(4) || ins.write_regs.contains(5) {
				StackKind.lost
			} else {
				StackKind.clobber_scratch
			}
		}
	}
	if ins.mnemonic in ['push', 'pushf', 'pushfd', 'pushfq', 'pop', 'popf', 'popfd', 'popfq'] {
		width := if ins.operand_width == 16 { 2 } else { 8 }
		if ins.mnemonic.starts_with('push') { return StackOp{ kind: .grow, n: width } }
		if ins.visible_count > 0 && ins.operands[0].kind == .reg {
			root := ins.operands[0].reg.root()
			if root == 4 { return StackOp{ kind: .lost } }
			if root == 5 { return StackOp{ kind: .pop_frame, n: -width } }
		}
		return StackOp{ kind: .grow, n: -width }
	}
	if ins.mnemonic == 'leave' {
		return StackOp{ kind: if ins.operand_width == 16 { StackKind.lost } else { StackKind.leave } }
	}
	if ins.mnemonic == 'enter' {
		if ins.visible_count >= 2 && ins.operands[1].immediate == 0 && ins.operand_width != 16 {
			return StackOp{ kind: .enter, n: i32(ins.operands[0].immediate & 0xffff) }
		}
		return StackOp{ kind: .lost }
	}
	if !ins.write_regs.contains(4) && !ins.write_regs.contains(5) { return none }
	if ins.mnemonic in ['cmp', 'test', 'bt', 'nop'] { return none }
	if ins.visible_count < 2 || ins.operands[0].kind != .reg {
		return StackOp{
			kind: if ins.write_regs.contains(4) {
				StackKind.lost
			} else {
				StackKind.clobber_frame
			}
		}
	}
	dst := ins.operands[0].reg
	src := ins.operands[1]
	if dst == .rsp {
		if ins.mnemonic in ['add', 'sub'] && src.kind == .imm {
			n := i64(src.immediate)
			delta := if ins.mnemonic == 'sub' {
				n
			} else if n == i64(-9223372036854775807) - 1 {
				i64(2147483648)
			} else {
				-n
			}
			if delta >= -2147483648 && delta <= 2147483647 {
				return StackOp{ kind: .grow, n: i32(delta) }
			}
		}
		if ins.mnemonic == 'mov' && src.kind == .reg {
			if src.reg == .rbp { return StackOp{ kind: .from_frame } }
			if src.reg == .r11 { return StackOp{ kind: .from_scratch } }
		}
		if ins.mnemonic == 'lea' && src.kind == .memory && src.mem.index == .none {
			d := src.mem.displacement
			if d >= -2147483647 && d <= 2147483647 {
				if src.mem.base == .rsp { return StackOp{ kind: .grow, n: i32(-d) } }
				if src.mem.base == .rbp { return StackOp{ kind: .from_frame, n: i32(d) } }
			}
		}
	}
	if dst == .rbp && !ins.write_regs.contains(4) {
		if ins.mnemonic == 'mov' && src.kind == .reg && src.reg == .rsp {
			return StackOp{ kind: .set_frame }
		}
		if ins.mnemonic == 'lea' && src.kind == .memory && src.mem.base == .rsp && src.mem.index == .none && src.mem.displacement >= -2147483648 && src.mem.displacement <= 2147483647 {
			return StackOp{ kind: .set_frame, n: i32(src.mem.displacement) }
		}
	}
	return StackOp{
		kind: if ins.write_regs.contains(4) {
			StackKind.lost
		} else {
			StackKind.clobber_frame
		}
	}
}

fn analyze_depths(mut f Function, entry_depth i32, anchors &map[u64]i32) {
	entry := f.block_at(f.address) or { return }
	mut states := []DepthState{len: f.blocks.len}
	mut reached := []bool{len: f.blocks.len}
	mut below := []bool{len: f.blocks.len}
	states[entry] = DepthState{ sp: entry_depth }
	reached[entry] = true
	mut work := [entry]
	mut events := [][]StackEvent{len: f.blocks.len}
	for bi in 0 .. f.blocks.len {
		mut scratch := StackScratch{}
		for id in f.blocks[bi].instructions {
			ins := &f.instructions[id]
			if ins.address in *anchors {
				events[bi] << StackEvent{ address: ins.address, op: StackOp{ kind: .anchor, n: (*anchors)[ins.address] } }
			}
			if op := stack_op(ins, mut scratch) {
				events[bi] << StackEvent{ address: ins.address, op: op }
			}
		}
	}
	for work.len > 0 {
		bi := work.pop()
		mut state := states[bi]
		state.scratch = unknown_depth
		mut negative := false
		for event in events[bi] {
			state.apply(event.op)
			if state.sp != unknown_depth && state.sp < 0 { negative = true }
		}
		below[bi] = negative
		f.blocks[bi].stack_depth = state.sp
		for edge in f.blocks[bi].edges {
			to := f.block_at(edge.target) or { continue }
			next := if reached[to] { states[to].meet(state) } else { state }
			if !reached[to] || next != states[to] {
				states[to] = next
				reached[to] = true
				work << to
			}
		}
	}
	f.underflow = below.any(it)
}
