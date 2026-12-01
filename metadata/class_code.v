// fd-classes/code.rs: bounded CFG interpretation of this/new/table values.
module metadata

import arm64
import discover
import image
import x86

enum ClassValueKind {
	unknown
	this_
	table
	constant
	address
	new_
}

struct ClassValue {
	kind    ClassValueKind
	offset  i64
	address u64
	table   int
	call    u16
}

enum ClassCalleeKind {
	indirect
	function
	import_
}

struct ClassCallee {
	kind    ClassCalleeKind
	address u64
	index   int
}

enum ClassStoreBase {
	this_
	new_
	other
}

enum ClassEventKind {
	store
	call
	return_
	ref
}

struct ClassEvent {
mut:
	kind         ClassEventKind
	base         ClassStoreBase
	call         u16
	offset       i64
	table        int
	block        int
	dom_end      int
	site         u64
	target       ClassCallee
	tail         bool
	arg0         ClassValue
	arg1         ClassValue
	returns_this bool
}

struct ClassFunctionEvents {
	address u64
	first   int
	len     int
}

struct ClassCodeFacts {
mut:
	functions []ClassFunctionEvents
	events    []ClassEvent
	skipped   u32
}

struct ClassCodeReference {
	function int
	table    int
}

struct ClassConvention {
	arg0     int
	arg1     int
	clobbers x86.RegSet
	result   int
}

struct ClassState {
mut:
	regs  [x86.num_roots]ClassValue
	known bool
}

struct ClassSuccessors {
mut:
	items []int
}

struct ClassWalk {
mut:
	successors   []ClassSuccessors
	predecessors []ClassSuccessors
	order        []int
	states       []ClassState
	events       []ClassEvent
	loops        bool
}

struct ClassStackFrame {
mut:
	block int
	next  int
}

struct ClassDomVisit {
	block int
	done  bool
}

struct ClassInterval {
mut:
	start int = -1
	end   int
}

struct ClassThunk {
	target u64
	adjust i64
}

fn class_convention(img &image.Image) ClassConvention {
	if img.arch == .aarch64 {
		mut clobbers := x86.RegSet{}
		for reg in 134 .. 153 { clobbers.insert(reg) }
		clobbers.insert(164)
		return ClassConvention{ arg0: 134, arg1: 135, result: 134, clobbers: clobbers }
	}
	return if img.abi == .win64 {
		ClassConvention{ arg0: 1, arg1: 2, clobbers: x86.RegSet{ lo: 0x0f07 } }
	} else {
		ClassConvention{ arg0: 7, arg1: 6, clobbers: x86.RegSet{ lo: 0x0fc7 } }
	}
}

fn (facts &ClassCodeFacts) index(address u64) ?int {
	mut lo := 0
	mut hi := facts.functions.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if facts.functions[mid].address < address { lo = mid + 1 } else { hi = mid }
	}
	if lo < facts.functions.len && facts.functions[lo].address == address { return lo }
	return none
}

fn (v ClassValue) plus(delta i64) ClassValue {
	if v.kind == .address {
		if delta >= 0 && v.address <= ~u64(0) - u64(delta) {
			return ClassValue{ ...v, address: v.address + u64(delta) }
		}
		if delta < 0 && v.address >= u64(-(delta + 1)) + 1 {
			return ClassValue{ ...v, address: v.address - (u64(-(delta + 1)) + 1) }
		}
		return ClassValue{}
	}
	if v.kind !in [.this_, .new_, .constant] { return ClassValue{} }
	if delta > 0 && v.offset > i64(0x7fffffffffffffff) - delta { return ClassValue{} }
	if delta < 0 && v.offset < i64(-0x7fffffffffffffff - 1) - delta { return ClassValue{} }
	n := v.offset + delta
	if v.kind in [.this_, .new_] && (n < -0x80000000 || n > 0x7fffffff) { return ClassValue{} }
	return ClassValue{ ...v, offset: n }
}

fn class_table_index(aps &[]u64, address u64) ?int {
	mut lo := 0
	mut hi := aps.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if (*aps)[mid] < address { lo = mid + 1 } else { hi = mid }
	}
	if lo < aps.len && (*aps)[lo] == address { return lo }
	return none
}

fn class_pointer_slot(img &image.Image, address u64) ?u64 {
	mut lo := 0
	mut hi := img.pointers.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if img.pointers[mid].slot < address { lo = mid + 1 } else { hi = mid }
	}
	if lo < img.pointers.len && img.pointers[lo].slot == address { return img.pointers[lo].target }
	return none
}

fn class_prescan(img &image.Image, program &discover.Program, aps &[]u64) []ClassCodeReference {
	mut out := []ClassCodeReference{}
	if aps.len == 0 { return out }
	absolute := source_absolute_addresses(img)
	for id, f in program.functions {
		mut found := map[int]bool{}
		if img.arch == .aarch64 {
			for reference in f.references {
				if t := class_table_index(aps, reference.target) { found[t] = true }
				if value := class_pointer_slot(img, reference.target) {
					if t := class_table_index(aps, value) { found[t] = true }
					if value <= ~u64(0) - 16 {
						if t := class_table_index(aps, value + 16) { found[t] = true }
					}
				}
			}
			mut keys := found.keys()
			keys.sort()
			for k in keys { out << ClassCodeReference{id, k} }
			continue
		}
		for b in f.blocks {
			span := img.file_span(b.address) or { continue }
			if b.end_address <= b.address { continue }
			len := int(min64(u64(span.size), b.end_address - b.address))
			for off in 0 .. len {
				at := span.offset + off
				if len - off >= 7 && img.data[at] & 0xfb == 0x48 && img.data[at + 1] in [
					u8(0x8d),
					0x8b,
				] && img.data[at + 2] & 0xc7 == 5 {
					disp := u32(img.data[at + 3]) | (u32(img.data[at + 4]) << 8) | (u32(img.data[at + 5]) << 16) | (u32(img.data[at + 6]) << 24)
					target := b.address + u64(off) + 7 + u64(i64(i32(disp)))
					if img.data[at + 1] == 0x8d {
						if k := class_table_index(aps, target) { found[k] = true }
					} else if value := class_pointer_slot(img, target) {
						if k := class_table_index(aps, value) { found[k] = true }
						if value <= ~u64(0) - 16 {
							if k := class_table_index(aps, value + 16) { found[k] = true }
						}
					}
				}
				if absolute && len - off >= 4 {
					value := u32(img.data[at]) | (u32(img.data[at + 1]) << 8) | (u32(img.data[at + 2]) << 16) | (u32(img.data[at + 3]) << 24)
					if k := class_table_index(aps, u64(value)) { found[k] = true }
				}
			}
		}
		mut keys := found.keys()
		keys.sort()
		for k in keys { out << ClassCodeReference{id, k} }
	}
	return out
}

fn class_walk(img &image.Image, program &discover.Program, aps &[]u64, ids &[]int) ClassCodeFacts {
	mut out := ClassCodeFacts{}
	class_walk_into(img, program, aps, ids, mut out)
	return out
}

fn class_walk_into(img &image.Image, program &discover.Program, aps &[]u64, ids &[]int, mut out ClassCodeFacts) {
	conv := class_convention(img)
	calls := source_call_index(img, program)
	absolute := source_absolute_addresses(img)
	mut used := map[int]bool{}
	for i in 0 .. ids.len {
		id := (*ids)[i]
		if id < 0 || id >= program.functions.len || id in used { continue }
		used[id] = true
		f := &program.functions[id]
		mut walk := ClassWalk{}
		if !class_graph(f, mut walk) {
			out.skipped++
			continue
		}
		walk.states = []ClassState{len: f.blocks.len}
		entry := walk.order[0]
		walk.states[entry].known = true
		walk.states[entry].regs[conv.arg0] = ClassValue{ kind: .this_ }
		mut settled := !walk.loops
		for _ in 0 .. if walk.loops { 6 } else { 1 } {
			walk.events.clear()
			changed := class_pass(img, program, f, aps, &calls, conv, absolute, mut walk)
			if !changed {
				settled = true
				break
			}
		}
		if !settled { walk.events.clear() }
		class_number_stores(mut walk)
		out.functions << ClassFunctionEvents{f.address, out.events.len, walk.events.len}
		out.events << walk.events
	}
	out.functions.sort(a.address < b.address)
}

fn class_graph(f &discover.Function, mut w ClassWalk) bool {
	n := f.blocks.len
	if n == 0 || n > 2048 || f.instructions.len > 40000 { return false }
	mut by_address := map[u64]int{}
	for i, b in f.blocks { by_address[b.address] = i }
	entry := by_address[f.address] or { return false }
	w.successors = []ClassSuccessors{len: n}
	w.predecessors = []ClassSuccessors{len: n}
	for i, b in f.blocks {
		for ins in b.instructions { if ins < 0 || ins >= f.instructions.len { return false } }
		for edge in b.edges {
			t := by_address[edge.target] or { continue }
			if t !in w.successors[i].items {
				w.successors[i].items << t
				w.predecessors[t].items << i
			}
		}
	}
	mut color := []u8{len: n}
	mut stack := [ClassStackFrame{ block: entry }]
	color[entry] = 1
	for stack.len > 0 {
		last := stack.len - 1
		b := stack[last].block
		k := stack[last].next
		if k < w.successors[b].items.len {
			stack[last].next++
			t := w.successors[b].items[k]
			if color[t] == 0 {
				color[t] = 1
				stack << ClassStackFrame{ block: t }
			} else if color[t] == 1 {
				w.loops = true
			}
		} else {
			color[b] = 2
			w.order << b
			_ = stack.pop()
		}
	}
	w.order.reverse_in_place()
	return w.order.len > 0
}

fn class_pass(img &image.Image, program &discover.Program, f &discover.Function, aps &[]u64, calls &SourceCallIndex, conv ClassConvention, absolute bool, mut w ClassWalk) bool {
	mut changed := false
	for k in 0 .. w.order.len {
		b := w.order[k]
		if !w.states[b].known { continue }
		mut state := w.states[b]
		block := &f.blocks[b]
		for j, ins_index in block.instructions {
			ins := &f.instructions[ins_index]
			class_step(img, program, f, ins, b, j + 1 == block.instructions.len && block.end == .tail_call, aps, calls, conv, absolute, mut state, mut w.events)
		}
		for target in w.successors[b].items {
			mut merged := state
			if w.states[target].known {
				merged = w.states[target]
				for r in 0 .. x86.num_roots {
					if merged.regs[r] != state.regs[r] { merged.regs[r] = ClassValue{} }
				}
			}
			if w.states[target] != merged {
				w.states[target] = merged
				changed = true
			}
		}
	}
	return changed
}

fn class_number_stores(mut w ClassWalk) {
	mut count := 0
	for e in w.events { if e.kind == .store { count++ } }
	if count < 2 || w.order.len == 0 { return }
	n := w.successors.len
	mut rpo := []int{len: n, init: -1}
	for i, b in w.order { rpo[b] = i }
	mut idom := []int{len: n, init: -1}
	entry := w.order[0]
	idom[entry] = entry
	mut changed := true
	for changed {
		changed = false
		for k in 1 .. w.order.len {
			b := w.order[k]
			mut parent := -1
			for p in w.predecessors[b].items {
				if idom[p] < 0 { continue }
				if parent < 0 {
					parent = p
					continue
				}
				mut a := p
				mut c := parent
				for a != c {
					for rpo[a] > rpo[c] { a = idom[a] }
					for rpo[c] > rpo[a] { c = idom[c] }
				}
				parent = a
			}
			if parent >= 0 && idom[b] != parent {
				idom[b] = parent
				changed = true
			}
		}
	}
	mut children := []ClassSuccessors{len: n}
	for b in w.order { if b != entry && idom[b] >= 0 { children[idom[b]].items << b } }
	mut dom := []ClassInterval{len: n}
	mut stack := [ClassDomVisit{entry, false}]
	mut next := 0
	for stack.len > 0 {
		visit := stack.pop()
		if visit.done {
			dom[visit.block].end = next - 1
			continue
		}
		dom[visit.block].start = next
		next++
		stack << ClassDomVisit{visit.block, true}
		for j := children[visit.block].items.len - 1; j >= 0; j-- {
			stack << ClassDomVisit{children[visit.block].items[j], false}
		}
	}
	for i in 0 .. w.events.len {
		if w.events[i].kind != .store { continue }
		b := w.events[i].block
		w.events[i].block = dom[b].start
		w.events[i].dom_end = dom[b].end
	}
}

fn class_address_ok(img &image.Image, ins &x86.Instruction, absolute bool) bool {
	if absolute { return true }
	mut lo := 0
	mut hi := img.pointers.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if img.pointers[mid].slot < ins.address { lo = mid + 1 } else { hi = mid }
	}
	return lo < img.pointers.len && img.pointers[lo].slot < ins.next_address()
}

fn class_value(img &image.Image, ins &x86.Instruction, op &x86.Operand, state &ClassState, aps &[]u64, absolute bool) ClassValue {
	if op.kind == .reg && op.reg.is_gpr() {
		r := op.reg.root()
		if r < 0 || r >= x86.num_roots { return ClassValue{} }
		if op.reg.width() == 64 { return state.regs[r] }
		if op.reg.width() == 32 && state.regs[r].kind == .constant {
			return ClassValue{ kind: .constant, offset: state.regs[r].offset & 0xffffffff }
		}
	}
	if op.kind == .imm && !op.is_relative {
		if class_address_ok(img, ins, absolute) {
			if t := class_table_index(aps, op.immediate) {
				return ClassValue{ kind: .table, table: t }
			}
		}
		return ClassValue{ kind: .constant, offset: i64(op.immediate) }
	}
	return ClassValue{}
}

fn class_address(mem &x86.Memory, state &ClassState) ClassValue {
	if mem.index != .none || mem.segment in [.fs, .gs] || !mem.base.is_gpr() || mem.base.width() != 64 {
		return ClassValue{}
	}
	return state.regs[mem.base.root()].plus(mem.displacement)
}

fn class_call_target(program &discover.Program, ins &x86.Instruction, calls &SourceCallIndex) ClassCallee {
	if callee := calls.callees[ins.address] {
		if callee.kind == .import_ { return ClassCallee{ kind: .import_, index: callee.index } }
		if callee.index >= 0 && callee.index < program.functions.len {
			return ClassCallee{ kind: .function, address: program.functions[callee.index].address }
		}
	}
	if ins.has_target {
		if i := calls.thunks[ins.target] { return ClassCallee{ kind: .import_, index: i } }
		if i := calls.imports[ins.target] {
			if i >= 0 { return ClassCallee{ kind: .import_, index: i } }
		}
		return ClassCallee{ kind: .function, address: ins.target }
	}
	return ClassCallee{}
}

fn class_call_number(f &discover.Function, address u64) u16 {
	mut before := 0
	for call in f.calls { if !call.tail && call.address < address { before++ } }
	return if before < 65535 { u16(before) } else { u16(65535) }
}

fn class_step(img &image.Image, program &discover.Program, f &discover.Function, ins &x86.Instruction, block int, tail bool, aps &[]u64, calls &SourceCallIndex, conv ClassConvention, absolute bool, mut state ClassState, mut events []ClassEvent) {
	if ins.flow in [.call, .indirect_call] || tail {
		number := if tail { u16(65535) } else { class_call_number(f, ins.address) }
		events << ClassEvent{ kind: .call, site: ins.address, call: number, target: class_call_target(program, ins, calls), tail: tail, arg0: state.regs[conv.arg0], arg1: state.regs[conv.arg1] }
		if !tail {
			for r in 0 .. x86.num_roots {
				if conv.clobbers.contains(r) { state.regs[r] = ClassValue{} }
			}
			state.regs[conv.result] = ClassValue{ kind: .new_, call: number }
		}
		return
	}
	if ins.flow == .ret {
		events << ClassEvent{ kind: .return_, returns_this: state.regs[conv.result].kind == .this_ && state.regs[conv.result].offset == 0 }
		return
	}
	if ins.is_arm64 {
		class_arm64_step(img, ins, block, aps, absolute, mut state, mut events)
		return
	}
	if ins.visible_count >= 2 && ins.operands.len >= 2 && ins.mnemonic == 'mov' && ins.operands[0].kind == .memory && ins.operands[0].width == 64 {
		value := class_value(img, ins, &ins.operands[1], &state, aps, absolute)
		if value.kind == .table {
			mem := ins.operands[0].mem
			base := class_address(&mem, &state)
			if ins.operands[1].kind != .reg {
				events << ClassEvent{ kind: .ref, table: value.table }
			}
			if base.kind in [.this_, .new_] {
				events << ClassEvent{
					kind:   .store
					base:   if base.kind == .this_ {
						.this_
					} else {
						.new_
					}
					call:   base.call
					offset: base.offset
					table:  value.table
					block:  block
				}
			} else if base.kind == .unknown && mem.base.is_gpr() && mem.base.width() == 64 && mem.base != .rsp && mem.index == .none && mem.segment !in [
				.fs,
				.gs,
			] && mem.displacement >= -0x80000000 && mem.displacement <= 0x7fffffff {
				events << ClassEvent{ kind: .store, base: .other, offset: mem.displacement, table: value.table, block: block }
			}
		}
	}
	mut dst := -1
	mut value := ClassValue{}
	mut modeled := false
	if ins.visible_count >= 2 && ins.operands.len >= 2 && ins.operands[0].kind == .reg && ins.operands[0].reg.is_gpr() {
		dst = ins.operands[0].reg.root()
		wide := ins.operands[0].reg.width() == 64
		narrow := ins.operands[0].reg.width() == 32
		src := ins.operands[1]
		if ins.mnemonic == 'mov' {
			modeled = true
			if src.kind == .memory {
				if wide && src.mem.base == .rip && src.mem.has_absolute {
					if address := class_pointer_slot(img, src.mem.absolute) {
						value = ClassValue{ kind: .address, address: address }
					}
				}
			} else if wide {
				value = class_value(img, ins, &src, &state, aps, absolute)
			} else if narrow {
				v := class_value(img, ins, &src, &state, aps, absolute)
				if v.kind == .constant {
					value = ClassValue{ kind: .constant, offset: v.offset & 0xffffffff }
				} else if v.kind == .table && src.kind != .reg {
					value = v
				}
			}
		} else if ins.mnemonic == 'lea' && wide && src.kind == .memory {
			modeled = true
			if src.mem.base == .rip && src.mem.has_absolute {
				value = ClassValue{ kind: .address, address: src.mem.absolute }
			} else if src.mem.base == .none && src.mem.index == .none && class_address_ok(img, ins, absolute) {
				if t := class_table_index(aps, u64(src.mem.displacement)) {
					value = ClassValue{ kind: .table, table: t }
				}
			} else {
				value = class_address(&src.mem, &state)
			}
		} else if ins.mnemonic in ['add', 'sub'] && wide {
			modeled = true
			v := class_value(img, ins, &src, &state, aps, absolute)
			if v.kind == .constant && src.kind != .reg {
				if ins.mnemonic != 'sub' || v.offset != i64(-0x7fffffffffffffff - 1) {
					value = state.regs[dst].plus(if ins.mnemonic == 'sub' {
						-v.offset
					} else {
						v.offset
					})
				}
			}
		} else if ins.mnemonic in ['xor', 'sub'] && src.kind == .reg && src.reg.root() == dst && (wide || narrow) {
			modeled = true
			value = ClassValue{ kind: .constant }
		}
	}
	for r in 0 .. x86.num_roots { if ins.write_regs.contains(r) { state.regs[r] = ClassValue{} } }
	if modeled && dst >= 0 {
		if value.kind == .address {
			if t := class_table_index(aps, value.address) {
				value = ClassValue{ kind: .table, table: t }
			}
		}
		state.regs[dst] = value
		if value.kind == .table { events << ClassEvent{ kind: .ref, table: value.table } }
	}
}

fn class_this_thunk(img &image.Image, program &discover.Program, address u64) ?ClassThunk {
	span := img.file_span(address)?
	len := int(min64(u64(span.size), 24))
	this_reg := if img.arch == .aarch64 {
		x86.Register.x0
	} else if img.abi == .win64 {
		x86.Register.rcx
	} else {
		x86.Register.rdi
	}
	mut at := 0
	mut adjust := i64(0)
	for _ in 0 .. 4 {
		if at >= len { return none }
		ins := if img.arch == .aarch64 {
			arm64.decode(&img.data[span.offset + at..span.offset + len], address + u64(at)) or { return none }
		} else {
			x86.decode(&img.data[span.offset + at..span.offset + len], address + u64(at)) or { return none }
		}
		at += ins.length
		if ins.flow == .jump && ins.has_target {
			if ins.target != address {
				for f in program.functions {
					if f.address == ins.target { return ClassThunk{ins.target, adjust} }
				}
			}
			return none
		}
		if ins.is_arm64 && ins.mnemonic == 'bti' { continue }
		if ins.is_arm64 && ins.mnemonic in ['add', 'sub'] && ins.visible_count == 3 && ins.operands[0].reg == this_reg && ins.operands[1].reg == this_reg && ins.operands[2].kind == .imm {
			delta := i64(ins.operands[2].immediate)
			if delta < 0 { return none }
			v := ClassValue{ kind: .constant, offset: adjust }.plus(if ins.mnemonic == 'sub' {
				-delta
			} else {
				delta
			})
			if v.kind == .unknown { return none }
			adjust = v.offset
			continue
		}
		if ins.visible_count < 2 || ins.operands.len < 2 { return none }
		dst := ins.operands[0]
		src := ins.operands[1]
		if ins.mnemonic in ['add', 'sub'] && dst.kind == .reg && dst.reg == this_reg {
			if src.kind == .imm {
				delta := i64(src.immediate)
				if ins.mnemonic == 'sub' && delta == i64(-0x7fffffffffffffff - 1) { return none }
				change := if ins.mnemonic == 'sub' { -delta } else { delta }
				v := ClassValue{ kind: .constant, offset: adjust }.plus(change)
				if v.kind == .unknown { return none }
				adjust = v.offset
			} else if src.kind != .memory || src.mem.base != .r10 {
				return none
			}
		} else if ins.mnemonic == 'lea' && dst.kind == .reg && dst.reg == this_reg && src.kind == .memory && src.mem.base == this_reg && src.mem.index == .none {
			v := ClassValue{ kind: .constant, offset: adjust }.plus(src.mem.displacement)
			if v.kind == .unknown { return none }
			adjust = v.offset
		} else if ins.mnemonic == 'mov' && dst.kind == .reg && dst.reg == .r10 && src.kind == .memory && src.mem.base == this_reg && src.mem.displacement == 0 {
		} else {
			return none
		}
	}
	return none
}
