module lift

import discover
import image
import ir
import x86

struct SwitchLoad {
	instruction int = -1
	operand     int
}

fn plan_switch(img &image.Image, graph &discover.Function, block &discover.Block, blocks &map[u64]int) SwitchLoad {
	if block.end != .indirect_jump || block.table < 0 || block.table >= graph.tables.len {
		return SwitchLoad{}
	}
	table := &graph.tables[block.table]
	if table.asserted || !table.immutable_targets(img) { return SwitchLoad{} }
	for target in table.targets {
		if target !in *blocks { return SwitchLoad{} }
	}
	// A load in this block precedes the dispatch on every incoming path.
	for id in block.instructions {
		ins := &graph.instructions[id]
		if ins.address != table.load { continue }
		for i in 0 .. ins.visible_count {
			op := &ins.operands[i]
			if op.kind == .memory && !op.mem.address_only && op.width == table.encoding.size * 8 {
				return SwitchLoad{ instruction: id, operand: i }
			}
		}
	}
	return SwitchLoad{}
}

fn lift_switch_selector(mut f ir.Function, block int, operand &x86.Operand, table &discover.JumpTable, address u64) int {
	mem := &operand.mem
	size := table.encoding.size
	if mem.address_width == 64 && mem.base == .none && mem.index.is_gpr()
		&& !mem.has_absolute && !mem.has_constant_offset
		&& mem.scale == size && u64(mem.displacement) == table.address {
		return read_register(mut f, block, mem.index, address)
	}
	pointer := memory_address(mut f, block, operand, address)
	base := constant(mut f, block, table.address, 64, address)
	offset := binary(mut f, block, .sub, pointer, base, 64, address)
	if size == 1 { return offset }
	shift := constant(mut f, block, if size == 8 {
		u64(3)
	} else if size == 4 {
		u64(2)
	} else {
		u64(1)
	}, 64, address)
	return binary(mut f, block, .lshr, offset, shift, 64, address)
}

fn lift_proven_switch(mut f ir.Function, block int, selector int, table &discover.JumpTable, blocks &map[u64]int, address u64) {
	mut dispatch := block
	for index, target in table.targets {
		key := constant(mut f, dispatch, u64(index), f.insts[selector].bits, address)
		matches := binary(mut f, dispatch, .eq, selector, key, 1, address)
		next := synthetic_block(mut f)
		f.set_term(dispatch, ir.Term{ kind: .branch, cond: matches, target: (*blocks)[target], other: next, address: address })
		dispatch = next
	}
	f.set_term(dispatch, ir.Term{ kind: .unreachable, address: address })
}
