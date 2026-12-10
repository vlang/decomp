// SPDX-License-Identifier: MIT
// Interactive, strict register-IR execution. Scalar semantics are shared with
// the verification interpreter; its synthetic oracle is deliberately not used.
module ir

pub struct EmulationRegion implements IClone {
pub:
	name      string
	address   u64
	size      u64
	data      []u8
	readable  bool = true
	writable  bool
	zero_fill bool
	undefined []EmulationRange
}

pub struct EmulationRange {
pub:
	address u64
	size    u64
}

pub enum EmulationModelKind {
	constant
	identity
	memset
	memcpy
	strlen
}

pub struct EmulationModel implements IClone {
pub:
	target    u64
	kind      EmulationModelKind
	value     u64
	limit     int = 65536
	arguments []int
}

pub struct EmulationRegister {
pub:
	index   int
	name    string
	value   string
	defined bool
}

pub struct EmulationStatus {
pub:
	address       string
	block         int
	instruction   int
	steps         int
	halted        bool
	reason        string
	return_value  string
	registers     []EmulationRegister
	history       int
	history_bytes int
	modeled_calls int
}

struct EmulationByteBefore {
	address u64
	value   u8
	existed bool
}

struct EmulationUndo implements IClone {
mut:
	block         int
	cursor        int
	steps         int
	halted        bool
	reason        string
	result        u64
	modeled_calls int
	registers     []u64
	known         []bool
	value_id      int = -1
	value         u64
	defined       bool
	poison        bool
	intrinsic     []u64
	bytes         []EmulationByteBefore
}

// Undo is bounded by both count and bytes. Large memory-model operations do not
// allow a long-running session to accumulate an unbounded trace.
pub struct Emulator {
mut:
	function      Function
	regions       []EmulationRegion
	registers     []u64
	known         []bool
	values        []u64
	defined       []bool
	poison        []bool
	intrinsics    [][]u64
	memory        map[u64]u8
	models        map[u64]EmulationModel
	breakpoints   map[u64]bool
	block         int
	cursor        int
	steps         int
	halted        bool
	reason        string
	result        u64
	modeled_calls int
	history       []EmulationUndo
	history_bytes int
}

pub fn new_emulator(f &Function, regions &[]EmulationRegion) !Emulator {
	verify(f)!
	if f.form != .registers {
		return error('interactive emulation requires lifted register-form IR')
	}
	if f.insts.len > 1000000 {
		return error('emulation function exceeds one million IR instructions')
	}
	mut maps := (*regions).clone()
	maps.sort(a.address < b.address)
	mut end := u64(0)
	for region in maps {
		if region.size == 0 || region.size > ~u64(0) - region.address || u64(region.data.len) > region.size {
			return error('invalid emulation memory region ${region.name}')
		}
		if region.address < end { return error('overlapping emulation memory regions') }
		for unknown in region.undefined {
			if unknown.address < region.address || unknown.size > region.size || unknown.address - region.address > region.size - unknown.size {
				return error('undefined memory range is outside its region')
			}
		}
		end = region.address + region.size
	}
	return Emulator{
		function:   f.clone()
		regions:    maps
		registers:  []u64{len: register_count}
		known:      []bool{len: register_count}
		values:     []u64{len: f.insts.len}
		defined:    []bool{len: f.insts.len}
		poison:     []bool{len: f.insts.len}
		intrinsics: [][]u64{len: f.insts.len}
		block:      f.entry
		reason:     'ready'
	}
}

pub fn (e &Emulator) address() u64 {
	b := &e.function.blocks[e.block]
	return if e.cursor < b.instructions.len {
		e.function.insts[b.instructions[e.cursor]].address
	} else {
		b.term.address
	}
}

pub fn (e &Emulator) status() EmulationStatus {
	mut registers := []EmulationRegister{}
	for reg in 0 .. register_count {
		if !valid_effect_register(reg, e.function.abi.is_arm64()) && reg != stack_register(e.function.abi) {
			continue
		}
		registers << EmulationRegister{ index: reg, name: register_name(reg), value: '0x${e.registers[reg]:x}', defined: e.known[reg] }
	}
	return EmulationStatus{ address: '0x${e.address():x}', block: e.block, instruction: e.cursor, steps: e.steps, halted: e.halted, reason: e.reason.clone(), return_value: '0x${e.result:x}', registers: registers, history: e.history.len, history_bytes: e.history_bytes, modeled_calls: e.modeled_calls }
}

fn (e &Emulator) undo_state(id int) EmulationUndo {
	return EmulationUndo{
		block:         e.block
		cursor:        e.cursor
		steps:         e.steps
		halted:        e.halted
		reason:        e.reason.clone()
		result:        e.result
		modeled_calls: e.modeled_calls
		registers:     e.registers.clone()
		known:         e.known.clone()
		value_id:      id
		value:         if id >= 0 {
			e.values[id]
		} else {
			0
		}
		defined:       id >= 0 && e.defined[id]
		poison:        id >= 0 && e.poison[id]
		intrinsic:     if id >= 0 {
			e.intrinsics[id].clone()
		} else {
			[]u64{}
		}
	}
}

fn (u &EmulationUndo) cost() int {
	return 256 + u.registers.len * 9 + u.intrinsic.len * 8 + u.bytes.len * 24 + u.reason.len
}

fn (mut e Emulator) remember(undo EmulationUndo) {
	cost := undo.cost()
	for e.history.len > 0 && (e.history.len >= 256 || e.history_bytes + cost > 8 * 1024 * 1024) {
		e.history_bytes -= e.history[0].cost()
		e.history.delete(0)
	}
	if cost <= 8 * 1024 * 1024 {
		e.history_bytes += cost
		e.history << undo
	}
}

pub fn (mut e Emulator) rewind() ! {
	if e.history.len == 0 { return error('no retained emulation history') }
	u := e.history.pop()
	e.history_bytes -= u.cost()
	e.block = u.block
	e.cursor = u.cursor
	e.steps = u.steps
	e.halted = u.halted
	e.reason = u.reason.clone()
	e.result = u.result
	e.modeled_calls = u.modeled_calls
	e.registers = u.registers.clone()
	e.known = u.known.clone()
	if u.value_id >= 0 {
		e.values[u.value_id] = u.value
		e.defined[u.value_id] = u.defined
		e.poison[u.value_id] = u.poison
		e.intrinsics[u.value_id] = u.intrinsic.clone()
	}
	for byte in u.bytes {
		if byte.existed {
			e.memory[byte.address] = byte.value
		} else {
			e.memory.delete(byte.address)
		}
	}
}

pub fn (mut e Emulator) set_register(reg int, value u64) ! {
	if !valid_effect_register(reg, e.function.abi.is_arm64()) && reg != stack_register(e.function.abi) {
		return error('invalid emulation register')
	}
	if register_bits(reg) > 64 {
		return error('emulation can initialize only scalar registers and vector lanes up to 64 bits')
	}
	u := e.undo_state(-1)
	e.registers[reg] = value & width_mask(register_bits(reg))
	e.known[reg] = true
	e.reason = 'register edited'
	e.remember(u)
}

pub fn (mut e Emulator) model(model EmulationModel) ! {
	if model.limit < 1 || model.limit > 65536 { return error('model limit must be 1..65536') }
	if model.arguments.len > 8 {
		return error('model supports at most eight explicit argument registers')
	}
	for reg in model.arguments {
		if !valid_storage_register(reg, e.function.abi.is_arm64()) {
			return error('model argument register is invalid')
		}
	}
	e.models[model.target] = model
}

pub fn (mut e Emulator) breakpoint(address u64, enabled bool) {
	if enabled { e.breakpoints[address] = true } else { e.breakpoints.delete(address) }
}

fn (e &Emulator) region_at(address u64, write bool) !int {
	for index, region in e.regions {
		if address >= region.address && address - region.address < region.size {
			if write && !region.writable {
				return error('write to read-only memory at 0x${address:x}')
			}
			if !write && !region.readable {
				return error('read from inaccessible memory at 0x${address:x}')
			}
			return index
		}
	}
	return error('unmapped ${if write { 'write' } else { 'read' }} at 0x${address:x}')
}

pub fn (e &Emulator) read_memory(address u64, length int) ![]u8 {
	if length < 0 || length > 65536 || u64(length) > ~u64(0) - address {
		return error('invalid emulation memory range (maximum 65536 bytes)')
	}
	mut bytes := []u8{cap: length}
	for i in 0 .. length {
		at := address + u64(i)
		index := e.region_at(at, false)!
		region := &e.regions[index]
		if byte := e.memory[at] {
			bytes << byte
		} else {
			for unknown in region.undefined {
				if at >= unknown.address && at - unknown.address < unknown.size {
					return error('unresolved loader state at 0x${at:x}; initialize it explicitly')
				}
			}
			if at - region.address < u64(region.data.len) {
				bytes << region.data[int(at - region.address)]
			} else if region.zero_fill {
				bytes << u8(0)
			} else {
				return error('uninitialized memory at 0x${at:x}')
			}
		}
	}
	return bytes
}

fn (mut e Emulator) store_bytes(address u64, bytes &[]u8, enforce_write bool, mut undo EmulationUndo) ! {
	if bytes.len > 65536 || u64(bytes.len) > ~u64(0) - address {
		return error('invalid emulation write range')
	}
	// Check the complete write before changing even one byte.
	for i in 0 .. bytes.len { _ = e.region_at(address + u64(i), enforce_write)! }
	if e.memory.len + bytes.len > 16 * 1024 * 1024 {
		return error('emulation modified memory exceeds 16 MiB')
	}
	for i, byte in *bytes {
		at := address + u64(i)
		undo.bytes << EmulationByteBefore{ address: at, value: e.memory[at], existed: at in e.memory }
		e.memory[at] = byte
	}
}

pub fn (mut e Emulator) write_memory(address u64, bytes &[]u8) ! {
	mut undo := e.undo_state(-1)
	e.store_bytes(address, bytes, true, mut undo)!
	e.reason = 'memory edited'
	e.remember(undo)
}

// Analyst initialization may define a captured value in read-only memory. This
// never changes mapping permissions for instructions executed afterwards.
pub fn (mut e Emulator) initialize_memory(address u64, bytes &[]u8) ! {
	mut undo := e.undo_state(-1)
	e.store_bytes(address, bytes, false, mut undo)!
	e.reason = 'memory initialized by analyst'
	e.remember(undo)
}

fn (e &Emulator) operand(id int) !(u64, bool) {
	if id < 0 { return u64(0), false }
	if !e.defined[id] { return error('IR value ${id} is undefined on this path') }
	return e.values[id], e.poison[id]
}

fn (e &Emulator) call_argument(site &CallSite, model &EmulationModel, position int) !u64 {
	args := if model.arguments.len > 0 {
		model.arguments.clone()
	} else {
		argument_registers(site.effective_abi(e.function.abi))
	}
	if position >= args.len {
		return error('model argument ${position + 1} has no register binding')
	}
	reg := args[position]
	mut snapshot := site.arg_regs.index(reg)
	if site.arg_regs.len == 0 && site.args.len > 0 { snapshot = position }
	if snapshot >= 0 && snapshot < site.args.len {
		value, poison := e.operand(site.args[snapshot])!
		if poison { return error('model argument ${position + 1} is undefined') }
		return value
	}
	if site.arg_regs.len > 0 && model.arguments.len == 0 {
		return error('call storage does not match the model ABI; supply explicit model arguments')
	}
	if !e.known[reg] { return error('model argument ${position + 1} is undefined') }
	return e.registers[reg]
}

fn (mut e Emulator) execute_model(site &CallSite, mut undo EmulationUndo) !u64 {
	mut target := site.target
	if site.indirect >= 0 {
		value, poison := e.operand(site.indirect)!
		if poison { return error('indirect call target is undefined') }
		target = value
	}
	if target == 0 && site.slot != 0 { target = site.slot }
	if target == 0 { return error('call has no unambiguous model address or import slot') }
	model := (e.models[target] or { return error('call at 0x${target:x} needs an explicit model') }).clone()
	if site.no_return { return error('cannot apply a returning model to a noreturn call') }
	mut result := model.value
	match model.kind {
		.constant {}
		.identity { result = e.call_argument(site, &model, 0)! }
		.memset, .memcpy {
			destination := e.call_argument(site, &model, 0)!
			source := e.call_argument(site, &model, 1)!
			count := e.call_argument(site, &model, 2)!
			if count > u64(model.limit) {
				return error('modeled memory operation exceeds its limit')
			}
			if count > ~u64(0) - destination || (model.kind == .memcpy && count > ~u64(0) - source) {
				return error('modeled memory range overflows')
			}
			if model.kind == .memcpy && count > 0 && destination < source + count && source < destination + count {
				return error('memcpy model refuses overlapping ranges')
			}
			bytes := if model.kind == .memcpy {
				e.read_memory(source, int(count))!
			} else {
				[]u8{len: int(count), init: u8(source)}
			}
			e.store_bytes(destination, &bytes, true, mut undo)!
			result = destination
		}
		.strlen {
			address := e.call_argument(site, &model, 0)!
			mut found := false
			for i in 0 .. model.limit {
				if u64(i) > ~u64(0) - address { return error('strlen model address overflows') }
				bytes := e.read_memory(address + u64(i), 1)!
				if bytes[0] == 0 {
					result = u64(i)
					found = true
					break
				}
			}
			if !found { return error('strlen model reached its limit without a terminator') }
		}
	}
	for reg in site.written_registers(e.function.abi) { e.known[reg] = false }
	reg := site.effective_result_register(e.function.abi)
	e.registers[reg] = result & width_mask(register_bits(reg))
	e.known[reg] = true
	e.modeled_calls++
	return result
}

fn (mut e Emulator) execute_instruction(id int, mut undo EmulationUndo) ! {
	inst := e.function.insts[id]
	a, pa := e.operand(inst.a)!
	b, pb := e.operand(inst.b)!
	c, pc := e.operand(inst.c)!
	mut value := u64(0)
	mut poison := false
	match inst.op {
		.nop {}
		.constant { value = inst.imm & width_mask(inst.bits) }
		.get_reg {
			value = e.registers[inst.reg] & width_mask(inst.bits)
			poison = !e.known[inst.reg]
		}
		.set_reg {
			e.registers[inst.reg] = a & width_mask(inst.bits)
			e.known[inst.reg] = !pa
		}
		.undef { poison = true }
		.load {
			if pa { return error('undefined load address') }
			bytes := e.read_memory(a, (inst.bits + 7) / 8)!
			for i, byte in bytes { value |= u64(byte) << (8 * i) }
			value &= width_mask(inst.bits)
		}
		.store {
			if pa || pb { return error('undefined value used by a store') }
			bytes := []u8{len: (inst.bits + 7) / 8, init: u8(b >> (8 * index))}
			e.store_bytes(a, &bytes, true, mut undo)!
		}
		.trap_if {
			if pa || a != 0 { return error('undefined or raised trap at 0x${inst.address:x}') }
		}
		.call {
			value = e.execute_model(&e.function.calls[int(inst.imm)], mut undo)! & width_mask(inst.bits)
		}
		.unknown { return error('unknown effect: ${e.function.effects[int(inst.imm)].name}') }
		.intrinsic {
			site := &e.function.intrinsics[int(inst.imm)]
			mut args := []u64{}
			for arg in site.args {
				v, p := e.operand(arg)!
				if p { return error('intrinsic argument is undefined') }
				args << v
			}
			mut trace := EvalTrace{}
			e.intrinsics[id] = intrinsic_values(site, &args, inst.address, EvalOptions{}, mut trace)!
		}
		.intrinsic_result {
			if int(inst.imm) >= e.intrinsics[inst.a].len {
				return error('intrinsic result is unavailable')
			}
			value = e.intrinsics[inst.a][int(inst.imm)] & width_mask(inst.bits)
		}
		.phi, .entry_reg, .copy_in, .copy_out {
			return error('SSA operations require register-form lifting')
		}
		else {
			poison = if inst.op == .select {
				pa || if a & 1 != 0 { pb } else { pc }
			} else {
				pa || pb || pc
			}
			if poison && inst.op.may_trap() {
				return error('undefined operand may cause an arithmetic trap')
			}
			if !poison {
				value = eval_scalar(inst.op, inst.bits, a, b, c, if inst.a >= 0 {
					e.function.insts[inst.a].bits
				} else {
					inst.bits
				}, if inst.b >= 0 { e.function.insts[inst.b].bits } else { inst.bits }, inst.imm)!
			}
		}
	}
	e.values[id] = value
	e.defined[id] = inst.op.has_value()
	e.poison[id] = poison
	e.cursor++
}

fn (mut e Emulator) execute_terminator(mut undo EmulationUndo) ! {
	t := e.function.blocks[e.block].term
	match t.kind {
		.jump {
			e.block = t.target
			e.cursor = 0
		}
		.branch {
			condition, poison := e.operand(t.cond)!
			if poison { return error('branch consumes an undefined value') }
			e.block = if condition & 1 != 0 { t.target } else { t.other }
			e.cursor = 0
		}
		.ret {
			if t.value >= 0 {
				value, poison := e.operand(t.value)!
				if poison { return error('return consumes an undefined value') }
				e.result = value
			} else {
				reg := result_register(e.function.abi)
				if !e.known[reg] { return error('return register is undefined') }
				e.result = e.registers[reg]
			}
			e.halted = true
			e.reason = 'returned'
		}
		.tail_call {
			if t.site < 0 { return error('tail call has no callable interface') }
			e.result = e.execute_model(&e.function.calls[t.site], mut undo)!
			e.halted = true
			e.reason = 'modeled tail call'
		}
		.indirect_jump {
			value, poison := e.operand(t.value)!
			if poison { return error('indirect jump target is undefined') }
			mut target := -1
			for index, block in e.function.blocks {
				if block.address == value {
					target = index
					break
				}
			}
			if target < 0 { return error('indirect jump leaves the lifted function') }
			e.block = target
			e.cursor = 0
		}
		else { return error('cannot execute ${t.kind} terminator') }
	}
}

// One step is one IR instruction or block terminator. A fault keeps the cursor
// on the failing operation so editing missing state permits a deliberate retry.
pub fn (mut e Emulator) step() ! {
	if e.halted { return error('emulation has returned; rewind or start a new session') }
	b := &e.function.blocks[e.block]
	id := if e.cursor < b.instructions.len { b.instructions[e.cursor] } else { -1 }
	mut undo := e.undo_state(id)
	e.reason = 'stepped'
	if id >= 0 {
		e.execute_instruction(id, mut undo) or {
			e.reason = err.msg()
			return err
		}
	} else {
		e.execute_terminator(mut undo) or {
			e.reason = err.msg()
			return err
		}
	}
	e.steps++
	e.remember(undo)
}

// Continuing from a breakpoint executes that position once before checking the
// next position. The budget makes infinite loops an inspectable paused state.
pub fn (mut e Emulator) run(budget int) ! {
	if budget < 1 || budget > 1000000 {
		return error('emulation budget must be 1..1000000 IR steps')
	}
	for i in 0 .. budget {
		if e.halted { return }
		if i > 0 && e.instruction_start() && e.address() in e.breakpoints {
			e.reason = 'breakpoint'
			return
		}
		e.step()!
	}
	if !e.halted { e.reason = 'step budget reached' }
}

fn (e &Emulator) instruction_start() bool {
	if e.cursor == 0 { return true }
	block := &e.function.blocks[e.block]
	return e.function.insts[block.instructions[e.cursor - 1]].address != e.address()
}
