// SPDX-License-Identifier: MIT
// Resumable analyst execution of register-form IR. No oracle/synthetic effects.
module ir

pub struct EmulationRegion implements IClone {
pub:
	address u64
	size    u64
	data    []u8
	// Initial sparse bytes, indexed by region offset (e.g. BSS relocations).
	patches  map[u64]u8
	readable bool = true
	writable bool
}

pub enum EmulationModelKind {
	constant
	identity
	memcpy
	memset
}

// A model is an explicit analyst assumption. It is never inferred from a name.
pub struct EmulationCallModel implements IClone {
pub:
	target    u64
	name      string
	kind      EmulationModelKind
	value     u64
	argument  int
	max_bytes int = 65536
}

pub struct EmulationState implements IClone {
pub mut:
	block          int
	position       int
	steps          u64
	finished       bool
	reason         string
	result         ?u64
	registers      []u64
	register_known []bool
	initial        []u64
	initial_known  []bool
	values         []u64
	defined        []bool
	poison         []bool
	intrinsics     [][]u64
	memory         map[u64]u8
}

pub struct EmulationCheckpoint implements IClone {
pub:
	id      u64
	label   string
	address u64
	state   EmulationState
}

pub struct Emulator {
pub:
	function Function
	regions  []EmulationRegion
pub mut:
	state       EmulationState
	models      []EmulationCallModel
	breakpoints map[u64]bool
	history     []EmulationCheckpoint
mut:
	next_checkpoint u64
}

const emulation_memory_limit = 1024 * 1024
const emulation_history_limit = 64 * 1024 * 1024

pub fn new_emulator(f &Function, registers &map[int]u64, regions &[]EmulationRegion) !Emulator {
	verify(f)!
	if f.form != .registers { return error('interactive emulation requires register-form IR') }
	if f.insts.len > 100000 { return error('interactive emulation is limited to 100000 IR values') }
	if regions.len > 4096 { return error('too many emulation memory regions') }
	mut sorted := regions.clone()
	sorted.sort(a.address < b.address)
	mut total := u64(0)
	for index, region in sorted {
		if region.size == 0 || region.size > ~u64(0) - region.address || u64(region.data.len) > region.size {
			return error('invalid emulation memory range')
		}
		if index > 0 && sorted[index - 1].address + sorted[index - 1].size > region.address {
			return error('overlapping emulation memory ranges')
		}
		total += u64(region.data.len)
		for offset, _ in region.patches {
			if offset >= region.size { return error('initial patch is outside emulation memory') }
		}
		total += u64(region.patches.len) * 64
		if total > 256 * 1024 * 1024 { return error('emulation image exceeds 256 MiB') }
	}
	mut state := EmulationState{
		block:          f.entry
		registers:      []u64{len: register_count}
		register_known: []bool{len: register_count}
		values:         []u64{len: f.insts.len}
		defined:        []bool{len: f.insts.len}
		poison:         []bool{len: f.insts.len}
		intrinsics:     [][]u64{len: f.insts.len}
	}
	for reg, value in *registers {
		if reg < 0 || reg >= register_count { return error('invalid emulation register ${reg}') }
		state.registers[reg] = value & width_mask(register_bits(reg))
		state.register_known[reg] = true
	}
	state.initial = state.registers.clone()
	state.initial_known = state.register_known.clone()
	mut emulator := Emulator{ function: f.clone(), regions: sorted, state: state }
	emulator.checkpoint('initial')
	return emulator
}

pub fn (emu &Emulator) address() u64 {
	block := &emu.function.blocks[emu.state.block]
	if emu.state.position < block.instructions.len {
		return emu.function.insts[block.instructions[emu.state.position]].address
	}
	return block.term.address
}

pub fn (mut emu Emulator) checkpoint(label string) u64 {
	// Estimate retained heap use conservatively, including map entries and arrays.
	per_state := 8192 + emu.state.values.len * 64 + emu.state.memory.len * 64
	limit := if per_state > 0 { emulation_history_limit / per_state } else { 1 }
	keep := if limit < 1 {
		1
	} else if limit > 128 {
		128
	} else {
		limit
	}
	for emu.history.len >= keep { emu.history.delete(0) }
	emu.next_checkpoint++
	id := emu.next_checkpoint
	emu.history << EmulationCheckpoint{
		id:      id
		label:   if label.len <= 1024 {
			label.clone()
		} else {
			'label omitted: exceeds 1024 bytes'
		}
		address: emu.address()
		state:   emu.state.clone()
	}
	return id
}

pub fn (mut emu Emulator) restore(id u64) ! {
	for index, checkpoint in emu.history {
		if checkpoint.id == id {
			emu.state = checkpoint.state.clone()
			emu.history.trim(index + 1)
			return
		}
	}
	return error('checkpoint ${id} is not retained')
}

pub fn (mut emu Emulator) set_register(reg int, value u64) ! {
	if reg < 0 || reg >= register_count { return error('invalid emulation register') }
	emu.checkpoint('before register edit')
	emu.state.registers[reg] = value & width_mask(register_bits(reg))
	emu.state.register_known[reg] = true
	if emu.state.steps == 0 {
		emu.state.initial[reg] = emu.state.registers[reg]
		emu.state.initial_known[reg] = true
	}
	emu.state.reason = ''
}

fn validate_emulation_model(model &EmulationCallModel) ! {
	if model.name.len > 1024 { return error('call model name exceeds 1024 bytes') }
	if model.target == 0 && model.name == '' { return error('a call model needs a target or name') }
	if model.argument < 0 || model.argument > 63 || model.max_bytes < 0 || model.max_bytes > 65536 {
		return error('invalid call model argument or byte limit')
	}
}

pub fn (mut emu Emulator) add_model(model EmulationCallModel) ! {
	validate_emulation_model(&model)!
	for existing in emu.models {
		if (model.target != 0 && existing.target == model.target) || (model.name != '' && existing.name == model.name) {
			return error('a model already exists for this target or name')
		}
	}
	if emu.models.len >= 4096 { return error('too many call models') }
	emu.models << model
}

// Model assumptions are session-wide, independent of machine checkpoints.
// Replacement requires the same complete target/name key to avoid ambiguity.
pub fn (mut emu Emulator) replace_model(model EmulationCallModel) ! {
	validate_emulation_model(&model)!
	for index, existing in emu.models {
		if existing.target == model.target && existing.name == model.name {
			emu.models[index] = model
			emu.state.reason = ''
			return
		}
	}
	return error('no model with this target/name identity; add it first')
}

pub fn (mut emu Emulator) remove_model(target u64, name string) ! {
	if target == 0 && name == '' { return error('a call model needs a target or name') }
	for index, existing in emu.models {
		if existing.target == target && existing.name == name {
			emu.models.delete(index)
			emu.state.reason = ''
			return
		}
	}
	return error('no model with this target/name identity')
}

fn (emu &Emulator) operand(id int) !(u64, bool) {
	if id < 0 { return u64(0), false }
	if id >= emu.state.values.len || !emu.state.defined[id] {
		return error('value v${id} is undefined on this path')
	}
	return emu.state.values[id], emu.state.poison[id]
}

fn (emu &Emulator) known_value(id int) !u64 {
	value, poison := emu.operand(id)!
	if poison { return error('v${id} consumes an unspecified register or undefined value') }
	return value
}

// One IR operation or terminator. A rejected operation leaves the cursor at the
// failing operation so an analyst can supply state or an explicit call model.
pub fn (mut emu Emulator) step() ! {
	if emu.state.finished {
		return error('emulation has finished; restore a checkpoint to continue')
	}
	emu.state.reason = ''
	emu.execute_step() or {
		emu.state.reason = err.msg()
		return err
	}
	emu.state.steps++
}

fn (mut emu Emulator) execute_step() ! {
	block := &emu.function.blocks[emu.state.block]
	if emu.state.position >= block.instructions.len {
		emu.terminate_step(&block.term)!
		return
	}
	id := block.instructions[emu.state.position]
	inst := emu.function.insts[id]
	for i in 0 .. inst.op.arity() { _, _ = emu.operand(inst.operand(i))! }
	a, pa := emu.operand(inst.a)!
	b, pb := emu.operand(inst.b)!
	c, pc := emu.operand(inst.c)!
	mut value := u64(0)
	mut poison := false
	match inst.op {
		.nop {}
		.constant { value = inst.imm & width_mask(inst.bits) }
		.undef { poison = true }
		.entry_reg {
			value = emu.state.initial[inst.reg] & width_mask(inst.bits)
			poison = !emu.state.initial_known[inst.reg]
		}
		.get_reg {
			value = emu.state.registers[inst.reg] & width_mask(inst.bits)
			poison = !emu.state.register_known[inst.reg]
		}
		.set_reg {
			emu.state.registers[inst.reg] = a & width_mask(inst.bits)
			emu.state.register_known[inst.reg] = !pa
		}
		.load {
			if pa { return error('load uses an unspecified address') }
			bytes := emu.read_memory(a, (inst.bits + 7) / 8)!
			for index, byte in bytes { value |= u64(byte) << (8 * index) }
			value &= width_mask(inst.bits)
		}
		.store {
			if pa || pb { return error('store consumes an unspecified address or value') }
			mut bytes := []u8{len: (inst.bits + 7) / 8}
			for index in 0 .. bytes.len { bytes[index] = u8(b >> (8 * index)) }
			emu.write_bytes(a, &bytes, false)!
		}
		.trap_if {
			if pa { return error('trap condition is unspecified') }
			if a != 0 { return error('explicit trap at 0x${inst.address:x}') }
		}
		.unknown {
			return error('unsupported instruction effect: ${emu.function.effects[int(inst.imm)].name}')
		}
		.call {
			returned, unspecified := emu.execute_call(&emu.function.calls[int(inst.imm)], false)!
			value = returned & width_mask(inst.bits)
			poison = unspecified
		}
		.intrinsic {
			site := &emu.function.intrinsics[int(inst.imm)]
			mut args := []u64{}
			for argument in site.args { args << emu.known_value(argument)! }
			mut trace := EvalTrace{}
			emu.state.intrinsics[id] = intrinsic_values(site, &args, inst.address, EvalOptions{}, mut trace)!
		}
		.intrinsic_result {
			if int(inst.imm) >= emu.state.intrinsics[inst.a].len {
				return error('intrinsic result is unavailable')
			}
			value = emu.state.intrinsics[inst.a][int(inst.imm)] & width_mask(inst.bits)
		}
		.phi, .copy_in, .copy_out {
			return error('SSA/local operations are not supported in register-form emulation')
		}
		else {
			poison = if inst.op == .select {
				pa || if a & 1 != 0 { pb } else { pc }
			} else {
				pa || pb || pc
			}
			if poison && inst.op.may_trap() {
				return error('arithmetic trap depends on an unspecified operand')
			}
			if !poison {
				a_bits := if inst.a >= 0 { emu.function.insts[inst.a].bits } else { inst.bits }
				b_bits := if inst.b >= 0 { emu.function.insts[inst.b].bits } else { inst.bits }
				value = eval_scalar(inst.op, inst.bits, a, b, c, a_bits, b_bits, inst.imm)!
			}
		}
	}
	emu.state.values[id] = value
	emu.state.poison[id] = poison
	emu.state.defined[id] = inst.op.has_value()
	emu.state.position++
}

fn (mut emu Emulator) terminate_step(term &Term) ! {
	match term.kind {
		.jump { emu.state.block = term.target }
		.branch {
			condition := emu.known_value(term.cond)!
			emu.state.block = if condition & 1 != 0 { term.target } else { term.other }
		}
		.ret {
			value := if term.value >= 0 {
				emu.known_value(term.value)!
			} else {
				reg := result_register(emu.function.abi)
				if !emu.state.register_known[reg] { return error('return register is unspecified') }
				emu.state.registers[reg]
			}
			emu.state.result = value
			emu.state.finished = true
			emu.state.reason = 'returned'
			return
		}
		.tail_call {
			if term.site < 0 { return error('tail call has no modeled call site') }
			site := &emu.function.calls[term.site]
			void_result := site.signature_asserted && site.result_reg < 0
			value, _ := emu.execute_call(site, true)!
			emu.state.result = if void_result {
				none
			} else {
				value
			}
			emu.state.finished = true
			emu.state.reason = 'modeled tail call returned'
			return
		}
		else { return error('cannot execute ${term.kind} at 0x${term.address:x}') }
	}
	emu.state.position = 0
}

// Step all IR at the current machine address, including its terminator, stopping
// at a back edge even when it targets the same machine address.
pub fn (mut emu Emulator) step_instruction() ! {
	emu.checkpoint('instruction')
	start := emu.address()
	for _ in 0 .. 100000 {
		at_end := emu.state.position >= emu.function.blocks[emu.state.block].instructions.len
		emu.step()!
		if emu.state.finished || at_end || emu.address() != start { return }
	}
	return error('machine instruction exceeds IR step limit')
}

pub fn (mut emu Emulator) run(limit int) ! {
	if limit < 1 || limit > 1000000 { return error('run limit must be 1..1000000 IR operations') }
	emu.checkpoint('before run')
	for _ in 0 .. limit {
		if emu.state.finished { return }
		if emu.address() in emu.breakpoints {
			emu.state.reason = 'breakpoint'
			return
		}
		emu.step()!
	}
	if !emu.state.finished { emu.state.reason = 'step limit' }
}
