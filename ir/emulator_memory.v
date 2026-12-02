// SPDX-License-Identifier: MIT
module ir

fn (emu &Emulator) region_at(address u64) ?int {
	for index, region in emu.regions {
		if address >= region.address && address - region.address < region.size { return index }
	}
	return none
}

pub fn (emu &Emulator) read_memory(address u64, length int) ![]u8 {
	if length < 0 || length > 65536 || u64(length) > ~u64(0) - address {
		return error('invalid memory read range')
	}
	mut result := []u8{len: length}
	for index in 0 .. length {
		at := address + u64(index)
		region_index := emu.region_at(at) or { return error('unmapped read at 0x${at:x}') }
		region := &emu.regions[region_index]
		if !region.readable { return error('unreadable memory at 0x${at:x}') }
		if byte := emu.state.memory[at] {
			result[index] = byte
		} else {
			offset := at - region.address
			result[index] = if byte := region.patches[offset] {
				byte
			} else if offset < u64(region.data.len) {
				region.data[int(offset)]
			} else {
				u8(0)
			}
		}
	}
	return result
}

fn (emu &Emulator) check_write(address u64, bytes &[]u8, analyst bool) ! {
	if bytes.len > 65536 || u64(bytes.len) > ~u64(0) - address {
		return error('invalid memory write range')
	}
	mut fresh := 0
	for index in 0 .. bytes.len {
		at := address + u64(index)
		region := emu.region_at(at) or { return error('unmapped write at 0x${at:x}') }
		if !analyst && !emu.regions[region].writable {
			return error('read-only memory at 0x${at:x}')
		}
		if at !in emu.state.memory { fresh++ }
	}
	if emu.state.memory.len + fresh > emulation_memory_limit {
		return error('emulation modified memory exceeds 1 MiB')
	}
}

fn (mut emu Emulator) write_bytes(address u64, bytes &[]u8, analyst bool) ! {
	emu.check_write(address, bytes, analyst)!
	for index, byte in *bytes { emu.state.memory[address + u64(index)] = byte }
}

// Analyst edits may patch read-only snapshot bytes, but never unmapped memory.
// This changes the data snapshot; instruction patches require lifting again.
pub fn (mut emu Emulator) write_memory(address u64, bytes &[]u8) ! {
	emu.check_write(address, bytes, true)!
	emu.checkpoint('before memory edit')
	emu.write_bytes(address, bytes, true)!
	emu.state.reason = ''
}

fn (emu &Emulator) model_argument(site &CallSite, index int) !u64 {
	if site.signature_asserted {
		if index >= site.parameter_regs.len {
			return error('call model argument exceeds asserted prototype')
		}
		reg := site.parameter_regs[index]
		if reg < 0 { return error('call model stack argument is not supported') }
		at := site.arg_regs.index(reg)
		if at < 0 || at >= site.args.len {
			return error('call model requires an asserted parameter register snapshot')
		}
		return emu.known_value(site.args[at])
	}
	registers := argument_registers(site.effective_abi(emu.function.abi))
	if index >= registers.len { return error('call model argument is not available') }
	reg := registers[index]
	if site.arg_regs.len > 0 {
		at := site.arg_regs.index(reg)
		if at < 0 || at >= site.args.len {
			return error('call model requires an ABI register argument snapshot')
		}
		return emu.known_value(site.args[at])
	}
	if index < site.args.len { return emu.known_value(site.args[index]) }
	if !emu.state.register_known[reg] {
		return error('call model argument register ${register_name(reg)} is unspecified')
	}
	return emu.state.registers[reg]
}

fn (mut emu Emulator) execute_call(site &CallSite, require_result bool) !(u64, bool) {
	if site.no_return { return error('a nonreturning call cannot use a returning call model') }
	target := if site.indirect >= 0 { emu.known_value(site.indirect)! } else { site.target }
	mut selected := -1
	for index, model in emu.models {
		if (model.target != 0 && model.target == target) || (model.name != '' && model.name == site.name) {
			if selected >= 0 { return error('more than one model matches this call') }
			selected = index
		}
	}
	if selected < 0 { return error('call ${site.name} at 0x${target:x} needs an explicit model') }
	model := &emu.models[selected]
	mut result := model.value
	mut destination := u64(0)
	mut bytes := []u8{}
	match model.kind {
		.constant {}
		.identity { result = emu.model_argument(site, model.argument)! }
		.memcpy, .memset {
			destination = emu.model_argument(site, 0)!
			source := emu.model_argument(site, 1)!
			length := emu.model_argument(site, 2)!
			if length > u64(model.max_bytes) { return error('call model byte limit exceeded') }
			if model.kind == .memcpy {
				if length > 0 && (length > ~u64(0) - source || length > ~u64(0) - destination
					|| (destination < source + length && source < destination + length)) {
					return error('memcpy model requires disjoint nonwrapping ranges')
				}
				bytes = emu.read_memory(source, int(length))!
			} else {
				bytes = []u8{len: int(length), init: u8(source)}
			}
			emu.check_write(destination, &bytes, false)!
			result = destination
		}
	}
	writes := site.written_registers(emu.function.abi)
	reg := site.effective_result_register(emu.function.abi)
	void_result := site.signature_asserted && site.result_reg < 0
	// A model can define a declared/conventional result only when that storage
	// is actually written. Known preserved registers retain their prior value
	// and knownness, including the call-value projection consumed by the lifter.
	writes_result := !void_result && reg in writes
	returned := if writes_result { result } else { emu.state.registers[reg] }
	poison := !writes_result && (reg in writes || !emu.state.register_known[reg])
	if require_result && !void_result && poison {
		return error('modeled tail-call return register is unspecified')
	}
	// All fallible work precedes writes and register clobbers.
	for index, byte in bytes { emu.state.memory[destination + u64(index)] = byte }
	for written in writes { emu.state.register_known[written] = false }
	if writes_result {
		emu.state.registers[reg] = result
		emu.state.register_known[reg] = true
	}
	return returned, poison
}
