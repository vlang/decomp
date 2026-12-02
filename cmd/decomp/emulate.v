// SPDX-License-Identifier: MIT
module main

import encoding.hex
import ir
import json2
import os
import pipeline
import project

struct EmulatorRegionInput {
	address  string
	size     u64
	hex      string
	readable bool = true
	writable bool
}

struct EmulatorModelInput {
	target    string
	name      string
	kind      string
	value     string
	argument  int
	max_bytes int = 65536
}

struct EmulatorInput {
	registers map[string]string
	regions   []EmulatorRegionInput
	models    []EmulatorModelInput
}

struct EmulatorRequest {
	id         json2.Any = json2.Null{}
	op         string
	register   string
	value      string
	address    string
	hex        string
	length     int
	limit      int = 10000
	checkpoint u64
	label      string
	remove     bool
	replace    bool
	model      EmulatorModelInput
}

fn emulation_register(name string, abi ir.Abi) !int {
	for reg in 0 .. ir.register_count {
		if (abi.is_arm64() && reg < 134) || (!abi.is_arm64() && reg >= 134) { continue }
		if ir.register_bits(reg) > 64 { continue }
		if ir.register_name(reg) == name.to_lower() { return reg }
	}
	return error('unknown scalar register ${name} for ${abi}')
}

fn emulation_model(input &EmulatorModelInput) !ir.EmulationCallModel {
	return ir.EmulationCallModel{
		target:    if input.target == '' { u64(0) } else { project.parse_address(&input.target)! }
		name:      input.name.clone()
		kind:      match input.kind {
			'constant' { .constant }
			'identity' { .identity }
			'memcpy' { .memcpy }
			'memset' { .memset }
			else { return error('model kind must be constant, identity, memcpy, or memset') }
		}
		value:     if input.value == '' { u64(0) } else { project.parse_address(&input.value)! }
		argument:  input.argument
		max_bytes: input.max_bytes
	}
}

fn emulator_state(emu &ir.Emulator) string {
	mut registers := map[string]string{}
	mut unspecified := []string{}
	for index, value in emu.state.registers {
		if (emu.function.abi.is_arm64() && index < 134) || (!emu.function.abi.is_arm64() && index >= 134) {
			continue
		}
		if ir.register_bits(index) > 64 { continue }
		name := ir.register_name(index)
		if emu.state.register_known[index] {
			registers[name] = '0x${value:x}'
		} else {
			unspecified << name
		}
	}
	result := if value := emu.state.result { '"0x${value:x}"' } else { 'null' }
	return '{"address":"0x${emu.address():x}","block":${emu.state.block},"position":${emu.state.position},"steps":${emu.state.steps},"finished":${emu.state.finished},"reason":${json2.encode(emu.state.reason)},"result":${result},"registers":${json2.encode(registers)},"unspecified":${json2.encode(unspecified)},"modified_bytes":${emu.state.memory.len},"models":${json2.encode(emu.models)}}'
}

fn emulator_request(mut emu ir.Emulator, req &EmulatorRequest) !string {
	match req.op {
		'help' {
			return '{"protocol":"decomp-emulator/1","operations":["state","step","step_ir","run","set_register","read_memory","write_memory","model","breakpoint","checkpoint","restore","history","quit"]}'
		}
		'state' { return emulator_state(&emu) }
		'step' { emu.step_instruction()! }
		'step_ir' {
			emu.checkpoint('IR step')
			emu.step()!
		}
		'run' { emu.run(req.limit)! }
		'set_register' {
			reg := emulation_register(req.register, emu.function.abi)!
			value := project.parse_address(&req.value)!
			emu.set_register(reg, value)!
		}
		'read_memory' {
			address := project.parse_address(&req.address)!
			bytes := emu.read_memory(address, req.length)!
			return '{"address":"0x${address:x}","hex":"${bytes.hex()}"}'
		}
		'write_memory' {
			if req.hex.len > 131072 { return error('memory edits are limited to 64 KiB') }
			address := project.parse_address(&req.address)!
			bytes := hex.decode(req.hex)!
			emu.write_memory(address, &bytes)!
		}
		'model' {
			if req.remove && req.replace { return error('choose remove or replace, not both') }
			if req.remove {
				target := if req.model.target == '' {
					u64(0)
				} else {
					project.parse_address(&req.model.target)!
				}
				emu.remove_model(target, req.model.name)!
			} else if req.replace {
				emu.replace_model(emulation_model(&req.model)!)!
			} else {
				emu.add_model(emulation_model(&req.model)!)!
			}
		}
		'breakpoint' {
			address := project.parse_address(&req.address)!
			if !req.remove && address !in emu.breakpoints && emu.breakpoints.len >= 4096 {
				return error('emulation is limited to 4096 breakpoints')
			}
			if req.remove {
				emu.breakpoints.delete(address)
			} else {
				emu.breakpoints[address] = true
			}
		}
		'checkpoint' {
			id := emu.checkpoint(req.label)
			return '{"checkpoint":${id}}'
		}
		'restore' { emu.restore(req.checkpoint)! }
		'history' {
			mut rows := []string{}
			for checkpoint in emu.history {
				rows << '{"id":${checkpoint.id},"label":${json2.encode(checkpoint.label)},"address":"0x${checkpoint.address:x}","steps":${checkpoint.state.steps}}'
			}
			return '[${rows.join(',')}]'
		}
		else { return error('unknown emulator operation ${req.op}') }
	}
	return emulator_state(&emu)
}

fn run_emulator(s &pipeline.Session, index int, state_path string) ! {
	mut input := EmulatorInput{}
	if state_path != '' {
		if !os.is_file(state_path) || os.file_size(state_path) > 4 * 1024 * 1024 {
			return error('emulator state input must be a regular JSON file of at most 4 MiB')
		}
		text := os.read_file(state_path)!
		project.validate_json_keys(&text)!
		input = json2.decode[EmulatorInput](text)!
	}
	abi := s.emulation_abi()
	mut registers := map[int]u64{}
	for name, value in input.registers {
		registers[emulation_register(name, abi)!] = project.parse_address(&value)!
	}
	mut regions := []ir.EmulationRegion{}
	for region in input.regions {
		if region.hex.len > 131072 {
			return error('an initial memory region has more than 64 KiB of explicit bytes')
		}
		regions << ir.EmulationRegion{ address: project.parse_address(&region.address)!, size: region.size, data: hex.decode(region.hex)!, readable: region.readable, writable: region.writable }
	}
	mut emu := s.emulator(index, &registers, &regions)!
	for model in input.models { emu.add_model(emulation_model(&model)!)! }
	stream := os.stdin()
	for {
		os.flush()
		line := request_line(&stream)!
		if line.eof { break }
		if line.too_long {
			println('{"id":null,"ok":false,"error":"request exceeds 16 MiB"}')
			continue
		}
		if line.text.trim_space() == '' { continue }
		project.validate_json_keys(&line.text) or {
			println('{"id":null,"ok":false,"error":${json2.encode(err.msg())}}')
			continue
		}
		id := project.json_property(&line.text, 'id') or { 'null' }
		req := json2.decode[EmulatorRequest](line.text) or {
			println('{"id":${id},"ok":false,"error":${json2.encode(err.msg())}}')
			continue
		}
		if req.op == 'quit' {
			println('{"id":${id},"ok":true,"result":{"closed":true}}')
			break
		}
		result := emulator_request(mut emu, &req) or {
			println('{"id":${id},"ok":false,"error":${json2.encode(err.msg())},"state":${emulator_state(&emu)}}')
			continue
		}
		println('{"id":${id},"ok":true,"result":${result}}')
	}
}
