// SPDX-License-Identifier: MIT
module main

import encoding.hex
import ir
import json2
import os
import pipeline
import project
import strconv

struct EmulationRegionInput {
	name      string
	address   string
	size      u64
	hex       string
	readable  bool = true
	writable  bool
	zero_fill bool
}

struct EmulationModelInput {
	target    string
	kind      string
	value     string = '0'
	limit     int    = 65536
	arguments []string
}

struct EmulationSetup {
	registers   map[string]string
	regions     []EmulationRegionInput
	models      []EmulationModelInput
	breakpoints []string
	memory      []EmulationMemoryInput
}

struct EmulationMemoryInput {
	address string
	hex     string
}

struct EmulationRequest {
	op      string
	name    string
	value   string
	address string
	hex     string
	length  int
	steps   int  = 1
	enabled bool = true
	model   EmulationModelInput
}

fn emulation_register(name string, abi ir.Abi) !int {
	if name.to_lower() == ir.register_name(ir.stack_register(abi)) { return ir.stack_register(abi) }
	return ir.effect_register(name, abi)
}

fn emulation_model(input &EmulationModelInput, abi ir.Abi) !ir.EmulationModel {
	kind := match input.kind {
		'constant' { ir.EmulationModelKind.constant }
		'identity' { ir.EmulationModelKind.identity }
		'memset' { ir.EmulationModelKind.memset }
		'memcpy' { ir.EmulationModelKind.memcpy }
		'strlen' { ir.EmulationModelKind.strlen }
		else { return error('call model must be constant, identity, memset, memcpy, or strlen') }
	}
	mut arguments := []int{}
	for name in input.arguments { arguments << ir.storage_register(name, abi)! }
	return ir.EmulationModel{ target: project.parse_address(&input.target)!, kind: kind, value: project.parse_address(&input.value)!, limit: input.limit, arguments: arguments }
}

fn start_emulation(s &pipeline.Session, index int, setup &EmulationSetup) !ir.Emulator {
	mut regions := []ir.EmulationRegion{}
	for region in setup.regions {
		bytes := hex.decode(region.hex)!
		regions << ir.EmulationRegion{ name: region.name.clone(), address: project.parse_address(&region.address)!, size: region.size, data: bytes, readable: region.readable, writable: region.writable, zero_fill: region.zero_fill }
	}
	mut emulator := s.emulator(index, &regions)!
	abi := pipeline.image_abi(&s.img)
	for name, value in setup.registers {
		emulator.set_register(emulation_register(name, abi)!, project.parse_address(&value)!)!
	}
	for model in setup.models { emulator.model(emulation_model(&model, abi)!)! }
	for memory in setup.memory {
		bytes := hex.decode(memory.hex)!
		emulator.initialize_memory(project.parse_address(&memory.address)!, &bytes)!
	}
	for address in setup.breakpoints { emulator.breakpoint(project.parse_address(&address)!, true) }
	return emulator
}

fn emulation_operation(mut emulator ir.Emulator, abi ir.Abi, raw &string) !string {
	req := json2.decode[EmulationRequest](*raw)!
	match req.op {
		'emulation_status' {}
		'emulation_step' {
			if req.steps < 1 || req.steps > 1000000 {
				return error('steps must be 1..1000000 IR operations')
			}
			for _ in 0 .. req.steps {
				if emulator.status().halted { break }
				emulator.step()!
			}
		}
		'emulation_run' { emulator.run(req.steps)! }
		'emulation_rewind' { emulator.rewind()! }
		'emulation_register' {
			emulator.set_register(emulation_register(req.name, abi)!, project.parse_address(&req.value)!)!
		}
		'emulation_memory' {
			bytes := emulator.read_memory(project.parse_address(&req.address)!, req.length)!
			return '{"address":${json2.encode(req.address)},"hex":${json2.encode(hex.encode(bytes))}}'
		}
		'emulation_write' {
			bytes := hex.decode(req.hex)!
			emulator.write_memory(project.parse_address(&req.address)!, &bytes)!
		}
		'emulation_initialize' {
			bytes := hex.decode(req.hex)!
			emulator.initialize_memory(project.parse_address(&req.address)!, &bytes)!
		}
		'emulation_model' { emulator.model(emulation_model(&req.model, abi)!)! }
		'emulation_breakpoint' {
			emulator.breakpoint(project.parse_address(&req.address)!, req.enabled)
		}
		else { return error('unknown emulation operation ${req.op}') }
	}
	return json2.encode(emulator.status())
}

fn emulation_dispatch(mut state ServerState, req &Request, raw &string) !string {
	if req.op == 'emulation_start' {
		if req.function.len > 0 && req.address.len > 0 {
			return error('select either function or address')
		}
		address := if req.address.len > 0 { project.parse_address(&req.address)! } else { u64(0) }
		index := state.session.select(&req.function, address, req.address.len > 0)!
		text := project.json_property(raw, 'record') or { '{}' }
		setup := json2.decode[EmulationSetup](text)!
		state.emulator = start_emulation(&state.session, index, &setup)!
		state.emulation_ready = true
		return json2.encode(state.emulator.status())
	}
	if !state.emulation_ready { return error('start an emulation session first') }
	return emulation_operation(mut state.emulator, pipeline.image_abi(&state.session.img), raw)
}

fn run_emulation(s &pipeline.Session, a &Args, index int) ! {
	mut setup := EmulationSetup{}
	if a.has('state') {
		path := a.option('state')
		if os.file_size(path) > 16 * 1024 * 1024 { return error('emulation state exceeds 16 MiB') }
		text := os.read_file(path)!
		project.validate_json_keys(&text)!
		setup = json2.decode[EmulationSetup](text)!
	}
	mut emulator := start_emulation(s, index, &setup)!
	if a.has('script') {
		path := a.option('script')
		mut input := if path == '-' { os.stdin() } else { os.open(path)! }
		defer { if path != '-' { input.close() } }
		for {
			line := request_line(&input)!
			if line.eof { break }
			if line.too_long { return error('emulation request exceeds 16 MiB') }
			text := line.text.trim_space()
			if text.len == 0 { continue }
			project.validate_json_keys(&text)!
			result := emulation_operation(mut emulator, pipeline.image_abi(&s.img), &text) or {
				println('{"ok":false,"error":${json2.encode(err.msg())},"state":${json2.encode(emulator.status())}}')
				continue
			}
			println('{"ok":true,"result":${result}}')
			os.flush()
		}
	} else {
		steps := if a.has('steps') { strconv.atoi(a.option('steps'))! } else { 10000 }
		emulator.run(steps) or {
			println('{"ok":false,"error":${json2.encode(err.msg())},"state":${json2.encode(emulator.status())}}')
			return err
		}
		println('{"ok":true,"state":${json2.encode(emulator.status())}}')
	}
}
