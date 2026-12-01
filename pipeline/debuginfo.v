// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module pipeline

import ir
import strings

fn (s &Session) debug_presentation(address u64, abi ir.Abi, mut names map[int]string, mut out strings.Builder) {
	info := s.debug.function_at(address) or { return }
	mut params := []string{}
	for param in info.params { params << '${param.typ} ${param.name}'.trim_space() }
	if info.variadic { params << '...' }
	prototype := '${info.return_type} ${info.name}(${params.join(', ')})'
	out.writeln(' * ${s.debug.source} signature: ${prototype.replace('*/', '* /')}')
	if !info.params_known { return }
	args := ir.argument_registers(abi)
	mut integers := 0
	mut floats := 0
	for i, param in info.params {
		if param.class == .other { break }
		mut reg := -1
		if abi == .win64 {
			if i < 4 {
				reg = if param.class == .floating { ir.vector_register(abi, i) } else { args[i] }
			}
		} else if param.class == .floating && !(abi == .windows_arm64 && info.variadic) {
			if floats < 8 { reg = ir.vector_register(abi, floats) }
			floats++
		} else {
			if integers < args.len { reg = args[integers] }
			integers++
		}
		if reg >= 0 && param.name.len > 0 { names[reg] = param.name.clone() }
	}
}
