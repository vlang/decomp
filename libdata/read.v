module libdata

import strconv

struct ReadState {
mut:
	section       string
	family        int = -1
	headers       []string
	provenance    string
	format_seen   bool
	left_preamble bool
	source        string
	line          int
}

struct Flags {
mut:
	noreturn   bool
	variadic   bool
	swift      bool
	rule       ArgRule
	alloc_size []int
}

fn parse_abi(name &string) !Abi {
	return match *name {
		'sysv-amd64' { .sysv_amd64 }
		'win64' { .win64 }
		'darwin-arm64' { .darwin_arm64 }
		'aapcs64' { .aapcs64 }
		'windows-arm64' { .windows_arm64 }
		else { return error('unknown ABI ${*name}') }
	}
}

fn parse_rule(name &string) !Rule {
	return match *name {
		'libc' { .libc }
		'cxx' { .cxx }
		'objc' { .objc }
		'corefoundation' { .corefoundation }
		'swift-core' { .swift_core }
		'swift-concurrency' { .swift_concurrency }
		'dll' { .dll }
		else { return error('unknown library rule ${*name}') }
	}
}

// from_sources preserves source priority: the first declaration for a family
// and name wins. Every applicable prototype is decoded before publication, so
// a Catalogue can subsequently be borrowed without mutable caches or locks.
pub fn from_sources(abi Abi, sources &[]Source) !Catalogue {
	mut cat := Catalogue{ abi: abi }
	abi_definitions := read_abi_definitions(abi, sources)!
	for source in sources { cat.read_source(source, &abi_definitions)! }
	cat.finish_metadata()!
	return cat
}

fn read_abi_definitions(abi Abi, sources &[]Source) !map[string]string {
	mut result := map[string]string{}
	for source in sources {
		if source.text.len > 16 * 1024 * 1024 {
			return error('${source.name}: file exceeds 16 MiB')
		}
		mut column := -1
		for line in source.text.split_into_lines() {
			if line.starts_with('!') {
				column = -1
				if line.starts_with('!abi-typedefs ') {
					list := line[14..].split(',')
					if list.len != 3 {
						return error('${source.name}: ABI typedef section needs three ABIs')
					}
					mut seen := map[Abi]bool{}
					for i, name in list {
						parsed := parse_abi(&name)!
						if parsed in seen { return error('duplicate ABI in typedef section') }
						seen[parsed] = true
						if parsed == abi || (column < 0 && abi.uses_declarations(parsed)) {
							column = i + 1
						}
					}
				}
				continue
			}
			if column < 0 || line.len == 0 { continue }
			cells := line.split('|')
			if cells.len != 4 || cells[0].len == 0 {
				return error('${source.name}: invalid ABI typedef row')
			}
			for code in cells[1..] {
				if code.len != 1 { return error('ABI typedef must contain one integer code') }
				typ := scalar_type(abi, code[0])!
				if typ.kind != .integer { return error('ABI typedef is not an integer') }
			}
			if cells[0] in result && result[cells[0]] != cells[column] {
				return error('conflicting ABI typedef ${cells[0]}')
			}
			result[cells[0].clone()] = cells[column].clone()
		}
	}
	return result
}

fn (mut cat Catalogue) read_source(source &Source, abi_definitions &map[string]string) ! {
	lines := source.text.split_into_lines()
	mut definitions := map[string]string{}
	for line in lines {
		if line.starts_with('#') {
			at := line.index('=') or { return error('${source.name}: malformed typedef definition') }
			if at < 2 || at == line.len - 1 {
				return error('${source.name}: empty typedef name or code')
			}
			name := line[1..at].clone()
			if name in definitions { return error('${source.name}: duplicate typedef ${name}') }
			definitions[name] = line[at + 1..].clone()
		}
	}
	mut decoder := TypeDecoder{ abi: cat.abi, definitions: definitions, abi_definitions: (*abi_definitions).clone() }
	mut state := ReadState{ source: source.name.clone() }
	for i, line in lines {
		state.line = i + 1
		if line.len == 0 { continue }
		if line.len > 1024 * 1024 { return error('${source.name}:${i + 1}: row exceeds 1 MiB') }
		cat.read_line(&line, mut state, mut decoder) or { return error('${source.name}:${i + 1}: ${err.msg()}') }
	}
	if !state.format_seen { return error('${source.name}: missing !fd-libdata version') }
}

fn (mut cat Catalogue) read_line(line &string, mut state ReadState, mut decoder TypeDecoder) ! {
	if line.starts_with('#') {
		if state.left_preamble { return error('typedef definition occurs after the preamble') }
		return
	}
	if line.starts_with('!') {
		at := line.index(' ') or { line.len }
		key := line[1..at].clone()
		value := if at < line.len { line[at + 1..].clone() } else { '' }
		match key {
			'fd-libdata' {
				if value != '1' { return error('unsupported data version') }
				state.format_seen = true
			}
			'provenance' { state.provenance = value.clone() }
			'origin', 'generator' {}
			'headers' { state.headers = if value.len == 0 { []string{} } else { value.split(' ') } }
			'family' {
				parts := value.split(' ')
				if parts.len != 3 || parts[0].len == 0 {
					return error('expected !family name abis rule')
				}
				mut applies := false
				for name in parts[1].split(',') {
					declared := parse_abi(&name)!
					if cat.abi.uses_declarations(declared) { applies = true }
				}
				rule := parse_rule(&parts[2])!
				state.left_preamble = true
				state.section = if applies { 'family' } else { 'skip' }
				state.family = -1
				if applies {
					if id := cat.family_ids[parts[0]] {
						if cat.families[id].rule != rule {
							return error('family has conflicting identity rules')
						}
						state.family = id
					} else {
						state.family = cat.families.len
						cat.family_ids[parts[0].clone()] = state.family
						cat.families << Family{ name: parts[0].clone(), rule: rule }
					}
				}
			}
			'noreturn' {
				state.left_preamble = true
				state.family = cat.family_ids[value] or { -1 }
				state.section = if state.family >= 0 { 'noreturn' } else { 'skip' }
			}
			'names' {
				if value !in ['system-dlls', 'noreturn-symbols', 'noreturn-rust-paths', 'fp-env-writers'] {
					return error('unknown name list ${value}')
				}
				state.left_preamble = true
				state.section = value.clone()
			}
			'records', 'constants' {
				applies := parse_abi(&value)! == cat.abi
				state.left_preamble = true
				state.section = if applies { key.clone() } else { 'skip' }
			}
			'constant-sets', 'constant-args' {
				if value.len > 0 { return error('${key} takes no directive argument') }
				state.left_preamble = true
				state.section = key.clone()
			}
			'abi-typedefs' {
				state.left_preamble = true
				state.section = 'skip'
			}
			else { return error('unknown data directive ${key}') }
		}
		return
	}
	if !state.format_seen { return error('row occurs before !fd-libdata') }
	match state.section {
		'family' {
			if line.starts_with('=') {
				cat.read_variable(line, state, mut decoder)!
			} else {
				cat.read_prototype(line, state, mut decoder)!
			}
		}
		'noreturn' {
			name := line.all_before('|')
			if name.len == 0 { return error('empty noreturn name') }
			cat.add_noreturn(&name, state.family)
		}
		'system-dlls' {
			if cat.abi.is_windows() { cat.system_dlls[line.all_before('|').to_lower()] = true }
		}
		'noreturn-symbols' { cat.noreturn_symbols[line.all_before('|')] = true }
		'noreturn-rust-paths' { cat.noreturn_rust_paths << line.all_before('|') }
		'fp-env-writers' { cat.fp_env_writers[line.all_before('|')] = true }
		'records' { cat.read_record(line, state, mut decoder)! }
		'constants' { cat.read_constant(line, state)! }
		'constant-sets' { cat.read_constant_set(line, state)! }
		'constant-args' { cat.read_constant_arguments(line, state)! }
		'skip' {}
		else { return error('row outside a data section') }
	}
}

fn (state &ReadState) header(code &string) !string {
	index := strconv.parse_uint(*code, 36, 32)!
	if index >= u64(state.headers.len) { return error('header index out of range') }
	return state.headers[index].clone()
}

fn (mut cat Catalogue) read_prototype(line &string, state &ReadState, mut decoder TypeDecoder) ! {
	cells := line.split('|')
	if cells.len != 5 || cells[0].len == 0 {
		return error('prototype needs name|return|params|flags|header')
	}
	key := cat.families[state.family].name + ':' + cells[0]
	if key in cat.prototype_keys { return }
	return_type := decoder.decode(&cells[1])!
	mut params := []Parameter{}
	if cells[2].len > 0 {
		for parameter in cells[2].split(',') {
			colon := parameter.index(':') or { return error('parameter has no colon') }
			name := parameter[..colon].clone()
			code := parameter[colon + 1..].clone()
			typ := decoder.decode(&code)!
			params << Parameter{ name: name, typ: typ }
			if params.len > 256 { return error('too many parameters') }
		}
	}
	flags := parse_flags(&cells[3], params.len)!
	index := cat.prototypes.len
	name := cells[0].clone()
	cat.prototypes << Prototype{ name: name.clone(), family: cat.families[state.family].name.clone(), header: state.header(&cells[4])!, provenance: state.provenance.clone(), return_type: return_type, params: params, noreturn: flags.noreturn, variadic: flags.variadic, swift: flags.swift, arg_rule: flags.rule, alloc_size: flags.alloc_size.clone() }
	cat.prototype_keys[key] = index
	mut indices := cat.names[name].clone()
	indices << index
	cat.names[name.clone()] = indices
	if flags.noreturn { cat.add_noreturn(&name, state.family) }
}

fn (mut cat Catalogue) read_variable(line &string, state &ReadState, mut decoder TypeDecoder) ! {
	cells := line[1..].split('|')
	if cells.len != 4 || cells[0].len == 0 { return error('variable needs name|type|flags|header') }
	if cells[2] !in ['', 'c'] { return error('unknown variable flag') }
	key := cat.families[state.family].name + ':' + cells[0]
	if key in cat.variable_keys { return }
	index := cat.variables.len
	name := cells[0].clone()
	cat.variables << Variable{ name: name.clone(), family: cat.families[state.family].name.clone(), header: state.header(&cells[3])!, provenance: state.provenance.clone(), typ: decoder.decode(&cells[1])!, is_const: cells[2] == 'c' }
	cat.variable_keys[key] = index
	mut indices := cat.variable_names[name].clone()
	indices << index
	cat.variable_names[name] = indices
}

fn (mut cat Catalogue) add_noreturn(name &string, family int) {
	mut families := cat.noreturn_names[*name].clone()
	if family !in families { families << family }
	cat.noreturn_names[name.clone()] = families
	key := cat.families[family].name + ':' + *name
	if index := cat.prototype_keys[key] { cat.prototypes[index].noreturn = true }
}

fn parse_flags(text &string, parameters int) !Flags {
	mut flags := Flags{}
	mut cursor := 0
	for cursor < text.len {
		byte := (*text)[cursor]
		cursor++
		match byte {
			`n` { flags.noreturn = true }
			`v` { flags.variadic = true }
			`S` { flags.swift = true }
			`f`, `s`, `o`, `a` {
				start := cursor
				for cursor < text.len && (*text)[cursor].is_digit() { cursor++ }
				if start == cursor { return error('prototype flag needs a parameter index') }
				index := int(strconv.parse_uint(text[start..cursor], 10, 8)!)
				if index >= parameters {
					return error('prototype flag parameter index out of range')
				}
				if byte == `a` {
					if flags.alloc_size.len == 2 {
						return error('more than two alloc_size parameters')
					}
					flags.alloc_size << index
				} else {
					if flags.rule.kind != .none { return error('multiple variadic argument rules') }
					flags.rule = ArgRule{
						kind:  if byte == `f` {
							.printf_format
						} else if byte == `s` {
							.scanf_format
						} else {
							.open_flags
						}
						param: index
					}
				}
			}
			else { return error('unknown prototype flag ${byte.ascii_str()}') }
		}
	}
	return flags
}
