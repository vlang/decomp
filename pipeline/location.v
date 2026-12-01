module pipeline

import discover
import encoding.utf8
import project
import strconv

const location_match_limit = 40

pub struct LocationQueryOptions {
pub:
	ignore_case    bool
	dynamic_labels bool
}

pub struct LocationMatch {
pub:
	address          string
	function_address string
	name             string
}

pub struct LocationMatches {
pub:
	matches []LocationMatch
	total   int
}

struct InstructionSlot {
	block    int
	position int
}

fn disassembly_instruction(f &discover.Function, address u64) ?InstructionSlot {
	for index, block in f.blocks {
		if address < block.address || address >= block.end_address { continue }
		for position, id in block.instructions {
			if f.instructions[id].address == address {
				return InstructionSlot{ block: index, position: position }
			}
		}
	}
	return none
}

fn disassembly_has_address(f &discover.Function, address u64) bool {
	return disassembly_instruction(f, address) != none
}

fn (s &Session) instruction_owner(address u64) ?int {
	if !s.img.is_executable(address) { return none }
	if index := s.program.function_at(address) {
		if disassembly_has_address(&s.program.functions[index], address) { return index }
	}
	for index in 0 .. s.program.functions.len {
		if disassembly_has_address(&s.program.functions[index], address) { return index }
	}
	return none
}

fn (s &Session) location_at(address u64, name &string) !LocationMatch {
	_ := s.img.mapping_at(address) or { return error('Address 0x${address:x} is unmapped.') }
	if index := s.instruction_owner(address) {
		f := &s.program.functions[index]
		return LocationMatch{
			address:          '0x${address:x}'
			function_address: '0x${f.address:x}'
			name:             if name.len > 0 {
				name.clone()
			} else {
				f.name.clone()
			}
		}
	}
	return LocationMatch{ address: '0x${address:x}', name: name.clone() }
}

fn (s &Session) location_symbols(query &string, limit int, options LocationQueryOptions) SymbolPageBuilder {
	ignore_case := options.ignore_case
	exact := if ignore_case { utf8.to_lower(*query) } else { query.clone() }
	mut builder := SymbolPageBuilder{ exact: exact, ignore_case: ignore_case, limit: limit }
	for f in s.program.functions {
		matches := if ignore_case {
			f.matches_folded_name(&builder.exact)
		} else {
			f.matches_name(query)
		}
		if !matches { continue }
		address := '0x${f.address:x}'
		name := if ignore_case && f.short_name != '' { f.short_name.clone() } else { query.clone() }
		builder.add_location_match(&SymbolBrowserRow{ address: address, mapped: s.img.mapping_at(f.address) != none }, &name)
	}
	all := ''
	s.symbol_definitions(&all, mut builder)
	s.symbol_imports(mut builder)
	s.symbol_exports(mut builder)
	if options.dynamic_labels && is_dynamic_location_name(&builder.exact, ignore_case) {
		s.add_dynamic_locations(mut builder)
	}
	return builder
}

fn (s &Session) locations_for_file_offset(query &string) !LocationMatches {
	if !query.ends_with(')') { return error('Enter a file offset as file(0x1000) or file(4096).') }
	arg := (*query)[5..query.len - 1].trim_space()
	if arg == '' { return error('Enter a decimal or hexadecimal file offset.') }
	offset := memory_bound_address(&arg, 0)!
	if offset >= u64(s.img.data.len) {
		return error('File offset 0x${offset:x} is outside the file.')
	}
	mut locations := []LocationMatch{}
	mut total := 0
	for mapping in s.img.mappings {
		if offset < mapping.file_offset { continue }
		delta := offset - mapping.file_offset
		if delta >= mapping.file_size { continue }
		total++
		if locations.len < location_match_limit {
			name := 'file(0x${offset:x})'
			locations << s.location_at(mapping.va + delta, &name)!
		}
	}
	if total == 0 { return error('File offset 0x${offset:x} has no mapped address.') }
	return LocationMatches{ matches: locations, total: total }
}

// Resolve an address, exact symbol, or file offset. Relative expressions use
// resolve_location_from, which supplies the current location.
pub fn (s &Session) resolve_location(input &string) !LocationMatches {
	return s.resolve_location_from(input, none)
}

pub fn (s &Session) resolve_location_from(input &string, origin ?u64) !LocationMatches {
	return s.resolve_location_query(input, origin, false)
}

pub fn (s &Session) resolve_location_query(input &string, origin ?u64, ignore_case bool) !LocationMatches {
	return s.resolve_location_with_options(input, origin, LocationQueryOptions{ ignore_case: ignore_case })
}

pub fn (s &Session) resolve_location_with_options(input &string, origin ?u64, options LocationQueryOptions) !LocationMatches {
	query := input.trim_space()
	if query == '' { return error('Enter an address, symbol, or file offset.') }
	if query.starts_with('file(') { return s.locations_for_file_offset(&query) }
	arithmetic := query.contains_any('+-*/()<>"')
	wildcards := query.contains_any('*?')
	if (query.contains('::') && !arithmetic) || (query.starts_with('::') && wildcards) {
		return s.locations_for_symbol_pattern(&query, options)
	}
	hexadecimal := query.starts_with('0x') || query.starts_with('0X')
	if !arithmetic && (hexadecimal || query.bytes().all(it.is_digit())) {
		address := strconv.parse_uint(query, if hexadecimal { 0 } else { 10 }, 64) or {
			return error('Invalid address ${query}.')
		}
		empty := ''
		return LocationMatches{ matches: [s.location_at(address, &empty)!], total: 1 }
	}
	builder := s.location_symbols(&query, location_match_limit, options)
	if builder.total != 0 { return s.symbol_match_locations(&builder) }
	if arithmetic {
		address := s.evaluate_location(&query, origin, options) or {
			// A single * can also be an operand wildcard. Preserve successful
			// arithmetic and errors in explicitly written numeric expressions.
			if wildcards && !hexadecimal && !query.contains_any('+-/()<>"')
				&& !query.bytes().any(it.is_space()) {
				return s.locations_for_symbol_pattern(&query, options)
			}
			return err
		}
		empty := ''
		return LocationMatches{ matches: [s.location_at(address, &empty)!], total: 1 }
	}
	return s.locations_for_symbol_pattern(&query, options)
}

fn (s &Session) symbol_match_locations(builder &SymbolPageBuilder) !LocationMatches {
	mut matches := []LocationMatch{cap: builder.rows.len}
	for row in builder.rows {
		address := row.navigation_address()
		matches << s.location_at(project.parse_address(&address)!, &row.name)!
	}
	return LocationMatches{ matches: matches, total: builder.total }
}
