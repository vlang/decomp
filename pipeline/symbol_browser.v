// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf8

pub struct SymbolSearch {
pub:
	query    string
	category string
	cursor   int
	limit    int
}

pub struct SymbolBrowserRow implements IClone {
pub:
	name        string
	demangled   string @[omitempty]
	kind        string
	address     string @[omitempty]
	mapped      bool
	size        u64    @[omitempty]
	source      string @[omitempty]
	binding     string @[omitempty]
	library     string @[omitempty]
	version     string @[omitempty]
	ordinal     u32    @[omitempty]
	slot        string @[omitempty]
	slot_mapped bool
	stub        string @[omitempty]
	stub_mapped bool
	forwarder   string @[omitempty]
	weak        bool   @[omitempty]
	delayed     bool   @[omitempty]
}

pub struct SymbolPage {
pub:
	symbols []SymbolBrowserRow
	total   int
}

struct SymbolPageBuilder {
	needle           string
	exact            string
	ignore_case      bool
	location_pattern ?&LocationSymbolPattern
	cursor           int
	limit            int
mut:
	rows  []SymbolBrowserRow
	total int
	seen  map[string]bool
}

fn (mut builder SymbolPageBuilder) add(row &SymbolBrowserRow, key &string) {
	if pattern := builder.location_pattern {
		// A mangled spelling does not give a decoded name a second namespace.
		if !(pattern.qualified && row.demangled != '') && pattern.matches(&row.name) {
			builder.add_location_match(row, &row.name)
		} else if pattern.matches(&row.demangled) {
			builder.add_location_match(row, &row.demangled)
		}
		return
	}
	if builder.exact != '' {
		matches := if builder.ignore_case {
			utf8.to_lower(row.name) == builder.exact || utf8.to_lower(row.demangled) == builder.exact
		} else {
			row.name == builder.exact || row.demangled == builder.exact
		}
		if !matches { return }
		address := row.navigation_address()
		if address != '' { builder.add_match(row, &address) }
		return
	}
	if builder.needle.len > 0 {
		fields := [row.name, row.demangled, row.library, row.address, row.slot, row.stub,
			row.forwarder, row.version]
		if !fields.any(utf8.to_lower(it).contains(builder.needle)) { return }
	}
	builder.add_match(row, key)
}

fn (mut builder SymbolPageBuilder) add_location_match(row &SymbolBrowserRow, name &string) {
	address := row.navigation_address()
	if address != '' {
		builder.add_match(&SymbolBrowserRow{ name: name.clone(), address: address, mapped: true }, &address)
	}
}

fn (mut builder SymbolPageBuilder) add_match(row &SymbolBrowserRow, key &string) {
	if *key in builder.seen { return }
	builder.seen[key.clone()] = true
	if builder.total >= builder.cursor && builder.rows.len < builder.limit {
		builder.rows << row.clone()
	}
	builder.total++
}

fn (row &SymbolBrowserRow) navigation_address() string {
	if row.stub_mapped { return row.stub.clone() }
	if row.slot_mapped { return row.slot.clone() }
	return if row.mapped { row.address.clone() } else { '' }
}

fn (s &Session) symbol_definitions(category &string, mut builder SymbolPageBuilder) {
	mut functions := map[u64]int{}
	if *category != 'data' {
		for i, f in s.program.functions { functions[f.address] = i }
	}
	for symbol in s.img.symbols {
		if (*category == 'functions' && symbol.kind != .function)
			|| (*category == 'data' && symbol.kind != .object) {
			continue
		}
		kind := symbol.kind.str()
		address := '0x${symbol.address:x}'
		key := '${kind}:${address}:${symbol.name}'
		mut demangled := ''
		if symbol.kind == .function {
			if index := functions[symbol.address] {
				f := &s.program.functions[index]
				if f.name == symbol.name { demangled = f.demangled.clone() }
			}
		}
		builder.add(&SymbolBrowserRow{
			name:      symbol.name.clone()
			demangled: demangled
			kind:      kind
			address:   address
			mapped:    s.img.mapping_at(symbol.address) != none
			size:      symbol.size
			binding:   symbol.binding.clone()
			source:    'file symbol'
		}, &key)
	}
	// Include recovered and project names alongside differently named file aliases.
	if *category != 'functions' && s.has_project {
		for subject in s.project.subjects() {
			if subject.kind != .global { continue }
			name := s.annotations[subject.key()].name.clone()
			if name == '' { continue }
			address := '0x${subject.address:x}'
			key := 'object:${address}:${name}'
			builder.add(&SymbolBrowserRow{ name: name, kind: 'object', address: address, mapped: true, source: 'project' }, &key)
		}
	}
	if *category != 'data' {
		for f in s.program.functions {
			address := '0x${f.address:x}'
			key := 'function:${address}:${f.name}'
			builder.add(&SymbolBrowserRow{
				name:      f.name.clone()
				demangled: f.demangled.clone()
				kind:      'function'
				address:   address
				mapped:    s.img.mapping_at(f.address) != none
				size:      f.size
				source:    f.source.clone()
			}, &key)
		}
	}
}

fn (s &Session) symbol_imports(mut builder SymbolPageBuilder) {
	for item in s.img.imports {
		slot := if item.slot == 0 { '' } else { '0x${item.slot:x}' }
		stub := if item.stub == 0 { '' } else { '0x${item.stub:x}' }
		key := 'import:${item.slot}:${item.stub}:${item.ordinal}:${item.library.len}:${item.library}${item.version.len}:${item.version}${item.name}'
		builder.add(&SymbolBrowserRow{
			name:        item.name.clone()
			kind:        'import'
			library:     item.library.clone()
			version:     item.version.clone()
			ordinal:     item.ordinal
			slot:        slot
			slot_mapped: item.slot != 0 && s.img.mapping_at(item.slot) != none
			stub:        stub
			stub_mapped: item.stub != 0 && s.img.mapping_at(item.stub) != none
			weak:        item.weak
			delayed:     item.delayed
		}, &key)
	}
}

fn (s &Session) symbol_exports(mut builder SymbolPageBuilder) {
	for item in s.img.exports {
		address := if item.forwarder.len > 0 || item.address == 0 {
			''
		} else {
			'0x${item.address:x}'
		}
		key := 'export:${item.address}:${item.ordinal}:${item.forwarder.len}:${item.forwarder}${item.name}'
		builder.add(&SymbolBrowserRow{
			name:      item.name.clone()
			kind:      'export'
			address:   address
			mapped:    address.len > 0 && s.img.mapping_at(item.address) != none
			ordinal:   item.ordinal
			forwarder: item.forwarder.clone()
		}, &key)
	}
}

pub fn (s &Session) symbol_page(search &SymbolSearch) !SymbolPage {
	if search.cursor < 0 || search.limit < 1 || search.limit > 5000 {
		return error('invalid cursor or limit (1..5000)')
	}
	if search.category !in ['', 'functions', 'data', 'imports', 'exports'] {
		return error('symbol category must be functions, data, imports, or exports')
	}
	mut builder := SymbolPageBuilder{
		needle: utf8.to_lower(search.query)
		cursor: search.cursor
		limit:  search.limit
		rows:   []SymbolBrowserRow{cap: search.limit}
	}
	if search.category in ['', 'functions', 'data'] {
		s.symbol_definitions(&search.category, mut builder)
	}
	if search.category in ['', 'imports'] { s.symbol_imports(mut builder) }
	if search.category in ['', 'exports'] { s.symbol_exports(mut builder) }
	if search.cursor > builder.total {
		return error('symbol cursor is past the end of the results')
	}
	return SymbolPage{ symbols: builder.rows, total: builder.total }
}
