module pipeline

import strings
import metadata
import dataindex

pub struct StringRow {
pub:
	address    string
	length     int
	value      string
	kind       string
	referenced bool
	writable   bool
	truncated  bool @[omitempty]
}

pub struct XrefRow {
pub:
	function  string
	name      string
	address   string
	target    string
	kind      string
	width     int
	asserted  bool @[omitempty]
	complete  bool @[omitempty]
	candidate bool @[omitempty]
}

pub struct Vtable {
pub:
	address string
	name    string
	methods []string
	status  string = 'likely'
}

pub fn (s &Session) string_rows(data &dataindex.Index, filter &string) []StringRow {
	mut rows := []StringRow{}
	for entry in data.strings {
		span := s.img.file_span(entry.va) or { continue }
		if entry.len > span.size { continue }
		value := dataindex.text(&s.img.data[span.offset..span.offset + entry.len], entry.encoding)
		if filter.len > 0 && !value.to_lower().contains(filter.to_lower()) { continue }
		rows << string_row(&entry, value, false)
	}
	return rows
}

pub fn (s &Session) strings(filter &string) ![]StringRow {
	data := s.whole_data()!
	return s.string_rows(&data, filter)
}

pub fn (s &Session) strings_tsv(filter &string) !string {
	data := s.whole_data()!
	return s.string_rows_tsv(&data, filter)
}

pub fn (s &Session) string_rows_tsv(data &dataindex.Index, filter &string) string {
	mut out := strings.new_builder(1024)
	out.writeln('address\tlength\tkind\treferenced\twritable\tvalue')
	for row in s.string_rows(data, filter) {
		out.writeln('${row.address}\t${row.length}\t${row.kind}\t${row.referenced}\t${row.writable}\t${row.value.replace('\t', '\\t').replace('\n', '\\n').replace('\r', '\\r')}')
	}
	return out.str()
}

pub fn (s &Session) data_xrefs(data &dataindex.Index, target u64, has_target bool) []XrefRow {
	mut rows := []XrefRow{}
	for x in data.xrefs {
		if x.function < 0 || x.function >= s.program.functions.len { continue }
		f := &s.program.functions[x.function]
		if has_target && x.va != target && f.address != target { continue }
		mut origin := f.address
		for reference in f.references {
			if reference.target == x.va {
				origin = reference.address
				break
			}
		}
		for call in f.calls {
			if call.target == x.va || call.slot == x.va {
				origin = call.address
				break
			}
		}
		widths := dataindex.widths(x.widths)
		rows << XrefRow{
			function: '0x${f.address:x}'
			name:     f.name.clone()
			address:  '0x${origin:x}'
			target:   '0x${x.va:x}'
			kind:     dataindex.kind_names(x.kinds).join('|')
			width:    if widths.len > 0 {
				widths[widths.len - 1] * 8
			} else {
				0
			}
		}
	}
	return rows
}

pub fn (s &Session) xrefs(target u64, has_target bool) ![]XrefRow {
	data := s.whole_data()!
	return s.data_xrefs(&data, target, has_target)
}

// Directed call queries do not include data references or the opposite direction.
pub fn (s &Session) call_refs(target u64, incoming bool) []XrefRow {
	mut rows := []XrefRow{}
	for f in s.program.functions {
		if !incoming && f.address != target { continue }
		for c in f.calls {
			mut destinations := c.targets.clone()
			resolved := if c.target != 0 { c.target } else { c.slot }
			if resolved != 0 && resolved !in destinations { destinations << resolved }
			if destinations.len == 0 { destinations << u64(0) }
			for destination in destinations {
				if incoming && destination != target && c.slot != target { continue }
				rows << XrefRow{
					function:  '0x${f.address:x}'
					name:      f.name.clone()
					address:   '0x${c.address:x}'
					target:    '0x${destination:x}'
					asserted:  c.asserted
					complete:  c.targets_complete
					candidate: destination != 0 && c.target == 0 && c.targets.len > 0
					kind:      if c.tail {
						'tail-call'
					} else if c.indirect {
						'indirect-call'
					} else {
						'call'
					}
					width:     64
				}
			}
		}
	}
	return rows
}

pub fn (s &Session) classes(filter &string) []metadata.Class {
	mut result := []metadata.Class{}
	for item in s.metadata.classes {
		if filter.len == 0 || item.name.to_lower().contains(filter.to_lower()) {
			result << item.clone()
		}
	}
	return result
}

// Pointer runs are evidence for possible vtables, never asserted class identities.
pub fn (s &Session) vtables() []Vtable {
	mut result := []Vtable{}
	for table in s.metadata.vtables {
		mut methods := []string{}
		for address in table.methods { methods << '0x${address:x}' }
		result << Vtable{
			address: '0x${table.address:x}'
			name:    if table.class_name.len > 0 {
				table.class_name.clone()
			} else {
				'vtable_${table.address:x}'
			}
			methods: methods
			status:  table.status.clone()
		}
	}
	if result.len > 0 { return result }
	for sec in s.img.sections {
		if sec.executable || sec.file_size < 16 || sec.name !in ['.rodata', '.rdata', '.data.rel.ro',
			'__const', '__data'] {
			continue
		}
		mut address := (sec.address + 7) & ~u64(7)
		for address >= sec.address && address - sec.address < sec.size {
			start := address
			mut methods := []string{}
			for address - sec.address < sec.size {
				pointer := s.img.read_pointer(address) or { break }
				if !s.img.is_executable(pointer) { break }
				methods << '0x${pointer:x}'
				address += 8
			}
			if methods.len >= 2 {
				result << Vtable{ address: '0x${start:x}', name: 'class_${start:x}', methods: methods }
			}
			address += 8
		}
	}
	return result
}
