// SPDX-License-Identifier: MIT
module pipeline

pub struct MemoryMatchContext {
pub:
	label        string @[omitempty]
	kind         string
	unit         string
	unit_address string @[omitempty]
}

struct MemoryMatchUnit {
	address u64
	kind    string
	text    string
}

// Addresses are in scan order (ascending for a page and one entry for a find).
fn memory_match_index(addresses &[]u64, address u64) int {
	mut low := 0
	mut high := addresses.len
	for low < high {
		middle := low + (high - low) / 2
		if (*addresses)[middle] < address { low = middle + 1 } else { high = middle }
	}
	return low
}

fn record_memory_match_unit(addresses &[]u64, start u64, size u64, kind &string, text &string, mut units []MemoryMatchUnit) {
	if size == 0 || start > addresses.last() || (start <= addresses[0] && size <= addresses[0] - start) {
		return
	}
	for i in memory_match_index(addresses, start) .. addresses.len {
		if (*addresses)[i] - start >= size { break }
		if units[i].kind != '' && (units[i].kind != *kind || units[i].address >= start) { continue }
		units[i] = MemoryMatchUnit{ address: start, kind: kind.clone(), text: text.clone() }
	}
}

fn (s &Session) describe_memory_matches(result &MemorySearchResults) !MemorySearchResults {
	mut addresses := []u64{cap: result.matches.len}
	for hit in result.matches {
		addresses << memory_bound_address(&hit.address, 0)!
	}
	mut labels := map[u64]string{}
	for address in addresses {
		labels[address] = ''
	}
	mut units := []MemoryMatchUnit{len: addresses.len}
	instruction := 'instruction'
	defined := 'defined'
	for fi in 0 .. s.program.functions.len {
		function := &s.program.functions[fi]
		if function.address in labels { labels[function.address] = function.name.clone() }
		for ii in 0 .. function.instructions.len {
			ins := &function.instructions[ii]
			if ins.length > 0 {
				record_memory_match_unit(&addresses, ins.address, u64(ins.length), &instruction, &ins.text, mut units)
			}
		}
	}
	for si in 0 .. s.img.symbols.len {
		symbol := &s.img.symbols[si]
		if symbol.address in labels && labels[symbol.address] == '' {
			labels[symbol.address] = symbol.name.clone()
		}
	}
	facts := s.defined_units(0, addresses.last() + 1)!
	for _, fact in facts {
		name := if fact.typ.name != '' {
			fact.typ.name.clone()
		} else {
			match fact.kind {
				'object' { 'Data object' }
				'pointer', 'ifunc-resolver' { 'Pointer slot' }
				'import' { 'Import slot' }
				else { 'Defined data' }
			}
		}
		text := '${name} · ${fact.size} ${if fact.size == 1 { 'byte' } else { 'bytes' }}'
		record_memory_match_unit(&addresses, fact.address, fact.size, &defined, &text, mut units)
	}
	mut matches := []MemoryBytes{cap: addresses.len}
	for i in 0 .. addresses.len {
		hit := &result.matches[i]
		facts_at_hit := s.annotations['global:${hit.address}'].clone()
		context := MemoryMatchContext{
			label:        if facts_at_hit.name != '' {
				facts_at_hit.name.clone()
			} else {
				labels[addresses[i]].clone()
			}
			kind:         if units[i].kind == '' { 'undefined' } else { units[i].kind.clone() }
			unit:         if units[i].kind == '' { 'Undefined data' } else { units[i].text.clone() }
			unit_address: if units[i].kind == '' { '' } else { '0x${units[i].address:x}' }
		}
		matches << MemoryBytes{ address: hit.address.clone(), hex: hit.hex.clone(), length: hit.length, value: hit.value.clone(), context: context }
	}
	return MemorySearchResults{ matches: matches, next: result.next.clone(), limit_reached: result.limit_reached }
}
