// SPDX-License-Identifier: MIT
module pipeline

import math

struct MemorySearchSpan {
	start u64
	end   u64
}

struct MemoryUnitBoundary {
	address     u64
	instruction int
	data        int
}

fn add_memory_unit(mut boundaries []MemoryUnitBoundary, address u64, size u64, start u64, stop u64, instruction bool) {
	if size == 0 || address >= stop { return }
	end := address + math.min(size, stop - address)
	if end <= start { return }
	first := math.max(start, address)
	code := if instruction { 1 } else { 0 }
	data := 1 - code
	boundaries << MemoryUnitBoundary{ address: first, instruction: code, data: data }
	boundaries << MemoryUnitBoundary{ address: end, instruction: -code, data: -data }
}

// Partition candidate starting addresses so the scanner can skip entire excluded extents.
// An instruction takes precedence when a definition overlaps decoded bytes.
fn (s &Session) memory_search_spans(types &[]string, start u64, stop u64, file_offsets bool) ![]MemorySearchSpan {
	for unit in *types {
		if unit !in ['instruction', 'defined', 'undefined'] {
			return error('Code types must be instruction, defined, or undefined.')
		}
	}
	instructions := 'instruction' in *types
	defined := 'defined' in *types
	undefined := 'undefined' in *types
	if file_offsets && types.len > 0 && !undefined { return []MemorySearchSpan{} }
	if file_offsets || types.len == 0 || (instructions && defined && undefined) {
		return [MemorySearchSpan{ start: start, end: stop }]
	}
	mut boundaries := []MemoryUnitBoundary{}
	for fi in 0 .. s.program.functions.len {
		function := &s.program.functions[fi]
		for ii in 0 .. function.instructions.len {
			ins := &function.instructions[ii]
			if ins.length > 0 {
				add_memory_unit(mut boundaries, ins.address, u64(ins.length), start, stop, true)
			}
		}
	}
	if defined != undefined {
		units := s.defined_units(0, stop)!
		for _, fact in units {
			add_memory_unit(mut boundaries, fact.address, fact.size, start, stop, false)
		}
	}
	boundaries << MemoryUnitBoundary{ address: stop }
	boundaries.sort(a.address < b.address)
	mut result := []MemorySearchSpan{}
	mut current := start
	mut code_count := 0
	mut data_count := 0
	for edge in boundaries {
		if current < edge.address {
			included := if code_count > 0 {
				instructions
			} else if data_count > 0 {
				defined
			} else {
				undefined
			}
			if included {
				if result.len > 0 && result.last().end == current {
					result[result.len - 1] = MemorySearchSpan{ start: result.last().start, end: edge.address }
				} else {
					result << MemorySearchSpan{ start: current, end: edge.address }
				}
			}
			current = edge.address
		}
		code_count += edge.instruction
		data_count += edge.data
	}
	return result
}

// First span whose exclusive end is greater than the candidate address.
fn memory_span_index(spans &[]MemorySearchSpan, address u64) int {
	mut low := 0
	mut high := spans.len
	for low < high {
		middle := low + (high - low) / 2
		if (*spans)[middle].end <= address {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}
