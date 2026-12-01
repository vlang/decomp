// SPDX-License-Identifier: MIT
module pipeline

import project

struct NavigationRun {
	start u64
	end   u64
	last  u64 // Start of the final code unit, or final byte for undefined ranges.
}

fn navigation_runs(mut units []NavigationRun) []NavigationRun {
	units.sort(a.start < b.start)
	mut runs := []NavigationRun{}
	for unit in units {
		if runs.len > 0 && unit.start <= runs.last().end {
			i := runs.len - 1
			run := runs[i]
			runs[i] = NavigationRun{
				start: run.start
				end:   if unit.end > run.end { unit.end } else { run.end }
				last:  unit.start
			}
		} else {
			runs << unit
		}
	}
	return runs
}

fn (s &Session) instruction_units(mut units []NavigationRun) {
	for f in s.program.functions {
		for block in f.blocks {
			for id in block.instructions {
				ins := &f.instructions[id]
				if ins.length <= 0 || u64(ins.length) > ~u64(0) - ins.address { continue }
				units << NavigationRun{ start: ins.address, end: ins.next_address(), last: ins.address }
			}
		}
	}
}

fn (s &Session) data_units(mut units []NavigationRun) ! {
	facts := s.defined_units(0, ~u64(0))!
	for address, fact in facts {
		if fact.size == 0 || fact.size > ~u64(0) - address { continue }
		units << NavigationRun{ start: address, end: address + fact.size, last: address }
	}
}

fn (s &Session) undefined_runs(occupied &[]NavigationRun) []NavigationRun {
	mut result := []NavigationRun{}
	mut index := 0
	for mapping in s.img.mappings {
		end := mapping.va + mapping.size
		mut start := mapping.va
		for index < occupied.len && occupied[index].end <= start { index++ }
		for index < occupied.len && occupied[index].start < end {
			unit := occupied[index]
			if unit.start > start {
				add_undefined_run(start, unit.start, mut result)
			}
			start = unit.end
			if start >= end { break }
			index++
		}
		if start < end { add_undefined_run(start, end, mut result) }
	}
	return result
}

fn add_undefined_run(start u64, end u64, mut runs []NavigationRun) {
	if runs.len > 0 && runs.last().end == start {
		index := runs.len - 1
		runs[index] = NavigationRun{ start: runs[index].start, end: end, last: end - 1 }
	} else {
		runs << NavigationRun{ start: start, end: end, last: end - 1 }
	}
}

fn nearest_run(runs &[]NavigationRun, address u64, forward bool) ?u64 {
	mut previous := ?u64(none)
	for run in runs {
		if forward {
			if run.start > address { return run.start }
		} else {
			if run.end > address { break }
			previous = run.last
		}
	}
	return previous
}

struct NearbyPoint {
	address u64
	name    string
}

struct NearbyPointSearch {
	origin  u64
	forward bool
mut:
	point ?NearbyPoint
}

fn (mut search NearbyPointSearch) offer(address u64, name &string) {
	if search.forward {
		if address <= search.origin { return }
		if best := search.point {
			if address >= best.address { return }
		}
	} else {
		if address >= search.origin { return }
		if best := search.point {
			if address <= best.address { return }
		}
	}
	search.point = NearbyPoint{ address: address, name: name.clone() }
}

fn (s &Session) nearby_named(origin u64, forward bool, kind &string) !NearbyPointSearch {
	mut search := NearbyPointSearch{ origin: origin, forward: forward }
	if *kind == 'bookmark' {
		if !s.has_project { return search }
		for bookmark in s.project.bookmarks()! {
			if s.img.mapping_at(bookmark.address) != none {
				search.offer(bookmark.address, &bookmark.category)
			}
		}
		return search
	}
	for f in s.program.functions {
		if s.img.mapping_at(f.address) != none { search.offer(f.address, &f.name) }
	}
	if *kind == 'label' {
		for subject in s.project.subjects() {
			if subject.kind != .global { continue }
			facts := s.annotations[subject.key()].clone()
			if facts.name != '' && s.img.mapping_at(subject.address) != none {
				search.offer(subject.address, &facts.name)
			}
		}
		for symbol in s.img.symbols {
			if symbol.name != '' && s.img.mapping_at(symbol.address) != none {
				search.offer(symbol.address, &symbol.name)
			}
		}
	}
	return search
}

// Move strictly in one direction. Within an instruction, data, or undefined
// run, skip the entire run. Backward jumps land on a unit start.
pub fn (s &Session) navigate_unit(input &string, kind &string, direction &string) !LocationMatches {
	if *direction !in ['next', 'previous'] { return error('Choose next or previous.') }
	if *kind !in ['instruction', 'data', 'undefined', 'function', 'label', 'bookmark'] {
		return error('Choose instruction, data, undefined, function, label, or bookmark.')
	}
	if input.trim_space() == '' { return error('Enter a starting address.') }
	origin := memory_bound_address(input, 0)!
	forward := *direction == 'next'
	missing := 'No ${*direction} ${*kind} from 0x${origin:x}.'
	if *kind in ['function', 'label', 'bookmark'] {
		search := s.nearby_named(origin, forward, kind)!
		point := search.point or { return error(missing) }
		return LocationMatches{ matches: [s.location_at(point.address, &point.name)!], total: 1 }
	}
	mut units := []NavigationRun{}
	if *kind != 'data' { s.instruction_units(mut units) }
	if *kind != 'instruction' { s.data_units(mut units)! }
	mut runs := navigation_runs(mut units)
	if *kind == 'undefined' { runs = s.undefined_runs(&runs) }
	address := nearest_run(&runs, origin, forward) or { return error(missing) }
	location := if *kind == 'instruction' {
		empty := ''
		s.location_at(address, &empty)!
	} else {
		LocationMatch{ address: '0x${address:x}' }
	}
	return LocationMatches{ matches: [location], total: 1 }
}
