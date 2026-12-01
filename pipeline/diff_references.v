// SPDX-License-Identifier: MIT
module pipeline

import discover
import image

pub struct DiffReference implements IClone {
pub:
	source           string
	target           string @[omitempty]
	slot             string @[omitempty]
	address          string
	target_address   string @[omitempty]
	slot_address     string @[omitempty]
	kind             string
	width            int @[omitempty]
	case_index       ?int
	library          string @[omitempty]
	symbol           string @[omitempty]
	version          string @[omitempty]
	ordinal          u32    @[omitempty]
	addend           i64    @[omitempty]
	function         string @[omitempty]
	function_address string @[omitempty]
	stack_offset     string @[omitempty]
	stack_area       string @[omitempty]
	register         string @[omitempty]
	entry_register   string @[omitempty]
	entry_bit        ?int
	argument_slot    ?int
	operand          ?int
pub mut:
	status string @[omitempty]
}

pub struct ReferenceDiff {
pub:
	added   int
	removed int
	changes []DiffReference
}

struct ReferenceFact {
	address      u64
	target       ?u64
	slot         ?u64
	kind         string
	width        int
	case_index   ?int
	import_index int = -1
}

struct ReferenceScan {
	origin u64
	window bool
	start  u64
	end    u64
	scope  ReferenceScope
	query  u64
mut:
	rows  map[string]DiffReference
	owner ?u64
}

fn (scan &ReferenceScan) includes(address u64) bool {
	return !scan.window || (address >= scan.origin && address - scan.origin >= scan.start
		&& address - scan.origin < scan.end)
}

fn (mut scan ReferenceScan) record(img &image.Image, fact &ReferenceFact) {
	if !scan.includes(fact.address) { return }
	if scan.scope == .from && fact.address != scan.query { return }
	if scan.scope == .to {
		target_matches := if target := fact.target { target == scan.query } else { false }
		slot_matches := if slot := fact.slot { slot == scan.query } else { false }
		if !target_matches && !slot_matches { return }
	}
	empty := image.Import{}
	imported := if fact.import_index >= 0 && fact.import_index < img.imports.len {
		&img.imports[fact.import_index]
	} else {
		&empty
	}
	row := DiffReference{
		source:           diff_address_relative(fact.address, scan.origin)
		target:           if target := fact.target {
			diff_address_relative(target, scan.origin)
		} else {
			''
		}
		slot:             if slot := fact.slot {
			diff_address_relative(slot, scan.origin)
		} else {
			''
		}
		address:          diff_address(fact.address)
		target_address:   if target := fact.target { diff_address(target) } else { '' }
		slot_address:     if slot := fact.slot { diff_address(slot) } else { '' }
		kind:             fact.kind.clone()
		width:            fact.width
		case_index:       fact.case_index
		library:          imported.library.clone()
		symbol:           imported.name.clone()
		version:          imported.version.clone()
		ordinal:          imported.ordinal
		addend:           imported.addend
		function_address: if owner := scan.owner { diff_address(owner) } else { '' }
	}
	case_index := row.case_index or { -1 }
	// Length prefixes keep arbitrary loader names out of the field delimiters.
	key := '${row.source}:${row.kind}:${row.target}:${row.slot}:${row.width}:${case_index}:${row.function_address}:${row.ordinal}:${row.addend}:${row.library.len}:${row.library}${row.symbol.len}:${row.symbol}${row.version}'
	// Shared instruction bytes can appear in multiple discovered functions.
	scan.rows[key] = row
}

fn (mut scan ReferenceScan) code_references(img &image.Image, function &discover.Function) {
	if scan.scope != .all { scan.owner = function.address }
	for reference in function.references {
		scan.record(img, &ReferenceFact{ address: reference.address, target: reference.target, kind: reference.kind.clone(), width: reference.width })
	}
	for call in function.calls {
		if call.target == 0 && call.slot == 0 && call.import_index < 0 { continue }
		scan.record(img, &ReferenceFact{
			address:      call.address
			target:       if call.target != 0 { call.target } else { none }
			slot:         if call.slot != 0 { call.slot } else { none }
			kind:         if call.tail {
				'tail-call'
			} else if call.indirect {
				'indirect-call'
			} else {
				'call'
			}
			import_index: call.import_index
		})
	}
	for block in function.blocks {
		if block.instructions.len == 0 || block.end == .tail_call { continue }
		ins := &function.instructions[block.instructions.last()]
		if ins.has_target && ins.flow in [.conditional_jump, .jump] {
			kind := if ins.flow == .conditional_jump { 'branch' } else { 'jump' }
			scan.record(img, &ReferenceFact{ address: ins.address, target: ins.target, kind: kind })
		} else if ins.flow == .indirect_jump && block.end == .jump && block.table < 0 {
			for edge in block.edges {
				scan.record(img, &ReferenceFact{ address: ins.address, target: edge.target, slot: ins.constant_memory_address(), kind: 'indirect-jump' })
			}
		}
	}
	for table in function.tables {
		if !table.bound_proven { continue }
		for index, target in table.targets {
			scan.record(img, &ReferenceFact{ address: table.jump, target: target, kind: 'switch', case_index: index })
		}
	}
}

fn (mut scan ReferenceScan) image_references(img &image.Image, program &discover.Program) {
	for function in program.functions { scan.code_references(img, &function) }
	scan.owner = none
	for pointer in img.pointers {
		kind := if pointer.ifunc { 'ifunc-resolver' } else { 'pointer' }
		scan.record(img, &ReferenceFact{ address: pointer.slot, target: pointer.target, kind: kind, width: 64 })
	}
	for index, imported in img.imports {
		if imported.slot == 0 { continue }
		scan.record(img, &ReferenceFact{ address: imported.slot, kind: 'import', width: 64, import_index: index })
	}
}

fn collect_diff_references(img &image.Image, program &discover.Program, opts DiffOptions, start u64, end u64) !map[string]DiffReference {
	mut scan := ReferenceScan{ origin: diff_origin(img, opts.relative), window: opts.window, start: start, end: end }
	if opts.references { scan.image_references(img, program) }
	if opts.stack_references { scan.stack_references(img, program)! }
	if opts.register_references { scan.register_references(img, program)! }
	return scan.rows
}

// Compare explicit references recovered from the two loaded images.
pub fn diff_references(before &image.Image, after &image.Image, opts DiffOptions) !ReferenceDiff {
	start, end := diff_window(opts)!
	settings := DiffOptions{ ...opts, references: true, instructions: false }
	result := diff_analysis(before, after, settings, start, end)!
	return result.references or { ReferenceDiff{} }
}

fn diff_reference_sets(left &map[string]DiffReference, right &map[string]DiffReference) ReferenceDiff {
	mut keys := []string{}
	for key in left.keys() {
		if key !in *right { keys << key.clone() }
	}
	for key in right.keys() {
		if key !in *left { keys << key.clone() }
	}
	keys.sort()
	mut changes := []DiffReference{cap: keys.len}
	mut removed := 0
	for key in keys {
		if key in *left {
			mut row := (*left)[key].clone()
			row.status = 'removed'
			changes << row
			removed++
		} else {
			mut row := (*right)[key].clone()
			row.status = 'added'
			changes << row
		}
	}
	return ReferenceDiff{ added: changes.len - removed, removed: removed, changes: changes }
}
