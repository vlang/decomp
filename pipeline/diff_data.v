// SPDX-License-Identifier: MIT
module pipeline

import image
import project

pub struct DiffDataUnit implements IClone {
pub:
	address    string
	kind       string
	size       u64
	type_name  string @[json: 'type'; omitempty]
	underlying string @[omitempty]
	alignment  u64    @[omitempty]
}

pub struct DataUnitChange implements IClone {
pub:
	start          string
	status         string
	before         ?DiffDataUnit @[json_null]
	after          ?DiffDataUnit @[json_null]
	layout_changed bool          @[omitempty]
}

pub struct DataUnitDiff {
pub:
	added   int
	removed int
	changed int
	changes []DataUnitChange
}

struct DataTypeLayout implements IClone {
	text       string
	name       string
	underlying string
	size       u64
	alignment  u64
}

struct DataUnitFact implements IClone {
	address u64
	size    u64
	kind    string
	typ     DataTypeLayout
}

struct DataDefinitions {
	units map[u64]DataUnitFact
	types project.TypeLibrary
}

fn collect_loader_data(img &image.Image, origin u64, end u64, mut units map[u64]DataUnitFact) {
	mut extents := map[u64]GlobalExtent{}
	for symbol in img.symbols {
		if symbol.kind != .object || symbol.size == 0 || symbol.address < origin
			|| symbol.address - origin >= end {
			continue
		}
		previous := extents[symbol.address]
		extents[symbol.address] = previous.including(symbol.size)
	}
	for address, extent in extents {
		size := known_global_extent(img, address, extent)
		if size > 0 {
			units[address - origin] = DataUnitFact{ address: address, size: size, kind: 'object' }
		}
	}
	for pointer in img.pointers {
		kind := if pointer.ifunc { 'ifunc-resolver' } else { 'pointer' }
		record_data_slot(img, origin, end, pointer.slot, &kind, mut units)
	}
	for imported in img.imports {
		if imported.slot == 0 { continue }
		kind := 'import'
		record_data_slot(img, origin, end, imported.slot, &kind, mut units)
	}
}

fn record_data_slot(img &image.Image, origin u64, end u64, address u64, kind &string, mut units map[u64]DataUnitFact) {
	if address < origin || address - origin >= end { return }
	if known_global_extent(img, address, GlobalExtent{ size: 8 }) == 0 { return }
	units[address - origin] = DataUnitFact{ address: address, size: 8, kind: kind.clone() }
}

fn resolve_data_type(text &string, types &project.TypeLibrary) !DataTypeLayout {
	parsed := project.parse_type(text, types)!
	size, alignment := parsed.types.size_align(parsed.type_id)!
	return DataTypeLayout{
		text:       text.clone()
		name:       parsed.type_name.clone()
		underlying: parsed.types.spell(parsed.types.strip(parsed.type_id))
		size:       size
		alignment:  alignment
	}
}

fn collect_project_data(img &image.Image, p &project.Project, types &project.TypeLibrary, origin u64, end u64, mut units map[u64]DataUnitFact) ! {
	facts := p.effective()
	subjects := p.subjects()
	collect_typed_data(img, &subjects, &facts, types, origin, end, mut units)!
}

fn collect_typed_data(img &image.Image, subjects &[]project.Subject, facts &map[string]project.Facts, types &project.TypeLibrary, origin u64, end u64, mut units map[u64]DataUnitFact) ! {
	mut layouts := map[string]DataTypeLayout{}
	for subject in *subjects {
		if subject.kind != .global || subject.address < origin || subject.address - origin >= end {
			continue
		}
		f := facts[subject.key()].clone()
		if f.typ.len == 0 { continue }
		if f.typ !in layouts { layouts[f.typ.clone()] = resolve_data_type(&f.typ, types)! }
		layout := layouts[f.typ].clone()
		if known_global_extent(img, subject.address, GlobalExtent{ size: layout.size }) == 0 {
			continue
		}
		units[subject.address - origin] = DataUnitFact{
			address: subject.address
			size:    layout.size
			kind:    'project'
			typ:     layout
		}
	}
}

fn data_definitions(img &image.Image, p &project.Project, origin u64, end u64, with_projects bool) !DataDefinitions {
	mut units := map[u64]DataUnitFact{}
	collect_loader_data(img, origin, end, mut units)
	types := if with_projects {
		p.bound_types_for_target(image_project_abi(img)) or { return error('${p.path}: ${err.msg()}') }
	} else {
		project.TypeLibrary{}
	}
	if with_projects { collect_project_data(img, p, &types, origin, end, mut units)! }
	return DataDefinitions{ units: units, types: types }
}

fn (fact &DataUnitFact) view() ?DiffDataUnit {
	if fact.size == 0 { return none }
	return DiffDataUnit{
		address:    diff_address(fact.address)
		kind:       fact.kind.clone()
		size:       fact.size
		type_name:  fact.typ.name.clone()
		underlying: fact.typ.underlying.clone()
		alignment:  fact.typ.alignment
	}
}

fn diff_data_sets(left &DataDefinitions, right &DataDefinitions, start u64) DataUnitDiff {
	mut keys := left.units.keys()
	for key in right.units.keys() {
		if key !in left.units { keys << key }
	}
	keys.sort()
	mut added := 0
	mut removed := 0
	mut changes := []DataUnitChange{}
	mut type_changes := map[string]bool{}
	for key in keys {
		a := left.units[key].clone()
		b := right.units[key].clone()
		if key < start && a.size <= start - key && b.size <= start - key { continue }
		mut layout_changed := false
		status := if a.size == 0 {
			added++
			'added'
		} else if b.size == 0 {
			removed++
			'removed'
		} else {
			if a.kind == 'project' && b.kind == 'project' {
				pair := '${a.typ.text.len}:${a.typ.text}${b.typ.text}'
				if pair !in type_changes {
					type_changes[pair] = !project.same_annotation_types(&a.typ.text, &b.typ.text, &left.types, &right.types)
				}
				layout_changed = type_changes[pair]
			}
			if a.kind == b.kind && a.size == b.size && a.typ.name == b.typ.name && !layout_changed {
				continue
			}
			'changed'
		}
		changes << DataUnitChange{
			start:          diff_address(key)
			status:         status
			before:         a.view()
			after:          b.view()
			layout_changed: layout_changed
		}
	}
	return DataUnitDiff{ added: added, removed: removed, changed: changes.len - added - removed, changes: changes }
}

fn compare_data_units(before &image.Image, after &image.Image, left_project &project.Project, right_project &project.Project, opts DiffOptions, with_projects bool) !DataUnitDiff {
	start, end := diff_window(opts)!
	left := data_definitions(before, left_project, diff_origin(before, opts.relative), end, with_projects)!
	right := data_definitions(after, right_project, diff_origin(after, opts.relative), end, with_projects)!
	return diff_data_sets(&left, &right, start)
}

pub fn diff_data(before &image.Image, after &image.Image, opts DiffOptions) !DataUnitDiff {
	empty := project.Project{}
	return compare_data_units(before, after, &empty, &empty, opts, false)
}

pub fn diff_project_data(before &image.Image, after &image.Image, left &project.Project, right &project.Project, opts DiffOptions) !DataUnitDiff {
	if !left.verified || !right.verified { return error('data diff requires verified projects') }
	return compare_data_units(before, after, left, right, opts, true)
}
