// SPDX-License-Identifier: MIT
module pipeline

import ir
import libid

fn (s &Session) debug_record_hint(typ &libid.DebugType, mut shown ir.Presentation) ?ir.TypeHint {
	if typ.kind != .pointer || !typ.forward.starts_with('struct ') || typ.spelling.count('*') != 1 {
		return none
	}
	layout := s.debug.records[typ.forward] or { return none }
	name := typ.forward.all_after('struct ')
	if s.types.named(&typ.forward) != none { return none }
	for record in shown.structures {
		if record.name == name { return none }
	}
	mut fields := []ir.PresentedField{cap: layout.fields.len}
	for field in layout.fields {
		fields << ir.PresentedField{ offset: field.offset, bits: field.typ.bits, name: field.name.clone(), typ: ir.TypeHint{ bits: field.typ.bits } }
	}
	hint := ir.TypeHint{ ...debug_type_hint(typ), structure: shown.structures.len, name: name.clone() }
	shown.structures << ir.PresentedStruct{ name: name.clone(), size: layout.size, fields: fields, source: 'DWARF layout' }
	return hint
}

fn (s &Session) apply_debug_fields(f &ir.Function, mut shown ir.Presentation) {
	mut regs := map[int]ir.TypeHint{}
	mut by_type := map[string]ir.TypeHint{}
	for i, param in shown.params {
		if param.stack || param.typ.kind != .pointer || param.typ.spelling.len == 0
			|| s.annotations['param:0x${f.address:x}:${i + 1}'].typ.len > 0 {
			continue
		}
		tag := param.typ.spelling.all_before(' *').all_before(' const').all_before(' volatile')
		if !tag.starts_with('struct ') { continue }
		typ := libid.DebugType{ kind: .pointer, bits: 64, spelling: param.typ.spelling.clone(), forward: tag.clone() }
		if cached := by_type[tag] {
			regs[param.reg] = cached.clone()
		} else if hint := s.debug_record_hint(&typ, mut shown) {
			regs[param.reg] = hint.clone()
			by_type[tag] = hint.clone()
		}
	}
	if regs.len == 0 { return }
	for id, inst in f.insts {
		if inst.op != .entry_reg { continue }
		if hint := regs[inst.reg] {
			shown.value_types[id] = hint.clone()
		}
	}
}
