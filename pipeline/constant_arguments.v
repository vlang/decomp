// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// Library constants are contextual: a shared IR literal can name different
// flags at two calls, so the spelling belongs to the argument, not the value.
module pipeline

import analysis
import ir

fn (s &Session) library_argument_constant(f &ir.Function, call &analysis.CallArguments, parameter int, arg &analysis.Argument, prepared &Prepared, mut shown ir.Presentation) string {
	if arg.unread || arg.value < 0 || arg.value >= f.insts.len { return '' }
	if proto := call_prototype(f, call, prepared) {
		if proto.asserted { return '' }
	}
	mut target := call.target
	if !call.tail && call.call >= 0 && call.call < f.insts.len {
		site := &f.calls[int(f.insts[call.call].imm)]
		if site.slot in prepared.inputs.prototype_indices { target = site.slot }
	} else if call.tail && call.block >= 0 && call.block < f.blocks.len {
		site_id := f.blocks[call.block].term.site
		if site_id >= 0 && site_id < f.calls.len && f.calls[site_id].slot in prepared.inputs.prototype_indices {
			target = f.calls[site_id].slot
		}
	}
	index := prepared.inputs.prototype_indices[target] or { return '' }
	prototype := &s.library.prototypes[index]
	if parameter >= prototype.params.len && !prototype.variadic { return '' }
	value := f.resolve_value(arg.value)
	if value < 0 || value >= f.insts.len || f.insts[value].op != .constant { return '' }
	bits := if arg.bits > 0 {
		arg.bits
	} else if parameter < prototype.params.len {
		prototype.params[parameter].typ.bits
	} else {
		f.insts[value].bits
	}
	if bits <= 0 || bits > 64 { return '' }
	text := s.library.constant_expression(&prototype.name, parameter, f.insts[value].imm, bits) or { return '' }
	// Definitions retain the selected target ABI even when its headers are not
	// installed on the host. Do not define numeric residue or octal spellings.
	for word in text.split(' | ') {
		if word.len == 0 || !(word[0].is_letter() || word[0] == `_`) { continue }
		if constant := s.library.constant(&word) {
			shown.named_constants[word.clone()] = constant.lo
		}
	}
	return text
}
