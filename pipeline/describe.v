// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-pipeline/describe.rs: owned facts beside the decompiled text.
module pipeline

import analysis
import dataindex
import ir
import json2
import project
import strings

pub struct NameReplacement implements IClone {
pub:
	name   string
	source string
}

pub struct DescribedParameter implements IClone {
pub:
	position      int
	name          string
	location      string
	status        string
	typ           string @[json: 'type']
	name_override string @[omitempty]
	type_override string @[omitempty]
}

pub struct DescribedParameterList implements IClone {
pub:
	status       string
	also_read    []string
	also_read_by []string
}

pub struct DescribedResult implements IClone {
pub:
	location  ?string @[json_null]
	locations []string
	void_     bool @[json: 'void']
	status    string
	typ       string @[json: 'type']
}

pub struct DescribedFrameSlot implements IClone {
pub:
	offset        string
	base          int
	size          int
	kind          string
	area          string
	outgoing      bool
	name          string @[omitempty]
	name_override string @[omitempty]
	can_rename    bool
}

pub struct DescribedSignature implements IClone {
pub:
	text        string
	source      string
	params      []DescribedParameter
	params_list DescribedParameterList
	result      ?DescribedResult @[json_null]
}

pub struct DescribedUnwind implements IClone {
pub:
	format         string
	prologue_bytes u32
	epilogues      []string
	parent         ?string @[omitempty]
	handler        ?string @[omitempty]
}

pub struct DescribedCall implements IClone {
pub:
	site    ?string
	kind    string
	address ?string
	name    ?string @[json_null]
	tail    bool
}

pub struct DescribedString implements IClone {
pub:
	address string
	text    string
}

pub struct DescribedGlobal implements IClone {
pub:
	address     string
	name        string
	name_source string
	kinds       []string
	comment     ?string
}

pub struct DescribedClass implements IClone {
pub:
	role  string
	class string
	table ?int
	slot  ?int
}

pub struct DescribedLine implements IClone {
pub:
	address string
	comment string
}

pub struct DescribedAssertion implements IClone {
pub:
	subject string
	facts   project.Facts
}

pub struct DescribedProject implements IClone {
pub:
	name          ?string
	sig           ?string
	comment       ?string @[json_null]
	line_comments []DescribedLine
	notes         []string
	assertions    []DescribedAssertion
}

pub struct DescribedDiagnostic implements IClone {
pub:
	severity string
	code     string
	message  string
	address  ?string @[json_null]
}

pub struct DecompileDescription implements IClone {
pub mut:
	address         string
	name            string
	c_name          string
	demangled       ?string @[json_null]
	name_source     ?string @[json_null]
	replaces        ?NameReplacement
	state           string = 'ok'
	size            u64
	instructions    int
	signature       DescribedSignature
	frame_slots     []DescribedFrameSlot     @[omitempty]
	debug_variables []DescribedDebugVariable @[omitempty]
	unwind          ?DescribedUnwind         @[omitempty]
	callees         []DescribedCall
	callers         []DescribedCall
	strings         []DescribedString
	globals         []DescribedGlobal
	classes         []DescribedClass
	project         DescribedProject
	diagnostics     []DescribedDiagnostic
	assumptions     []string @[omitempty]
}

fn (s &Session) describe_unwind(address u64) ?DescribedUnwind {
	record := s.img.arm64_unwind_summary(address)?
	return DescribedUnwind{
		format:         record.format.clone()
		prologue_bytes: record.prologue_bytes
		epilogues:      record.epilogues.map('0x${it:x}')
		parent:         if record.parent == 0 { none } else { ?string('0x${record.parent:x}') }
		handler:        if record.handler == 0 { none } else { ?string('0x${record.handler:x}') }
	}
}

fn described_text(text &string) ?string {
	if text.len == 0 { return none }
	return text.clone()
}

fn described_source(source &string) ?string {
	if *source in ['user', 'symbol', 'export', 'import', 'pdb', 'dwarf'] { return source.clone() }
	if source.starts_with('libsig:') { return 'library' }
	if source.starts_with('reporter') || source.starts_with('string') { return 'string' }
	if source.starts_with('registration') || source.starts_with('table') { return 'table' }
	if *source in ['class', 'vtable'] { return 'vtable' }
	return none
}

fn described_location(parameter &ir.PresentedParameter) string {
	if !parameter.stack { return ir.register_name(parameter.reg) }
	if parameter.offset < 0 { return 'stack-0x${u64(-(parameter.offset + 1)) + 1:x}' }
	return 'stack+0x${u64(parameter.offset):x}'
}

fn described_result(shown &ir.Presentation, asserted bool) ?DescribedResult {
	if shown.result_reg < 0 && shown.result_regs.len == 0 && shown.result.kind != .void_ {
		return none
	}
	mut locations := []string{}
	for reg in shown.result_regs { if reg >= 0 { locations << ir.register_name(reg) } }
	if locations.len == 0 && shown.result_reg >= 0 && shown.result.kind != .void_ {
		locations << ir.register_name(shown.result_reg)
	}
	mut location := ?string(none)
	if locations.len > 0 { location = locations[0].clone() }
	return DescribedResult{
		location:  location
		locations: locations
		void_:     shown.result.kind == .void_
		status:    if asserted {
			'asserted'
		} else if shown.result_likely {
			'likely'
		} else {
			'proven'
		}
		typ:       if shown.result_regs.len > 1 {
			ir.packed_result_type(shown.result_regs.len)
		} else {
			shown.result.declaration()
		}
	}
}

fn (s &Session) describe_signature(f &ir.Function, iface &analysis.FunctionInterface, shown &ir.Presentation) DescribedSignature {
	annotation := s.annotations['func:0x${f.address:x}'].clone()
	analysis_asserted := iface.params_evidence == .asserted || (iface.result.from_prototype && iface.result.shape.evidence == .asserted)
	asserted := annotation.sig.len > 0 || analysis_asserted
	mut params := []DescribedParameter{}
	for index, parameter in shown.params {
		local := if asserted {
			project.Facts{}
		} else {
			s.annotations['param:0x${f.address:x}:${index + 1}'].clone()
		}
		status := if asserted || local.name.len > 0 || local.typ.len > 0 {
			'asserted'
		} else if parameter.likely {
			'likely'
		} else {
			'proven'
		}
		params << DescribedParameter{ position: index + 1, name: parameter.name.clone(), location: described_location(&parameter), status: status, typ: parameter.typ.declaration(), name_override: local.name.clone(), type_override: local.typ.clone() }
	}
	mut extra := []string{}
	for reg in iface.params_extra.registers() { extra << ir.register_name(reg) }
	mut why := []string{}
	for index, text in ['indirect call', 'call without a summary', 'tail call', 'unresolved jump',
		'other'] {
		if iface.params_extra_why & (u8(1) << index) != 0 { why << text.clone() }
	}
	list_status := if asserted {
		'asserted'
	} else if extra.len > 0 {
		'at least these'
	} else if iface.params_evidence == .likely {
		'likely'
	} else {
		'complete'
	}
	return DescribedSignature{
		text:        ir.signature(f, shown)
		source:      if analysis_asserted && annotation.sig.len == 0 {
			'analysis override'
		} else if asserted {
			'project'
		} else if shown.debug_signature.len > 0 {
			shown.debug_signature.clone()
		} else {
			'analysis'
		}
		params:      params
		params_list: DescribedParameterList{ status: list_status, also_read: extra, also_read_by: why }
		result:      described_result(shown, asserted || iface.result.shape.evidence == .asserted)
	}
}

fn (s &Session) describe_frame_slots(f &ir.Function, frame &analysis.FrameInfo, shown &ir.Presentation) []DescribedFrameSlot {
	if frame.slots.len == 0 { return [] }
	mut addresses := map[i64]bool{}
	for id, value in frame.addresses {
		if id >= f.insts.len { break }
		if frame_alias_address(&f.insts[id], value) { addresses[value.offset] = true }
	}
	mut aliases := map[i64]string{}
	for alias in shown.frame_aliases {
		if alias.offset in aliases && aliases[alias.offset] != alias.name {
			// Several lexical lifetimes can occupy the same physical bytes.
			aliases[alias.offset] = ''
		} else {
			aliases[alias.offset] = alias.name.clone()
		}
	}
	mut rows := []DescribedFrameSlot{cap: frame.slots.len}
	for slot in frame.slots {
		offset := project.signed_hex(slot.offset)
		mut name := ''
		mut name_override := ''
		if slot.base == 0 {
			name = aliases[slot.offset].clone()
			name_override = s.annotations['frame:0x${f.address:x}:${offset}'].name.clone()
		}
		rows << DescribedFrameSlot{
			offset:        offset
			base:          slot.base
			size:          slot.size
			kind:          slot.kind.str()
			area:          slot.area.str()
			outgoing:      slot.outgoing
			name:          name
			name_override: name_override
			can_rename:    slot.base == 0 && slot.area == .local && slot.kind in [
				.memory,
				.promoted,
			] && !slot.outgoing && slot.offset > -i64(4294967296) && slot.offset in addresses
		}
	}
	return rows
}

fn (s &Session) describe_calls(index int, mut description DecompileDescription) {
	graph := &s.program.functions[index]
	mut tails := map[u64]bool{}
	for call in graph.calls {
		site := '0x${call.address:x}'
		mut import_index := call.import_index
		if import_index < 0 {
			// finalize also resolves calls through a named import thunk.
			mut left := 0
			mut right := s.program.import_sites.len
			for left < right {
				middle := left + (right - left) / 2
				if s.program.import_sites[middle].address < call.address {
					left = middle + 1
				} else {
					right = middle
				}
			}
			if left < s.program.import_sites.len && s.program.import_sites[left].address == call.address {
				import_index = s.program.import_sites[left].import_index
			}
		}
		if import_index >= 0 && import_index < s.img.imports.len {
			imported := &s.img.imports[import_index]
			name := if imported.name.len > 0 {
				imported.name.clone()
			} else {
				'ordinal_${imported.ordinal}'
			}
			description.callees << DescribedCall{ site: site, kind: 'import', name: name, tail: call.tail }
			continue
		}
		if call.target == 0 {
			description.callees << DescribedCall{
				site: site
				kind: if call.tail {
					'indirect-tail'
				} else {
					'indirect'
				}
				tail: call.tail
			}
			continue
		}
		mut name := ?string(none)
		if callee := s.program.function_at(call.target) {
			name = s.program.functions[callee].name.clone()
		}
		description.callees << DescribedCall{
			site:    site
			kind:    if call.tail {
				'tail'
			} else {
				'call'
			}
			address: '0x${call.target:x}'
			name:    name
			tail:    call.tail
		}
		if call.tail { tails[call.target] = true }
	}
	mut callers := map[int]bool{}
	for edge in s.program.call_edges {
		if edge.caller == index && edge.tail && edge.callee >= 0 && edge.callee < s.program.functions.len {
			callee := &s.program.functions[edge.callee]
			if callee.address !in tails {
				description.callees << DescribedCall{ kind: 'tail', address: '0x${callee.address:x}', name: callee.name.clone(), tail: true }
				tails[callee.address] = true
			}
		}
		if edge.callee != index || edge.caller in callers || edge.caller < 0 || edge.caller >= s.program.functions.len {
			continue
		}
		callers[edge.caller] = true
		caller := &s.program.functions[edge.caller]
		description.callers << DescribedCall{ kind: if edge.tail { 'tail' } else { 'call' }, address: '0x${caller.address:x}', name: caller.name.clone(), tail: edge.tail }
	}
}

fn (s &Session) describe_data(index int, prepared &Prepared, mut description DecompileDescription) {
	if index < 0 || index >= prepared.data_uses.len { return }
	for use in prepared.data_uses[index] {
		found := dataindex.classify_use(&s.img, &prepared.data_uses[index], use)
		if found.kind == .string_ {
			span := s.img.file_span(use.va) or { continue }
			if found.string_entry.len > span.size { continue }
			text := dataindex.text(&s.img.data[span.offset..span.offset + found.string_entry.len], found.string_entry.encoding)
			description.strings << DescribedString{ address: '0x${use.va:x}', text: text }
			continue
		}
		if found.kind != .global_ { continue }
		if _ := s.program.function_at(use.va) { continue }
		annotation := s.annotations['global:0x${use.va:x}'].clone()
		mut source := 'address'
		if annotation.name.len > 0 {
			source = 'user'
		} else {
			for symbol in s.img.symbols {
				if symbol.address == use.va && symbol.kind == .object && symbol.name.len > 0 {
					source = 'symbol'
					break
				}
			}
		}
		printed := if chosen := prepared.names.globals[found.global.va] {
			chosen.clone()
		} else {
			s.global_name(found.global.va)
		}
		description.globals << DescribedGlobal{ address: '0x${use.va:x}', name: printed, name_source: source, kinds: dataindex.kind_names(use.kinds), comment: described_text(&annotation.comment) }
	}
}

fn (s &Session) describe_classes(address u64, mut description DecompileDescription) {
	for role in s.metadata.roles {
		if role.function != address || role.class < 0 || role.class >= s.metadata.classes.len {
			continue
		}
		name := s.metadata.classes[role.class].name.clone()
		if role.kind == .slot {
			description.classes << DescribedClass{ role: 'slot', class: name, table: role.table, slot: role.slot }
		} else if role.structor >= 0 && role.structor < s.metadata.structors.len {
			description.classes << DescribedClass{ role: s.metadata.structors[role.structor].kind.str(), class: name }
		}
	}
}

fn (s &Session) describe_project(index int, f &ir.Function, prepared &Prepared) DescribedProject {
	graph := &s.program.functions[index]
	function := s.annotations['func:0x${graph.address:x}'].clone()
	mut lines := []DescribedLine{}
	mut subjects := map[string]bool{}
	subjects['func:0x${graph.address:x}'] = true
	for instruction in graph.instructions {
		key := 'line:0x${instruction.address:x}'
		subjects[key] = true
		if annotation := s.annotations[key] {
			if annotation.comment.len > 0 {
				lines << DescribedLine{ address: '0x${instruction.address:x}', comment: annotation.comment.clone() }
			}
		}
	}
	lines.sort(a.address < b.address)
	if index < prepared.data_uses.len {
		for use in prepared.data_uses[index] { subjects['global:0x${use.va:x}'] = true }
	}
	mut assertions := []DescribedAssertion{}
	for subject in s.project.subjects() {
		key := subject.key()
		if key !in subjects && !(subject.kind in [.param, .frame] && subject.address == graph.address) {
			continue
		}
		if fact := s.annotations[key] {
			assertions << DescribedAssertion{ subject: key.clone(), facts: fact.clone() }
		}
	}
	assertions.sort(a.subject < b.subject)
	mut notes := []string{}
	if s.has_project && !s.project.verified {
		notes << 'project binary fingerprint is unverified (--force)'
	}
	if function.sig.len > 0 {
		if signature := project.validate_signature(&function.sig, &s.types) {
			placed := place_signature(&signature.types, &signature, f.abi)
			for parameter in placed.unplaced {
				notes << 'signature parameter not representable: ${parameter}'
			}
		}
	}
	return DescribedProject{ name: described_text(&function.name), sig: described_text(&function.sig), comment: described_text(&function.comment), line_comments: lines, notes: notes, assertions: assertions }
}

fn described_diagnostic(message &string, code string, address u64) DescribedDiagnostic {
	return DescribedDiagnostic{
		severity: 'warning'
		code:     code
		message:  message.clone()
		address:  if address > 0 {
			?string('0x${address:x}')
		} else {
			?string(none)
		}
	}
}

fn (s &Session) describe(index int, analyzed &Analyzed, prepared &Prepared, supplied &ir.Presentation, shown &ir.Presentation, messages &[]string) DecompileDescription {
	graph := &s.program.functions[index]
	f := &analyzed.function
	mut description := DecompileDescription{
		address:         '0x${graph.address:x}'
		name:            graph.name.clone()
		c_name:          if shown.function_name.len > 0 {
			ir.identifier(&shown.function_name)
		} else {
			ir.identifier(&f.name)
		}
		name_source:     described_source(&graph.source)
		size:            graph.size
		instructions:    graph.instructions.len
		signature:       s.describe_signature(f, &analyzed.facts.interface, shown)
		frame_slots:     s.describe_frame_slots(f, &analyzed.facts.frame, shown)
		debug_variables: s.describe_debug_variables(f.address)
		unwind:          s.describe_unwind(f.address)
		project:         s.describe_project(index, f, prepared)
		assumptions:     s.analysis_assumptions()
	}
	if description.name_source != none { description.demangled = described_text(&graph.demangled) }
	if old := s.name_replacements[graph.address] { description.replaces = old.clone() }
	s.describe_calls(index, mut description)
	s.describe_data(index, prepared, mut description)
	s.describe_classes(graph.address, mut description)
	for message in *messages {
		description.diagnostics << described_diagnostic(&message, 'Analysis', graph.address)
	}
	for message in s.program.diagnostics {
		description.diagnostics << described_diagnostic(&message, 'Discovery', 0)
	}
	for message in analyzed.facts.frame.diagnostics {
		description.diagnostics << described_diagnostic(&message, 'Frame', graph.address)
	}
	for message in analyzed.facts.interface.notes {
		description.diagnostics << described_diagnostic(&message, 'Interface', graph.address)
	}
	if analyzed.facts.interface.check.len > 0 {
		description.diagnostics << described_diagnostic(&analyzed.facts.interface.check, 'Contract', graph.address)
	}
	for message in prepared.notes {
		description.diagnostics << described_diagnostic(&message, 'Preparation', 0)
	}
	for instruction in f.insts {
		if instruction.op == .unknown && int(instruction.imm) < f.effects.len {
			message := 'unsupported instruction remains explicit: ${f.effects[int(instruction.imm)].name}'
			description.diagnostics << described_diagnostic(&message, 'IncompleteSemantics', instruction.address)
		}
	}
	for message in analyzed.verification.skip_reasons {
		description.diagnostics << described_diagnostic(&message, 'VerificationSkipped', graph.address)
	}
	mut withdrawn := supplied.result_likely && !shown.result_likely
	for key, call in supplied.calls {
		if !call.likely && !call.open && !call.args.any(it.likely_width) { continue }
		if after := shown.calls[key] {
			if !after.likely && !after.open && !after.args.any(it.likely_width) { withdrawn = true }
		}
	}
	if withdrawn {
		description.state = 'likely-withdrawn'
		message := 'likely presentation choices were withdrawn to retain computation'
		description.diagnostics << described_diagnostic(&message, 'LikelyWithdrawn', graph.address)
	}
	if !analyzed.verification.contract_valid || !analyzed.verification.structural || !analyzed.verification.ast_structural {
		description.state = 'verify-failed'
	}
	return description.clone()
}

// json preserves the existing native verification/facts payload alongside the
// source-compatible structured description, whose diagnostics have stable codes.
pub fn (result &Result) json() string {
	mut out := strings.new_builder(result.text.len + 2048)
	result.write_json_fields(mut out)
	out.write_string(',"text":')
	out.write_string(json2.encode(result.text.clone()))
	out.write_u8(`}`)
	return out.str()
}

fn (result &Result) write_json_fields(mut out strings.Builder) {
	fields := json2.encode(result.description.clone())
	out.write_string(fields[..fields.len - 1])
	out.write_string(',"unknown_effects":${result.unknown_effects},"structurally_valid":${result.structurally_valid},"verification":')
	out.write_string(json2.encode(result.verification.clone()))
	out.write_string(',"facts":')
	out.write_string(json2.encode(result.facts.clone()))
	out.write_string(',"diagnostic_messages":')
	out.write_string(json2.encode(result.diagnostics.clone()))
}

// page_json paginates UTF-8 text only. Structured fields retain their complete
// meaning on every page, including a declaration that lies outside that page.
pub fn (result &Result) page_json(offset int, max_bytes int) !string {
	if offset < 0 || offset > result.text.len || max_bytes < 1 || max_bytes > 2000000 {
		return error('invalid text offset or max_bytes')
	}
	if offset < result.text.len && result.text[offset] & 0xc0 == 0x80 {
		return error('offset splits a UTF-8 character')
	}
	mut end := if offset + max_bytes < result.text.len {
		offset + max_bytes
	} else {
		result.text.len
	}
	for end > offset && end < result.text.len && result.text[end] & 0xc0 == 0x80 { end-- }
	if end == offset && end < result.text.len {
		return error('max_bytes cannot fit the next UTF-8 character')
	}
	mut out := strings.new_builder(end - offset + 2048)
	result.write_json_fields(mut out)
	out.write_string(',"text":')
	out.write_string(json2.encode(result.text[offset..end].clone()))
	out.write_string(',"truncated":${end < result.text.len},"next_offset":')
	out.write_string(if end < result.text.len { end.str() } else { 'null' })
	out.write_u8(`}`)
	return out.str()
}
