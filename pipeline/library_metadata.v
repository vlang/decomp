// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-pipeline/resolver.rs: name-only prototypes, record types and runtime helpers.
module pipeline

import analysis
import ir
import libdata

fn (s &Session) static_library_prototypes(mut own map[u64]int, mut recognised map[u64]int) {
	mut entries := map[u64]bool{}
	for i in 0 .. s.program.functions.len {
		function := &s.program.functions[i]
		if !function.import_thunk { entries[function.address] = true }
	}
	mut conflicting := map[u64]bool{}
	for symbol in s.img.symbols {
		if symbol.address !in entries || symbol.binding == 'local' { continue }
		index := s.library.lookup_c_index(&symbol.name) or { continue }
		if old := own[symbol.address] {
			if old != index { conflicting[symbol.address] = true }
		} else {
			own[symbol.address] = index
		}
	}
	for symbol in s.img.exports {
		if symbol.address !in entries || symbol.forwarder.len > 0 { continue }
		index := s.library.lookup_c_index(&symbol.name) or { continue }
		if old := own[symbol.address] {
			if old != index { conflicting[symbol.address] = true }
		} else {
			own[symbol.address] = index
		}
	}
	for address, _ in conflicting { own.delete(address) }
	if !s.has_recognition { return }
	for index in 0 .. s.program.functions.len {
		function := &s.program.functions[index]
		if function.import_thunk || function.address in own || !function.source.starts_with('libsig:') {
			continue
		}
		name := s.recognition.name(index) or { continue }
		if prototype := s.library.lookup_c_index(&name.name) {
			recognised[function.address] = prototype
		}
	}
}

fn (s &Session) library_records(prototype_ids &map[int]bool, mut inputs AnalysisInputs) map[int]int {
	mut wanted := map[int]bool{}
	for index, _ in *prototype_ids {
		if index < 0 || index >= s.library.prototypes.len { continue }
		prototype := &s.library.prototypes[index]
		if record := s.library.pointee_record(&prototype.return_type) { wanted[record] = true }
		for param in prototype.params {
			if record := s.library.pointee_record(&param.typ) { wanted[record] = true }
		}
	}
	mut order := wanted.keys()
	order.sort()
	mut indices := map[int]int{}
	for index in order {
		record := &s.library.records[index]
		if record.size == 0 { continue }
		mut fields := []analysis.TypeRecordField{}
		for field in record.fields {
			bits := if field.typ.kind == .pointer {
				64
			} else if field.typ.kind in [.integer, .floating] {
				field.typ.bits
			} else {
				0
			}
			fields << analysis.TypeRecordField{ name: field.name.clone(), offset: field.offset, bits: bits }
		}
		indices[index] = inputs.records.len
		inputs.records << analysis.LibraryRecord{ name: record.name.clone(), size: record.size, fields: fields }
	}
	return indices
}

fn recognised_agrees(proto &analysis.Prototype, summary analysis.FunctionContract, abi ir.Abi) bool {
	if !summary.known || proto.variadic || summary.params.variadic || summary.params.stack_slots > 0 {
		return false
	}
	mut declared := u16(0)
	for param in proto.params {
		if param.loc.kind != .register { return false }
		slot := analysis.argument_slot(abi, param.loc.reg)
		if slot < 0 || slot >= 16 { return false }
		declared |= u16(1) << slot
	}
	return summary.params.present & ~declared == 0 && declared & ~(summary.params.present | summary.params.extra) == 0
}

// Recognised code supplies types only after its actual parameter shape agrees.
// Its machine read/write contract and noreturn status are never replaced.
fn (s &Session) recognised_types(mut prepared Prepared) {
	abi := image_abi(&s.img)
	for address, declared in prepared.inputs.recognised {
		index := prepared.inputs.function_indices[address] or { continue }
		if index >= prepared.contracts.len || !recognised_agrees(&declared.prototype, prepared.contracts[index], abi) {
			continue
		}
		prepared.inputs.prototype_types[address] = declared.types.clone()
	}
}

fn runtime_helper(name &string, abi ir.Abi) ?analysis.Prototype {
	// The custom x86 helper contracts are not ARM64 calling conventions.
	if abi.is_arm64() && *name != '__stack_chk_fail' { return none }
	mut registers := []int{}
	mut destroyed := []int{}
	mut noreturn := false
	match *name {
		'__chkstk', '___chkstk_ms', '__chkstk_ms', '_alloca_probe', '__alloca_probe' {
			registers = [0]
			destroyed = [10, 11]
		}
		'__security_check_cookie' {
			registers = [1]
			destroyed = [1]
		}
		'__stack_chk_fail' { noreturn = true }
		else { return none }
	}
	mut reads := analysis.RegisterSet{}
	mut clobbers := analysis.RegisterSet{}
	mut params := []analysis.ProtoParam{}
	argument_registers := ir.argument_registers(abi)
	for reg in registers {
		reads.insert(reg)
		if reg in argument_registers {
			params << analysis.ProtoParam{ loc: analysis.Location{ reg: reg }, bits: 64 }
		}
	}
	for reg in destroyed { clobbers.insert(reg) }
	for reg in ir.caller_saved_registers(abi) {
		if ir.is_arithmetic_flag(reg) { clobbers.insert(reg) }
	}
	if noreturn {
		for reg in ir.caller_saved_registers(abi) { clobbers.insert(reg) }
	}
	return analysis.Prototype{ name: name.clone(), params: params, result: analysis.ResultShape{ kind: .void_, evidence: .likely }, noreturn: noreturn, lifted: true, reads: reads, clobbers: clobbers, evidence: .likely }
}

fn (s &Session) runtime_helpers(mut inputs AnalysisInputs) {
	abi := image_abi(&s.img)
	for imported in s.img.imports {
		name := imported.name.trim_string_left('__imp_').all_before('@')
		if helper := runtime_helper(&name, abi) {
			if imported.slot != 0 {
				inputs.helper_targets[imported.slot] = true
				inputs.prototypes[imported.slot] = helper.clone()
				inputs.prototype_types.delete(imported.slot)
				inputs.prototype_indices.delete(imported.slot)
			}
			if imported.stub != 0 {
				inputs.helper_targets[imported.stub] = true
				inputs.prototypes[imported.stub] = helper.clone()
				inputs.prototype_types.delete(imported.stub)
				inputs.prototype_indices.delete(imported.stub)
			}
		}
	}
	for address, slot in s.img.import_stubs {
		if slot in inputs.helper_targets {
			inputs.prototypes[address] = inputs.prototypes[slot].clone()
			inputs.helper_targets[address] = true
			inputs.prototype_types.delete(address)
			inputs.prototype_indices.delete(address)
		}
	}
	for symbol in s.img.symbols {
		if symbol.address !in inputs.function_indices { continue }
		if helper := runtime_helper(&symbol.name, abi) {
			inputs.prototypes[symbol.address] = helper.clone()
			inputs.helper_targets[symbol.address] = true
		}
	}
	name := '__security_check_cookie'
	if helper := runtime_helper(&name, abi) {
		for address in s.code_cookie_checks() {
			inputs.prototypes[address] = helper.clone()
			inputs.helper_targets[address] = true
			inputs.prototype_types.delete(address)
			inputs.prototype_indices.delete(address)
		}
	}
}

fn scalar_library_record(cat &libdata.Catalogue, typ &libdata.DataType, records &map[int]int) int {
	index := cat.pointee_record(typ) or { return -1 }
	return records[index] or { -1 }
}
