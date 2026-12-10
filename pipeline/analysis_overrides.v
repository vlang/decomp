// SPDX-License-Identifier: MIT
// Explicit analyst assumptions enter discovery and IR, with persistent provenance.
module pipeline

import analysis
import discover
import image
import ir
import lift
import project

fn analysis_discovery_overrides(records &[]project.AnalysisRecord) !discover.AnalysisOverrides {
	mut functions := []discover.FunctionBoundary{}
	mut ranges := []discover.RangeOverride{}
	mut targets := []discover.TargetOverride{}
	mut returns := map[u64]discover.ReturnOverride{}
	mut call_returns := []discover.CallReturnOverride{}
	for record in *records {
		provenance := record.provenance()
		match record.kind {
			.function {
				functions << discover.FunctionBoundary{ address: record.address, end: record.end, by: record.by.clone(), note: provenance }
			}
			.code, .data {
				ranges << discover.RangeOverride{ start: record.address, end: record.end, code: record.kind == .code, by: record.by.clone(), note: provenance }
			}
			.jump, .call {
				targets << discover.TargetOverride{
					address:             record.address
					kind:                if record.kind == .call {
						discover.TargetKind.call
					} else {
						discover.TargetKind.jump
					}
					targets:             record.targets.clone()
					complete:            record.complete
					table_address:       record.table_address
					table_count:         record.table_count
					table_entry_size:    record.table_entry_size
					table_relative_base: record.table_relative_base
					table_relative:      record.table_relative
					table_shift:         record.table_shift
					by:                  record.by.clone()
					note:                provenance
				}
			}
			.noreturn, .signature {
				if behavior := record.noreturn {
					if old := returns[record.address] {
						if old.noreturn != behavior {
							return error('conflicting return behavior at 0x${record.address:x}')
						}
					}
					returns[record.address] = discover.ReturnOverride{ address: record.address, noreturn: behavior, by: record.by.clone(), note: provenance }
				}
			}
			.call_signature {
				if behavior := record.noreturn {
					call_returns << discover.CallReturnOverride{ address: record.address, noreturn: behavior, by: record.by.clone(), note: provenance }
				}
			}
		}
	}
	mut return_values := []discover.ReturnOverride{}
	mut addresses := returns.keys()
	addresses.sort()
	for address in addresses { return_values << returns[address].clone() }
	return discover.AnalysisOverrides{ functions: functions, ranges: ranges, targets: targets, returns: return_values, call_returns: call_returns }
}

fn analysis_storage_class(storage &project.AnalysisStorage) analysis.ValueClass {
	return match storage.class {
		'floating' { .float_ }
		'pointer' { .pointer }
		else { .int_ }
	}
}

fn analysis_storage_type(storage &project.AnalysisStorage) analysis.CType {
	return analysis.CType{
		kind: match storage.class {
			'floating' { analysis.TypeKind.float_ }
			'pointer' { analysis.TypeKind.pointer }
			else { analysis.TypeKind.int_ }
		}
	}
}

fn asserted_prototype(record &project.AnalysisRecord, fallback ir.Abi, inherited_noreturn bool) !PlacedPrototype {
	abi := ir.named_abi(record.abi, fallback)!
	mut params := []ScalarParameter{}
	mut explicit := 0
	for param in record.params {
		if param.name.len > 0 && params.any(it.name == param.name) {
			return error('duplicate parameter name ${param.name}')
		}
		if param.register.len > 0 || param.stack != none { explicit++ }
		params << ScalarParameter{ name: param.name.clone(), class: analysis_storage_class(&param), bits: param.bits, type_: analysis_storage_type(&param) }
	}
	if explicit != 0 && explicit != params.len {
		return error('signature at 0x${record.address:x}: supply storage for all parameters or let the ABI place all of them')
	}
	mut result := analysis.ResultShape{ kind: .void_, evidence: .asserted }
	mut result_class := analysis.ValueClass.int_
	mut result_type := analysis.CType{}
	if storage := record.result {
		result_class = analysis_storage_class(&storage)
		result_type = analysis_storage_type(&storage)
		reg := if storage.register.len > 0 {
			ir.storage_register(storage.register, abi)!
		} else if result_class == .float_ {
			ir.vector_result_register(abi)
		} else {
			ir.result_register(abi)
		}
		result = analysis.ResultShape{ kind: .value, reg: reg, bits: storage.bits, evidence: .asserted }
	}
	noreturn := record.noreturn or { inherited_noreturn }
	name := 'sub_${record.address:x}'
	placed := place_prototype(abi, &name, &params, result, result_class, result_type, record.variadic, .none_, 0, noreturn, true)
	mut locations := placed.prototype.params.clone()
	mut reads := placed.prototype.reads
	mut clobbers := placed.prototype.clobbers
	if explicit > 0 {
		locations = []analysis.ProtoParam{}
		reads = analysis.RegisterSet{}
		for param in record.params {
			loc := if offset := param.stack {
				analysis.Location{ kind: .stack, offset: offset }
			} else {
				analysis.Location{ reg: ir.storage_register(param.register, abi)! }
			}
			if loc.kind == .register {
				reads.insert(loc.reg)
			} else {
				reads.insert(ir.stack_register(abi))
			}
			locations << analysis.ProtoParam{ loc: loc, bits: param.bits, class: analysis_storage_class(&param), name: param.name.clone() }
		}
		// Unknown variadic arguments remain ABI inputs even with explicit fixed storage.
		if record.variadic {
			if abi != .darwin_arm64 {
				for reg in ir.argument_registers(abi) { reads.insert(reg) }
				if abi != .windows_arm64 {
					for index in 0 .. ir.vector_argument_count(abi) {
						reads.insert(ir.vector_register(abi, index))
					}
				}
			}
			if abi == .sysv { reads.insert(ir.result_register(abi)) }
		}
	} else if locations.any(it.loc.kind == .stack) {
		reads.insert(ir.stack_register(abi))
	}
	if record.has_clobbers {
		clobbers = analysis.RegisterSet{}
		for register in record.clobbers { clobbers.insert(ir.effect_register(register, abi)!) }
	}
	prototype := analysis.Prototype{ ...placed.prototype, params: locations, reads: reads, clobbers: clobbers, abi: abi, has_abi: true, asserted: true, evidence: .asserted, provenance: record.provenance() }
	analysis.validate_asserted_prototype(&prototype, fallback)!
	return PlacedPrototype{ prototype: prototype, types: placed.types.clone() }
}

fn analysis_return_behavior(program &discover.Program, record &project.AnalysisRecord, fallback bool) bool {
	if record.kind == .signature {
		for function in program.functions {
			if function.address == record.address { return function.noreturn }
		}
	}
	for function in program.functions {
		for call in function.calls {
			if (record.kind == .call_signature && call.address == record.address) || (record.kind == .signature && !call.return_site_asserted && (call.target == record.address || call.slot == record.address)) {
				return call.noreturn
			}
		}
	}
	return fallback
}

fn validate_analysis_bindings(img &image.Image, program &discover.Program, records &[]project.AnalysisRecord) ! {
	for record in *records {
		if record.kind !in [.signature, .call_signature] { continue }
		mut found := false
		if record.kind == .signature {
			found = program.functions.any(it.address == record.address) || img.imports.any(it.slot == record.address || it.stub == record.address) || record.address in img.import_stubs
		} else {
			for function in program.functions {
				if function.calls.any(it.address == record.address) {
					found = true
					break
				}
			}
		}
		if !found {
			return error('${record.provenance()}: signature does not bind to ${if record.kind == .signature {
				'a function entry or import'
			} else {
				'a recovered call instruction'
			}}')
		}
		_ = asserted_prototype(&record, image_abi(img), analysis_return_behavior(program, &record, false))!
	}
}

fn (s &Session) fill_asserted_inputs(mut inputs AnalysisInputs) ! {
	rules := s.project.effective_analysis()
	mut explicit := map[u64]bool{}
	for record in rules {
		if record.kind !in [.signature, .call_signature] { continue }
		mut inherited := analysis_return_behavior(&s.program, &record, inputs.prototypes[record.address].noreturn)
		if record.kind == .signature {
			for rule in rules {
				if rule.kind == .noreturn && rule.address == record.address {
					inherited = rule.noreturn or { inherited }
				}
			}
		}
		placed := asserted_prototype(&record, image_abi(&s.img), inherited)!
		if record.kind == .call_signature {
			inputs.site_prototypes[record.address] = placed.prototype.clone()
			inputs.site_prototype_types[record.address] = placed.types.clone()
		} else {
			explicit[record.address] = true
			inputs.prototypes[record.address] = placed.prototype.clone()
			inputs.prototype_types[record.address] = placed.types.clone()
			inputs.own[record.address] = placed.prototype.clone()
			inputs.own_types[record.address] = placed.types.clone()
			inputs.helper_targets.delete(record.address)
			inputs.recognised.delete(record.address)
			inputs.prototype_indices.delete(record.address)
		}
	}
	// Catalogue interfaces were copied to thunks before overrides were loaded.
	// Refresh aliases now; a signature explicitly attached to a particular stub
	// is more specific than the imported slot's inherited interface.
	for _ in 0 .. s.program.functions.len + s.img.import_stubs.len + 1 {
		mut changed := false
		for address, slot in s.img.import_stubs {
			changed = s.inherit_asserted_import(mut inputs, address, slot, &explicit) || changed
		}
		for imported in s.img.imports {
			if imported.stub != 0 && imported.slot != 0 {
				changed = s.inherit_asserted_import(mut inputs, imported.stub, imported.slot, &explicit) || changed
			}
		}
		for function in s.program.functions {
			if !function.import_thunk { continue }
			for call in function.calls {
				target := if call.slot != 0 { call.slot } else { call.target }
				changed = s.inherit_asserted_import(mut inputs, function.address, target, &explicit) || changed
			}
		}
		if !changed { break }
	}
}

fn (s &Session) inherit_asserted_import(mut inputs AnalysisInputs, address u64, target u64, explicit &map[u64]bool) bool {
	if address == 0 || address == target || address in *explicit { return false }
	if !inputs.prototypes[target].asserted { return false }
	prototype := inputs.prototypes[target].clone()
	if !s.transparent_import_alias(address, &prototype) { return false }
	if inputs.prototypes[address].asserted && inputs.prototypes[address].provenance == inputs.prototypes[target].provenance {
		return false
	}
	inputs.prototypes[address] = inputs.prototypes[target].clone()
	inputs.prototype_types[address] = inputs.prototype_types[target].clone()
	inputs.own[address] = inputs.prototypes[target].clone()
	inputs.own_types[address] = inputs.prototype_types[target].clone()
	inputs.helper_targets.delete(address)
	inputs.recognised.delete(address)
	inputs.prototype_indices.delete(address)
	return true
}

fn (s &Session) analysis_lift_options(address u64, inputs &AnalysisInputs, immutable bool) lift.Options {
	if proto := inputs.own[address] {
		if proto.asserted {
			return lift.Options{
				immutable_tables: immutable
				abi:              proto.abi
				has_abi:          proto.has_abi
				result_reg:       if proto.result.kind == .value {
					proto.result.reg
				} else {
					-1
				}
			}
		}
	}
	// Project and debug signatures may describe a result split across registers.
	parts := s.declared_return_parts(address)
	first := parts[0] or { -1 }
	return lift.Options{
		immutable_tables: immutable
		// Unlike analyst assertions, unusable debug storage falls back to inference.
		result_reg:       if ir.valid_storage_register(first, s.img.arch == .aarch64) {
			first
		} else {
			-1
		}
		result_parts:     parts
	}
}

pub fn (s &Session) analysis_assumptions() []string {
	mut result := []string{}
	for record in s.project.effective_analysis() { result << record.provenance() }
	return result
}
