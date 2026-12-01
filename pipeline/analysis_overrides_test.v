module pipeline

import analysis
import discover
import image
import ir
import project
import x86

fn analysis_record_fixture(text string) project.AnalysisRecord {
	return project.parse_analysis_record(&text) or { panic(err) }
}

fn test_analysis_signature_default_storage_uses_selected_abi() {
	record := analysis_record_fixture('{"kind":"signature","address":"0x1000","abi":"win64","params":[{"bits":32},{"class":"floating"},{},{},{}],"result":{"bits":32}}')
	placed := asserted_prototype(&record, .sysv, false) or { panic(err) }
	p := placed.prototype
	assert p.abi == .win64 && p.has_abi && p.asserted && p.lifted
	assert p.evidence == .asserted && p.result.evidence == .asserted
	assert p.params[..4].map(it.loc.reg) == [1, 74, 8, 9]
	assert p.params[4].loc == analysis.Location{ kind: .stack, offset: 40 }
	assert p.reads.contains(4) && p.writes.registers() == [0]
	assert p.result.bits == 32 && !p.clobbers.contains(0)
	assert p.clobbers.contains(1)
	sysv_record := analysis_record_fixture('{"kind":"signature","address":"0x1000","params":[],"result":{"bits":64}}')
	sysv := asserted_prototype(&sysv_record, .sysv, false) or { panic(err) }
	assert sysv.prototype.clobbers.contains(ir.effect_register('st0', .sysv) or { panic(err) })
}

fn test_analysis_signature_exact_storage_and_effects_are_not_presentation_annotations() {
	record := analysis_record_fixture('{"kind":"signature","address":"0x1000","params":[{"register":"r10","bits":32,"name":"value"},{"stack":8,"class":"pointer"}],"result":{"register":"r11","bits":32},"clobbers":[],"by":"test","note":"custom ABI"}')
	placed := asserted_prototype(&record, .sysv, false) or { panic(err) }
	assert placed.prototype.params[0].loc.reg == 10 && placed.prototype.params[0].bits == 32
	assert placed.prototype.reads.registers() == [4, 10]
	assert placed.prototype.writes.registers() == [11] && placed.prototype.clobbers.empty()
	assert placed.prototype.provenance.contains('test: custom ABI')
	mut p := project.Project{ verified: true }
	p.apply_analysis(&[record]) or { panic(err) }
	s := Session{ img: image.Image{ arch: .x86_64 }, project: p, has_project: true }
	inputs := s.analysis_inputs() or { panic(err) }
	assert inputs.own[0x1000].asserted && inputs.prototypes[0x1000].asserted
	assert inputs.own_types[0x1000].params[1].kind == .pointer
	options := s.analysis_lift_options(0x1000, &inputs, true)
	assert options.has_abi && options.result_reg == 11 && options.immutable_tables
}

fn test_analysis_signature_rejects_unrepresentable_or_ambiguous_storage() {
	for text in [
		'{"kind":"signature","address":"0x1000","abi":"aapcs64","params":[],"result":null}',
		'{"kind":"signature","address":"0x1000","params":[{"register":"rdi"},{}],"result":null}',
		'{"kind":"signature","address":"0x1000","params":[{"stack":0}],"result":null}',
		'{"kind":"signature","address":"0x1000","params":[{"register":"rdi"},{"register":"rdi"}],"result":null}',
		'{"kind":"signature","address":"0x1000","params":[{"name":"a"},{"name":"a"}],"result":null}',
		'{"kind":"signature","address":"0x1000","params":[],"result":{"register":"rsp"}}',
		'{"kind":"signature","address":"0x1000","params":[],"result":{"register":"rax"},"clobbers":["rax"]}',
	] {
		record := analysis_record_fixture(text.clone())
		if _ := asserted_prototype(&record, .sysv, false) {
			assert false, text
		}
	}
}

fn test_analysis_return_assumptions_bind_function_before_callsite() {
	program := discover.Program{
		functions: [
			discover.Function{ address: 0x1000, calls: [discover.Call{ address: 0x1005, target: 0x2000, noreturn: false, return_asserted: true, return_site_asserted: true }] },
			discover.Function{ address: 0x2000, noreturn: true },
		]
	}
	record := analysis_record_fixture('{"kind":"signature","address":"0x2000","params":[],"result":null}')
	assert analysis_return_behavior(&program, &record, false)
	site := analysis_record_fixture('{"kind":"call_signature","address":"0x1005","params":[],"result":null}')
	assert !analysis_return_behavior(&program, &site, true)
	conflicting_text := '[{"kind":"noreturn","address":"0x2000","noreturn":true},{"kind":"signature","address":"0x2000","params":[],"result":null,"noreturn":false}]'
	conflicting := project.parse_analysis_records(&conflicting_text) or { panic(err) }
	if _ := analysis_discovery_overrides(&conflicting) {
		assert false, 'contradictory return assumptions'
	}
}

fn test_analysis_bindings_reject_nonentry_and_noncall_signatures() {
	img := image.Image{ arch: .x86_64 }
	program := discover.Program{ functions: [discover.Function{ address: 0x1000, calls: [discover.Call{ address: 0x1005, target: 0x2000 }] }] }
	for text in ['{"kind":"signature","address":"0x1001","params":[],"result":null}',
		'{"kind":"call_signature","address":"0x1006","params":[],"result":null}'] {
		record := analysis_record_fixture(text)
		if _ := validate_analysis_bindings(&img, &program, &[record]) {
			assert false, 'unbound signature'
		}
	}
}

fn test_analysis_arm64_custom_storage_respects_entry_stack_and_vector_aliases() {
	record := analysis_record_fixture('{"kind":"call_signature","address":"0x1000","abi":"windows_arm64","params":[{"register":"x8","class":"pointer"},{"stack":0,"bits":32}],"result":{"register":"v2","class":"floating"},"variadic":true,"clobbers":[]}')
	placed := asserted_prototype(&record, .aapcs64, false) or { panic(err) }
	assert placed.prototype.params[0].loc.reg == 142
	assert placed.prototype.params[1].loc.offset == 0
	assert placed.prototype.result.reg == ir.vector_register(.aapcs64, 2)
	assert placed.prototype.reads.contains(165) && !placed.prototype.reads.contains(170)
}

fn test_import_slot_signatures_reach_thunk_aliases_and_exact_stub_wins() {
	text := '[{"kind":"signature","address":"0x4000","params":[{"register":"r10"}],"result":{"bits":64}}, {"kind":"signature","address":"0x1010","params":[{"register":"r11"}],"result":{"bits":32}}]'
	records := project.parse_analysis_records(&text) or { panic(err) }
	mut p := project.Project{ verified: true }
	p.apply_analysis(&records) or { panic(err) }
	s := Session{
		img:         image.Image{
			arch:         .x86_64
			imports:      [image.Import{ name: 'external', slot: 0x4000 }]
			import_stubs: {
				u64(0x1000): u64(0x4000)
				u64(0x1010): u64(0x4000)
			}
		}
		project:     p
		has_project: true
		program:     discover.Program{
			functions: [
				analysis_import_alias_fixture(0x1000, 0x4000),
				analysis_import_alias_fixture(0x1010, 0x4000),
				analysis_import_alias_fixture(0x2000, 0x1000),
			]
		}
	}
	inputs := s.analysis_inputs() or { panic(err) }
	assert inputs.prototypes[0x4000].params[0].loc.reg == 10
	assert inputs.prototypes[0x1000].params[0].loc.reg == 10
	assert inputs.prototypes[0x2000].params[0].loc.reg == 10
	assert inputs.prototypes[0x1010].params[0].loc.reg == 11
	assert inputs.own[0x2000].asserted
}

fn analysis_import_alias_fixture(address u64, slot u64) discover.Function {
	delta := u32(slot - address - 6)
	bytes := [u8(0xff), 0x25, u8(delta), u8(delta >> 8), u8(delta >> 16), u8(delta >> 24)]
	ins := x86.decode(&bytes, address) or { panic(err) }
	return discover.Function{ address: address, import_thunk: true, instructions: [ins], blocks: [discover.Block{ address: address, end_address: address + 6, instructions: [0], end: .tail_call }], calls: [discover.Call{ address: address, slot: slot, tail: true, indirect: true }] }
}

fn test_call_presentation_keeps_site_storage_ahead_of_function_and_import_types() {
	function_record := analysis_record_fixture('{"kind":"signature","address":"0x2000","params":[],"result":{"register":"rax","bits":32}}')
	site_record := analysis_record_fixture('{"kind":"call_signature","address":"0x1000","params":[{"register":"r10","class":"pointer"}],"result":{"register":"r11","class":"pointer"}}')
	function := asserted_prototype(&function_record, .sysv, false) or { panic(err) }
	site := asserted_prototype(&site_record, .sysv, false) or { panic(err) }
	prepared := Prepared{
		inputs: AnalysisInputs{
			prototypes:      {
				u64(0x2000): function.prototype.clone()
			}
			site_prototypes: {
				u64(0x1000): site.prototype.clone()
			}
		}
	}
	f := ir.new_function('caller', 0x1000, .sysv)
	call := analysis.CallArguments{ address: 0x1000, target: 0x2000 }
	hint, reg := call_hint(&f, &call, &prepared)
	assert hint.kind == .pointer && hint.bits == 64 && reg == 11
	arg := analysis.Argument{ loc: analysis.Location{ reg: 10 }, bits: 64 }
	arg_hint := call_argument_hint(&f, &call, &arg, &ir.Presentation{}, &prepared)
	assert arg_hint.kind == .pointer && arg_hint.bits == 64
}
