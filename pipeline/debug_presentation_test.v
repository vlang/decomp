// vtest vflags: -ownership
module pipeline

import analysis
import debuginfo
import discover
import ir
import libid
import project
import strings
import x86

fn debug_test_integer() libid.DebugType {
	return libid.DebugType{ kind: .integer, bits: 64, spelling: 'int64_t', signed: true }
}

fn test_debug_scalar_parameters_include_stack_storage_and_pdb_types() {
	mut info := libid.DebugName{ address: 0x1000, name: 'typed', params_known: true, normal_calling_convention: true, result_type: debug_test_integer() }
	for i in 0 .. 9 {
		info.params << libid.DebugParam{ name: 'arg_${i}', class: .integer, scalar: debug_test_integer() }
	}
	for abi in [ir.Abi.sysv, .win64, .aapcs64, .windows_arm64, .darwin_arm64] {
		params := debug_parameters(&info, abi)
		last := params.last()
		assert last.loc.kind == .stack
		assert last.loc.offset == match abi {
			.sysv { i64(24) }
			.win64 { i64(72) }
			else { i64(0) }
		}
	}
	s := Session{ debug: debuginfo.Info{ source: .pdb, functions: [info] } }
	mut f := ir.new_function('typed', 0x1000, .win64)
	f.add_block(0x1000)
	value := f.append(0, ir.Inst{ op: .constant, bits: 64, imm: 42 })
	f.set_term(0, ir.Term{ kind: .ret, value: value, address: 0x1008 })
	mut shown := ir.Presentation{ has_interface: true, params: [ir.PresentedParameter{ stack: true, offset: 40, name: 'unknown', typ: ir.TypeHint{ bits: 64 } }], result: ir.TypeHint{ bits: 64 }, result_reg: 0 }
	s.apply_debug_types(&f, false, mut shown)
	assert shown.params[0].name == 'arg_4'
	assert shown.params[0].typ.spelling == 'int64_t'
	assert shown.result.spelling == 'int64_t' && shown.debug_signature
	mut asserted := ir.Presentation{ has_interface: true, params: [ir.PresentedParameter{ reg: 1, name: 'analyst', typ: ir.TypeHint{ kind: .pointer, bits: 64 } }], result: ir.TypeHint{ kind: .pointer, bits: 64 }, result_reg: 11 }
	s.apply_debug_types(&f, true, mut asserted)
	assert asserted.result_reg == 11 && asserted.result.kind == .pointer
	assert asserted.params[0].name == 'analyst' && asserted.params[0].typ.kind == .pointer
	mut names := map[int]string{}
	mut comment := strings.new_builder(128)
	s.debug_presentation(f.address, f.abi, true, mut names, mut comment)
	assert names.len == 0
	assert comment.str().contains('pdb signature:')
}

fn test_debug_register_local_names_use_live_pc_snapshots_and_reject_ambiguity() {
	mut f := ir.new_function('named_sum', 0x1000, .sysv)
	f.add_block(0x1000)
	arg := f.append(0, ir.Inst{ op: .entry_reg, reg: 7, bits: 64 })
	one := f.append(0, ir.Inst{ op: .constant, bits: 64, imm: 1 })
	sum := f.append(0, ir.Inst{ op: .add, bits: 64, a: arg, b: one, address: 0x1004 })
	f.set_term(0, ir.Term{ kind: .ret, value: sum, address: 0x1008 })
	f.blocks[0].register_out = []int{len: ir.register_count, init: -1}
	f.blocks[0].register_out[0] = sum
	local := libid.DebugVariable{ name: 'total', scalar: debug_test_integer(), locations: [libid.DebugLocation{ start: 0x1004, end: 0x1009, supported: true, pieces: [libid.DebugPiece{ kind: .register, register: 'rax' }] }] }
	s := Session{ debug: debuginfo.Info{ source: .dwarf, functions: [libid.DebugName{ address: 0x1000, locals: [local.clone()] }] } }
	mut shown := ir.Presentation{ has_interface: true, params: [ir.PresentedParameter{ reg: 7, name: 'input', typ: ir.TypeHint{ bits: 64 } }], result: ir.TypeHint{ bits: 64 }, result_reg: 0 }
	s.apply_debug_locals(0, &f, &analysis.FrameInfo{}, mut shown)
	assert shown.value_names[sum] == 'debug_total'
	text := ir.emit_with(&f, &shown)
	assert text.contains('int64_t debug_total;')
	assert text.contains('debug_total =') && text.contains('return ')
	for replacement in [
		libid.DebugVariable{ name: local.name.clone(), scalar: local.scalar.clone(), locations: [libid.DebugLocation{ start: 0x1009, end: 0x1020, supported: true, pieces: [libid.DebugPiece{ kind: .register, register: 'rax' }] }] },
		libid.DebugVariable{
			name:      local.name.clone()
			scalar:    local.scalar.clone()
			locations: [libid.DebugLocation{
				supported: true
				pieces:    [
					libid.DebugPiece{ kind: .register, register: 'rax', bits: 32 },
					libid.DebugPiece{ kind: .register, register: 'rdx', bits: 32 },
				]
			}]
		},
	] {
		rejected := Session{ debug: debuginfo.Info{ source: .dwarf, functions: [libid.DebugName{ address: 0x1000, locals: [replacement] }] } }
		mut other := ir.Presentation{}
		rejected.apply_debug_locals(0, &f, &analysis.FrameInfo{}, mut other)
		assert other.value_names.len == 0
	}
	conflicting := Session{
		debug: debuginfo.Info{
			source:    .dwarf
			functions: [libid.DebugName{
				address: 0x1000
				locals:  [
					local.clone(),
					libid.DebugVariable{ name: 'different', scalar: local.scalar.clone(), locations: local.locations.clone() },
				]
			}]
		}
	}
	mut ambiguous := ir.Presentation{}
	conflicting.apply_debug_locals(0, &f, &analysis.FrameInfo{}, mut ambiguous)
	assert ambiguous.value_names.len == 0
}

fn test_debug_frame_local_names_respect_offsets_lifetimes_and_project_names() {
	mut f := ir.new_function('frame_local', 0x1000, .sysv)
	f.add_block(0x1000)
	sp := f.append(0, ir.Inst{ op: .entry_reg, reg: 4, bits: 64 })
	delta := f.append(0, ir.Inst{ op: .constant, bits: 64, imm: u64(-i64(24)) })
	address := f.append(0, ir.Inst{ op: .add, bits: 64, a: sp, b: delta, address: 0x1004 })
	loaded := f.append(0, ir.Inst{ op: .load, bits: 64, a: address, address: 0x1004 })
	f.set_term(0, ir.Term{ kind: .ret, value: loaded, address: 0x1008 })
	mut frame := analysis.FrameInfo{ balanced: true, accesses: [analysis.StackAccess{ inst: loaded, offset: -24, size: 8 }], addresses: []analysis.FrameValue{len: f.insts.len} }
	frame.addresses[address] = analysis.FrameValue{ kind: .frame, offset: -24 }
	bytes := [u8(0x48), 0x8b, 0x45, 0xf8] // mov rax,[rbp-8]
	ins := x86.decode(&bytes, 0x1004)!
	local := libid.DebugVariable{ name: 'counter', scalar: debug_test_integer(), locations: [libid.DebugLocation{ start: 0x1004, end: 0x1008, supported: true, pieces: [libid.DebugPiece{ kind: .frame_offset, offset: -8 }] }] }
	info := libid.DebugName{ address: 0x1000, locals: [local], frame_base: [libid.DebugLocation{ supported: true, pieces: [libid.DebugPiece{ kind: .register, register: 'rbp' }] }] }
	s := Session{ debug: debuginfo.Info{ source: .pdb, functions: [info.clone()] }, program: discover.Program{ functions: [discover.Function{ address: 0x1000, instructions: [ins] }] } }
	mut shown := ir.Presentation{}
	s.apply_debug_locals(0, &f, &frame, mut shown)
	assert shown.frame_aliases.len == 1 && shown.frame_aliases[0].name == 'debug_counter'
	assert shown.frame_aliases[0].offset == -24 && shown.frame_aliases[0].debug
	assert shown.frame_values[address] == 0
	with_project := Session{
		debug:       s.debug.clone()
		program:     discover.Program{ functions: s.program.functions.clone() }
		annotations: {
			'frame:0x1000:-0x18': project.Facts{ name: 'analyst_counter' }
		}
	}
	mut explicit := ir.Presentation{}
	with_project.apply_debug_locals(0, &f, &frame, mut explicit)
	assert explicit.frame_aliases.len == 0
	// The same SSA address used outside the variable's live range is ambiguous.
	late := f.append(0, ir.Inst{ op: .load, bits: 64, a: address, address: 0x1010 })
	frame.accesses << analysis.StackAccess{ inst: late, offset: -24, size: 8 }
	mut reused := ir.Presentation{}
	s.apply_debug_locals(0, &f, &frame, mut reused)
	assert reused.frame_aliases.len == 0
}

fn test_callback_display_uses_canonical_c_types_and_is_scoped_to_its_function() {
	boolean := libid.DebugType{ kind: .boolean, bits: 8, spelling: 'bool' }
	pointer := libid.DebugType{ kind: .pointer, bits: 64, spelling: 'struct Record *', forward: 'struct Record' }
	callable := libid.DebugFunctionType{ known: true, normal_calling_convention: true, params: [pointer], result_type: boolean }
	name := 'predicate'
	placed := debug_callable_prototype(&callable, .sysv, &name) or { panic('missing callback prototype') }
	f := ir.new_function('owner', 0x4000, .sysv)
	prepared := Prepared{
		inputs: AnalysisInputs{
			site_prototypes:      {
				u64(0x4008): placed.prototype.clone()
			}
			site_prototype_types: {
				u64(0x4008): placed.types.clone()
			}
			debug_calls:          {
				u64(0x4008): DebugCallSignature{ owner: 0x4000, callable: callable.clone() }
			}
		}
	}
	call := analysis.CallArguments{ address: 0x4008 }
	result, reg := call_hint(&f, &call, &prepared)
	assert result.kind == .boolean && result.spelling == 'bool' && reg == 0
	arg := analysis.Argument{ loc: analysis.Location{ reg: 7 }, bits: 64 }
	hint := call_argument_hint(&f, &call, &arg, &ir.Presentation{}, &prepared)
	assert hint.spelling == 'struct Record *'
	other := ir.new_function('overlapping_body', 0x5000, .sysv)
	if _ := call_prototype(&other, &call, &prepared) {
		assert false
	}
	other_result, _ := call_hint(&other, &call, &prepared)
	assert other_result.kind != .boolean
}
