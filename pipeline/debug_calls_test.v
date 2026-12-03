// vtest vflags: -ownership
module pipeline

import analysis
import debuginfo
import discover
import image
import ir
import libid

fn callback_u32() libid.DebugType {
	return libid.DebugType{ kind: .integer, bits: 32, spelling: 'uint32_t' }
}

fn test_debug_callback_identity_rejects_modified_merged_and_clobbered_pointers() {
	mut f := ir.new_function('callback_origin', 0x1000, .sysv)
	b := f.add_block(0x1000)
	left := f.append(b, ir.Inst{ op: .entry_reg, bits: 64, reg: 7 })
	right := f.append(b, ir.Inst{ op: .entry_reg, bits: 64, reg: 6 })
	copy := f.append(b, ir.Inst{ op: .copy, bits: 64, a: left })
	cond := f.append(b, ir.Inst{ op: .constant, bits: 1, imm: 1 })
	same := f.append(b, ir.Inst{ op: .select, bits: 64, a: cond, b: copy, c: left })
	other := f.append(b, ir.Inst{ op: .select, bits: 64, a: cond, b: left, c: right })
	one := f.append(b, ir.Inst{ op: .constant, bits: 64, imm: 1 })
	changed := f.append(b, ir.Inst{ op: .add, bits: 64, a: copy, b: one })
	narrow := f.append(b, ir.Inst{ op: .trunc, bits: 32, a: copy })
	wide := f.append(b, ir.Inst{ op: .zext, bits: 64, a: narrow })
	clobber := f.append(b, ir.Inst{ op: .undef, bits: 64, reg: 7, undef_kind: .clobber })
	assert debug_pointer_origin(&f, copy) == 7
	assert debug_pointer_origin(&f, same) == 7
	for value in [other, changed, wide, clobber, -1] {
		assert debug_pointer_origin(&f, value) == -1
	}
	// A loop carrying exactly the initial pointer is still an identity. A
	// second source arriving on another edge makes the prototype ambiguous.
	phi := f.add_phi(b, 64)
	f.phis[int(f.insts[phi].imm)].inputs = [ir.PhiInput{ pred: b, value: left },
		ir.PhiInput{ pred: b, value: phi }]
	assert debug_pointer_origin(&f, phi) == 7
	f.phis[int(f.insts[phi].imm)].inputs << ir.PhiInput{ pred: b, value: right }
	assert debug_pointer_origin(&f, phi) == -1
}

fn test_debug_callback_contract_uses_exact_scalar_args_results_and_abi_clobbers() {
	callable := libid.DebugFunctionType{ known: true, normal_calling_convention: true, params: [callback_u32()], result_type: callback_u32() }
	name := 'callback'
	placed := debug_callable_prototype(&callable, .sysv, &name) or { panic('missing scalar callback prototype') }
	assert placed.prototype.reads.registers() == [7]
	assert placed.prototype.writes.registers() == [0]
	assert placed.prototype.clobbers.contains(1) && placed.prototype.clobbers.contains(ir.vector_result_register(.sysv))
	assert !placed.prototype.clobbers.contains(3) // RBX is callee-saved.
	assert !placed.prototype.asserted && placed.prototype.lifted
	mut f := ir.new_function('typed_callback', 0x1000, .sysv)
	b := f.add_block(0x1000)
	pointer := f.append(b, ir.Inst{ op: .get_reg, bits: 64, reg: 7 })
	value := f.append(b, ir.Inst{ op: .get_reg, bits: 64, reg: 6 })
	f.append(b, ir.Inst{ op: .set_reg, bits: 64, reg: 7, a: value })
	site := f.add_call(ir.CallSite{ indirect: pointer, args: [value], arg_regs: [7] })
	call := f.append(b, ir.Inst{ op: .call, bits: 64, imm: u64(site), address: 0x1008 })
	f.append(b, ir.Inst{ op: .set_reg, bits: 64, reg: 0, a: call })
	result := f.append(b, ir.Inst{ op: .trunc, bits: 32, a: call })
	f.set_term(b, ir.Term{ kind: .ret, value: result, address: 0x100a })
	ctx := analysis.InterfaceContext{
		site_prototypes: {
			u64(0x1008): placed.prototype.clone()
		}
	}
	apply_call_contracts(mut f, &ctx)
	assert f.calls[site].effects_known
	assert f.calls[site].arg_regs == [7]
	assert f.insts[f.calls[site].args[0]].bits == 32
	assert f.calls[site].writes == [0]
	assert 1 in f.calls[site].clobbers
	ir.optimize(mut f)!
	typ := debug_parameter_hint(&libid.DebugParam{ scalar: libid.DebugType{ kind: .pointer, bits: 64, spelling: 'void *' }, callable: callable.clone() })
	assert typ.declare(&name) == 'uint32_t (*callback)(uint32_t)'
	shown := ir.Presentation{
		has_interface: true
		params:        [ir.PresentedParameter{ reg: 7, name: name.clone(), typ: typ },
			ir.PresentedParameter{ reg: 6, name: 'value', typ: ir.TypeHint{ kind: .int_, bits: 32 } }]
		result:        ir.TypeHint{ kind: .int_, bits: 32 }
		result_reg:    0
		calls:         {
			call: ir.PresentedCall{ args: [ir.PresentedArgument{ reg: 7, value: f.calls[site].args[0], bits: 32, typ: ir.TypeHint{ kind: .int_, bits: 32 } }], result: ir.TypeHint{ kind: .int_, bits: 32 }, result_reg: 0 }
		}
	}
	text := ir.emit_with(&f, &shown)
	assert text.contains('uint32_t (*callback)(uint32_t)')
	assert text.contains('((uint32_t (*)(uint32_t))(uintptr_t)')
	assert !text.contains('__call_result(') && !text.contains('__clobbered_register(')
	for rejected in [
		libid.DebugFunctionType{ known: true, normal_calling_convention: true, variadic: true, params: [callback_u32()], result_type: callback_u32() },
		libid.DebugFunctionType{ known: true, normal_calling_convention: false, params: [callback_u32()], result_type: callback_u32() },
		libid.DebugFunctionType{ known: true, normal_calling_convention: true, params: [libid.DebugType{}], result_type: callback_u32() },
	] {
		if _ := debug_callable_prototype(&rejected, .sysv, &name) {
			assert false
		}
	}
}

fn test_debug_floating_and_void_callbacks_keep_their_real_result_storage() {
	for is_void in [false, true] {
		typ := if is_void {
			callback_u32()
		} else {
			libid.DebugType{ kind: .floating, bits: 64, spelling: 'double' }
		}
		callable := libid.DebugFunctionType{ known: true, normal_calling_convention: true, params: [typ.clone()], result_type: typ.clone(), result_void: is_void }
		name := 'callback'
		placed := debug_callable_prototype(&callable, .sysv, &name) or { panic('missing callback prototype') }
		arg_reg := if is_void { 7 } else { ir.vector_result_register(.sysv) }
		mut f := ir.new_function('callback_result', 0x2000, .sysv)
		b := f.add_block(0x2000)
		pointer := f.append(b, ir.Inst{ op: .get_reg, bits: 64, reg: 7 })
		value := f.append(b, ir.Inst{ op: .get_reg, bits: 64, reg: if is_void { 6 } else { arg_reg } })
		f.append(b, ir.Inst{ op: .set_reg, bits: 64, reg: arg_reg, a: value })
		site := f.add_call(ir.CallSite{ indirect: pointer, args: [value], arg_regs: [arg_reg] })
		call := f.append(b, ir.Inst{ op: .call, bits: 64, imm: u64(site), address: 0x2008 })
		default_result := f.append(b, ir.Inst{ op: .set_reg, bits: 64, reg: 0, a: call })
		result := if is_void {
			f.append(b, ir.Inst{ op: .constant, bits: 64, imm: 7 })
		} else {
			f.append(b, ir.Inst{ op: .get_reg, bits: 64, reg: arg_reg })
		}
		if is_void { f.append(b, ir.Inst{ op: .set_reg, bits: 64, reg: 0, a: result }) }
		f.set_term(b, ir.Term{ kind: .ret, value: result, address: 0x200a })
		ctx := analysis.InterfaceContext{
			site_prototypes: {
				u64(0x2008): placed.prototype.clone()
			}
		}
		apply_call_contracts(mut f, &ctx)
		assert f.insts[default_result].op == .nop
		assert f.calls[site].result_reg == if is_void { -1 } else { arg_reg }
		ir.optimize(mut f)!
		callback_hint := debug_parameter_hint(&libid.DebugParam{ scalar: libid.DebugType{ kind: .pointer, bits: 64 }, callable: callable.clone() })
		call_result_hint := if is_void {
			ir.TypeHint{ kind: .void_ }
		} else {
			debug_type_hint(&typ)
		}
		shown := ir.Presentation{
			has_interface: true
			params:        [
				ir.PresentedParameter{ reg: 7, name: 'callback', typ: callback_hint },
				ir.PresentedParameter{ reg: if is_void { 6 } else { arg_reg }, name: 'value', typ: debug_type_hint(&typ) },
			]
			result:        if is_void {
				ir.TypeHint{ kind: .int_, bits: 64 }
			} else {
				debug_type_hint(&typ)
			}
			result_reg:    if is_void { 0 } else { arg_reg }
			calls:         {
				call: ir.PresentedCall{
					args:       [ir.PresentedArgument{ reg: arg_reg, value: f.calls[site].args[0], bits: typ.bits, typ: debug_type_hint(&typ) }]
					result:     call_result_hint
					result_reg: if is_void {
						-1
					} else {
						arg_reg
					}
				}
			}
		}
		text := ir.emit_with(&f, &shown)
		assert !text.contains('__call_result(') && !text.contains('__clobbered_register(')
		assert text.contains(if is_void {
			'void (*callback)(uint32_t)'
		} else {
			'double (*callback)(double)'
		})
		if !is_void {
			assert text.contains('fd_bits64(((double (*)(double))')
		}
	}
}

fn test_callback_declarators_retain_forward_tags_and_reject_empty_variadic_prefix() {
	pointer := libid.DebugType{ kind: .pointer, bits: 64, spelling: 'void *' }
	param := libid.DebugParam{ scalar: pointer.clone(), callable: libid.DebugFunctionType{ known: true, normal_calling_convention: true, params: [libid.DebugType{ kind: .pointer, bits: 64, spelling: 'struct Input *', forward: 'struct Input' }], result_type: libid.DebugType{ kind: .pointer, bits: 64, spelling: 'struct Output *', forward: 'struct Output' } } }
	mut shown := ir.Presentation{}
	debug_parameter_forwards(&param, mut shown)
	assert shown.type_forwards == ['struct Input', 'struct Output']
	unsupported := libid.DebugParam{ scalar: pointer.clone(), callable: libid.DebugFunctionType{ known: true, normal_calling_convention: true, variadic: true, result_void: true } }
	assert debug_parameter_hint(&unsupported).spelling == 'void *'
}

fn test_arm64_mov_alias_keeps_callback_prototype_through_callee_saved_register() {
	// Independently assembled A64: stp x19,x30,[sp,#-16]!; mov x19,x0;
	// mov w0,w1; blr x19; ldp x19,x30,[sp],#16; ret.
	words := [u32(0xa9bf7bf3), 0xaa0003f3, 0x2a0103e0, 0xd63f0260, 0xa8c17bf3, 0xd65f03c0]
	mut bytes := []u8{}
	for word in words {
		for byte in 0 .. 4 { bytes << u8(word >> (byte * 8)) }
	}
	img := image.Image{ arch: .aarch64, abi: .aapcs64, entry: 0x1000, data: bytes.clone(), mappings: [image.Mapping{ va: 0x1000, size: u64(bytes.len), file_size: u64(bytes.len), readable: true, executable: true }] }
	program := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	callable := libid.DebugFunctionType{ known: true, normal_calling_convention: true, params: [callback_u32()], result_type: callback_u32() }
	info := libid.DebugName{
		address:                   0x1000
		name:                      'callback_wrapper'
		params_known:              true
		normal_calling_convention: true
		result_type:               callback_u32()
		params:                    [
			libid.DebugParam{ name: 'callback', scalar: libid.DebugType{ kind: .pointer, bits: 64, spelling: 'void *' }, callable: callable },
			libid.DebugParam{ name: 'value', scalar: callback_u32() },
		]
	}
	s := Session{ img: img, program: program, debug: debuginfo.Info{ source: .dwarf, functions: [info] } }
	mut inputs := AnalysisInputs{}
	s.fill_debug_call_inputs(mut inputs)
	assert u64(0x100c) in inputs.site_prototypes
	assert inputs.site_prototypes[0x100c].params[0].bits == 32
	assert inputs.site_prototypes[0x100c].params[0].loc.reg == ir.argument_registers(.aapcs64)[0]
	assert inputs.debug_calls[0x100c].owner == 0x1000
	mut explicit := AnalysisInputs{
		own: {
			u64(0x1000): analysis.Prototype{ asserted: true }
		}
	}
	s.fill_debug_call_inputs(mut explicit)
	assert explicit.debug_calls.len == 0 && explicit.site_prototypes.len == 0
}
