// vtest vflags: -ownership
module lift

import discover
import image
import ir

fn override_image(arm bool, data &[]u8) image.Image {
	size := u64(data.len)
	return image.Image{ data: data.clone(), arch: if arm { .aarch64 } else { .x86_64 }, format: .elf, abi: .sysv, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }] }
}

fn override_words(words []u32) []u8 {
	mut data := []u8{}
	for word in words {
		for byte in 0 .. 4 { data << u8(word >> (byte * 8)) }
	}
	return data
}

fn test_asserted_function_convention_and_custom_result_are_lifted_on_both_isas() {
	for arm in [false, true] {
		data := if arm { override_words([u32(0xd65f03c0)]) } else { [u8(0xc3)] }
		img := override_image(arm, &data)
		p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
		abi := if arm { ir.Abi.windows_arm64 } else { ir.Abi.win64 }
		reg := if arm { 145 } else { 10 }
		f := function_with(&img, &p, &p.functions[0], &Options{ has_abi: true, abi: abi, result_reg: reg })!
		assert f.abi == abi
		mut registers := []u64{len: ir.register_count}
		registers[reg] = 0x1234
		registers[ir.result_register(abi)] = 0x9876
		memory := map[u64]u8{}
		result := ir.evaluate(&f, &registers, &memory, 100)!
		assert result.return_value == 0x1234
		wrong := if arm { ir.Abi.sysv } else { ir.Abi.aapcs64 }
		mut rejected := false
		function_with(&img, &p, &p.functions[0], &Options{ has_abi: true, abi: wrong }) or { rejected = true }
		assert rejected
	}
}

fn test_function_convention_does_not_reclassify_unknown_outgoing_calls() {
	for arm in [false, true] {
		data := if arm {
			override_words([u32(0xd63f0000), 0xd65f03c0])
		} else {
			[u8(0xff), 0xd0, 0xc3]
		}
		img := override_image(arm, &data)
		p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
		own := if arm { ir.Abi.windows_arm64 } else { ir.Abi.win64 }
		called := if arm { ir.Abi.aapcs64 } else { ir.Abi.sysv }
		f := function_with(&img, &p, &p.functions[0], &Options{ has_abi: true, abi: own })!
		assert f.abi == own
		assert f.calls.len == 1
		assert f.calls[0].effective_abi(own) == called
		assert f.calls[0].arg_regs == ir.call_input_registers(called)
		reg := if arm { 152 } else { 7 }
		assert reg in f.calls[0].written_registers(own)
		mut registers := []u64{len: ir.register_count}
		registers[reg] = 0x1234
		registers[ir.result_register(own)] = 0x2000
		memory := map[u64]u8{}
		result := ir.evaluate_with(&f, &registers, &memory, 1000, ir.EvalOptions{ model_effects: true, seed: 42 })!
		assert result.registers[reg] != 0x1234
	}
}

fn test_asserted_indirect_jumps_keep_runtime_dispatch_and_require_complete_targets() {
	for arm in [false, true] {
		for complete in [false, true] {
			data := if arm {
				override_words([u32(0xd61f0000), 0x52800220, 0xd65f03c0, 0x52800440, 0xd65f03c0])
			} else {
				[u8(0xff), 0xe0, 0x90, 0x90, 0xb8, 17, 0, 0, 0, 0xc3, 0x90, 0x90, 0xb8, 34, 0,
					0, 0, 0xc3]
			}
			img := override_image(arm, &data)
			p := discover.discover(&img, &discover.Options{
				gap_scan:     false
				pointer_scan: false
				overrides:    discover.AnalysisOverrides{
					targets: [discover.TargetOverride{
						address:  0x1000
						kind:     .jump
						targets:  [
							u64(0x1004),
							0x100c,
						]
						complete: complete
						by:       'fixture analyst'
						note:     'reviewed two dispatch destinations'
					}]
				}
			})!
			original := function(&img, &p, &p.functions[0])!
			assert original.blocks.any(it.term.kind == .indirect_jump) == !complete
			assert original.notes.any(it.contains('analyst assertion'))
			mut optimized := original.clone()
			ir.optimize(mut optimized)!
			memory := map[u64]u8{}
			mut registers := []u64{len: ir.register_count}
			for index, target in [u64(0x1004), 0x100c] {
				registers[ir.result_register(original.abi)] = target
				before := ir.evaluate(&original, &registers, &memory, 1000)!
				after := ir.evaluate(&optimized, &registers, &memory, 1000)!
				assert before.return_value == u64(17 * (index + 1))
				assert after.return_value == before.return_value
			}
			registers[ir.result_register(original.abi)] = 0x2000
			if _ := ir.evaluate(&optimized, &registers, &memory, 1000) {
				assert false, 'unlisted destination was silently redirected'
			} else {
				assert err.msg().contains(if complete { 'unreachable' } else { 'indirect_jump' })
			}
		}
	}
}

fn test_asserted_indirect_call_resolution_and_return_behavior_retain_provenance() {
	for arm in [false, true] {
		for complete in [false, true] {
			data := if arm {
				override_words([u32(0xd63f0000), 0xd65f03c0, 0xd65f03c0])
			} else {
				[u8(0xff), 0xd0, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3]
			}
			img := override_image(arm, &data)
			p := discover.discover(&img, &discover.Options{
				gap_scan:     false
				pointer_scan: false
				overrides:    discover.AnalysisOverrides{
					targets:      [discover.TargetOverride{ address: 0x1000, kind: .call, targets: [u64(0x1008)], complete: complete, by: 'fixture analyst', note: 'reviewed destination' }]
					call_returns: [discover.CallReturnOverride{ address: 0x1000, noreturn: false, by: 'fixture analyst', note: 'returns at this site' }]
				}
			})!
			f := function(&img, &p, &p.functions[0])!
			assert f.calls.len == 1
			assert f.calls[0].asserted && f.calls[0].return_asserted
			assert !f.calls[0].no_return
			assert f.calls[0].provenance.contains('fixture analyst')
			assert (f.calls[0].target == 0x1008) == complete
			assert (f.calls[0].indirect >= 0) == !complete
		}
	}
}

fn test_asserted_iat_call_discards_old_import_identity_and_keeps_partial_target_dynamic() {
	for complete in [false, true] {
		mut code := []u8{len: 17, init: 0x90}
		for index, byte in [u8(0xff), 0x15, 0xfa, 0x0f, 0, 0, 0xc3] { code[index] = byte }
		code[16] = 0xc3
		img := image.Image{ data: code, arch: .x86_64, format: .pe, abi: .win64, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: 17, file_size: 17, readable: true, executable: true }], imports: [image.Import{ name: 'exit', library: 'ucrtbase.dll', slot: 0x2000 }] }
		p := discover.discover(&img, &discover.Options{
			gap_scan:           false
			pointer_scan:       false
			noreturn_addresses: {
				u64(0x2000): true
			}
			overrides:          discover.AnalysisOverrides{ targets: [discover.TargetOverride{ address: 0x1000, kind: .call, targets: [u64(0x1010)], complete: complete, by: 'fixture analyst', note: 'IAT slot was replaced' }] }
		})!
		f := function(&img, &p, &p.functions[0])!
		ir.verify(&f)!
		assert f.calls.len == 1
		assert f.calls[0].slot == 0
		assert f.calls[0].name != 'exit'
		assert (f.calls[0].target == 0x1010) == complete
		assert (f.calls[0].indirect >= 0) == !complete
		assert f.calls[0].return_asserted && !f.calls[0].no_return
		assert f.blocks.any(it.term.kind == .ret)
		if !complete {
			assert f.calls[0].name == ''
			assert f.insts[f.calls[0].indirect].op == .load
		}
	}
}
