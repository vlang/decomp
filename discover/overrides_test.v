// vtest vflags: -ownership
module discover

import image

fn override_x86(bytes []u8) image.Image {
	size := u64(bytes.len)
	return image.Image{ data: bytes, arch: .x86_64, abi: .sysv, format: .elf, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }] }
}

fn override_arm(words []u32) image.Image {
	mut bytes := []u8{}
	for word in words {
		for i in 0 .. 4 { bytes << u8(word >> (i * 8)) }
	}
	size := u64(bytes.len)
	return image.Image{ data: bytes, arch: .aarch64, abi: .aapcs64, format: .elf, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }] }
}

fn test_asserted_function_range_replaces_interior_symbol_boundary() {
	mut img := override_x86([u8(0x90), 0x90, 0xc3, 0xc3])
	img.symbols << image.Symbol{ address: 0x1001, kind: .function, name: 'interior' }
	baseline := discover(&img, &Options{ gap_scan: false, pointer_scan: false })!
	assert baseline.functions.len == 2
	corrected := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ functions: [FunctionBoundary{ address: 0x1000, end: 0x1003, by: 'reviewer', note: 'one function' }] } })!
	assert corrected.functions.len == 1
	assert corrected.functions[0].instructions.len == 3
	assert corrected.functions[0].source == 'analyst'
	assert corrected.diagnostics.any(it.contains('reviewer') && it.contains('one function'))
	assert !corrected.functions[0].instructions.any(it.address >= 0x1003)
}

fn test_function_end_that_cuts_instruction_is_rejected() {
	img := override_x86([u8(0x90), 0xb8, 1, 0, 0, 0, 0xc3])
	if _ := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ functions: [FunctionBoundary{ address: 0x1000, end: 0x1003 }] } }) {
		assert false, 'function end inside MOV accepted'
	} else {
		assert err.msg().contains('cuts an instruction')
	}
}

fn test_data_override_excludes_image_entry_and_explicit_seed() {
	img := override_x86([u8(0xc3), 0xc3])
	p := discover(&img, &Options{
		gap_scan:      true
		pointer_scan:  false
		extra_entries: [
			u64(0x1000),
			0x1001,
		]
		overrides:     AnalysisOverrides{ ranges: [RangeOverride{ start: 0x1000, end: 0x1001 }] }
	})!
	assert p.functions.len == 1 && p.functions[0].address == 0x1001
	assert p.stats.bytes_data == 1
}

fn test_code_override_enables_nonexecutable_bytes_without_changing_permissions() {
	mut img := override_x86([u8(0x90), 0xc3])
	img.entry = 0
	img.mappings[0] = image.Mapping{ va: 0x1000, size: 2, file_size: 2, readable: true }
	img.symbols << image.Symbol{ address: 0x1000, size: 2, kind: .object, name: 'was_data' }
	classification := AnalysisOverrides{ ranges: [RangeOverride{ start: 0x1000, end: 0x1002, code: true }] }
	baseline := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: classification.clone() })!
	assert baseline.functions.len == 0
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ ranges: classification.ranges.clone(), functions: [FunctionBoundary{ address: 0x1000, end: 0x1002 }] } })!
	assert p.functions.len == 1 && p.functions[0].instructions.len == 2
	assert !img.mappings[0].executable
}

fn test_program_classification_covers_all_bytes_without_changing_image_permissions() {
	mut img := override_arm([u32(0xd65f03c0), 0xd65f03c0, 0xd65f03c0, 0xd65f03c0])
	img.mappings[0] = image.Mapping{ va: 0x1000, size: 8, file_size: 8, readable: true, executable: true }
	img.mappings << image.Mapping{ va: 0x2000, size: 8, file_size: 8, file_offset: 8, readable: true }
	p := discover(&img, &Options{
		gap_scan:      false
		pointer_scan:  false
		extra_entries: [u64(0x1004)]
		overrides:     AnalysisOverrides{
			ranges: [
				RangeOverride{ start: 0x1000, end: 0x1004 },
				RangeOverride{ start: 0x2000, end: 0x2008, code: true },
			]
		}
	})!
	assert p.analysis_ranges.len == 2
	assert !p.is_code_address(&img, 0x1001)
	assert p.is_code_address(&img, 0x1005)
	assert p.is_code_address(&img, 0x2001) && p.is_code_address(&img, 0x2007)
	assert !p.is_code_address(&img, 0x2008)
	assert img.is_executable(0x1001) && !img.is_executable(0x2001)
}

fn test_return_override_reopens_cut_callers_and_vetoes_inference() {
	// call callee; ret; callee: ud2
	img := override_x86([u8(0xe8), 1, 0, 0, 0, 0xc3, 0x0f, 0x0b])
	baseline := discover(&img, &Options{ gap_scan: false, pointer_scan: false })!
	assert baseline.functions[0].blocks[0].end == .noreturn
	p := discover(&img, &Options{
		gap_scan:           false
		pointer_scan:       false
		noreturn_addresses: {
			u64(0x1006): true
		}
		overrides:          AnalysisOverrides{ returns: [ReturnOverride{ address: 0x1006, noreturn: false }] }
	})!
	assert p.functions[0].blocks[0].end == .ret
	assert p.functions[0].instructions.len == 2
	assert !p.functions[0].calls[0].noreturn
	assert !p.functions[1].noreturn
}

fn test_returning_import_overrides_loader_noreturn_identity() {
	mut img := override_x86([u8(0xff), 0x15, 0xfa, 0x0f, 0, 0, 0xc3])
	img.imports << image.Import{ slot: 0x2000, name: 'exit' }
	p := discover(&img, &Options{
		gap_scan:           false
		pointer_scan:       false
		noreturn_addresses: {
			u64(0x2000): true
		}
		overrides:          AnalysisOverrides{ returns: [ReturnOverride{ address: 0x2000, noreturn: false }] }
	})!
	assert p.functions[0].blocks[0].end == .ret
	assert !p.functions[0].calls[0].noreturn
	assert p.functions[0].calls[0].return_asserted
	assert !p.functions[0].calls[0].return_site_asserted
	assert p.functions[0].calls[0].assertion.contains('callee assertion at 0x2000')
}

fn test_import_return_assertion_reaches_direct_stub_callers() {
	// call stub; ret; stub: jmp [rip + 0xff4] through import slot 0x2000.
	mut img := override_x86([u8(0xe8), 1, 0, 0, 0, 0xc3, 0xff, 0x25, 0xf4, 0x0f, 0, 0])
	img.imports << image.Import{ slot: 0x2000, stub: 0x1006, name: 'exit' }
	p := discover(&img, &Options{
		gap_scan:           false
		pointer_scan:       false
		noreturn_addresses: {
			u64(0x1006): true
			u64(0x2000): true
		}
		overrides:          AnalysisOverrides{ returns: [ReturnOverride{ address: 0x2000, noreturn: false, note: 'reviewed import returns' }] }
	})!
	assert p.functions[0].blocks[0].end == .ret
	assert !p.functions[0].calls[0].noreturn
	assert p.functions[0].calls[0].return_asserted && !p.functions[0].calls[0].return_site_asserted
	assert p.functions[0].calls[0].assertion.contains('callee assertion at 0x2000')
	assert p.functions[0].calls[0].assertion.contains('reviewed import returns')
}

fn test_call_return_assertions_override_callee_behavior_in_both_directions() {
	// Returning at this site restores the RET even while the callee remains noreturn.
	never := override_x86([u8(0xe8), 1, 0, 0, 0, 0xc3, 0x0f, 0x0b])
	may_return := discover(&never, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ returns: [ReturnOverride{ address: 0x1006, noreturn: true }], call_returns: [CallReturnOverride{ address: 0x1000, noreturn: false, by: 'reviewer' }] } })!
	assert may_return.functions[0].blocks[0].end == .ret
	assert !may_return.functions[0].noreturn && may_return.functions[1].noreturn
	assert may_return.functions[0].calls[0].return_asserted
	assert may_return.functions[0].calls[0].return_site_asserted
	assert !may_return.functions[0].calls[0].noreturn
	assert may_return.functions[0].calls[0].assertion.contains('reviewer')
	// Conversely the site can terminate a call to a normally returning function.
	ordinary := override_x86([u8(0xe8), 1, 0, 0, 0, 0xc3, 0xc3])
	cut := discover(&ordinary, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ returns: [ReturnOverride{ address: 0x1006, noreturn: false }], call_returns: [CallReturnOverride{ address: 0x1000, noreturn: true }] } })!
	assert cut.functions[0].blocks[0].end == .noreturn
	assert cut.functions[0].noreturn && !cut.functions[1].noreturn
	assert cut.functions[0].calls[0].return_asserted && cut.functions[0].calls[0].noreturn
}

fn test_partial_call_targets_never_cut_unknown_returning_alternatives() {
	// call rax; ret; target: ud2
	img := override_x86([u8(0xff), 0xd0, 0xc3, 0x0f, 0x0b])
	for complete in [false, true] {
		p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ returns: [ReturnOverride{ address: 0x1003, noreturn: true }], targets: [TargetOverride{ address: 0x1000, kind: .call, targets: [u64(0x1003)], complete: complete }] } })!
		assert p.functions[0].calls[0].noreturn == complete
		assert p.functions[0].blocks[0].end == if complete { End.noreturn } else { End.ret }
	}
}

fn test_indirect_call_targets_resolve_only_complete_singletons() {
	// call rax; ret; callee: ret
	img := override_x86([u8(0xff), 0xd0, 0xc3, 0xc3])
	for complete in [false, true] {
		p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ targets: [TargetOverride{ address: 0x1000, kind: .call, targets: [u64(0x1003)], complete: complete, by: 'reviewer' }] } })!
		assert p.functions.len == 2
		call := &p.functions[0].calls[0]
		assert call.targets == [u64(0x1003)]
		assert call.targets_complete == complete && call.asserted
		assert call.target == if complete { u64(0x1003) } else { u64(0) }
		assert call.indirect == !complete
		assert p.call_edges.len == 1
	}
}

fn test_partial_and_complete_jump_overrides_keep_distinct_fallback_contracts() {
	// jmp rax; case0: ret; case1: ret
	img := override_x86([u8(0xff), 0xe0, 0xc3, 0xc3])
	for complete in [false, true] {
		p := discover(&img, &Options{
			gap_scan:     false
			pointer_scan: false
			overrides:    AnalysisOverrides{
				targets: [TargetOverride{
					address:  0x1000
					kind:     .jump
					targets:  [
						u64(0x1002),
						0x1003,
					]
					complete: complete
					note:     'reviewed switch'
				}]
			}
		})!
		assert p.functions.len == 1
		f := &p.functions[0]
		assert f.blocks.len == 3
		assert f.blocks[0].end == .indirect_jump
		assert f.blocks[0].override_targets
		assert f.blocks[0].targets_complete == complete
		assert f.blocks[0].assertion.contains('reviewed switch')
		assert f.blocks[0].edges.map(it.target) == [u64(0x1002), 0x1003]
		assert !f.noreturn
	}
}

fn test_bounded_relative_table_preserves_slot_order_and_requires_immutable_bytes() {
	mut img := override_x86([u8(0xff), 0xe0, 0xc3, 0xc3, 3, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0])
	img.mappings[0] = image.Mapping{ va: 0x1000, size: 4, file_size: 4, readable: true, executable: true }
	img.mappings << image.Mapping{ va: 0x2000, size: 12, file_size: 12, file_offset: 4, readable: true }
	assertion := AnalysisOverrides{ targets: [TargetOverride{ address: 0x1000, kind: .jump, table_address: 0x2000, table_count: 3, table_entry_size: 4, table_relative: true, table_relative_base: 0x1000, complete: true }] }
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: assertion.clone() })!
	assert p.functions[0].tables.len == 1
	table := &p.functions[0].tables[0]
	assert table.targets == [u64(0x1003), 0x1002, 0x1003]
	assert table.asserted && table.bound_proven
	assert p.stats.jump_tables_asserted == 1 && p.stats.jump_tables_unproven == 1
	assert table.encoding == EntryEncoding{ size: 4, signed: true, base: 0x1000 }
	img.mappings[1] = image.Mapping{ va: 0x2000, size: 12, file_size: 12, file_offset: 4, readable: true, writable: true }
	if _ := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: assertion.clone() }) {
		assert false, 'mutable table treated as exhaustive'
	} else {
		assert err.msg().contains('immutable mapped data')
	}
}

fn test_arm64_overrides_cover_calls_jumps_ranges_and_return_behavior() {
	// blr x0; br x1; case: ret; callee: brk
	img := override_arm([u32(0xd63f0000), 0xd61f0020, 0xd65f03c0, 0xd4200000])
	p := discover(&img, &Options{
		gap_scan:     false
		pointer_scan: false
		overrides:    AnalysisOverrides{
			functions: [FunctionBoundary{ address: 0x1000, end: 0x100c },
				FunctionBoundary{ address: 0x100c, end: 0x1010 }]
			returns:   [ReturnOverride{ address: 0x100c, noreturn: false }]
			targets:   [
				TargetOverride{ address: 0x1000, kind: .call, targets: [u64(0x100c)], complete: true },
				TargetOverride{ address: 0x1004, kind: .jump, targets: [u64(0x1008)], complete: true },
			]
		}
	})!
	assert p.functions.len == 2
	assert p.functions[0].calls[0].target == 0x100c
	assert p.functions[0].blocks[0].end == .indirect_jump
	assert p.functions[0].blocks[0].targets_complete
	assert !p.functions[1].noreturn
}

fn test_conflicting_ranges_and_hidden_or_misaligned_sites_are_rejected() {
	img := override_x86([u8(0xb8), 0xff, 0xe0, 0, 0, 0xc3])
	if _ := discover(&img, &Options{
		gap_scan:     false
		pointer_scan: false
		overrides:    AnalysisOverrides{
			ranges: [
				RangeOverride{ start: 0x1000, end: 0x1002, code: true },
				RangeOverride{ start: 0x1001, end: 0x1003 },
			]
		}
	}) {
		assert false, 'conflicting classifications accepted'
	} else {
		assert err.msg().contains('conflicting code and data')
	}
	// 0x1001 decodes as JMP RAX in isolation but lies inside MOV's immediate.
	if _ := discover(&img, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ targets: [TargetOverride{ address: 0x1001, kind: .jump, targets: [u64(0x1005)] }] } }) {
		assert false, 'interior assertion accepted'
	} else {
		assert err.msg().contains('recovered instruction start')
	}
	arm := override_arm([u32(0xd65f03c0), 0xd65f03c0])
	if _ := discover(&arm, &Options{ gap_scan: false, pointer_scan: false, overrides: AnalysisOverrides{ functions: [FunctionBoundary{ address: 0x1001 }] } }) {
		assert false, 'unaligned ARM function accepted'
	} else {
		assert err.msg().contains('aligned')
	}
}
