// vtest vflags: -ownership
module project

fn test_target_long_double_width_size_and_alignment() {
	header := 'typedef long double Extended; struct Sample { char tag; Extended value; char tail; };'
	for abi in [TargetAbi.sysv_amd64, .win64, .aapcs64, .darwin_arm64, .windows_arm64] {
		lib := parse_types_for_target(&header, abi)!
		assert lib.target_abi == abi
		assert lib.windows == abi.is_windows()
		base := lib.strip(lib.names['Extended'])
		expected_bits := if abi == .sysv_amd64 {
			80
		} else if abi == .aapcs64 {
			128
		} else {
			64
		}
		expected_size := if expected_bits >= 80 { u64(16) } else { u64(8) }
		assert lib.types[base].bits == expected_bits
		size, alignment := lib.size_align(base)!
		assert size == expected_size && alignment == expected_size
		assert lib.records[0].fields[1].offset == expected_size
		assert lib.records[0].fields[2].offset == expected_size * 2
		assert lib.records[0].size == expected_size * 3
		assert lib.records[0].alignment == expected_size
		prototype := 'Extended f(Extended value)'
		sig := validate_signature(&prototype, &lib)!
		assert sig.types.target_abi == abi
		assert sig.types.types[sig.types.strip(sig.return_type_id)].bits == expected_bits
	}
}

fn test_legacy_type_layout_apis_keep_amd64_defaults() {
	header := 'struct Sample { long integer; long double extended; };'
	for windows in [false, true] {
		legacy := parse_types(&header, windows)!
		target := parse_types_for_target(&header, if windows {
			TargetAbi.win64
		} else {
			TargetAbi.sysv_amd64
		})!
		assert legacy.target_abi == target.target_abi
		assert legacy.records == target.records
		assert legacy.types == target.types
		p := Project{ types: header.clone() }
		bound := p.bound_types(windows)!
		target_bound := p.bound_types_for_target(target.target_abi)!
		assert bound.records == target_bound.records
		assert bound.records[0].size == legacy.records[0].size
		assert bound.records[0].alignment == legacy.records[0].alignment
		assert bound.records[0].fields.map(it.offset) == legacy.records[0].fields.map(it.offset)
		assert bound.records[0].fields.map(it.size) == legacy.records[0].fields.map(it.size)
		p.validate(windows)!
	}
}

fn test_bound_types_and_validation_use_the_selected_target() {
	declaration := 'struct Bounded @size(16) { char tag; long double value; };'
	p := Project{ types: declaration }
	for abi in [TargetAbi.darwin_arm64, .win64, .windows_arm64] {
		bound := p.bound_types_for_target(abi)!
		assert bound.records[0].fields[1].offset == 8
		assert bound.records[0].fields[1].size == 8
		p.validate_for_target(abi)!
	}
	for abi in [TargetAbi.aapcs64, .sysv_amd64] {
		if _ := p.bound_types_for_target(abi) {
			assert false, 'oversized long double field accepted for ${abi}'
		}
		if _ := p.validate_for_target(abi) {
			assert false, 'validation ignored target layout for ${abi}'
		}
	}
}
