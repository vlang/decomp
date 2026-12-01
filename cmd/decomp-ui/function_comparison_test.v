module main

import ui2

fn test_comparison_normalizes_generated_addresses_without_hiding_code_changes() {
	before := ComparisonFunction{ address: '0x4000', name: 'calculate' }
	after := ComparisonFunction{ address: '0x6000', name: 'calculate' }
	old := '; calculate @ 0x4000\n\nblock 0x4000 .. 0x4004:\n  0x4000  8d4705  lea eax, [rdi+0x05]\n  0x4003  c3  ret\n'
	new := '; calculate @ 0x6000\n\nblock 0x6000 .. 0x6004:\n  0x6000  8d4707  lea eax, [rdi+0x07]\n  0x6003  c3  ret\n'
	listing := ui2.diff_texts('function', 'function', comparison_listing(old, before), comparison_listing(new, after))
	removed, added := listing.hunks[0].changes()
	assert removed == 1 && added == 1
	assert listing.hunks[0].lines.any(it.kind == .context && it.text == '  +0x3  c3  ret')
	assert comparison_pseudocode('/* calculate @ 0x6000\n */\n// 0x6000 calculate\nreturn 0x6000;\n',
		after) == '/* calculate\n */\n// calculate\nreturn 0x6000;\n'
}

fn test_manual_comparison_requires_an_exact_unambiguous_function() {
	first := ComparisonFunction{ address: '0x4010', name: 'duplicate' }
	second := ComparisonFunction{ address: '0x4040', name: 'duplicate' }
	target := ComparisonFunction{ address: '0x6010', name: 'target' }
	report := FunctionMatchReport{
		functions: [
			FunctionMatch{ before: first, after: target, status: 'matched', code: 'same_masked_signature' },
			FunctionMatch{ before: second, status: 'removed' },
		]
	}
	assert find_comparison_function(&report, '0X004040', true)! == second
	assert find_comparison_function(&report, 'target', false)! == target
	if _ := find_comparison_function(&report, 'duplicate', true) {
		assert false, 'an ambiguous name selected a function'
	}
	assert report.functions[0].matches_filter('duplicate', 'changed')
	assert !report.functions[1].matches_filter('duplicate', 'changed')
	assert report.functions[1].matches_filter('duplicate', 'unpaired')
}
