// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
module ir

import os

// Port the documented NaN rules from fd-ir/tests/eval_float.rs. These are
// bit-pattern results, not merely checks that the host result is some NaN.
fn test_float_nan_payloads_follow_upstream_operand_order() {
	for width in [32, 64] {
		quiet := if width == 32 { u64(0x00400000) } else { u64(0x0008000000000000) }
		nans := if width == 32 {
			[u64(0x7f800001), 0xffc12345, 0x7fa00f0f]
		} else {
			[u64(0x7ff0000000000001), 0xfff8000012345678, 0x7ff400000000beef]
		}
		one := if width == 32 { u64(0x3f800000) } else { u64(0x3ff0000000000000) }
		for a in nans {
			for b in nans {
				for op in [Op.fadd, .fsub, .fmul, .fdiv] {
					assert eval_scalar(op, width, a, b, 0, width, width, 0)! == a | quiet, '${op} width ${width}: first NaN must win'
					assert eval_scalar(op, width, one, b, 0, width, width, 0)! == b | quiet
				}
				assert eval_scalar(.ffma, width, a, b, one, width, width, 0)! == a | quiet, 'FMA width ${width}: first NaN must win'
				assert eval_scalar(.ffma, width, one, a, b, width, width, 0)! == a | quiet, 'FMA width ${width}: second NaN must precede third'
			}
			assert eval_scalar(.fsqrt, width, a, 0, 0, width, width, 0)! == a | quiet
			assert eval_scalar(.ffma, width, one, one, a, width, width, 0)! == a | quiet
			for mode in 0 .. 4 {
				assert eval_float_round(width, a, mode)! == a | quiet
			}
		}
		inf := if width == 32 { u64(0x7f800000) } else { u64(0x7ff0000000000000) }
		default_nan := if width == 32 { u64(0xffc00000) } else { u64(0xfff8000000000000) }
		assert eval_scalar(.fsub, width, inf, inf, 0, width, width, 0)! == default_nan
		assert eval_scalar(.fmul, width, inf, 0, 0, width, width, 0)! == default_nan
		assert eval_scalar(.fdiv, width, 0, 0, 0, width, width, 0)! == default_nan
		assert eval_scalar(.fsqrt, width, one | (u64(1) << (width - 1)), 0, 0, width, width, 0)! == default_nan
		assert eval_scalar(.ffma, width, inf, 0, one, width, width, 0)! == default_nan
	}
	assert eval_scalar(.fconvert, 64, 0x7fa00f0f, 0, 0, 32, 32, 0)! == 0x7ffc01e1e0000000
	assert eval_scalar(.fconvert, 32, 0xfff400000000beef, 0, 0, 64, 64, 0)! == 0xffe00000
}

fn test_emitted_float_helpers_preserve_nan_bits() {
	dir := os.join_path(@VMODROOT, 'build', 'float-parity-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'check.c')
	binary := os.join_path(dir, 'check')
	code := prelude() + r'
int main(void) {
    const unsigned widths[] = {32, 64};
    const uint64_t nans[][3] = {
        {UINT64_C(0x7f800001), UINT64_C(0xffc12345), UINT64_C(0x7fa00f0f)},
        {UINT64_C(0x7ff0000000000001), UINT64_C(0xfff8000012345678), UINT64_C(0x7ff400000000beef)}
    };
    for (unsigned w = 0; w < 2; ++w) {
        unsigned bits = widths[w];
        uint64_t quiet = w ? UINT64_C(0x0008000000000000) : UINT64_C(0x00400000);
        uint64_t one = w ? UINT64_C(0x3ff0000000000000) : UINT64_C(0x3f800000);
        uint64_t infinity = w ? UINT64_C(0x7ff0000000000000) : UINT64_C(0x7f800000);
        uint64_t indefinite = w ? UINT64_C(0xfff8000000000000) : UINT64_C(0xffc00000);
        uint64_t sign = UINT64_C(1) << (bits - 1);
        for (unsigned i = 0; i < 3; ++i) {
            uint64_t a = nans[w][i];
            for (unsigned mode = 0; mode < 4; ++mode)
                if (__fround(a, bits, mode) != (a | quiet)) return 1;
            if (__fsqrt(a, bits) != (a | quiet)) return 10;
            for (unsigned j = 0; j < 3; ++j) {
                uint64_t b = nans[w][j];
                if (__fadd(a, b, bits) != (a | quiet)) return 2;
                if (__fsub(a, b, bits) != (a | quiet)) return 3;
                if (__fmul(a, b, bits) != (a | quiet)) return 4;
                if (__fdiv(a, b, bits) != (a | quiet)) return 5;
                if (__ffma(a, b, one, bits) != (a | quiet)) return 6;
                if (__ffma(one, a, b, bits) != (a | quiet)) return 7;
            }
        }
        if (__fsub(infinity, infinity, bits) != indefinite) return 11;
        if (__fmul(infinity, 0, bits) != indefinite) return 12;
        if (__fdiv(0, 0, bits) != indefinite) return 13;
        if (__fsqrt(one | sign, bits) != indefinite) return 14;
        if (__ffma(infinity, 0, one, bits) != indefinite) return 15;
        if (__fsqrt(sign, bits) != sign) return 16;
    }
    if (__fconvert(UINT64_C(0x7fa00f0f), 32, 64) != UINT64_C(0x7ffc01e1e0000000)) return 8;
    if (__fconvert(UINT64_C(0xfff400000000beef), 64, 32) != UINT64_C(0xffe00000)) return 9;
    return 0;
}
'
	os.write_file(source, code)!
	cc := os.getenv_opt('CC') or { 'cc' }
	compiled := os.exec([cc, '-std=c11', '-O2', '-Werror', source.clone(), '-lm', '-o', binary.clone()])
	assert compiled.exit_code == 0, compiled.output
	run := os.exec([binary])
	assert run.exit_code == 0, 'emitted floating helper failed case ${run.exit_code}: ${run.output}'
}
