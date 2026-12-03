// SPDX-License-Identifier: MIT
module ir

#flag -I @VMODROOT/ir
#include "x87_runtime.h"

fn C.fd_x87_eval(name &char, args &u64, argc uint, out &u64) int

fn x87_intrinsic(name &string) bool {
	return *name in ['x87_classify', 'x87_add', 'x87_sub', 'x87_mul', 'x87_div', 'x87_sqrt', 'x87_round',
		'x87_scale', 'x87_prem', 'x87_prem1', 'x87_from_f32', 'x87_from_f64', 'x87_from_i16',
		'x87_from_i32', 'x87_from_i64', 'x87_to_f32', 'x87_to_f64', 'x87_to_i16', 'x87_to_i32',
		'x87_to_i64', 'x87_trunc_i16', 'x87_trunc_i32', 'x87_trunc_i64', 'x87_compare']
}

fn eval_x87(name &string, args &[]u64) ?[]u64 {
	mut result := [3]u64{}
	count := C.fd_x87_eval(name.str, unsafe { &u64(args.data) }, uint(args.len), &result[0])
	if count < 1 || count > result.len { return none }
	return result[..count].clone()
}
