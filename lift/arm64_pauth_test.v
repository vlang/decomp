// vtest vflags: -ownership
module lift

import discover
import image
import ir
import x86

fn lifted_pauth_words(words &[]u32) !ir.Function {
	mut bytes := []u8{}
	for word in *words {
		for byte in 0 .. 4 { bytes << u8(word >> (byte * 8)) }
	}
	img := image.Image{ arch: .aarch64, abi: .aapcs64, entry: 0x1000, data: bytes.clone(), mappings: [image.Mapping{ va: 0x1000, size: u64(bytes.len), file_size: u64(bytes.len), readable: true, executable: true }] }
	program := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	return function(&img, &program, &program.functions[0])
}

fn test_pauth_hints_keep_only_pointer_modifier_dependencies_and_survive_optimization() {
	// paciasp; add w0,w0,#1; autiasp; ret.
	before := lifted_pauth_words(&[u32(0xd503233f), 0x11000400, 0xd50323bf, 0xd65f03c0])!
	assert before.effects.len == 0 && before.intrinsics.len == 2
	assert before.intrinsics.map(it.name) == ['arm64_pacia', 'arm64_autia']
	for site in before.intrinsics {
		assert !site.pure && site.args.len == 2 && site.result_bits == [64]
	}
	mut after := before.clone()
	ir.optimize(mut after)!
	assert after.insts.filter(it.op == .intrinsic).len == 2
	assert !after.insts.any(it.op == .unknown)
	registers := []u64{len: ir.register_count, init: u64(index + 3)}
	memory := map[u64]u8{}
	// Concrete execution must refuse to fabricate runtime authentication keys.
	if _ := ir.evaluate(&after, &registers, &memory, 1000) {
		assert false
	} else {
		assert err.msg().contains('needs an execution model')
	}
	options := ir.EvalOptions{ model_effects: true }
	a := ir.evaluate_with(&before, &registers, &memory, 1000, options)!
	b := ir.evaluate_with(&after, &registers, &memory, 1000, options)!
	assert a.return_value == b.return_value
	assert a.return_value == u64(u32(registers[x86.arm_x0]) + 1)
	assert a.registers == b.registers
}

fn test_authenticated_calls_use_the_authenticated_target_and_returns_do_not_write_lr() {
	for word in [u32(0xd73f0864), 0xd73f0c7f, 0xd63f087f, 0xd63f0c7f] {
		f := lifted_pauth_words(&[word, u32(0xd65f03c0)])!
		assert f.effects.len == 0 && f.calls.len == 1 && f.intrinsics.len == 1
		call := &f.calls[0]
		assert call.target == 0 && call.indirect >= 0
		projection := f.insts[call.indirect]
		assert projection.op == .intrinsic_result
		assert f.insts[projection.a].op == .intrinsic
		assert f.intrinsics[int(f.insts[projection.a].imm)].name in ['arm64_autia', 'arm64_autib']
	}
	for word in [u32(0xd65f0bff), 0xd65f0fff] {
		mut f := lifted_pauth_words(&[u32(0x528000e0), word])! // mov w0,#7; retaa/b
		assert f.effects.len == 0 && f.intrinsics.len == 1
		assert f.intrinsics[0].result_bits.len == 0 && !f.intrinsics[0].pure
		assert !f.insts.any(it.op == .set_reg && it.reg == x86.arm_x0 + 30)
		ir.optimize(mut f)!
		assert f.insts.filter(it.op == .intrinsic).len == 1
		assert f.blocks[0].term.kind == .ret
		assert ir.emit(&f).contains('"arm64_ret')
	}
}
