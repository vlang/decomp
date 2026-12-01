// vtest vflags: -ownership
module analysis

import discover
import image
import ir
import lift
import x86
import arm64

fn test_arm64_three_operand_sub_preserves_both_inputs_and_hidden_call_argument() {
	// Unlike x86 SUB rax,rax, A64 SUB x0,x0,x1 depends on both inputs.
	ins := arm64.decode_word(0xcb010000, 0x1000)!
	program := discover.Program{ functions: [discover.Function{ address: 0x1000, instructions: [ins], blocks: [discover.Block{ address: 0x1000, instructions: [0], end: .ret }] }] }
	result := summarize(&program, .aapcs64)
	assert result[0].parameter_mask == 3
	assert abi_mask(.aapcs64) & (u64(1) << 8) != 0 // indirect aggregate result pointer x8
	mut function := ir.new_function('tail', 0x1000, .aapcs64)
	block := function.add_block(0x1000)
	function.set_term(block, ir.Term{ kind: .tail_call })
	reads, _, _ := tail_sets(&function, &InterfaceContext{}, block)
	assert reads.contains(142)
}

fn call_image(code []u8) image.Image {
	length := u64(code.len)
	return image.Image{ data: code, format: .elf, arch: .x86_64, abi: .sysv, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: length, file_size: length, readable: true, executable: true }] }
}

fn test_unresolved_callee_retains_every_possible_abi_argument() {
	img := call_image([u8(0xe8), 1, 0, 0, 0, 0xc3, 0xff, 0xe0])
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	summaries := summarize(&p, .sysv)
	callee := p.find_address(0x1006) or { panic('indirect callee not discovered') }
	assert p.functions[callee].blocks[0].end == .tail_call
	assert p.functions[callee].calls[0].indirect && p.functions[callee].calls[0].target == 0
	assert summaries[callee].unknown
	assert summaries[callee].parameter_mask == abi_mask(.sysv)
	mut f := lift.function(&img, &p, &p.functions[0])!
	before := f.calls[0].args.len
	refine_calls(mut f, &summaries)
	assert f.calls[0].args.len == before
	assert f.calls[0].arg_regs == ir.candidate_argument_registers(.sysv)
}

fn test_simd_value_after_known_call_is_a_clobber_not_an_input() {
	img := call_image([u8(0xe8), 5, 0, 0, 0, 0x66, 0x0f, 0x7e, 0xc0, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3])
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	summaries := summarize(&p, .sysv)
	assert summaries.len == 2
	assert summaries[0].parameter_mask == 0
	assert summaries[1].parameter_mask == 0
	assert decoder_root(70) == 23
	assert decoder_root(71) == 23
	assert decoder_root(72) == 39
	assert decoder_root(73) == 39
}

fn test_conditional_and_partial_vector_writes_retain_incoming_values() {
	cmov := call_image([u8(0x48), 0x0f, 0x45, 0xfe, 0x48, 0x89, 0xf8, 0xc3])
	p := discover.discover(&cmov, &discover.Options{ gap_scan: false, pointer_scan: false })!
	s := summarize(&p, .sysv)
	assert s[0].parameter_mask & (u64(1) << 7) != 0
	assert s[0].parameter_mask & (u64(1) << 6) != 0
	movss := call_image([u8(0xf3), 0x0f, 0x10, 0xc1, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3])
	q := discover.discover(&movss, &discover.Options{ gap_scan: false, pointer_scan: false })!
	t := summarize(&q, .sysv)
	assert t[0].parameter_mask & (u64(1) << 23) != 0
	assert t[0].parameter_mask & (u64(1) << 24) != 0
}

fn test_call_summary_propagates_through_a_long_forward_chain() {
	count := 96
	mut code := []u8{len: count * 16, init: 0xcc}
	for i in 0 .. count {
		body := if i + 1 < count {
			[u8(0xe8), 11, 0, 0, 0, 0xc3] // call next function; ret
		} else {
			[u8(0x48), 0x89, 0xf8, 0xc3] // mov rax,rdi; ret
		}
		for j, byte in body { code[i * 16 + j] = byte }
	}
	img := call_image(code)
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	summaries := summarize(&p, .sysv)
	assert summaries.len == count
	for summary in summaries {
		assert summary.parameter_mask == u64(1) << 7
		assert !summary.unknown
	}
}

fn test_call_summary_worklist_handles_recursion_and_external_edges() {
	mut code := []u8{len: 25, init: 0xcc}
	for i, byte in [u8(0xe8), 11, 0, 0, 0, 0xc3] { code[i] = byte }
	for i, byte in [u8(0x48), 0x89, 0xf8, 0xe8, 0xe8, 0xff, 0xff, 0xff, 0xc3] {
		code[16 + i] = byte
	}
	img := call_image(code)
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	cycle := summarize(&p, .sysv)
	assert cycle.len == 2
	assert cycle[0].parameter_mask == u64(1) << 7
	assert cycle[1].parameter_mask == u64(1) << 7
	// Graph boundaries may represent a tail transfer through a CFG edge or a
	// recorded call; both depend on the target's eventual summary.
	leaf_code := [u8(0x48), 0x89, 0xf8]
	leaf := x86.decode(&leaf_code, 0x1200)!
	edges := discover.Program{
		functions: [
			discover.Function{ address: 0x1000, blocks: [discover.Block{ address: 0x1000, end: .jump, edges: [discover.Edge{ target: 0x1100 }] }] },
			discover.Function{ address: 0x1100, blocks: [discover.Block{ address: 0x1100, end_address: 0x1101, end: .tail_call }], calls: [discover.Call{ address: 0x1100, target: 0x1200, tail: true }] },
			discover.Function{ address: 0x1200, instructions: [leaf], blocks: [discover.Block{ address: 0x1200, instructions: [0], end: .ret }] },
		]
	}
	for summary in summarize(&edges, .sysv) {
		assert summary.parameter_mask == u64(1) << 7
	}
}
