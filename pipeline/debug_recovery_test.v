// SPDX-License-Identifier: MIT
module pipeline

import os
import project

fn test_debug_types_reach_pseudocode_and_description() {
	dir := os.join_path(os.vtmp_dir(), 'decomp-debug-recovery-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'debug.c')
	object := os.join_path(dir, 'debug.o')
	executable := os.join_path(dir, 'debug-fixture')
	os.write_file(source, '
struct pair { long low; long high; };
__attribute__((used,noinline)) struct pair aggregate(struct pair p, long k) {
	return (struct pair){p.low + k, p.high - k};
}
__attribute__((used,noinline)) unsigned __int128 wide(unsigned __int128 x, unsigned long y) {
	return x + y;
}
__attribute__((used,noinline)) long member(struct pair *p) {
	return p->high;
}
volatile long *volatile escaped;
__attribute__((used,noinline)) long slots(long a, long b, long c, long d, long e,
		long f, long g, long h, long last) {
	volatile long offset = a + b + c + d + e + f + g + h;
	escaped = &offset;
	return offset + last;
}
typedef unsigned long lanes __attribute__((vector_size(16)));
__attribute__((used,noinline)) lanes vector_sum(lanes left, unsigned long scale, lanes right) {
	return left + right + (lanes){scale, scale};
}
__attribute__((used,noinline)) lanes vector_echo(lanes value) { return value; }
__attribute__((used,noinline)) lanes tail_vector(lanes left, unsigned long scale, lanes right) {
	return vector_sum(left, scale, right);
}
volatile unsigned long called;
__attribute__((used,noinline)) unsigned long register_local(unsigned long input, unsigned long step) {
	unsigned long checksum = (input ^ 0x53123UL) + step;
	__asm__("" : "+r"(checksum));
	called = checksum;
	checksum = checksum * 17 + input;
	__asm__("" : "+r"(checksum));
	return checksum ^ step;
}
__attribute__((used,noinline)) unsigned narrow_register_local(unsigned input, unsigned step) {
	unsigned offset = (input ^ 0x53123U) + step;
	__asm__("" : "+r"(offset));
	return offset ^ step;
}
__attribute__((noinline)) static unsigned long make_key(unsigned long input) {
	return (input + called) * 3;
}
__attribute__((used,noinline)) unsigned long call_local(unsigned long input, unsigned long step) {
	unsigned long ticket = make_key(input);
	__asm__("" : "+r"(ticket));
	called = ticket + step;
	return ticket ^ step;
}
__attribute__((used,noinline)) struct pair call_aggregate(struct pair p, long k) {
	struct pair result = aggregate(p, k);
	called += (unsigned long)result.low + (unsigned long)result.high;
	return result;
}
__attribute__((used,noinline)) lanes call_vector(lanes left, unsigned long scale, lanes right) {
	lanes result = vector_sum(left, scale, right);
	called += (result[0] + result[1]);
	return result;
}
int main(void) { return 0; }
')!
	compiled := os.exec(['cc', '-O2', '-gdwarf-4', '-c', source.clone(), '-o', object.clone()])
	assert compiled.exit_code == 0, compiled.output
	linked := os.exec(['cc', object.clone(), '-o', executable.clone()])
	assert linked.exit_code == 0, linked.output
	$if macos {
		dsym := os.exec(['dsymutil', executable.clone()])
		assert dsym.exit_code == 0, dsym.output
	}
	s := open(&executable, &Options{ no_project: true, gap_scan: false, libsig: LibsigOptions{ off: true } })!
	assert s.debug.source == .dwarf, s.debug.notes.str()
	aggregate_name := 'aggregate'
	member_name := 'member'
	wide_name := 'wide'
	slots_name := 'slots'
	aggregate := s.decompile(s.select(&aggregate_name, 0, false)!)!
	assert aggregate.description.signature.source == 'dwarf', aggregate.text
	aggregate_result := aggregate.description.signature.result or { panic(aggregate.text) }
	assert aggregate_result.locations.len == 2, aggregate.text
	assert aggregate.text.contains('fd_make_result('), aggregate.text
	assert aggregate.description.signature.params.any(it.name == 'p_0'), aggregate.text
	aggregate_caller_name := 'call_aggregate'
	aggregate_caller := s.decompile(s.select(&aggregate_caller_name, 0, false)!)!
	assert aggregate_caller.text.contains('fd_result call_result_') && aggregate_caller.text.contains('.vector;'), aggregate_caller.text
	wide := s.decompile(s.select(&wide_name, 0, false)!)!
	assert wide.description.signature.source == 'dwarf', wide.text
	assert wide.description.signature.params.any(it.name == 'x_0'), wide.text
	wide_result := wide.description.signature.result or { panic(wide.text) }
	assert wide_result.locations.len == 2, wide.text
	member := s.decompile(s.select(&member_name, 0, false)!)!
	assert member.text.contains('->high'), member.text
	slots := s.decompile(s.select(&slots_name, 0, false)!)!
	assert slots.description.signature.params.any(it.name == 'last' && it.location.starts_with('stack+')), slots.text
	assert slots.description.debug_variables.any(it.name == 'offset' && !it.parameter), slots.text
	assert slots.text.contains('frame_offset'), slots.text
	local_name := 'register_local'
	named := s.decompile(s.select(&local_name, 0, false)!)!
	assert named.description.debug_variables.any(it.name == 'checksum'), named.text
	assert named.text.contains('local_checksum =') && named.text.contains('local_checksum_2 ='), named.text
	narrow_name := 'narrow_register_local'
	narrow := s.decompile(s.select(&narrow_name, 0, false)!)!
	assert narrow.text.contains('uint32_t local_offset;'), narrow.text
	assert narrow.text.contains('local_offset ='), narrow.text
	call_local_name := 'call_local'
	call_local := s.decompile(s.select(&call_local_name, 0, false)!)!
	assert call_local.text.contains('local_ticket = call_result_'), call_local.text
	vector_name := 'vector_sum'
	vector := s.decompile(s.select(&vector_name, 0, false)!)!
	assert vector.description.signature.source == 'dwarf', vector.text
	assert vector.description.signature.params.map(it.name) == ['left_0', 'left_1', 'scale', 'right_0',
		'right_1'], vector.text
	vector_result := vector.description.signature.result or { panic(vector.text) }
	assert vector_result.locations.len == 2, vector.text
	echo_name := 'vector_echo'
	echo := s.decompile(s.select(&echo_name, 0, false)!)!
	assert echo.description.signature.params.map(it.name) == ['value_0', 'value_1'], echo.text
	assert echo.text.contains('return fd_make_result('), echo.text
	caller_name := 'call_vector'
	caller := s.decompile(s.select(&caller_name, 0, false)!)!
	assert caller.text.contains('fd_result call_result_') && caller.text.contains('.vector;'), caller.text
	tail_name := 'tail_vector'
	tail := s.decompile(s.select(&tail_name, 0, false)!)!
	tail_result := tail.description.signature.result or { panic(tail.text) }
	assert tail_result.locations == vector_result.locations, tail.text
}

fn test_project_storage_reaches_direct_call_and_caller_result() {
	dir := os.join_path(os.vtmp_dir(), 'decomp-custom-storage-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'storage.S')
	main := os.join_path(dir, 'main.c')
	executable := os.join_path(dir, 'storage')
	project_dir := os.join_path(dir, 'storage.fdproj')
	os.write_file(main, 'int main(void) { return 0; }')!
	os.write_file(source, '
#ifdef __APPLE__
#define SYM(x) _##x
#define FUNC(x)
#define END(x)
#else
#define SYM(x) x
#define FUNC(x) .type x, %function
#define END(x) .size x, .-x
#endif
.text
.globl SYM(custom_storage)
FUNC(SYM(custom_storage))
SYM(custom_storage):
#ifdef __aarch64__
	ldr x10, [sp]
	add x10, x9, x10
	ret
#else
	addq 8(%rsp), %r10
	movq %r10, %r11
	retq
#endif
END(SYM(custom_storage))
.globl SYM(call_storage)
FUNC(SYM(call_storage))
SYM(call_storage):
#ifdef __aarch64__
	str x1, [sp, #-16]!
	str x30, [sp, #8]
	mov x9, x0
	bl SYM(custom_storage)
	ldr x30, [sp, #8]
	add sp, sp, #16
	mov x0, x10
	ret
#else
	pushq %rsi
	movq %rdi, %r10
	callq SYM(custom_storage)
	addq $8, %rsp
	movq %r11, %rax
	retq
#endif
END(SYM(call_storage))
')!
	compiled := os.exec(['cc', source.clone(), main.clone(), '-o', executable.clone()])
	assert compiled.exit_code == 0, compiled.output
	base := open(&executable, &Options{ no_project: true, gap_scan: false, libsig: LibsigOptions{ off: true } })!
	name := 'custom_storage'
	addr := base.program.functions[base.select(&name, 0, false)!].address
	abi := image_project_abi(&base.img)
	register := if abi.is_arm64() { 'x10' } else { 'r11' }
	storage := if abi.is_arm64() { 'x9, stack+0x0' } else { 'r10, stack+0x8' }
	decl := 'uint64_t custom_storage(uint64_t first, uint64_t second);\n@storage ${storage} -> ${register}'
	project.init(&executable, &project_dir, &base.img.data)!
	project.append_checked_for_target(&project_dir, &project.Annotation{ func: '0x${addr:x}', sig: decl }, abi)!
	s := open(&executable, &Options{ project_dir: project_dir.clone(), gap_scan: false, libsig: LibsigOptions{ off: true } })!
	callee := s.decompile(s.select(&name, 0, false)!)!
	result := callee.description.signature.result or { panic(callee.text) }
	assert result.locations == [register], callee.text
	wrapper := 'call_storage'
	caller := s.decompile(s.select(&wrapper, 0, false)!)!
	assert caller.text.contains('= custom_storage(') && caller.text.contains('${register} = call_result_'), caller.text
	forwarded := caller.description.signature.result or { panic(caller.text) }
	assert forwarded.locations == [if abi.is_arm64() { 'x0' } else { 'rax' }], caller.text
}
