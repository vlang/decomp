// clang --target=aarch64-linux-gnu -march=armv8.3-a -nostdlib -static -fuse-ld=lld \
//   -Wl,-e,bench_pac_return,-z,max-page-size=4096 arm64_extensions.s -o arm64_extensions.elf
.text
.globl bench_pac_return
.type bench_pac_return, %function
bench_pac_return:
    pacibsp
    add x0, x0, #3
    retab
.size bench_pac_return, .-bench_pac_return

.globl bench_pac_call
.type bench_pac_call, %function
bench_pac_call:
    paciasp
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    blraaz x0
    ldp x29, x30, [sp], #16
    retaa
.size bench_pac_call, .-bench_pac_call

.globl bench_pac_jump
.type bench_pac_jump, %function
bench_pac_jump:
    braa x0, x1
.size bench_pac_jump, .-bench_pac_jump

.globl bench_lse
.type bench_lse, %function
bench_lse:
    ldaddal x1, x2, [x0]
    casal x2, x3, [x0]
    mov x0, x2
    ret
.size bench_lse, .-bench_lse

.globl bench_reduce
.type bench_reduce, %function
bench_reduce:
    ldr q0, [x0]
    saddlv h0, v0.16b
    smov w0, v0.h[0]
    ret
.size bench_reduce, .-bench_reduce
