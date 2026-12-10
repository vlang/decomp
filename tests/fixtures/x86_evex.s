# clang --target=x86_64-linux-gnu -nostdlib -static -fuse-ld=lld \
#   -Wl,-e,bench_axpy,-z,max-page-size=4096 x86_evex.s -o x86_evex.elf
.intel_syntax noprefix
.text
.globl bench_axpy
.type bench_axpy, @function
bench_axpy:
    vbroadcastss zmm17, xmm0
    vmovups zmm18, [rdi]
    vfmadd213ps zmm18, zmm17, [rsi]
    vmovups [rdx], zmm18
    vzeroupper
    ret
.size bench_axpy, .-bench_axpy

.globl bench_extract
.type bench_extract, @function
bench_extract:
    vmovdqu32 zmm17, [rdi+64]
    vextractf32x8 ymm17, zmm17, 1
    vmovdqu64 [rsi], ymm17
    ret
.size bench_extract, .-bench_extract

.globl bench_evex_mask
.type bench_evex_mask, @function
bench_evex_mask:
    kmovw k2, edx
    vmovdqu32 zmm17, [rdi]
    vpaddd zmm17 {k2}{z}, zmm17, zmm17
    vmovdqu32 [rsi], zmm17
    ret
.size bench_evex_mask, .-bench_evex_mask
