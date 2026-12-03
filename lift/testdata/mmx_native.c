/* SPDX-License-Identifier: MIT
 * Independent x86 CPU oracle. Encodings were assembled with LLVM 19. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint64_t rng=UINT64_C(0x937265ab1840cdef);
static uint64_t next(void) { rng^=rng<<13; rng^=rng>>7; rng^=rng<<17; return rng; }

typedef uint64_t (*case_fn)(uint64_t, uint64_t);
#define MMX(NAME, CODE) \
__attribute__((target("ssse3"),noinline)) static uint64_t NAME(uint64_t a,uint64_t b) { \
 uint64_t out; __asm__ volatile ("movq %1, %%mm0\n\tmovq %2, %%mm1\n\t.byte " CODE "\n\tmovq %%mm0, %0\n\temms" : "=m"(out) : "m"(a),"m"(b) : "mm0","mm1","memory"); return out; }
/* paddb mm0, mm1 */
MMX(c0, "0x0f,0xfc,0xc1")
/* paddw mm0, mm1 */
MMX(c1, "0x0f,0xfd,0xc1")
/* paddd mm0, mm1 */
MMX(c2, "0x0f,0xfe,0xc1")
/* paddq mm0, mm1 */
MMX(c3, "0x0f,0xd4,0xc1")
/* psubb mm0, mm1 */
MMX(c4, "0x0f,0xf8,0xc1")
/* psubw mm0, mm1 */
MMX(c5, "0x0f,0xf9,0xc1")
/* psubd mm0, mm1 */
MMX(c6, "0x0f,0xfa,0xc1")
/* psubq mm0, mm1 */
MMX(c7, "0x0f,0xfb,0xc1")
/* paddsb mm0, mm1 */
MMX(c8, "0x0f,0xec,0xc1")
/* paddsw mm0, mm1 */
MMX(c9, "0x0f,0xed,0xc1")
/* paddusb mm0, mm1 */
MMX(c10, "0x0f,0xdc,0xc1")
/* paddusw mm0, mm1 */
MMX(c11, "0x0f,0xdd,0xc1")
/* psubsb mm0, mm1 */
MMX(c12, "0x0f,0xe8,0xc1")
/* psubsw mm0, mm1 */
MMX(c13, "0x0f,0xe9,0xc1")
/* psubusb mm0, mm1 */
MMX(c14, "0x0f,0xd8,0xc1")
/* psubusw mm0, mm1 */
MMX(c15, "0x0f,0xd9,0xc1")
/* pcmpeqb mm0, mm1 */
MMX(c16, "0x0f,0x74,0xc1")
/* pcmpeqw mm0, mm1 */
MMX(c17, "0x0f,0x75,0xc1")
/* pcmpeqd mm0, mm1 */
MMX(c18, "0x0f,0x76,0xc1")
/* pcmpgtb mm0, mm1 */
MMX(c19, "0x0f,0x64,0xc1")
/* pcmpgtw mm0, mm1 */
MMX(c20, "0x0f,0x65,0xc1")
/* pcmpgtd mm0, mm1 */
MMX(c21, "0x0f,0x66,0xc1")
/* pminub mm0, mm1 */
MMX(c22, "0x0f,0xda,0xc1")
/* pminsw mm0, mm1 */
MMX(c23, "0x0f,0xea,0xc1")
/* pmaxub mm0, mm1 */
MMX(c24, "0x0f,0xde,0xc1")
/* pmaxsw mm0, mm1 */
MMX(c25, "0x0f,0xee,0xc1")
/* pavgb mm0, mm1 */
MMX(c26, "0x0f,0xe0,0xc1")
/* pavgw mm0, mm1 */
MMX(c27, "0x0f,0xe3,0xc1")
/* pmullw mm0, mm1 */
MMX(c28, "0x0f,0xd5,0xc1")
/* pmulhw mm0, mm1 */
MMX(c29, "0x0f,0xe5,0xc1")
/* pmulhuw mm0, mm1 */
MMX(c30, "0x0f,0xe4,0xc1")
/* pmuludq mm0, mm1 */
MMX(c31, "0x0f,0xf4,0xc1")
/* pmaddwd mm0, mm1 */
MMX(c32, "0x0f,0xf5,0xc1")
/* pmaddubsw mm0, mm1 */
MMX(c33, "0x0f,0x38,0x04,0xc1")
/* pmulhrsw mm0, mm1 */
MMX(c34, "0x0f,0x38,0x0b,0xc1")
/* psadbw mm0, mm1 */
MMX(c35, "0x0f,0xf6,0xc1")
/* psllw mm0, mm1 */
MMX(c36, "0x0f,0xf1,0xc1")
/* pslld mm0, mm1 */
MMX(c37, "0x0f,0xf2,0xc1")
/* psllq mm0, mm1 */
MMX(c38, "0x0f,0xf3,0xc1")
/* psrlw mm0, mm1 */
MMX(c39, "0x0f,0xd1,0xc1")
/* psrld mm0, mm1 */
MMX(c40, "0x0f,0xd2,0xc1")
/* psrlq mm0, mm1 */
MMX(c41, "0x0f,0xd3,0xc1")
/* psraw mm0, mm1 */
MMX(c42, "0x0f,0xe1,0xc1")
/* psrad mm0, mm1 */
MMX(c43, "0x0f,0xe2,0xc1")
/* packsswb mm0, mm1 */
MMX(c44, "0x0f,0x63,0xc1")
/* packssdw mm0, mm1 */
MMX(c45, "0x0f,0x6b,0xc1")
/* packuswb mm0, mm1 */
MMX(c46, "0x0f,0x67,0xc1")
/* punpcklbw mm0, mm1 */
MMX(c47, "0x0f,0x60,0xc1")
/* punpcklwd mm0, mm1 */
MMX(c48, "0x0f,0x61,0xc1")
/* punpckldq mm0, mm1 */
MMX(c49, "0x0f,0x62,0xc1")
/* punpckhbw mm0, mm1 */
MMX(c50, "0x0f,0x68,0xc1")
/* punpckhwd mm0, mm1 */
MMX(c51, "0x0f,0x69,0xc1")
/* punpckhdq mm0, mm1 */
MMX(c52, "0x0f,0x6a,0xc1")
/* pshufb mm0, mm1 */
MMX(c53, "0x0f,0x38,0x00,0xc1")
/* phaddw mm0, mm1 */
MMX(c54, "0x0f,0x38,0x01,0xc1")
/* phaddd mm0, mm1 */
MMX(c55, "0x0f,0x38,0x02,0xc1")
/* phaddsw mm0, mm1 */
MMX(c56, "0x0f,0x38,0x03,0xc1")
/* phsubw mm0, mm1 */
MMX(c57, "0x0f,0x38,0x05,0xc1")
/* phsubd mm0, mm1 */
MMX(c58, "0x0f,0x38,0x06,0xc1")
/* phsubsw mm0, mm1 */
MMX(c59, "0x0f,0x38,0x07,0xc1")
/* pabsb mm0, mm1 */
MMX(c60, "0x0f,0x38,0x1c,0xc1")
/* pabsw mm0, mm1 */
MMX(c61, "0x0f,0x38,0x1d,0xc1")
/* pabsd mm0, mm1 */
MMX(c62, "0x0f,0x38,0x1e,0xc1")
/* psignb mm0, mm1 */
MMX(c63, "0x0f,0x38,0x08,0xc1")
/* psignw mm0, mm1 */
MMX(c64, "0x0f,0x38,0x09,0xc1")
/* psignd mm0, mm1 */
MMX(c65, "0x0f,0x38,0x0a,0xc1")
/* pxor mm0, mm1 */
MMX(c66, "0x0f,0xef,0xc1")
/* pand mm0, mm1 */
MMX(c67, "0x0f,0xdb,0xc1")
/* pandn mm0, mm1 */
MMX(c68, "0x0f,0xdf,0xc1")
/* por mm0, mm1 */
MMX(c69, "0x0f,0xeb,0xc1")
/* pshufw mm0, mm1, 0x93 */
MMX(c70, "0x0f,0x70,0xc1,0x93")
/* palignr mm0, mm1, 3 */
MMX(c71, "0x0f,0x3a,0x0f,0xc1,0x03")
/* palignr mm0, mm1, 9 */
MMX(c72, "0x0f,0x3a,0x0f,0xc1,0x09")
/* palignr mm0, mm1, 17 */
MMX(c73, "0x0f,0x3a,0x0f,0xc1,0x11")
/* psllw mm0, 15 */
MMX(c74, "0x0f,0x71,0xf0,0x0f")
/* psllq mm0, 64 */
MMX(c75, "0x0f,0x73,0xf0,0x40")
/* psraw mm0, 31 */
MMX(c76, "0x0f,0x71,0xe0,0x1f")
struct item { const char *hex; case_fn run; };
static const struct item cases[]={
{"0ffcc1",c0},
{"0ffdc1",c1},
{"0ffec1",c2},
{"0fd4c1",c3},
{"0ff8c1",c4},
{"0ff9c1",c5},
{"0ffac1",c6},
{"0ffbc1",c7},
{"0fecc1",c8},
{"0fedc1",c9},
{"0fdcc1",c10},
{"0fddc1",c11},
{"0fe8c1",c12},
{"0fe9c1",c13},
{"0fd8c1",c14},
{"0fd9c1",c15},
{"0f74c1",c16},
{"0f75c1",c17},
{"0f76c1",c18},
{"0f64c1",c19},
{"0f65c1",c20},
{"0f66c1",c21},
{"0fdac1",c22},
{"0feac1",c23},
{"0fdec1",c24},
{"0feec1",c25},
{"0fe0c1",c26},
{"0fe3c1",c27},
{"0fd5c1",c28},
{"0fe5c1",c29},
{"0fe4c1",c30},
{"0ff4c1",c31},
{"0ff5c1",c32},
{"0f3804c1",c33},
{"0f380bc1",c34},
{"0ff6c1",c35},
{"0ff1c1",c36},
{"0ff2c1",c37},
{"0ff3c1",c38},
{"0fd1c1",c39},
{"0fd2c1",c40},
{"0fd3c1",c41},
{"0fe1c1",c42},
{"0fe2c1",c43},
{"0f63c1",c44},
{"0f6bc1",c45},
{"0f67c1",c46},
{"0f60c1",c47},
{"0f61c1",c48},
{"0f62c1",c49},
{"0f68c1",c50},
{"0f69c1",c51},
{"0f6ac1",c52},
{"0f3800c1",c53},
{"0f3801c1",c54},
{"0f3802c1",c55},
{"0f3803c1",c56},
{"0f3805c1",c57},
{"0f3806c1",c58},
{"0f3807c1",c59},
{"0f381cc1",c60},
{"0f381dc1",c61},
{"0f381ec1",c62},
{"0f3808c1",c63},
{"0f3809c1",c64},
{"0f380ac1",c65},
{"0fefc1",c66},
{"0fdbc1",c67},
{"0fdfc1",c68},
{"0febc1",c69},
{"0f70c193",c70},
{"0f3a0fc103",c71},
{"0f3a0fc109",c72},
{"0f3a0fc111",c73},
{"0f71f00f",c74},
{"0f73f040",c75},
{"0f71e01f",c76},
};
int main(void) {
 if(!__builtin_cpu_supports("ssse3")) { puts("SKIP SSSE3 CPU oracle"); return 0; }
 const uint64_t edge[]={0,UINT64_MAX,UINT64_C(0x8080808080808080),UINT64_C(0x7fff8000ffff0001),UINT64_C(0x800000007fffffff),UINT64_C(0x0102030405060708),63,64};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) for(unsigned j=0;j<24;j++) {
  uint64_t a=j<8?edge[j]:next(), b=j<8?edge[7-j]:next();
  printf("%s %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n",cases[i].hex,a,b,cases[i].run(a,b));
 }
 return 0;
}
