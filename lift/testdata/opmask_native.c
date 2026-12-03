/* SPDX-License-Identifier: MIT
 * Independent x86 CPU oracle. Encodings were assembled with LLVM 19. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint64_t rng=UINT64_C(0x937265ab1840cdef);
static uint64_t next(void) { rng^=rng<<13; rng^=rng>>7; rng^=rng<<17; return rng; }

typedef struct {uint64_t k,flags;} result;
typedef result (*case_fn)(uint64_t,uint64_t);
#define MASK(NAME,CODE) \
__attribute__((target("avx512f,avx512bw,avx512dq,avx512vl"),noinline)) static result NAME(uint64_t a,uint64_t b) { \
 result r; uint64_t initial=UINT64_C(0x0123456789abcdef); \
 __asm__ volatile ("kmovq %2, %%k1\n\tkmovq %3, %%k2\n\tkmovq %4, %%k0\n\tpushq $0x202\n\tpopfq\n\t.byte " CODE "\n\tkmovq %%k0,%0\n\tpushfq\n\tpopq %1" : "=r"(r.k),"=r"(r.flags) : "r"(a),"r"(b),"r"(initial) : "k0","k1","k2","cc","memory"); return r; }
/* kandb k0, k1, k2 */
MASK(c0, "0xc5,0xf5,0x41,0xc2")
/* kandnb k0, k1, k2 */
MASK(c1, "0xc5,0xf5,0x42,0xc2")
/* korb k0, k1, k2 */
MASK(c2, "0xc5,0xf5,0x45,0xc2")
/* kxorb k0, k1, k2 */
MASK(c3, "0xc5,0xf5,0x47,0xc2")
/* kxnorb k0, k1, k2 */
MASK(c4, "0xc5,0xf5,0x46,0xc2")
/* kaddb k0, k1, k2 */
MASK(c5, "0xc5,0xf5,0x4a,0xc2")
/* knotb k0, k1 */
MASK(c6, "0xc5,0xf9,0x44,0xc1")
/* kshiftlb k0, k1, 7 */
MASK(c7, "0xc4,0xe3,0x79,0x32,0xc1,0x07")
/* kshiftrb k0, k1, 19 */
MASK(c8, "0xc4,0xe3,0x79,0x30,0xc1,0x13")
/* ktestb k1, k2 */
MASK(c9, "0xc5,0xf9,0x99,0xca")
/* kortestb k1, k2 */
MASK(c10, "0xc5,0xf9,0x98,0xca")
/* kmovb k0, k1 */
MASK(c11, "0xc5,0xf9,0x90,0xc1")
/* kandw k0, k1, k2 */
MASK(c12, "0xc5,0xf4,0x41,0xc2")
/* kandnw k0, k1, k2 */
MASK(c13, "0xc5,0xf4,0x42,0xc2")
/* korw k0, k1, k2 */
MASK(c14, "0xc5,0xf4,0x45,0xc2")
/* kxorw k0, k1, k2 */
MASK(c15, "0xc5,0xf4,0x47,0xc2")
/* kxnorw k0, k1, k2 */
MASK(c16, "0xc5,0xf4,0x46,0xc2")
/* kaddw k0, k1, k2 */
MASK(c17, "0xc5,0xf4,0x4a,0xc2")
/* knotw k0, k1 */
MASK(c18, "0xc5,0xf8,0x44,0xc1")
/* kshiftlw k0, k1, 7 */
MASK(c19, "0xc4,0xe3,0xf9,0x32,0xc1,0x07")
/* kshiftrw k0, k1, 19 */
MASK(c20, "0xc4,0xe3,0xf9,0x30,0xc1,0x13")
/* ktestw k1, k2 */
MASK(c21, "0xc5,0xf8,0x99,0xca")
/* kortestw k1, k2 */
MASK(c22, "0xc5,0xf8,0x98,0xca")
/* kmovw k0, k1 */
MASK(c23, "0xc5,0xf8,0x90,0xc1")
/* kandd k0, k1, k2 */
MASK(c24, "0xc4,0xe1,0xf5,0x41,0xc2")
/* kandnd k0, k1, k2 */
MASK(c25, "0xc4,0xe1,0xf5,0x42,0xc2")
/* kord k0, k1, k2 */
MASK(c26, "0xc4,0xe1,0xf5,0x45,0xc2")
/* kxord k0, k1, k2 */
MASK(c27, "0xc4,0xe1,0xf5,0x47,0xc2")
/* kxnord k0, k1, k2 */
MASK(c28, "0xc4,0xe1,0xf5,0x46,0xc2")
/* kaddd k0, k1, k2 */
MASK(c29, "0xc4,0xe1,0xf5,0x4a,0xc2")
/* knotd k0, k1 */
MASK(c30, "0xc4,0xe1,0xf9,0x44,0xc1")
/* kshiftld k0, k1, 7 */
MASK(c31, "0xc4,0xe3,0x79,0x33,0xc1,0x07")
/* kshiftrd k0, k1, 19 */
MASK(c32, "0xc4,0xe3,0x79,0x31,0xc1,0x13")
/* ktestd k1, k2 */
MASK(c33, "0xc4,0xe1,0xf9,0x99,0xca")
/* kortestd k1, k2 */
MASK(c34, "0xc4,0xe1,0xf9,0x98,0xca")
/* kmovd k0, k1 */
MASK(c35, "0xc4,0xe1,0xf9,0x90,0xc1")
/* kandq k0, k1, k2 */
MASK(c36, "0xc4,0xe1,0xf4,0x41,0xc2")
/* kandnq k0, k1, k2 */
MASK(c37, "0xc4,0xe1,0xf4,0x42,0xc2")
/* korq k0, k1, k2 */
MASK(c38, "0xc4,0xe1,0xf4,0x45,0xc2")
/* kxorq k0, k1, k2 */
MASK(c39, "0xc4,0xe1,0xf4,0x47,0xc2")
/* kxnorq k0, k1, k2 */
MASK(c40, "0xc4,0xe1,0xf4,0x46,0xc2")
/* kaddq k0, k1, k2 */
MASK(c41, "0xc4,0xe1,0xf4,0x4a,0xc2")
/* knotq k0, k1 */
MASK(c42, "0xc4,0xe1,0xf8,0x44,0xc1")
/* kshiftlq k0, k1, 7 */
MASK(c43, "0xc4,0xe3,0xf9,0x33,0xc1,0x07")
/* kshiftrq k0, k1, 19 */
MASK(c44, "0xc4,0xe3,0xf9,0x31,0xc1,0x13")
/* ktestq k1, k2 */
MASK(c45, "0xc4,0xe1,0xf8,0x99,0xca")
/* kortestq k1, k2 */
MASK(c46, "0xc4,0xe1,0xf8,0x98,0xca")
/* kmovq k0, k1 */
MASK(c47, "0xc4,0xe1,0xf8,0x90,0xc1")
/* kunpckbw k0, k1, k2 */
MASK(c48, "0xc5,0xf5,0x4b,0xc2")
/* kunpckwd k0, k1, k2 */
MASK(c49, "0xc5,0xf4,0x4b,0xc2")
/* kunpckdq k0, k1, k2 */
MASK(c50, "0xc4,0xe1,0xf4,0x4b,0xc2")
/* kshiftlq k0, k1, 64 */
MASK(c51, "0xc4,0xe3,0xf9,0x33,0xc1,0x40")
/* kshiftrq k0, k1, 255 */
MASK(c52, "0xc4,0xe3,0xf9,0x31,0xc1,0xff")
struct item { const char *hex; case_fn run; };
static const struct item cases[]={
{"c5f541c2",c0},
{"c5f542c2",c1},
{"c5f545c2",c2},
{"c5f547c2",c3},
{"c5f546c2",c4},
{"c5f54ac2",c5},
{"c5f944c1",c6},
{"c4e37932c107",c7},
{"c4e37930c113",c8},
{"c5f999ca",c9},
{"c5f998ca",c10},
{"c5f990c1",c11},
{"c5f441c2",c12},
{"c5f442c2",c13},
{"c5f445c2",c14},
{"c5f447c2",c15},
{"c5f446c2",c16},
{"c5f44ac2",c17},
{"c5f844c1",c18},
{"c4e3f932c107",c19},
{"c4e3f930c113",c20},
{"c5f899ca",c21},
{"c5f898ca",c22},
{"c5f890c1",c23},
{"c4e1f541c2",c24},
{"c4e1f542c2",c25},
{"c4e1f545c2",c26},
{"c4e1f547c2",c27},
{"c4e1f546c2",c28},
{"c4e1f54ac2",c29},
{"c4e1f944c1",c30},
{"c4e37933c107",c31},
{"c4e37931c113",c32},
{"c4e1f999ca",c33},
{"c4e1f998ca",c34},
{"c4e1f990c1",c35},
{"c4e1f441c2",c36},
{"c4e1f442c2",c37},
{"c4e1f445c2",c38},
{"c4e1f447c2",c39},
{"c4e1f446c2",c40},
{"c4e1f44ac2",c41},
{"c4e1f844c1",c42},
{"c4e3f933c107",c43},
{"c4e3f931c113",c44},
{"c4e1f899ca",c45},
{"c4e1f898ca",c46},
{"c4e1f890c1",c47},
{"c5f54bc2",c48},
{"c5f44bc2",c49},
{"c4e1f44bc2",c50},
{"c4e3f933c140",c51},
{"c4e3f931c1ff",c52},
};
int main(void) {
 if(!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512bw") || !__builtin_cpu_supports("avx512dq") || !__builtin_cpu_supports("avx512vl")) { puts("SKIP AVX-512 CPU oracle"); return 0; }
 const uint64_t edge[]={0,UINT64_MAX,0xff,0xffff,UINT64_C(0xffffffff),UINT64_C(0x8000000000000000),UINT64_C(0xaaaa5555aaaa5555),1};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) for(unsigned j=0;j<24;j++) {
  uint64_t a=j<8?edge[j]:next(), b=j<8?edge[7-j]:next(); result r=cases[i].run(a,b);
  printf("%s %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n",cases[i].hex,a,b,r.k,r.flags);
 }
 return 0;
}
