/* SPDX-License-Identifier: MIT
 * Independent x86 CPU oracle. Encodings were assembled with LLVM 19. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint64_t rng=UINT64_C(0x937265ab1840cdef);
static uint64_t next(void) { rng^=rng<<13; rng^=rng>>7; rng^=rng<<17; return rng; }

typedef struct {uint64_t v[8],mask[8],k;} result;
typedef void (*case_fn)(const uint64_t*,const uint64_t*,const uint64_t*,uint64_t,uint64_t*,result*);
#define GATHER(NAME,CODE) __attribute__((target("avx512f,avx512bw,avx512dq,avx512vl"),noinline)) static void NAME(const uint64_t *old,const uint64_t *a,const uint64_t *b,uint64_t k,uint64_t *memory,result *r) {  __asm__ volatile ("vmovdqu64 %3,%%zmm0\n\tvmovdqu64 %4,%%zmm1\n\tvmovdqu64 %5,%%zmm2\n\tkmovq %6,%%k1\n\tmov %7,%%rdi\n\t.byte " CODE "\n\tvmovdqu64 %%zmm0,%0\n\tvmovdqu64 %%zmm1,%1\n\tkmovq %%k1,%2" : "=m"(r->v),"=m"(r->mask),"=r"(r->k) : "m"(*(const uint64_t(*)[8])old),"m"(*(const uint64_t(*)[8])a),"m"(*(const uint64_t(*)[8])b),"r"(k),"r"(memory+4) : "zmm0","zmm1","zmm2","k1","rdi","memory","cc"); }
/* vpgatherdd xmm0,[rdi+xmm2*4],xmm1 */
GATHER(c0, "0xc4,0xe2,0x71,0x90,0x04,0x97")
/* vpgatherdq xmm0,[rdi+xmm2*8],xmm1 */
GATHER(c1, "0xc4,0xe2,0xf1,0x90,0x04,0xd7")
/* vpgatherqd xmm0,[rdi+xmm2*4],xmm1 */
GATHER(c2, "0xc4,0xe2,0x71,0x91,0x04,0x97")
/* vpgatherqq xmm0,[rdi+xmm2*8],xmm1 */
GATHER(c3, "0xc4,0xe2,0xf1,0x91,0x04,0xd7")
/* vgatherdps xmm0,[rdi+xmm2*4],xmm1 */
GATHER(c4, "0xc4,0xe2,0x71,0x92,0x04,0x97")
/* vgatherdpd xmm0,[rdi+xmm2*8],xmm1 */
GATHER(c5, "0xc4,0xe2,0xf1,0x92,0x04,0xd7")
/* vgatherqps xmm0,[rdi+xmm2*4],xmm1 */
GATHER(c6, "0xc4,0xe2,0x71,0x93,0x04,0x97")
/* vgatherqpd xmm0,[rdi+xmm2*8],xmm1 */
GATHER(c7, "0xc4,0xe2,0xf1,0x93,0x04,0xd7")
/* vpgatherdd ymm0,[rdi+ymm2*4],ymm1 */
GATHER(c8, "0xc4,0xe2,0x75,0x90,0x04,0x97")
/* vpgatherdq ymm0,[rdi+xmm2*8],ymm1 */
GATHER(c9, "0xc4,0xe2,0xf5,0x90,0x04,0xd7")
/* vpgatherqd xmm0,[rdi+ymm2*4],xmm1 */
GATHER(c10, "0xc4,0xe2,0x75,0x91,0x04,0x97")
/* vpgatherqq ymm0,[rdi+ymm2*8],ymm1 */
GATHER(c11, "0xc4,0xe2,0xf5,0x91,0x04,0xd7")
/* vgatherdps ymm0,[rdi+ymm2*4],ymm1 */
GATHER(c12, "0xc4,0xe2,0x75,0x92,0x04,0x97")
/* vgatherdpd ymm0,[rdi+xmm2*8],ymm1 */
GATHER(c13, "0xc4,0xe2,0xf5,0x92,0x04,0xd7")
/* vgatherqps xmm0,[rdi+ymm2*4],xmm1 */
GATHER(c14, "0xc4,0xe2,0x75,0x93,0x04,0x97")
/* vgatherqpd ymm0,[rdi+ymm2*8],ymm1 */
GATHER(c15, "0xc4,0xe2,0xf5,0x93,0x04,0xd7")
/* vpgatherdd xmm0{k1},[rdi+xmm2*4] */
GATHER(c16, "0x62,0xf2,0x7d,0x09,0x90,0x04,0x97")
/* vpscatterdd [rdi+xmm2*4]{k1},xmm0 */
GATHER(c17, "0x62,0xf2,0x7d,0x09,0xa0,0x04,0x97")
/* vpgatherdq xmm0{k1},[rdi+xmm2*8] */
GATHER(c18, "0x62,0xf2,0xfd,0x09,0x90,0x04,0xd7")
/* vpscatterdq [rdi+xmm2*8]{k1},xmm0 */
GATHER(c19, "0x62,0xf2,0xfd,0x09,0xa0,0x04,0xd7")
/* vpgatherqd xmm0{k1},[rdi+xmm2*4] */
GATHER(c20, "0x62,0xf2,0x7d,0x09,0x91,0x04,0x97")
/* vpscatterqd [rdi+xmm2*4]{k1},xmm0 */
GATHER(c21, "0x62,0xf2,0x7d,0x09,0xa1,0x04,0x97")
/* vpgatherqq xmm0{k1},[rdi+xmm2*8] */
GATHER(c22, "0x62,0xf2,0xfd,0x09,0x91,0x04,0xd7")
/* vpscatterqq [rdi+xmm2*8]{k1},xmm0 */
GATHER(c23, "0x62,0xf2,0xfd,0x09,0xa1,0x04,0xd7")
/* vgatherdps xmm0{k1},[rdi+xmm2*4] */
GATHER(c24, "0x62,0xf2,0x7d,0x09,0x92,0x04,0x97")
/* vscatterdps [rdi+xmm2*4]{k1},xmm0 */
GATHER(c25, "0x62,0xf2,0x7d,0x09,0xa2,0x04,0x97")
/* vgatherdpd xmm0{k1},[rdi+xmm2*8] */
GATHER(c26, "0x62,0xf2,0xfd,0x09,0x92,0x04,0xd7")
/* vscatterdpd [rdi+xmm2*8]{k1},xmm0 */
GATHER(c27, "0x62,0xf2,0xfd,0x09,0xa2,0x04,0xd7")
/* vgatherqps xmm0{k1},[rdi+xmm2*4] */
GATHER(c28, "0x62,0xf2,0x7d,0x09,0x93,0x04,0x97")
/* vscatterqps [rdi+xmm2*4]{k1},xmm0 */
GATHER(c29, "0x62,0xf2,0x7d,0x09,0xa3,0x04,0x97")
/* vgatherqpd xmm0{k1},[rdi+xmm2*8] */
GATHER(c30, "0x62,0xf2,0xfd,0x09,0x93,0x04,0xd7")
/* vscatterqpd [rdi+xmm2*8]{k1},xmm0 */
GATHER(c31, "0x62,0xf2,0xfd,0x09,0xa3,0x04,0xd7")
/* vpgatherdd ymm0{k1},[rdi+ymm2*4] */
GATHER(c32, "0x62,0xf2,0x7d,0x29,0x90,0x04,0x97")
/* vpscatterdd [rdi+ymm2*4]{k1},ymm0 */
GATHER(c33, "0x62,0xf2,0x7d,0x29,0xa0,0x04,0x97")
/* vpgatherdq ymm0{k1},[rdi+xmm2*8] */
GATHER(c34, "0x62,0xf2,0xfd,0x29,0x90,0x04,0xd7")
/* vpscatterdq [rdi+xmm2*8]{k1},ymm0 */
GATHER(c35, "0x62,0xf2,0xfd,0x29,0xa0,0x04,0xd7")
/* vpgatherqd xmm0{k1},[rdi+ymm2*4] */
GATHER(c36, "0x62,0xf2,0x7d,0x29,0x91,0x04,0x97")
/* vpscatterqd [rdi+ymm2*4]{k1},xmm0 */
GATHER(c37, "0x62,0xf2,0x7d,0x29,0xa1,0x04,0x97")
/* vpgatherqq ymm0{k1},[rdi+ymm2*8] */
GATHER(c38, "0x62,0xf2,0xfd,0x29,0x91,0x04,0xd7")
/* vpscatterqq [rdi+ymm2*8]{k1},ymm0 */
GATHER(c39, "0x62,0xf2,0xfd,0x29,0xa1,0x04,0xd7")
/* vgatherdps ymm0{k1},[rdi+ymm2*4] */
GATHER(c40, "0x62,0xf2,0x7d,0x29,0x92,0x04,0x97")
/* vscatterdps [rdi+ymm2*4]{k1},ymm0 */
GATHER(c41, "0x62,0xf2,0x7d,0x29,0xa2,0x04,0x97")
/* vgatherdpd ymm0{k1},[rdi+xmm2*8] */
GATHER(c42, "0x62,0xf2,0xfd,0x29,0x92,0x04,0xd7")
/* vscatterdpd [rdi+xmm2*8]{k1},ymm0 */
GATHER(c43, "0x62,0xf2,0xfd,0x29,0xa2,0x04,0xd7")
/* vgatherqps xmm0{k1},[rdi+ymm2*4] */
GATHER(c44, "0x62,0xf2,0x7d,0x29,0x93,0x04,0x97")
/* vscatterqps [rdi+ymm2*4]{k1},xmm0 */
GATHER(c45, "0x62,0xf2,0x7d,0x29,0xa3,0x04,0x97")
/* vgatherqpd ymm0{k1},[rdi+ymm2*8] */
GATHER(c46, "0x62,0xf2,0xfd,0x29,0x93,0x04,0xd7")
/* vscatterqpd [rdi+ymm2*8]{k1},ymm0 */
GATHER(c47, "0x62,0xf2,0xfd,0x29,0xa3,0x04,0xd7")
/* vpgatherdd zmm0{k1},[rdi+zmm2*4] */
GATHER(c48, "0x62,0xf2,0x7d,0x49,0x90,0x04,0x97")
/* vpscatterdd [rdi+zmm2*4]{k1},zmm0 */
GATHER(c49, "0x62,0xf2,0x7d,0x49,0xa0,0x04,0x97")
/* vpgatherdq zmm0{k1},[rdi+ymm2*8] */
GATHER(c50, "0x62,0xf2,0xfd,0x49,0x90,0x04,0xd7")
/* vpscatterdq [rdi+ymm2*8]{k1},zmm0 */
GATHER(c51, "0x62,0xf2,0xfd,0x49,0xa0,0x04,0xd7")
/* vpgatherqd ymm0{k1},[rdi+zmm2*4] */
GATHER(c52, "0x62,0xf2,0x7d,0x49,0x91,0x04,0x97")
/* vpscatterqd [rdi+zmm2*4]{k1},ymm0 */
GATHER(c53, "0x62,0xf2,0x7d,0x49,0xa1,0x04,0x97")
/* vpgatherqq zmm0{k1},[rdi+zmm2*8] */
GATHER(c54, "0x62,0xf2,0xfd,0x49,0x91,0x04,0xd7")
/* vpscatterqq [rdi+zmm2*8]{k1},zmm0 */
GATHER(c55, "0x62,0xf2,0xfd,0x49,0xa1,0x04,0xd7")
/* vgatherdps zmm0{k1},[rdi+zmm2*4] */
GATHER(c56, "0x62,0xf2,0x7d,0x49,0x92,0x04,0x97")
/* vscatterdps [rdi+zmm2*4]{k1},zmm0 */
GATHER(c57, "0x62,0xf2,0x7d,0x49,0xa2,0x04,0x97")
/* vgatherdpd zmm0{k1},[rdi+ymm2*8] */
GATHER(c58, "0x62,0xf2,0xfd,0x49,0x92,0x04,0xd7")
/* vscatterdpd [rdi+ymm2*8]{k1},zmm0 */
GATHER(c59, "0x62,0xf2,0xfd,0x49,0xa2,0x04,0xd7")
/* vgatherqps ymm0{k1},[rdi+zmm2*4] */
GATHER(c60, "0x62,0xf2,0x7d,0x49,0x93,0x04,0x97")
/* vscatterqps [rdi+zmm2*4]{k1},ymm0 */
GATHER(c61, "0x62,0xf2,0x7d,0x49,0xa3,0x04,0x97")
/* vgatherqpd zmm0{k1},[rdi+zmm2*8] */
GATHER(c62, "0x62,0xf2,0xfd,0x49,0x93,0x04,0xd7")
/* vscatterqpd [rdi+zmm2*8]{k1},zmm0 */
GATHER(c63, "0x62,0xf2,0xfd,0x49,0xa3,0x04,0xd7")
struct item {const char *hex; case_fn run; int ib,db,n;};
static const struct item cases[]={
{"c4e271900497",c0,32,32,4},
{"c4e2f19004d7",c1,32,64,2},
{"c4e271910497",c2,64,32,2},
{"c4e2f19104d7",c3,64,64,2},
{"c4e271920497",c4,32,32,4},
{"c4e2f19204d7",c5,32,64,2},
{"c4e271930497",c6,64,32,2},
{"c4e2f19304d7",c7,64,64,2},
{"c4e275900497",c8,32,32,8},
{"c4e2f59004d7",c9,32,64,4},
{"c4e275910497",c10,64,32,4},
{"c4e2f59104d7",c11,64,64,4},
{"c4e275920497",c12,32,32,8},
{"c4e2f59204d7",c13,32,64,4},
{"c4e275930497",c14,64,32,4},
{"c4e2f59304d7",c15,64,64,4},
{"62f27d09900497",c16,32,32,4},
{"62f27d09a00497",c17,32,32,4},
{"62f2fd099004d7",c18,32,64,2},
{"62f2fd09a004d7",c19,32,64,2},
{"62f27d09910497",c20,64,32,2},
{"62f27d09a10497",c21,64,32,2},
{"62f2fd099104d7",c22,64,64,2},
{"62f2fd09a104d7",c23,64,64,2},
{"62f27d09920497",c24,32,32,4},
{"62f27d09a20497",c25,32,32,4},
{"62f2fd099204d7",c26,32,64,2},
{"62f2fd09a204d7",c27,32,64,2},
{"62f27d09930497",c28,64,32,2},
{"62f27d09a30497",c29,64,32,2},
{"62f2fd099304d7",c30,64,64,2},
{"62f2fd09a304d7",c31,64,64,2},
{"62f27d29900497",c32,32,32,8},
{"62f27d29a00497",c33,32,32,8},
{"62f2fd299004d7",c34,32,64,4},
{"62f2fd29a004d7",c35,32,64,4},
{"62f27d29910497",c36,64,32,4},
{"62f27d29a10497",c37,64,32,4},
{"62f2fd299104d7",c38,64,64,4},
{"62f2fd29a104d7",c39,64,64,4},
{"62f27d29920497",c40,32,32,8},
{"62f27d29a20497",c41,32,32,8},
{"62f2fd299204d7",c42,32,64,4},
{"62f2fd29a204d7",c43,32,64,4},
{"62f27d29930497",c44,64,32,4},
{"62f27d29a30497",c45,64,32,4},
{"62f2fd299304d7",c46,64,64,4},
{"62f2fd29a304d7",c47,64,64,4},
{"62f27d49900497",c48,32,32,16},
{"62f27d49a00497",c49,32,32,16},
{"62f2fd499004d7",c50,32,64,8},
{"62f2fd49a004d7",c51,32,64,8},
{"62f27d49910497",c52,64,32,8},
{"62f27d49a10497",c53,64,32,8},
{"62f2fd499104d7",c54,64,64,8},
{"62f2fd49a104d7",c55,64,64,8},
{"62f27d49920497",c56,32,32,16},
{"62f27d49a20497",c57,32,32,16},
{"62f2fd499204d7",c58,32,64,8},
{"62f2fd49a204d7",c59,32,64,8},
{"62f27d49930497",c60,64,32,8},
{"62f27d49a30497",c61,64,32,8},
{"62f2fd499304d7",c62,64,64,8},
{"62f2fd49a304d7",c63,64,64,8},
};
static void words(const uint64_t *p) {for(int i=0;i<8;i++) printf(" %016" PRIx64,p[i]);}
static void element(uint64_t *p,int at,int bits,uint64_t x) {if(bits==64) p[at]=x; else {uint32_t v=(uint32_t)x;memcpy((uint8_t*)p+at*4,&v,4);}}
int main(void) {
 if(!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512bw") || !__builtin_cpu_supports("avx512dq") || !__builtin_cpu_supports("avx512vl")) { puts("SKIP AVX-512 VSIB CPU oracle"); return 0; }
 const uint64_t masks[]={0,UINT64_MAX,1,UINT64_C(0xaaaaaaaaaaaaaaaa),UINT64_C(0x8000000000000000),UINT64_C(0x5555555555555555)};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) for(unsigned j=0;j<12;j++) {
  _Alignas(64) uint64_t old[8],a[8],b[8],mem[8],input[8];
  for(int lane=0;lane<8;lane++) {old[lane]=next();a[lane]=next();b[lane]=next();mem[lane]=next();input[lane]=mem[lane];}
  uint64_t k=j<6?masks[j]:next(); const struct item *c=&cases[i]; result r;
  for(int e=0;e<c->n;e++) {
   int active=(k>>e)&1, half=32/(c->db/8);
   int index=e<2?-1:(e*3+(int)j)%(half*2)-half;
   if(!active) index=INT32_MIN;
   element(b,e,c->ib,(uint64_t)(int64_t)index);
   element(a,e,c->db,(active?UINT64_MAX:0)&(UINT64_C(1)<<(c->db-1)));
  }
  c->run(old,a,b,k,mem,&r);
  printf("%s %016" PRIx64,c->hex,k);words(old);words(a);words(b);words(input);words(r.v);words(mem);words(r.mask);
  printf(" %016" PRIx64 "\n",r.k);
 }
 return 0;
}
