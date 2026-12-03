#!/usr/bin/env python3
"""Regenerate independent MMX, opmask, EVEX and VSIB native CPU fixtures."""
from pathlib import Path
import os
import subprocess, re
root=Path(__file__).resolve().parents[2]
mc=os.environ.get("LLVM_MC","llvm-mc")
mmx=['paddb','paddw','paddd','paddq','psubb','psubw','psubd','psubq','paddsb','paddsw','paddusb','paddusw','psubsb','psubsw','psubusb','psubusw','pcmpeqb','pcmpeqw','pcmpeqd','pcmpgtb','pcmpgtw','pcmpgtd','pminub','pminsw','pmaxub','pmaxsw','pavgb','pavgw','pmullw','pmulhw','pmulhuw','pmuludq','pmaddwd','pmaddubsw','pmulhrsw','psadbw','psllw','pslld','psllq','psrlw','psrld','psrlq','psraw','psrad','packsswb','packssdw','packuswb','punpcklbw','punpcklwd','punpckldq','punpckhbw','punpckhwd','punpckhdq','pshufb','phaddw','phaddd','phaddsw','phsubw','phsubd','phsubsw','pabsb','pabsw','pabsd','psignb','psignw','psignd','pxor','pand','pandn','por']
forms=[x+' mm0, mm1' for x in mmx]+['pshufw mm0, mm1, 0x93','palignr mm0, mm1, 3','palignr mm0, mm1, 9','palignr mm0, mm1, 17','psllw mm0, 15','psllq mm0, 64','psraw mm0, 31']
def encodings(forms):
 p=subprocess.run([str(mc),'-triple=x86_64','-show-encoding','-x86-asm-syntax=intel'],input='\n'.join(forms)+'\n',text=True,capture_output=True,check=True)
 codes=re.findall(r'encoding: \[(.*?)\]',p.stdout)
 assert len(codes)==len(forms), p.stdout
 return [bytes(int(x,16) for x in v.split(',')) for v in codes]
codes=encodings(forms)
head='''/* SPDX-License-Identifier: MIT
 * Independent x86 CPU oracle. Encodings were assembled with LLVM 19. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint64_t rng=UINT64_C(0x937265ab1840cdef);
static uint64_t next(void) { rng^=rng<<13; rng^=rng>>7; rng^=rng<<17; return rng; }
'''
text=head+'''
typedef uint64_t (*case_fn)(uint64_t, uint64_t);
#define MMX(NAME, CODE) \\
__attribute__((target("ssse3"),noinline)) static uint64_t NAME(uint64_t a,uint64_t b) { \\
 uint64_t out; __asm__ volatile ("movq %1, %%mm0\\n\\tmovq %2, %%mm1\\n\\t.byte " CODE "\\n\\tmovq %%mm0, %0\\n\\temms" : "=m"(out) : "m"(a),"m"(b) : "mm0","mm1","memory"); return out; }
'''
for i,(a,c) in enumerate(zip(forms,codes)):
 text+=f'/* {a} */\nMMX(c{i}, "'+','.join(f'0x{x:02x}' for x in c)+'")\n'
text+='struct item { const char *hex; case_fn run; };\nstatic const struct item cases[]={\n'+''.join(f'{{"{c.hex()}",c{i}}},\n' for i,c in enumerate(codes))+'};\n'
text+='''int main(void) {
 if(!__builtin_cpu_supports("ssse3")) { puts("SKIP SSSE3 CPU oracle"); return 0; }
 const uint64_t edge[]={0,UINT64_MAX,UINT64_C(0x8080808080808080),UINT64_C(0x7fff8000ffff0001),UINT64_C(0x800000007fffffff),UINT64_C(0x0102030405060708),63,64};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) for(unsigned j=0;j<24;j++) {
  uint64_t a=j<8?edge[j]:next(), b=j<8?edge[7-j]:next();
  printf("%s %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\\n",cases[i].hex,a,b,cases[i].run(a,b));
 }
 return 0;
}
'''
(root/'lift/testdata/mmx_native.c').write_text(text)
forms=[]
for suffix in ['b','w','d','q']:
 for op in ['kand','kandn','kor','kxor','kxnor','kadd']:
  forms.append(f'{op}{suffix} k0, k1, k2')
 forms += [f'knot{suffix} k0, k1',f'kshiftl{suffix} k0, k1, 7',f'kshiftr{suffix} k0, k1, 19',f'ktest{suffix} k1, k2',f'kortest{suffix} k1, k2',f'kmov{suffix} k0, k1']
forms += ['kunpckbw k0, k1, k2','kunpckwd k0, k1, k2','kunpckdq k0, k1, k2','kshiftlq k0, k1, 64','kshiftrq k0, k1, 255']
codes=encodings(forms)
text=head+'''
typedef struct {uint64_t k,flags;} result;
typedef result (*case_fn)(uint64_t,uint64_t);
#define MASK(NAME,CODE) \\
__attribute__((target("avx512f,avx512bw,avx512dq,avx512vl"),noinline)) static result NAME(uint64_t a,uint64_t b) { \\
 result r; uint64_t initial=UINT64_C(0x0123456789abcdef); \\
 __asm__ volatile ("kmovq %2, %%k1\\n\\tkmovq %3, %%k2\\n\\tkmovq %4, %%k0\\n\\tpushq $0x202\\n\\tpopfq\\n\\t.byte " CODE "\\n\\tkmovq %%k0,%0\\n\\tpushfq\\n\\tpopq %1" : "=r"(r.k),"=r"(r.flags) : "r"(a),"r"(b),"r"(initial) : "k0","k1","k2","cc","memory"); return r; }
'''
for i,(a,c) in enumerate(zip(forms,codes)):
 text+=f'/* {a} */\nMASK(c{i}, "'+','.join(f'0x{x:02x}' for x in c)+'")\n'
text+='struct item { const char *hex; case_fn run; };\nstatic const struct item cases[]={\n'+''.join(f'{{"{c.hex()}",c{i}}},\n' for i,c in enumerate(codes))+'};\n'
text+='''int main(void) {
 if(!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512bw") || !__builtin_cpu_supports("avx512dq") || !__builtin_cpu_supports("avx512vl")) { puts("SKIP AVX-512 CPU oracle"); return 0; }
 const uint64_t edge[]={0,UINT64_MAX,0xff,0xffff,UINT64_C(0xffffffff),UINT64_C(0x8000000000000000),UINT64_C(0xaaaa5555aaaa5555),1};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) for(unsigned j=0;j<24;j++) {
  uint64_t a=j<8?edge[j]:next(), b=j<8?edge[7-j]:next(); result r=cases[i].run(a,b);
  printf("%s %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\\n",cases[i].hex,a,b,r.k,r.flags);
 }
 return 0;
}
'''
(root/'lift/testdata/opmask_native.c').write_text(text)
print('generated MMX and opmask native oracles')
forms=[]
for op in ['vpaddb','vpaddw','vpaddd','vpaddq','vpsubb','vpsubw','vpsubd','vpsubq','vpmullw','vpmulld','vpmullq','vpmulhw','vpmulhuw','vpminsb','vpminsw','vpminsd','vpminsq','vpminub','vpminuw','vpminud','vpminuq','vpmaxsb','vpmaxsw','vpmaxsd','vpmaxsq','vpmaxub','vpmaxuw','vpmaxud','vpmaxuq','vpaddsb','vpaddsw','vpaddusb','vpaddusw','vpsubsb','vpsubsw','vpsubusb','vpsubusw','vpavgb','vpavgw','vpandd','vpandq','vpandnd','vpandnq','vpord','vporq','vpxord','vpxorq','vandps','vandpd','vandnps','vandnpd','vorps','vorpd','vxorps','vxorpd','vaddps','vaddpd','vsubps','vsubpd','vmulps','vmulpd','vdivps','vdivpd','vminps','vminpd','vmaxps','vmaxpd','vpsllvw','vpsllvd','vpsllvq','vpsrlvw','vpsrlvd','vpsrlvq','vpsravw','vpsravd','vpsravq','vprolvd','vprolvq','vprorvd','vprorvq']:
 forms.append(f'{op} zmm0{{k1}}, zmm1, zmm2')
for op in ['vpabsb','vpabsw','vpabsd','vpabsq','vsqrtps','vsqrtpd','vmovdqu8','vmovdqu16','vmovdqu32','vmovdqu64','vmovdqa32','vmovdqa64','vmovups','vmovaps','vmovupd','vmovapd']:
 forms.append(f'{op} zmm0{{k1}}{{z}}, zmm2')
for op in ['vpsllw','vpslld','vpsllq','vpsrlw','vpsrld','vpsrlq','vpsraw','vpsrad','vpsraq','vprold','vprolq','vprord','vprorq']:
 forms.append(f'{op} zmm0{{k1}}{{z}}, zmm1, 7')
for op in ['vpaddd','vaddps','vaddpd']:
 forms += [f'{op} xmm0{{k1}}, xmm1, xmm2', f'{op} ymm0{{k1}}{{z}}, ymm1, ymm2']
for op in ['vaddss','vaddsd','vsubss','vsubsd','vmulss','vmulsd','vdivss','vdivsd','vminss','vminsd','vmaxss','vmaxsd','vsqrtss','vsqrtsd','vmovss','vmovsd']:
 forms.append(f'{op} xmm0{{k1}}, xmm1, xmm2')
for op in ['vpcmpeqb','vpcmpeqw','vpcmpeqd','vpcmpeqq','vpcmpgtb','vpcmpgtw','vpcmpgtd','vpcmpgtq']:
 forms.append(f'{op} k0{{k1}}, zmm1, zmm2')
for op in ['vpcmpb','vpcmpw','vpcmpd','vpcmpq','vpcmpub','vpcmpuw','vpcmpud','vpcmpuq','vcmpps','vcmppd']:
 for pred in [0,1,2,3,4,5,6,7]: forms.append(f'{op} k0{{k1}}, zmm1, zmm2, {pred}')
for op in ['vpbroadcastb','vpbroadcastw','vpbroadcastd','vpbroadcastq','vbroadcastss','vbroadcastsd']:
 forms.append(f'{op} zmm0{{k1}}, xmm2')
# Memory loads/broadcasts/stores use a separate aligned input buffer; the oracle
# reports both vector results and every byte in that buffer after the instruction.
for op in ['vmovdqu8','vmovdqu16','vmovdqu32','vmovdqu64','vmovdqa32','vmovdqa64','vmovups','vmovaps','vmovupd','vmovapd']:
 forms += [f'{op} zmm0{{k1}}{{z}}, [rdi]',f'{op} [rdi]{{k1}}, zmm0']
forms += ['vpaddd zmm0{k1},zmm1,[rdi]{1to16}','vaddpd zmm0{k1}{z},zmm1,[rdi]{1to8}']
# Source aliases must observe their entry values through masked partial writes.
for op in ['vpsllw','vpslld','vpsllq','vpsrlw','vpsrld','vpsrlq','vpsraw','vpsrad','vpsraq']:
 forms += [f'{op} zmm0{{k1}}{{z}},zmm1,xmm0', f'{op} zmm0{{k1}},zmm0,xmm0']
for op in ['vpbroadcastb','vpbroadcastw','vpbroadcastd','vpbroadcastq','vbroadcastss','vbroadcastsd']:
 forms.append(f'{op} zmm0{{k1}}{{z}},xmm0')

codes=encodings(forms)
text=head+'''
typedef struct {uint64_t v[8], k0, k1;} result;
typedef void (*case_fn)(const uint64_t*,const uint64_t*,const uint64_t*,uint64_t,uint64_t*,result*);
#define VECTOR(NAME,CODE) \\
__attribute__((target("avx512f,avx512bw,avx512dq,avx512vl"),noinline)) static void NAME(const uint64_t *old,const uint64_t *a,const uint64_t *b,uint64_t k,uint64_t *memory,result *r) { \\
 uint64_t empty=0; \\
 __asm__ volatile ("vmovdqu64 %3,%%zmm0\\n\\tvmovdqu64 %4,%%zmm1\\n\\tvmovdqu64 %5,%%zmm2\\n\\tkmovq %6,%%k1\\n\\tkmovq %7,%%k0\\n\\tmov %8,%%rdi\\n\\t.byte " CODE "\\n\\tvmovdqu64 %%zmm0,%0\\n\\tkmovq %%k0,%1\\n\\tkmovq %%k1,%2" : "=m"(r->v),"=r"(r->k0),"=r"(r->k1) : "m"(*(const uint64_t(*)[8])old),"m"(*(const uint64_t(*)[8])a),"m"(*(const uint64_t(*)[8])b),"r"(k),"r"(empty),"r"(memory) : "zmm0","zmm1","zmm2","k0","k1","rdi","memory","cc"); }
'''
for i,(a,c) in enumerate(zip(forms,codes)):
 text+=f'/* {a} */\nVECTOR(c{i}, "'+','.join(f'0x{x:02x}' for x in c)+'")\n'
text+='struct item {const char *hex; case_fn run;};\nstatic const struct item cases[]={\n'+''.join(f'{{"{c.hex()}",c{i}}},\n' for i,c in enumerate(codes))+'};\n'
text+='''static void words(const uint64_t *p) {for(int i=0;i<8;i++) printf(" %016" PRIx64,p[i]);}
int main(void) {
 if(!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512bw") || !__builtin_cpu_supports("avx512dq") || !__builtin_cpu_supports("avx512vl")) { puts("SKIP AVX-512 vector CPU oracle"); return 0; }
 const uint64_t masks[]={0,UINT64_MAX,1,UINT64_C(0xaaaaaaaaaaaaaaaa),UINT64_C(0x8000000000000000),UINT64_C(0x5555555555555555)};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) for(unsigned j=0;j<12;j++) {
  _Alignas(64) uint64_t old[8],a[8],b[8],mem[8],input[8];
  for(int lane=0;lane<8;lane++) {old[lane]=next();a[lane]=next();b[lane]=next();mem[lane]=next();input[lane]=mem[lane];}
  if(j<6) old[0]=j; /* useful aliased uniform shift counts */
  uint64_t k=j<6?masks[j]:next(); result r;
  cases[i].run(old,a,b,k,mem,&r);
  printf("%s %016" PRIx64,cases[i].hex,k);words(old);words(a);words(b);words(input);words(r.v);words(mem);
  printf(" %016" PRIx64 " %016" PRIx64 "\\n",r.k0,r.k1);
 }
 return 0;
}
'''
(root/'lift/testdata/evex_native.c').write_text(text)
print('generated',len(forms),'EVEX instruction forms')
# Gather/scatter: independently assembled VSIB forms, signed indices, overlap,
# all-zero masks and inactive deliberately invalid addresses.
gforms=[]
for evex in [False,True]:
 for width in ([128,256,512] if evex else [128,256]):
  for suffix,ib,db in [('dd',32,32),('dq',32,64),('qd',64,32),('qq',64,64),('dps',32,32),('dpd',32,64),('qps',64,32),('qpd',64,64)]:
   dw=width if not (ib==64 and db==32) else max(128,width//2)
   iw=width if not (ib==32 and db==64) else max(128,width//2)
   dr={128:'xmm',256:'ymm',512:'zmm'}[dw]+'0'
   ix={128:'xmm',256:'ymm',512:'zmm'}[iw]+'2'
   prefix='v' if suffix.endswith(('ps','pd')) else 'vp'
   asm=f'{prefix}gather{suffix} {dr}{{k1}},[rdi+{ix}*{db//8}]' if evex else f'{prefix}gather{suffix} {dr},[rdi+{ix}*{db//8}],'+{128:'xmm',256:'ymm'}[dw]+'1'
   gforms.append((asm,ib,db,min(dw//db,iw//ib)))
   if evex: gforms.append((f'{prefix}scatter{suffix} [rdi+{ix}*{db//8}]{{k1}},{dr}',ib,db,min(dw//db,iw//ib)))
forms=[v[0] for v in gforms]
codes=encodings(forms)
text=head+'''
typedef struct {uint64_t v[8],mask[8],k;} result;
typedef void (*case_fn)(const uint64_t*,const uint64_t*,const uint64_t*,uint64_t,uint64_t*,result*);
#define GATHER(NAME,CODE) \
__attribute__((target("avx512f,avx512bw,avx512dq,avx512vl"),noinline)) static void NAME(const uint64_t *old,const uint64_t *a,const uint64_t *b,uint64_t k,uint64_t *memory,result *r) { \
 __asm__ volatile ("vmovdqu64 %3,%%zmm0\\n\\tvmovdqu64 %4,%%zmm1\\n\\tvmovdqu64 %5,%%zmm2\\n\\tkmovq %6,%%k1\\n\\tmov %7,%%rdi\\n\\t.byte " CODE "\\n\\tvmovdqu64 %%zmm0,%0\\n\\tvmovdqu64 %%zmm1,%1\\n\\tkmovq %%k1,%2" : "=m"(r->v),"=m"(r->mask),"=r"(r->k) : "m"(*(const uint64_t(*)[8])old),"m"(*(const uint64_t(*)[8])a),"m"(*(const uint64_t(*)[8])b),"r"(k),"r"(memory+4) : "zmm0","zmm1","zmm2","k1","rdi","memory","cc"); }
'''
for i,(a,c) in enumerate(zip(forms,codes)):
 text+=f'/* {a} */\nGATHER(c{i}, "'+','.join(f'0x{x:02x}' for x in c)+'")\n'
text+='struct item {const char *hex; case_fn run; int ib,db,n;};\nstatic const struct item cases[]={\n'+''.join(f'{{"{c.hex()}",c{i},{gforms[i][1]},{gforms[i][2]},{gforms[i][3]}}},\n' for i,c in enumerate(codes))+'};\n'
text+='''static void words(const uint64_t *p) {for(int i=0;i<8;i++) printf(" %016" PRIx64,p[i]);}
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
  printf(" %016" PRIx64 "\\n",r.k);
 }
 return 0;
}
'''
(root/'lift/testdata/gather_native.c').write_text(text)
print('generated',len(forms),'VSIB forms')
