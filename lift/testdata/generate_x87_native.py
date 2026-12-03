#!/usr/bin/env python3
"""Regenerate independent native x87 instruction fixtures with llvm-mc."""
from pathlib import Path
import os
import re
import subprocess
forms=[]
for op in ['fadd','fsub','fsubr','fmul','fdiv','fdivr']:
 forms += [(f'{op} st,st(1)',0),(f'{op} st(1),st',0),(f'{op}p st(1),st',0)]
 for width in ['dword','qword']: forms.append((f'{op} {width} ptr [rdi]',32 if width=='dword' else 64))
 for width in ['word','dword']: forms.append((f'fi{op[1:]} {width} ptr [rdi]',116 if width=='word' else 132))
for width,bits in [('dword',32),('qword',64),('tbyte',80)]: forms.append((f'fld {width} ptr [rdi]',bits))
forms.append(('fld st(1)',0))
for width,bits in [('word',16),('dword',32),('qword',64)]: forms.append((f'fild {width} ptr [rdi]',100+bits))
for op,widths in [('fst',['dword','qword']),('fstp',['dword','qword','tbyte']),('fist',['word','dword']),('fistp',['word','dword','qword']),('fisttp',['word','dword','qword'])]:
 for width in widths: forms.append((f'{op} {width} ptr [rdi]',0))
forms += [('fst st(1)',0),('fstp st(1)',0)]
for op in ['fcom','fcomp','fucom','fucomp']: forms.append((f'{op} st(1)',0))
for op in ['fcomi','fcomip','fucomi','fucomip']: forms.append((f'{op} st,st(1)',0))
for op in ['fcompp','fucompp','ftst','fsqrt','frndint','fchs','fabs','fincstp','fdecstp','fnop','fninit','fnclex','fld1','fldz','fwait']: forms.append((op,0))
for op in ['fxch','ffree','ffreep']: forms.append((f'{op} st(1)',0))
for op in ['fcom','fcomp']:
 for width,bits in [('dword',32),('qword',64)]: forms.append((f'{op} {width} ptr [rdi]',bits))
for op in ['ficom','ficomp']:
 for width,bits in [('word',16),('dword',32)]: forms.append((f'{op} {width} ptr [rdi]',100+bits))
forms += [('fscale',201),('fprem',202),('fprem1',202)]
forms += [('fnstcw word ptr [rdi]',0),('fnstsw word ptr [rdi]',0),('fnstsw ax',0),('fldcw word ptr [rdi]',200)]
p=subprocess.run([os.environ.get('LLVM_MC','llvm-mc'),'-triple=x86_64','-show-encoding','-x86-asm-syntax=intel'],input='\n'.join(x[0] for x in forms)+'\n',text=True,capture_output=True,check=True)
codes=[bytes(int(x,16) for x in v.split(',')) for v in re.findall(r'encoding: \[(.*?)\]',p.stdout)]
assert len(codes)==len(forms)
text=r'''/* SPDX-License-Identifier: MIT
 * Independent complete-instruction x87 oracle. Encodings are from LLVM 19;
 * FRSTOR/FNSAVE supply and capture architectural state around the raw bytes. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct {uint64_t sig;uint16_t se;} ext80;
typedef struct {uint8_t env[108];uint64_t rax,flags;} result;
typedef void (*case_fn)(const uint8_t*,uint64_t*,result*);
#define X87(NAME,CODE) \
__attribute__((noinline)) static void NAME(const uint8_t *input,uint64_t *memory,result *r) { \
 __asm__ volatile ("frstor %3\n\tmov %4,%%rdi\n\tmovabs $0x1122334455667788,%%rax\n\tpushq $0x202\n\tpopfq\n\t.byte " CODE "\n\tmov %%rax,%1\n\tpushfq\n\tpopq %2\n\tfnsave %0\n\tfninit" : "=m"(r->env),"=m"(r->rax),"=m"(r->flags) : "m"(*(const uint8_t(*)[108])input),"r"(memory) : "rax","rdi","st","st(1)","st(2)","st(3)","st(4)","st(5)","st(6)","st(7)","memory","cc"); }
'''
for i,((asm,_),code) in enumerate(zip(forms,codes)):
 text+=f'/* {asm} */\nX87(c{i},"'+','.join(f'0x{x:02x}' for x in code)+'")\n'
text+='struct item {const char *hex;case_fn run;int kind;uint16_t mask;int compare_flags;};\nstatic const struct item cases[]={\n'
for i,((asm,kind),code) in enumerate(zip(forms,codes)):
 op=asm.split()[0]
 mask=0xb8ff if op in ['ffree','ffreep'] else (0xffff if op.startswith(('fcom','fucom','ficom','fn','fldcw')) or op in ['fwait','fprem','fprem1'] else 0xbaff)
 text+=f'{{"{code.hex()}",c{i},{kind},0x{mask:04x},{int(op in ["fcomi","fcomip","fucomi","fucomip"])}}},\n'
text+='};\n'
text+=r'''
static uint64_t rng=UINT64_C(0x926837bca7836451);
static uint64_t next(void) {rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return rng;}
static uint16_t word(const uint8_t *p) {uint16_t x;memcpy(&x,p,2);return x;}
static void putword(uint8_t *p,uint16_t x) {memcpy(p,&x,2);}
static unsigned tag(ext80 x) {unsigned e=x.se&0x7fff;return !x.sig&&!e?1:!e||e==0x7fff||!(x.sig>>63)?2:0;}
static void state(uint8_t *p,uint16_t cw,uint16_t sw,uint16_t tw,const ext80 *values) {
 memset(p,0,108);putword(p,cw);putword(p+4,sw);putword(p+8,tw);unsigned top=(sw>>11)&7;
 for(int i=0;i<8;i++) {ext80 v=values[(top+i)&7];memcpy(p+28+10*i,&v.sig,8);putword(p+36+10*i,v.se);}
}
static void printstate(const uint8_t *p) {
 printf(" %04x %04x %04x",word(p),word(p+4),word(p+8));unsigned top=(word(p+4)>>11)&7;
 for(int i=0;i<8;i++) {int at=(i+8-top)&7;uint64_t sig;memcpy(&sig,p+28+at*10,8);printf(" %016" PRIx64 " %04x",sig,word(p+36+at*10));}
}
static void words(const uint64_t *p) {for(int i=0;i<8;i++) printf(" %016" PRIx64,p[i]);}
static int amd_host(void) {uint32_t a,b,c,d;__asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"0"(0));return b==0x68747541&&d==0x69746e65&&c==0x444d4163;}
int main(void) {
 unsigned qualified=0;int amd=amd_host();
 const ext80 edge[]={
 {UINT64_C(0x8000000000000000),0x3fff},{UINT64_C(0x8000000000000000),0x4000},
 {UINT64_C(0x8000000000000000),0x3fc3},{UINT64_C(0x8000000000000001),0x3fff},
 {0,0},{0,0x8000},{UINT64_MAX,0x7ffe},{1,0},
 {UINT64_C(0xc000000000012345),0x7fff},{UINT64_C(0x8000000000012345),0xffff},
 {UINT64_C(0x8000000000000000),0x7fff},{UINT64_C(0x8000000000000000),0},
 {UINT64_C(0x4000000000000000),0x4000},{UINT64_C(0x8000000000000000),0xbfff},
 {UINT64_C(0xfedcba9876543210),0xbffb},{UINT64_C(0x8000000000000000),0x0001}};
 const uint32_t f32[]={0x3f800000,0x40000000,0x33000000,0x3f800001,0,0x80000000,0x7f7fffff,1,0x7fc12345,0xff812345,0x7f800000,0x00800000,0x7fa98765,0xbf800000,0xc1234567,0x00008000};
 const uint64_t f64[]={UINT64_C(0x3ff0000000000000),UINT64_C(0x4000000000000000),UINT64_C(0x3c30000000000000),UINT64_C(0x3ff0000000000001),0,UINT64_C(0x8000000000000000),UINT64_C(0x7fefffffffffffff),1,UINT64_C(0x7ff8123456789abc),UINT64_C(0xfff0123456789abc),UINT64_C(0x7ff0000000000000),UINT64_C(0x0010000000000000),UINT64_C(0x7ff7123456789abc),UINT64_C(0xbff0000000000000),UINT64_C(0xc123456789abcdef),UINT64_C(0x0000800000000000)};
 for(unsigned ci=0;ci<sizeof(cases)/sizeof(cases[0]);ci++) for(unsigned j=0;j<24;j++) {
  const struct item *c=&cases[ci];uint8_t initial[108];uint64_t memory[8],original[8];ext80 values[8];result out;
  unsigned top=j%8;uint16_t cw=(uint16_t)(0x007f+((j%3==0?3:j%3==1?2:0)<<8)+((j/3)%4<<10));
  uint16_t sw=(uint16_t)((top<<11)|(j%2?0x200:0)|(j>=12?0x20:0)),tw=0xffff;
  for(int i=0;i<8;i++) {values[i]=(ext80){UINT64_C(0x8000000000000000)+i,0x3fff};memory[i]=next();}
  values[top]=edge[j%16];values[(top+1)&7]=edge[(j*5+1)%16];
  if(c->kind==202) { /* Single completed step: exponent difference stays below 64. */
   values[top]=(ext80){next()|UINT64_C(0x8000000000000000),(uint16_t)(0x3ffb+j%9+((j&1)<<15))};
   values[(top+1)&7]=(ext80){next()|UINT64_C(0x8000000000000000),(uint16_t)(0x3ffb+(j*5)%9+((j&2)<<14))};
  }
  if(j%12!=10) for(int i=0;i<(j%12==11?8:2);i++) {int at=(top+i)&7;tw=(uint16_t)((tw&~(3u<<(2*at)))|(tag(values[at])<<(2*at)));}
  if(c->kind==32) memcpy(memory,&f32[j%16],4);
  if(c->kind==64) memory[0]=f64[j%16];
  if(c->kind==80) {memcpy(memory,&edge[j%16].sig,8);memcpy((uint8_t*)memory+8,&edge[j%16].se,2);}
  if(c->kind==200) {uint16_t newcw=(uint16_t)(0x027f|(((j+1)%4)<<10));memcpy(memory,&newcw,2);}
  memcpy(original,memory,sizeof memory);state(initial,cw,sw,tw,values);c->run(initial,memory,&out);
  uint16_t checked=c->mask;
  /* AMD hardware observed here preserves C1; Intel/AMD manuals prescribe zero.
   * Qualify only that differing bit, never discard the remaining state checks. */
  if(amd&&c->compare_flags&&(sw&0x200)) {checked&=(uint16_t)~0x200;qualified++;}
  printf("%s %04x",c->hex,checked);printstate(initial);words(original);printstate(out.env);words(memory);printf(" %016" PRIx64 " %016" PRIx64 "\n",out.rax,out.flags);
 }
 if(qualified) printf("QUALIFIED FCOMI C1 documented-zero premise: %u AMD cases; all other state compared\n",qualified);
 return 0;
}
'''
Path(__file__).with_name('x87_native.c').write_text(text)
print(f'generated {len(forms)} x87 forms ({len(forms)*24} native cases)')
