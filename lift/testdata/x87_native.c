/* SPDX-License-Identifier: MIT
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
/* fadd st,st(1) */
X87(c0,"0xd8,0xc1")
/* fadd st(1),st */
X87(c1,"0xdc,0xc1")
/* faddp st(1),st */
X87(c2,"0xde,0xc1")
/* fadd dword ptr [rdi] */
X87(c3,"0xd8,0x07")
/* fadd qword ptr [rdi] */
X87(c4,"0xdc,0x07")
/* fiadd word ptr [rdi] */
X87(c5,"0xde,0x07")
/* fiadd dword ptr [rdi] */
X87(c6,"0xda,0x07")
/* fsub st,st(1) */
X87(c7,"0xd8,0xe1")
/* fsub st(1),st */
X87(c8,"0xdc,0xe9")
/* fsubp st(1),st */
X87(c9,"0xde,0xe9")
/* fsub dword ptr [rdi] */
X87(c10,"0xd8,0x27")
/* fsub qword ptr [rdi] */
X87(c11,"0xdc,0x27")
/* fisub word ptr [rdi] */
X87(c12,"0xde,0x27")
/* fisub dword ptr [rdi] */
X87(c13,"0xda,0x27")
/* fsubr st,st(1) */
X87(c14,"0xd8,0xe9")
/* fsubr st(1),st */
X87(c15,"0xdc,0xe1")
/* fsubrp st(1),st */
X87(c16,"0xde,0xe1")
/* fsubr dword ptr [rdi] */
X87(c17,"0xd8,0x2f")
/* fsubr qword ptr [rdi] */
X87(c18,"0xdc,0x2f")
/* fisubr word ptr [rdi] */
X87(c19,"0xde,0x2f")
/* fisubr dword ptr [rdi] */
X87(c20,"0xda,0x2f")
/* fmul st,st(1) */
X87(c21,"0xd8,0xc9")
/* fmul st(1),st */
X87(c22,"0xdc,0xc9")
/* fmulp st(1),st */
X87(c23,"0xde,0xc9")
/* fmul dword ptr [rdi] */
X87(c24,"0xd8,0x0f")
/* fmul qword ptr [rdi] */
X87(c25,"0xdc,0x0f")
/* fimul word ptr [rdi] */
X87(c26,"0xde,0x0f")
/* fimul dword ptr [rdi] */
X87(c27,"0xda,0x0f")
/* fdiv st,st(1) */
X87(c28,"0xd8,0xf1")
/* fdiv st(1),st */
X87(c29,"0xdc,0xf9")
/* fdivp st(1),st */
X87(c30,"0xde,0xf9")
/* fdiv dword ptr [rdi] */
X87(c31,"0xd8,0x37")
/* fdiv qword ptr [rdi] */
X87(c32,"0xdc,0x37")
/* fidiv word ptr [rdi] */
X87(c33,"0xde,0x37")
/* fidiv dword ptr [rdi] */
X87(c34,"0xda,0x37")
/* fdivr st,st(1) */
X87(c35,"0xd8,0xf9")
/* fdivr st(1),st */
X87(c36,"0xdc,0xf1")
/* fdivrp st(1),st */
X87(c37,"0xde,0xf1")
/* fdivr dword ptr [rdi] */
X87(c38,"0xd8,0x3f")
/* fdivr qword ptr [rdi] */
X87(c39,"0xdc,0x3f")
/* fidivr word ptr [rdi] */
X87(c40,"0xde,0x3f")
/* fidivr dword ptr [rdi] */
X87(c41,"0xda,0x3f")
/* fld dword ptr [rdi] */
X87(c42,"0xd9,0x07")
/* fld qword ptr [rdi] */
X87(c43,"0xdd,0x07")
/* fld tbyte ptr [rdi] */
X87(c44,"0xdb,0x2f")
/* fld st(1) */
X87(c45,"0xd9,0xc1")
/* fild word ptr [rdi] */
X87(c46,"0xdf,0x07")
/* fild dword ptr [rdi] */
X87(c47,"0xdb,0x07")
/* fild qword ptr [rdi] */
X87(c48,"0xdf,0x2f")
/* fst dword ptr [rdi] */
X87(c49,"0xd9,0x17")
/* fst qword ptr [rdi] */
X87(c50,"0xdd,0x17")
/* fstp dword ptr [rdi] */
X87(c51,"0xd9,0x1f")
/* fstp qword ptr [rdi] */
X87(c52,"0xdd,0x1f")
/* fstp tbyte ptr [rdi] */
X87(c53,"0xdb,0x3f")
/* fist word ptr [rdi] */
X87(c54,"0xdf,0x17")
/* fist dword ptr [rdi] */
X87(c55,"0xdb,0x17")
/* fistp word ptr [rdi] */
X87(c56,"0xdf,0x1f")
/* fistp dword ptr [rdi] */
X87(c57,"0xdb,0x1f")
/* fistp qword ptr [rdi] */
X87(c58,"0xdf,0x3f")
/* fisttp word ptr [rdi] */
X87(c59,"0xdf,0x0f")
/* fisttp dword ptr [rdi] */
X87(c60,"0xdb,0x0f")
/* fisttp qword ptr [rdi] */
X87(c61,"0xdd,0x0f")
/* fst st(1) */
X87(c62,"0xdd,0xd1")
/* fstp st(1) */
X87(c63,"0xdd,0xd9")
/* fcom st(1) */
X87(c64,"0xd8,0xd1")
/* fcomp st(1) */
X87(c65,"0xd8,0xd9")
/* fucom st(1) */
X87(c66,"0xdd,0xe1")
/* fucomp st(1) */
X87(c67,"0xdd,0xe9")
/* fcomi st,st(1) */
X87(c68,"0xdb,0xf1")
/* fcomip st,st(1) */
X87(c69,"0xdf,0xf1")
/* fucomi st,st(1) */
X87(c70,"0xdb,0xe9")
/* fucomip st,st(1) */
X87(c71,"0xdf,0xe9")
/* fcompp */
X87(c72,"0xde,0xd9")
/* fucompp */
X87(c73,"0xda,0xe9")
/* ftst */
X87(c74,"0xd9,0xe4")
/* fsqrt */
X87(c75,"0xd9,0xfa")
/* frndint */
X87(c76,"0xd9,0xfc")
/* fchs */
X87(c77,"0xd9,0xe0")
/* fabs */
X87(c78,"0xd9,0xe1")
/* fincstp */
X87(c79,"0xd9,0xf7")
/* fdecstp */
X87(c80,"0xd9,0xf6")
/* fnop */
X87(c81,"0xd9,0xd0")
/* fninit */
X87(c82,"0xdb,0xe3")
/* fnclex */
X87(c83,"0xdb,0xe2")
/* fld1 */
X87(c84,"0xd9,0xe8")
/* fldz */
X87(c85,"0xd9,0xee")
/* fwait */
X87(c86,"0x9b")
/* fxch st(1) */
X87(c87,"0xd9,0xc9")
/* ffree st(1) */
X87(c88,"0xdd,0xc1")
/* ffreep st(1) */
X87(c89,"0xdf,0xc1")
/* fcom dword ptr [rdi] */
X87(c90,"0xd8,0x17")
/* fcom qword ptr [rdi] */
X87(c91,"0xdc,0x17")
/* fcomp dword ptr [rdi] */
X87(c92,"0xd8,0x1f")
/* fcomp qword ptr [rdi] */
X87(c93,"0xdc,0x1f")
/* ficom word ptr [rdi] */
X87(c94,"0xde,0x17")
/* ficom dword ptr [rdi] */
X87(c95,"0xda,0x17")
/* ficomp word ptr [rdi] */
X87(c96,"0xde,0x1f")
/* ficomp dword ptr [rdi] */
X87(c97,"0xda,0x1f")
/* fscale */
X87(c98,"0xd9,0xfd")
/* fprem */
X87(c99,"0xd9,0xf8")
/* fprem1 */
X87(c100,"0xd9,0xf5")
/* fnstcw word ptr [rdi] */
X87(c101,"0xd9,0x3f")
/* fnstsw word ptr [rdi] */
X87(c102,"0xdd,0x3f")
/* fnstsw ax */
X87(c103,"0xdf,0xe0")
/* fldcw word ptr [rdi] */
X87(c104,"0xd9,0x2f")
struct item {const char *hex;case_fn run;int kind;uint16_t mask;int compare_flags;};
static const struct item cases[]={
{"d8c1",c0,0,0xbaff,0},
{"dcc1",c1,0,0xbaff,0},
{"dec1",c2,0,0xbaff,0},
{"d807",c3,32,0xbaff,0},
{"dc07",c4,64,0xbaff,0},
{"de07",c5,116,0xbaff,0},
{"da07",c6,132,0xbaff,0},
{"d8e1",c7,0,0xbaff,0},
{"dce9",c8,0,0xbaff,0},
{"dee9",c9,0,0xbaff,0},
{"d827",c10,32,0xbaff,0},
{"dc27",c11,64,0xbaff,0},
{"de27",c12,116,0xbaff,0},
{"da27",c13,132,0xbaff,0},
{"d8e9",c14,0,0xbaff,0},
{"dce1",c15,0,0xbaff,0},
{"dee1",c16,0,0xbaff,0},
{"d82f",c17,32,0xbaff,0},
{"dc2f",c18,64,0xbaff,0},
{"de2f",c19,116,0xbaff,0},
{"da2f",c20,132,0xbaff,0},
{"d8c9",c21,0,0xbaff,0},
{"dcc9",c22,0,0xbaff,0},
{"dec9",c23,0,0xbaff,0},
{"d80f",c24,32,0xbaff,0},
{"dc0f",c25,64,0xbaff,0},
{"de0f",c26,116,0xbaff,0},
{"da0f",c27,132,0xbaff,0},
{"d8f1",c28,0,0xbaff,0},
{"dcf9",c29,0,0xbaff,0},
{"def9",c30,0,0xbaff,0},
{"d837",c31,32,0xbaff,0},
{"dc37",c32,64,0xbaff,0},
{"de37",c33,116,0xbaff,0},
{"da37",c34,132,0xbaff,0},
{"d8f9",c35,0,0xbaff,0},
{"dcf1",c36,0,0xbaff,0},
{"def1",c37,0,0xbaff,0},
{"d83f",c38,32,0xbaff,0},
{"dc3f",c39,64,0xbaff,0},
{"de3f",c40,116,0xbaff,0},
{"da3f",c41,132,0xbaff,0},
{"d907",c42,32,0xbaff,0},
{"dd07",c43,64,0xbaff,0},
{"db2f",c44,80,0xbaff,0},
{"d9c1",c45,0,0xbaff,0},
{"df07",c46,116,0xbaff,0},
{"db07",c47,132,0xbaff,0},
{"df2f",c48,164,0xbaff,0},
{"d917",c49,0,0xbaff,0},
{"dd17",c50,0,0xbaff,0},
{"d91f",c51,0,0xbaff,0},
{"dd1f",c52,0,0xbaff,0},
{"db3f",c53,0,0xbaff,0},
{"df17",c54,0,0xbaff,0},
{"db17",c55,0,0xbaff,0},
{"df1f",c56,0,0xbaff,0},
{"db1f",c57,0,0xbaff,0},
{"df3f",c58,0,0xbaff,0},
{"df0f",c59,0,0xbaff,0},
{"db0f",c60,0,0xbaff,0},
{"dd0f",c61,0,0xbaff,0},
{"ddd1",c62,0,0xbaff,0},
{"ddd9",c63,0,0xbaff,0},
{"d8d1",c64,0,0xffff,0},
{"d8d9",c65,0,0xffff,0},
{"dde1",c66,0,0xffff,0},
{"dde9",c67,0,0xffff,0},
{"dbf1",c68,0,0xffff,1},
{"dff1",c69,0,0xffff,1},
{"dbe9",c70,0,0xffff,1},
{"dfe9",c71,0,0xffff,1},
{"ded9",c72,0,0xffff,0},
{"dae9",c73,0,0xffff,0},
{"d9e4",c74,0,0xbaff,0},
{"d9fa",c75,0,0xbaff,0},
{"d9fc",c76,0,0xbaff,0},
{"d9e0",c77,0,0xbaff,0},
{"d9e1",c78,0,0xbaff,0},
{"d9f7",c79,0,0xbaff,0},
{"d9f6",c80,0,0xbaff,0},
{"d9d0",c81,0,0xffff,0},
{"dbe3",c82,0,0xffff,0},
{"dbe2",c83,0,0xffff,0},
{"d9e8",c84,0,0xbaff,0},
{"d9ee",c85,0,0xbaff,0},
{"9b",c86,0,0xffff,0},
{"d9c9",c87,0,0xbaff,0},
{"ddc1",c88,0,0xb8ff,0},
{"dfc1",c89,0,0xb8ff,0},
{"d817",c90,32,0xffff,0},
{"dc17",c91,64,0xffff,0},
{"d81f",c92,32,0xffff,0},
{"dc1f",c93,64,0xffff,0},
{"de17",c94,116,0xffff,0},
{"da17",c95,132,0xffff,0},
{"de1f",c96,116,0xffff,0},
{"da1f",c97,132,0xffff,0},
{"d9fd",c98,201,0xbaff,0},
{"d9f8",c99,202,0xffff,0},
{"d9f5",c100,202,0xffff,0},
{"d93f",c101,0,0xffff,0},
{"dd3f",c102,0,0xffff,0},
{"dfe0",c103,0,0xffff,0},
{"d92f",c104,200,0xffff,0},
};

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
