/* SPDX-License-Identifier: MIT
 * Isolated native C1 status probe; raw FCOMI byte encoding is db f1. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
__attribute__((noinline)) static void probe(uint16_t *before,uint16_t *after) {
 uint8_t env[28];
 __asm__ volatile("fninit\n\tfld1\n\tfld1\n\tfnstenv %0" : "=m"(env) : : "st","st(1)","memory");
 uint16_t sw;memcpy(&sw,env+4,2);sw|=0x200;memcpy(env+4,&sw,2);
 __asm__ volatile("fldenv %2\n\tfnstsw %%ax\n\tmovw %%ax,%0\n\t.byte 0xdb,0xf1\n\tfnstsw %%ax\n\tmovw %%ax,%1\n\tfninit" : "=m"(*before),"=m"(*after) : "m"(env) : "rax","st","st(1)","cc","memory");
}
int main(void){uint16_t a,b;probe(&a,&b);printf("before=%04x after=%04x\n",a,b);}
