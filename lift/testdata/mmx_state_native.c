/* SPDX-License-Identifier: MIT
 * Raw-byte EMMS state oracle; the status samples precede the final FNINIT. */
#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static void probe(uint16_t *before,uint16_t *after) {
 __asm__ volatile (".byte 0xdb,0xe3\n\t.byte 0xd9,0xe8\n\t.byte 0xd9,0xe8\n\t.byte 0xdf,0xe0\n\tmovw %%ax,%0\n\t.byte 0x0f,0x77\n\t.byte 0xdf,0xe0\n\tmovw %%ax,%1\n\t.byte 0xdb,0xe3" : "=m"(*before),"=m"(*after) : : "rax","st","st(1)","memory");
}
int main(void) { uint16_t before,after; probe(&before,&after);printf("before=%04x after=%04x\n",before,after);return 0; }
