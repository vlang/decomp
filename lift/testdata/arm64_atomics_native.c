/* SPDX-License-Identifier: MIT
 * Independent AArch64 assembler/hardware oracle for the scalar LSE forms.
 * The assembler receives mnemonics; the decompiler receives encoded words.
 * Run natively or under qemu-aarch64 -cpu max on other hosts.
 */
#include <stdint.h>
#include <stdio.h>
#if defined(__linux__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

static const uint64_t samples[] = {
    0, 1, UINT64_C(0xffffffffffffffff), UINT64_C(0x807f80007fffffff),
    UINT64_C(0x8000000000000000), UINT64_C(0x7fffffffffffffff),
    UINT64_C(0x0123456789abcdef), UINT64_C(0xfedcba9876543210)
};

#define RMW(NAME, WIDTH, REG, WORD) do { \
    uint64_t cell = initial, observed; \
    __asm__ volatile(NAME " %" REG "2, %" REG "0, [%1]" \
        : "=&r"(observed) : "r"(&cell), "r"(input) : "memory"); \
    printf("%08x %x %016llx %016llx %016llx %016llx %016llx\n", \
        (unsigned)(WORD), WIDTH, (unsigned long long)initial, \
        (unsigned long long)input, (unsigned long long)expected, \
        (unsigned long long)observed, (unsigned long long)cell); \
} while (0)

#define RMW_ORDERS(NAME, OP, WIDTH, SIZE, SUFFIX, REG) \
    RMW(NAME SUFFIX, WIDTH, REG, 0x38210062u | ((SIZE) << 30) | ((OP) << 12)); \
    RMW(NAME "a" SUFFIX, WIDTH, REG, 0x38a10062u | ((SIZE) << 30) | ((OP) << 12)); \
    RMW(NAME "l" SUFFIX, WIDTH, REG, 0x38610062u | ((SIZE) << 30) | ((OP) << 12)); \
    RMW(NAME "al" SUFFIX, WIDTH, REG, 0x38e10062u | ((SIZE) << 30) | ((OP) << 12))

#define RMW_WIDTHS(NAME, OP) \
    RMW_ORDERS(NAME, OP, 8, 0u, "b", "w"); \
    RMW_ORDERS(NAME, OP, 16, 1u, "h", "w"); \
    RMW_ORDERS(NAME, OP, 32, 2u, "", "w"); \
    RMW_ORDERS(NAME, OP, 64, 3u, "", "")

#define CAS(NAME, WIDTH, REG, WORD) do { \
    uint64_t cell = initial, observed = expected; \
    __asm__ volatile(NAME " %" REG "0, %" REG "2, [%1]" \
        : "+&r"(observed) : "r"(&cell), "r"(input) : "memory"); \
    printf("%08x %x %016llx %016llx %016llx %016llx %016llx\n", \
        (unsigned)(WORD), WIDTH, (unsigned long long)initial, \
        (unsigned long long)input, (unsigned long long)expected, \
        (unsigned long long)observed, (unsigned long long)cell); \
} while (0)

#define CAS_ORDERS(WIDTH, SIZE, SUFFIX, REG) \
    CAS("cas" SUFFIX, WIDTH, REG, 0x08a17c62u | ((SIZE) << 30)); \
    CAS("casa" SUFFIX, WIDTH, REG, 0x08e17c62u | ((SIZE) << 30)); \
    CAS("casl" SUFFIX, WIDTH, REG, 0x08a1fc62u | ((SIZE) << 30)); \
    CAS("casal" SUFFIX, WIDTH, REG, 0x08e1fc62u | ((SIZE) << 30))

int main(void) {
#if defined(__linux__) && defined(HWCAP_ATOMICS)
    if (!(getauxval(AT_HWCAP) & HWCAP_ATOMICS)) {
        puts("SKIP AArch64 LSE native oracle: CPU lacks FEAT_LSE");
        return 0;
    }
#endif
    for (unsigned i = 0; i < sizeof(samples)/sizeof(samples[0]); ++i) {
        for (unsigned j = 0; j < sizeof(samples)/sizeof(samples[0]); ++j) {
            const uint64_t initial = samples[i], input = samples[j];
            const uint64_t expected = initial ^ (j & 1); /* both CAS outcomes */
            RMW_WIDTHS("ldadd", 0);
            RMW_WIDTHS("ldclr", 1);
            RMW_WIDTHS("ldeor", 2);
            RMW_WIDTHS("ldset", 3);
            RMW_WIDTHS("ldsmax", 4);
            RMW_WIDTHS("ldsmin", 5);
            RMW_WIDTHS("ldumax", 6);
            RMW_WIDTHS("ldumin", 7);
            RMW_WIDTHS("swp", 8);
            CAS_ORDERS(8, 0u, "b", "w");
            CAS_ORDERS(16, 1u, "h", "w");
            CAS_ORDERS(32, 2u, "", "w");
            CAS_ORDERS(64, 3u, "", "");
        }
    }
    return 0;
}
