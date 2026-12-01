/* SPDX-License-Identifier: MIT
 * Bounded native AArch64 oracle. Encodings are independent LLVM 19 output.
 * Baseline A64 integer and Advanced SIMD instructions require no extensions.
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if !defined(__aarch64__)
#error "arm64_native.c must only be compiled on an AArch64 host"
#endif

#define SCALAR(encoding)                                                     \
    __asm__ volatile(                                                        \
        "msr nzcv, %4\n\t"                                                 \
        "mov x1, %2\n\t"                                                   \
        "mov x2, %3\n\t"                                                   \
        ".inst " #encoding "\n\t"                                         \
        "mov %0, x0\n\t"                                                   \
        "mrs %1, nzcv\n\t"                                                 \
        : "=r"(result), "=r"(flags)                                         \
        : "r"(a), "r"(b), "r"(initial_flags)                                \
        : "x0", "x1", "x2", "cc")

static void scalar(uint32_t word, uint64_t a, uint64_t b,
                   uint64_t initial_flags) {
    uint64_t result, flags;
    switch (word) {
    case 0x2b020020: SCALAR(0x2b020020); break; /* adds w0,w1,w2 */
    case 0xeb020020: SCALAR(0xeb020020); break; /* subs x0,x1,x2 */
    case 0xba020020: SCALAR(0xba020020); break; /* adcs x0,x1,x2 */
    case 0xfa020020: SCALAR(0xfa020020); break; /* sbcs x0,x1,x2 */
    case 0x9ac20c20: SCALAR(0x9ac20c20); break; /* sdiv x0,x1,x2 */
    case 0x1ac20820: SCALAR(0x1ac20820); break; /* udiv w0,w1,w2 */
    default: abort();
    }
    printf("S %08" PRIx32 " %016" PRIx64 " %016" PRIx64
           " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n",
           word, a, b, initial_flags, result, flags);
}

#define VECTOR(encoding)                                                     \
    __asm__ volatile(                                                        \
        "ldr q1, [%1]\n\t"                                                 \
        "ldr q2, [%2]\n\t"                                                 \
        ".inst " #encoding "\n\t"                                         \
        "str q0, [%0]\n\t"                                                 \
        : : "r"(result), "r"(a), "r"(b)                                    \
        : "v0", "v1", "v2", "memory")

static void vector(uint32_t word, const uint64_t a[2], const uint64_t b[2]) {
    uint64_t result[2];
    switch (word) {
    case 0x4ea28420: VECTOR(0x4ea28420); break; /* add v0.4s,v1.4s,v2.4s */
    case 0x4e823820: VECTOR(0x4e823820); break; /* zip1 v0.4s,v1.4s,v2.4s */
    default: abort();
    }
    printf("V %08" PRIx32 " %016" PRIx64 " %016" PRIx64
           " %016" PRIx64 " %016" PRIx64 " %016" PRIx64
           " %016" PRIx64 "\n",
           word, a[0], a[1], b[0], b[1], result[0], result[1]);
}

int main(void) {
    const uint64_t a[] = {
        0, 0, 1, UINT64_MAX, UINT64_C(0x8000000000000000),
        UINT64_C(0x7fffffffffffffff), UINT64_C(0xffffffff),
        UINT64_C(0x80000000), UINT64_C(0x8000000000000000),
        17, UINT64_C(0xffffffffffffffef), UINT64_C(0x0123456789abcdef)
    };
    const uint64_t b[] = {
        0, 1, 1, 1, UINT64_MAX, 1, 1, UINT64_C(0x80000000),
        0, 3, 3, UINT64_C(0xfedcba9876543210)
    };
    const uint32_t scalar_words[] = {
        0x2b020020, 0xeb020020, 0xba020020, 0xfa020020,
        0x9ac20c20, 0x1ac20820
    };
    const uint32_t vector_words[] = {0x4ea28420, 0x4e823820};
    for (unsigned op = 0; op < sizeof(scalar_words) / sizeof(*scalar_words); ++op) {
        for (unsigned i = 0; i < sizeof(a) / sizeof(*a); ++i) {
            for (unsigned carry = 0; carry < 2; ++carry) {
                uint64_t nzcv = (uint64_t)((i & 13) | (carry << 1)) << 28;
                scalar(scalar_words[op], a[i], b[i], nzcv);
            }
        }
    }
    for (unsigned op = 0; op < sizeof(vector_words) / sizeof(*vector_words); ++op) {
        for (unsigned i = 0; i < sizeof(a) / sizeof(*a); ++i) {
            uint64_t left[2] = {a[i], b[i]};
            uint64_t right[2] = {b[(i + 3) % 12], a[(i + 5) % 12]};
            vector(vector_words[op], left, right);
        }
    }
    return 0;
}
