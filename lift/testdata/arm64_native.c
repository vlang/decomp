/* SPDX-License-Identifier: MIT
 * Bounded native AArch64 oracle. The original integer encodings are LLVM 19
 * output; floating encodings follow the A64 fields and execute on hardware.
 * Baseline integer, scalar FP and Advanced SIMD require no extensions.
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

#define FLOATING(encoding)                                                   \
    __asm__ volatile(                                                        \
        "fmov d1, %2\n\t"                                                 \
        "fmov d2, %3\n\t"                                                 \
        "fmov d3, %4\n\t"                                                 \
        ".inst " #encoding "\n\t"                                         \
        "fmov %0, d0\n\t"                                                 \
        "umov %1, v0.d[1]\n\t"                                             \
        : "=r"(result[0]), "=r"(result[1])                                 \
        : "r"(a), "r"(b), "r"(c)                                          \
        : "v0", "v1", "v2", "v3")

static void floating(uint32_t word, uint64_t a, uint64_t b, uint64_t c) {
    uint64_t result[2];
    switch (word) {
    case 0x1e222820: FLOATING(0x1e222820); break; /* fadd s0,s1,s2 */
    case 0x1e223820: FLOATING(0x1e223820); break; /* fsub s0,s1,s2 */
    case 0x1e220820: FLOATING(0x1e220820); break; /* fmul s0,s1,s2 */
    case 0x1e221820: FLOATING(0x1e221820); break; /* fdiv s0,s1,s2 */
    case 0x1e21c020: FLOATING(0x1e21c020); break; /* fsqrt s0,s1 */
    case 0x1e228820: FLOATING(0x1e228820); break; /* fnmul s0,s1,s2 */
    case 0x1f020c20: FLOATING(0x1f020c20); break; /* fmadd s0,s1,s2,s3 */
    case 0x1f028c20: FLOATING(0x1f028c20); break; /* fmsub s0,s1,s2,s3 */
    case 0x1f220c20: FLOATING(0x1f220c20); break; /* fnmadd s0,s1,s2,s3 */
    case 0x1f228c20: FLOATING(0x1f228c20); break; /* fnmsub s0,s1,s2,s3 */
    case 0x1e622820: FLOATING(0x1e622820); break; /* fadd d0,d1,d2 */
    case 0x1e623820: FLOATING(0x1e623820); break; /* fsub d0,d1,d2 */
    case 0x1e620820: FLOATING(0x1e620820); break; /* fmul d0,d1,d2 */
    case 0x1e621820: FLOATING(0x1e621820); break; /* fdiv d0,d1,d2 */
    case 0x1e61c020: FLOATING(0x1e61c020); break; /* fsqrt d0,d1 */
    case 0x1e628820: FLOATING(0x1e628820); break; /* fnmul d0,d1,d2 */
    case 0x1f420c20: FLOATING(0x1f420c20); break; /* fmadd d0,d1,d2,d3 */
    case 0x1f428c20: FLOATING(0x1f428c20); break; /* fmsub d0,d1,d2,d3 */
    case 0x1f620c20: FLOATING(0x1f620c20); break; /* fnmadd d0,d1,d2,d3 */
    case 0x1f628c20: FLOATING(0x1f628c20); break; /* fnmsub d0,d1,d2,d3 */
    default: abort();
    }
    printf("F %08" PRIx32 " %016" PRIx64 " %016" PRIx64
           " %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n",
           word, a, b, c, result[0], result[1]);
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
    case 0x0e22d420: VECTOR(0x0e22d420); break; /* fadd v0.2s,v1.2s,v2.2s */
    case 0x0ea2d420: VECTOR(0x0ea2d420); break; /* fsub v0.2s,v1.2s,v2.2s */
    case 0x2e22dc20: VECTOR(0x2e22dc20); break; /* fmul v0.2s,v1.2s,v2.2s */
    case 0x2e22fc20: VECTOR(0x2e22fc20); break; /* fdiv v0.2s,v1.2s,v2.2s */
    case 0x4e22d420: VECTOR(0x4e22d420); break; /* fadd v0.4s,v1.4s,v2.4s */
    case 0x4ea2d420: VECTOR(0x4ea2d420); break; /* fsub v0.4s,v1.4s,v2.4s */
    case 0x6e22dc20: VECTOR(0x6e22dc20); break; /* fmul v0.4s,v1.4s,v2.4s */
    case 0x6e22fc20: VECTOR(0x6e22fc20); break; /* fdiv v0.4s,v1.4s,v2.4s */
    case 0x4e62d420: VECTOR(0x4e62d420); break; /* fadd v0.2d,v1.2d,v2.2d */
    case 0x4ee2d420: VECTOR(0x4ee2d420); break; /* fsub v0.2d,v1.2d,v2.2d */
    case 0x6e62dc20: VECTOR(0x6e62dc20); break; /* fmul v0.2d,v1.2d,v2.2d */
    case 0x6e62fc20: VECTOR(0x6e62fc20); break; /* fdiv v0.2d,v1.2d,v2.2d */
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
    /* Transport raw bits through GPRs: C must not quiet signaling NaNs.
     * Explicit FPCR=0 selects AH=DN=FZ=0 and round-to-nearest. */
    uint64_t saved_fpcr, saved_fpsr;
    __asm__ volatile("mrs %0, fpcr\n\tmrs %1, fpsr\n\t"
                     "msr fpcr, xzr\n\tmsr fpsr, xzr\n\tisb"
                     : "=r"(saved_fpcr), "=r"(saved_fpsr) : : "memory");
    const uint64_t fp[2][11][3] = {
        {{0, 0, 0x3f800000}, {0x7f800000, 0xff800000, 0xffc00333},
         {0x7f800000, 0, 0xffc00333}, {0, 0x7f800000, 0xffc00333},
         {0xbf800000, 0x3f800000, 0x3f800000},
         {0x7fc00111, 0xff800222, 0xffc00333},
         {0xff800111, 0x7fc00222, 0xff800333},
         {0x7fc00111, 0xffc00222, 0x7fc00333},
         {0x80000000, 0x3f800000, 0},
         {0, 0x7f800000, 0xff800333}, {0x7f800000, 0, 0xff800333}},
        {{0, 0, UINT64_C(0x3ff0000000000000)},
         {UINT64_C(0x7ff0000000000000), UINT64_C(0xfff0000000000000), UINT64_C(0xfff8000000000333)},
         {UINT64_C(0x7ff0000000000000), 0, UINT64_C(0xfff8000000000333)},
         {0, UINT64_C(0x7ff0000000000000), UINT64_C(0xfff8000000000333)},
         {UINT64_C(0xbff0000000000000), UINT64_C(0x3ff0000000000000), UINT64_C(0x3ff0000000000000)},
         {UINT64_C(0x7ff8000000000111), UINT64_C(0xfff0000000000222), UINT64_C(0xfff8000000000333)},
         {UINT64_C(0xfff0000000000111), UINT64_C(0x7ff8000000000222), UINT64_C(0xfff0000000000333)},
         {UINT64_C(0x7ff8000000000111), UINT64_C(0xfff8000000000222), UINT64_C(0x7ff8000000000333)},
         {UINT64_C(0x8000000000000000), UINT64_C(0x3ff0000000000000), 0},
         {0, UINT64_C(0x7ff0000000000000), UINT64_C(0xfff0000000000333)},
         {UINT64_C(0x7ff0000000000000), 0, UINT64_C(0xfff0000000000333)}}
    };
    const uint32_t floating_words[] = {
        0x1e222820, 0x1e223820, 0x1e220820, 0x1e221820, 0x1e21c020,
        0x1e228820, 0x1f020c20, 0x1f028c20, 0x1f220c20, 0x1f228c20
    };
    const uint32_t floating_vector_words[] = {
        0x4e22d420, 0x4ea2d420, 0x6e22dc20, 0x6e22fc20
    };
    for (unsigned width = 0; width < 2; ++width) {
        for (unsigned op = 0; op < sizeof(floating_words) / sizeof(*floating_words); ++op) {
            for (unsigned i = 0; i < 11; ++i)
                floating(floating_words[op] | (width << 22), fp[width][i][0],
                         fp[width][i][1], fp[width][i][2]);
        }
        for (unsigned op = 0; op < sizeof(floating_vector_words) / sizeof(*floating_vector_words); ++op) {
            for (unsigned i = 0; i < 11; ++i) {
                uint64_t left[2], right[2];
                if (width) {
                    left[0] = fp[width][i][0];
                    left[1] = fp[width][(i + 1) % 11][0];
                    right[0] = fp[width][i][1];
                    right[1] = fp[width][(i + 1) % 11][1];
                } else {
                    for (unsigned lane = 0; lane < 2; ++lane) {
                        left[lane] = fp[width][(i + lane * 2) % 11][0]
                                   | fp[width][(i + lane * 2 + 1) % 11][0] << 32;
                        right[lane] = fp[width][(i + lane * 2) % 11][1]
                                    | fp[width][(i + lane * 2 + 1) % 11][1] << 32;
                    }
                    vector(floating_vector_words[op] & ~UINT32_C(0x40000000), left, right);
                }
                vector(floating_vector_words[op] | (width << 22), left, right);
            }
        }
    }
    __asm__ volatile("msr fpcr, %0\n\tmsr fpsr, %1\n\tisb"
                     : : "r"(saved_fpcr), "r"(saved_fpsr) : "memory");
    return 0;
}
