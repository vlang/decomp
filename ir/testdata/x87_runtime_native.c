/* Independent native x87 oracle and portable exact bit-pattern vectors. */
#include "../x87_runtime.h"
#include <inttypes.h>
#include <stdio.h>

typedef struct __attribute__((packed)) { uint64_t sig; uint16_t se; } raw80;
static unsigned failures, checks;

static void check(const char *name, const uint64_t *args, size_t argc,
                  const uint64_t *expected, unsigned count) {
    uint64_t actual[3] = {0};
    const int n = fd_x87_eval(name, args, argc, actual);
    ++checks;
    int failed = n != (int)count;
    for (unsigned i = 0; i < count; ++i) failed |= actual[i] != expected[i];
    if (failed && failures++ < 12) {
        fprintf(stderr, "%s: expected", name);
        for (unsigned i = 0; i < count; ++i) fprintf(stderr, " %016" PRIx64, expected[i]);
        fprintf(stderr, " actual");
        for (unsigned i = 0; i < count; ++i) fprintf(stderr, " %016" PRIx64, actual[i]);
        fprintf(stderr, " args");
        for (size_t i = 0; i < argc; ++i) fprintf(stderr, " %016" PRIx64, args[i]);
        fputc('\n', stderr);
    }
}

static void fixed_vectors(void) {
    const uint64_t one = UINT64_C(0x8000000000000000);
    uint64_t args[6] = {one, 0x3fff, one, 0x3fc0, 0x037f, 0};
    uint64_t expected[3] = {one + 1, 0x3fff, 0};
    check("x87_add", args, 5, expected, 3);
    args[4] = 0x027f;
    expected[0] = one; expected[2] = 0x20;
    check("x87_add", args, 5, expected, 3);
    args[4] = 0x0a7f;
    expected[0] = one + 0x800; expected[2] = 0x220;
    check("x87_add", args, 5, expected, 3);
    args[4] = 0x087f;
    expected[0] = one + UINT64_C(0x10000000000);
    check("x87_add", args, 5, expected, 3);
    args[2] = 0; args[3] = 0; args[4] = 0x037b;
    expected[0] = one; expected[1] = 0x7fff; expected[2] = 0x8084;
    check("x87_div", args, 5, expected, 3);
    args[0] = UINT64_C(0x3ff0000000000000); args[1] = 0x37f;
    expected[0] = one; expected[1] = 0x3fff; expected[2] = 0;
    check("x87_from_f64", args, 2, expected, 3);
    args[0] = one; args[1] = 0x37f; expected[1] = 0xc03e;
    check("x87_from_i64", args, 2, expected, 3);
    args[0] = one; args[1] = 0xbfff; args[2] = 0x37f;
    expected[0] = UINT64_C(0xc000000000000000); expected[1] = 0xffff; expected[2] = 1;
    check("x87_sqrt", args, 3, expected, 3);
    args[0] = one; args[1] = 0x3fff; args[2] = one; args[3] = 0x3fff; args[4] = 0x37f;
    expected[0] = 0x4000; expected[1] = 0;
    check("x87_compare", args, 6, expected, 2);
    args[0] = one + 1; args[1] = 0x3fff; args[2] = 0x37f;
    expected[0] = UINT64_C(0x3ff0000000000000); expected[1] = 0x20;
    check("x87_to_f64", args, 3, expected, 2);
    args[2] = 0xb7f; expected[0]++; expected[1] = 0x220;
    check("x87_to_f64", args, 3, expected, 2);
    args[0] = 1; args[1] = 0; args[2] = 0; args[3] = 0; args[4] = 0xa7f;
    expected[0] = one; expected[1] = 0x7fff; expected[2] = 4;
    check("x87_div", args, 5, expected, 3);
    args[0] = one; args[1] = 1; args[2] = one; args[3] = 0x3ffe; args[4] = 0x36f;
    expected[0] = one >> 1; expected[1] = 0; expected[2] = 0x8090;
    check("x87_mul", args, 5, expected, 3);
    args[0] = one; args[1] = 0x3c00; args[2] = 0x36f;
    expected[0] = UINT64_C(0x8000000000000); expected[1] = 0x8090;
    check("x87_to_f64", args, 3, expected, 2);
    args[0] = UINT64_C(0xa000000000000000); args[1] = 0x4001;
    args[2] = one; args[3] = 0x4000; args[4] = 0x37f;
    expected[0] = one; expected[1] = 0x3fff; expected[2] = 0x4000;
    check("x87_prem", args, 5, expected, 3);
    args[0] = UINT64_C(0xe000000000000000);
    expected[0] = one; expected[1] = 0xbfff; expected[2] = 0x100;
    check("x87_prem1", args, 5, expected, 3);
    args[0] = one; args[1] = 0x3fff; args[2] = UINT64_C(0xc000000000000000); args[3] = 0x4000;
    expected[0] = one; expected[1] = 0x4002; expected[2] = 0;
    check("x87_scale", args, 5, expected, 3);
}

#if defined(__x86_64__) || defined(__i386__)
static uint64_t random_state = UINT64_C(0xa0761d6478bd642f);
static uint64_t next_random(void) {
    uint64_t x = random_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return random_state = x;
}

static raw80 native_binary(unsigned op, raw80 a, raw80 b, uint16_t cw, uint16_t *sw) {
    raw80 result;
#define BINARY(instruction) __asm__ volatile("fninit; fldcw %[cw]; fldt %[b]; fldt %[a]; " instruction "; fnstsw %[sw]; fstpt %[result]; fninit" : [result] "=m"(result), [sw] "=m"(*sw) : [a] "m"(a), [b] "m"(b), [cw] "m"(cw) : "st", "st(1)", "memory")
    switch (op) {
    case 0: BINARY("fadd %%st(1), %%st"); break;
    case 1: BINARY("fsub %%st(1), %%st"); break;
    case 2: BINARY("fmul %%st(1), %%st"); break;
    case 4: BINARY("fscale"); break;
    default: BINARY("fdiv %%st(1), %%st"); break;
    }
#undef BINARY
    return result;
}

static raw80 native_remainder(int nearest, raw80 a, raw80 b, uint16_t cw, uint16_t *sw) {
    raw80 result;
#define REMAINDER(instruction) __asm__ volatile("fninit; fldcw %[cw]; fldt %[b]; fldt %[a]; 1: " instruction "; fnstsw %%ax; test $0x400, %%ax; jnz 1b; mov %%ax, %[sw]; fstpt %[result]; fninit" : [result] "=m"(result), [sw] "=m"(*sw) : [a] "m"(a), [b] "m"(b), [cw] "m"(cw) : "ax", "cc", "st", "st(1)", "memory")
    if (nearest) { REMAINDER("fprem1"); } else { REMAINDER("fprem"); }
#undef REMAINDER
    return result;
}

static void remainder_check(const char *name, const uint64_t *input, raw80 result, uint16_t sw) {
    uint64_t args[5], actual[3] = {0};
    memcpy(args, input, sizeof(args));
    uint16_t accumulated = 0;
    unsigned iterations;
    for (iterations = 0; iterations < 2048; ++iterations) {
        if (fd_x87_eval(name, args, 5, actual) != 3) { failures++; return; }
        accumulated |= actual[2] & 63;
        if (!(actual[2] & 0x400)) break;
        args[0] = actual[0]; args[1] = actual[1];
    }
    ++checks;
    const unsigned mask = (result.se & 0x7fff) == 0x7fff || (sw & 1) ? 63 : 0x473f;
    actual[2] = (actual[2] & ~UINT64_C(63)) | accumulated;
    if (iterations == 2048 || result.sig != actual[0] || result.se != actual[1] || (sw & mask) != (actual[2] & mask)) {
        if (failures++ < 12) fprintf(stderr, "%s remainder mismatch %04x:%016" PRIx64 " sw%04x != %04" PRIx64 ":%016" PRIx64 " sw%04" PRIx64 " in %04" PRIx64 ":%016" PRIx64 " / %04" PRIx64 ":%016" PRIx64 "\n", name, result.se, result.sig, sw & mask, actual[1], actual[0], actual[2] & mask, input[1], input[0], input[3], input[2]);
    }
}

static raw80 native_unary(unsigned op, raw80 a, uint16_t cw, uint16_t *sw) {
    raw80 result;
#define UNARY(instruction) __asm__ volatile("fninit; fldcw %[cw]; fldt %[a]; " instruction "; fnstsw %[sw]; fstpt %[result]; fninit" : [result] "=m"(result), [sw] "=m"(*sw) : [a] "m"(a), [cw] "m"(cw) : "st", "memory")
    if (op == 0) { UNARY("fsqrt"); } else { UNARY("frndint"); }
#undef UNARY
    return result;
}

static uint64_t native_store(unsigned op, raw80 a, uint16_t cw, uint16_t *sw) {
    uint64_t out64 = 0; uint32_t out32 = 0; uint16_t out16 = 0;
#define STORE(instruction, storage) __asm__ volatile("fninit; fldcw %[cw]; fldt %[a]; " instruction " %[output]; fnstsw %[sw]; fninit" : [output] "=m"(storage), [sw] "=m"(*sw) : [a] "m"(a), [cw] "m"(cw) : "st", "memory")
    switch (op) {
    case 0: STORE("fstps", out32); return out32;
    case 1: STORE("fstpl", out64); return out64;
    case 2: STORE("fistps", out16); return out16;
    case 3: STORE("fistpl", out32); return out32;
    case 4: STORE("fistpq", out64); return out64;
    case 5: STORE("fisttps", out16); return out16;
    case 6: STORE("fisttpl", out32); return out32;
    default: STORE("fisttpq", out64); return out64;
    }
#undef STORE
}

static raw80 native_load(unsigned op, uint64_t bits, uint16_t cw, uint16_t *sw) {
    raw80 result;
    uint32_t in32 = (uint32_t)bits; uint16_t in16 = (uint16_t)bits;
#define LOAD(instruction, source) __asm__ volatile("fninit; fldcw %[cw]; " instruction " %[input]; fnstsw %[sw]; fstpt %[result]; fninit" : [result] "=m"(result), [sw] "=m"(*sw) : [input] "m"(source), [cw] "m"(cw) : "st", "memory")
    switch (op) {
    case 0: LOAD("flds", in32); break;
    case 1: LOAD("fldl", bits); break;
    case 2: LOAD("filds", in16); break;
    case 3: LOAD("fildl", in32); break;
    default: LOAD("fildq", bits); break;
    }
#undef LOAD
    return result;
}

static uint16_t native_compare(raw80 a, raw80 b, uint16_t cw, unsigned quiet) {
    uint16_t sw;
#define COMPARE(instruction) __asm__ volatile("fninit; fldcw %[cw]; fldt %[b]; fldt %[a]; " instruction " %%st(1); fnstsw %[sw]; fninit" : [sw] "=m"(sw) : [a] "m"(a), [b] "m"(b), [cw] "m"(cw) : "st", "st(1)", "memory")
    if (quiet) { COMPARE("fucom"); } else { COMPARE("fcom"); }
#undef COMPARE
    return sw;
}

static uint16_t native_unmasked_status(unsigned op, raw80 a, raw80 b, uint16_t cw) {
    uint16_t sw;
    uint64_t destination = 0;
#define STATUS(instruction) __asm__ volatile("fninit; fldt %[b]; fldt %[a]; fldcw %[cw]; " instruction "; fnstsw %[sw]; fnclex; fninit" : [sw] "=m"(sw), [destination] "+m"(destination) : [a] "m"(a), [b] "m"(b), [cw] "m"(cw) : "st", "st(1)", "memory")
    switch (op) {
    case 0: STATUS("fadd %%st(1), %%st"); break;
    case 1: STATUS("fsub %%st(1), %%st"); break;
    case 2: STATUS("fmul %%st(1), %%st"); break;
    case 3: STATUS("fdiv %%st(1), %%st"); break;
    case 4: STATUS("fstps %[destination]"); break;
    default: STATUS("fstpl %[destination]"); break;
    }
#undef STATUS
    return sw;
}

static void unmasked_vectors(void) {
    static const raw80 values[] = {
        {UINT64_C(0x8000000000000000), 1}, {UINT64_C(0x8000000000000001), 1},
        {UINT64_C(0xffffffffffffffff), 0x7ffe}, {1, 0}, {0, 0},
        {UINT64_C(0x8000000000000000), 0x3ffe}, {UINT64_C(0xc000000000000000), 0x4000},
        {UINT64_C(0x8000000000000000), 0x3c00}, {UINT64_C(0x8000000000000000), 0x3f80},
        {UINT64_C(0x8000000000000000), 0x4000}
    };
    static const char *names[] = {"x87_add", "x87_sub", "x87_mul", "x87_div", "x87_to_f32", "x87_to_f64"};
    for (unsigned pc = 0; pc < 4; ++pc) {
        if (pc == 1) continue;
        for (unsigned rc = 0; rc < 4; ++rc) for (unsigned masked = 0; masked < 6; ++masked) {
            const uint16_t cw = (uint16_t)((0x7f & ~(1 << masked)) | (pc << 8) | (rc << 10));
            for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
                for (unsigned j = 0; j < sizeof(values) / sizeof(values[0]); ++j) {
                    for (unsigned op = 0; op < 6; ++op) {
                        const raw80 a = values[i], b = values[j];
                        const uint16_t native = native_unmasked_status(op, a, b, cw) & 0x82bf;
                        uint64_t args[] = {a.sig, a.se, b.sig, b.se, cw}, result[3];
                        if (op >= 4) args[2] = cw;
                        const int count = fd_x87_eval(names[op], args, op < 4 ? 5 : 3, result);
                        const uint16_t actual = count > 0 ? (uint16_t)result[count - 1] & 0x82bf : 0xffff;
                        ++checks;
                        if (actual != native && failures++ < 12) fprintf(stderr, "%s unmasked flags cw%04x a%04x:%016" PRIx64 " b%04x:%016" PRIx64 " expected%04x actual%04x\n", names[op], cw, a.se, a.sig, b.se, b.sig, native, actual);
                    }
                }
            }
        }
    }
}

static void native_vectors(void) {
    static const raw80 edge[] = {
        {0, 0}, {0, 0x8000}, {UINT64_C(0x8000000000000000), 0x3fff},
        {UINT64_C(0x8000000000000001), 0x3fff}, {UINT64_C(0xc000000000000000), 0x4000},
        {UINT64_C(0x8000000000000000), 0xbfff}, {UINT64_C(0xffffffffffffffff), 0x7ffe},
        {UINT64_C(0x8000000000000000), 1}, {1, 0}, {UINT64_C(0x7fffffffffffffff), 0},
        {UINT64_C(0x8000000000000000), 0x7fff}, {UINT64_C(0x8000000000000000), 0xffff},
        {UINT64_C(0xc000000000001234), 0x7fff}, {UINT64_C(0x8000000000005678), 0x7fff},
        {UINT64_C(0xc000000000005678), 0xffff}, {UINT64_C(0x8000000000000000), 0},
        {1, 0x3fff}, {0, 0x7fff}
    };
    static const char *binary[] = {"x87_add", "x87_sub", "x87_mul", "x87_div"};
    static const char *unary[] = {"x87_sqrt", "x87_round"};
    static const char *store[] = {"x87_to_f32", "x87_to_f64", "x87_to_i16", "x87_to_i32", "x87_to_i64", "x87_trunc_i16", "x87_trunc_i32", "x87_trunc_i64"};
    static const char *load[] = {"x87_from_f32", "x87_from_f64", "x87_from_i16", "x87_from_i32", "x87_from_i64"};
    for (unsigned pc = 0; pc < 4; ++pc) {
        if (pc == 1) continue;
        for (unsigned rc = 0; rc < 4; ++rc) {
            const uint16_t cw = (uint16_t)(0x7f | (pc << 8) | (rc << 10));
            for (unsigned iteration = 0; iteration < 400; ++iteration) {
                raw80 a, b;
                if (iteration < sizeof(edge) / sizeof(edge[0])) a = edge[iteration];
                else { a.sig = next_random() | UINT64_C(0x8000000000000000); a.se = (uint16_t)next_random(); if (!(a.se & 0x7fff)) a.se |= 1; }
                for (unsigned j = 0; j < 5; ++j) {
                    b = iteration < sizeof(edge) / sizeof(edge[0]) ? edge[(iteration + j * 5) % (sizeof(edge) / sizeof(edge[0]))] : (raw80){ next_random() | UINT64_C(0x8000000000000000), (uint16_t)(0x3ffe + (j & 3)) };
                    uint16_t sw;
                    uint64_t args[] = {a.sig, a.se, b.sig, b.se, cw, 0};
                    raw80 result = native_binary(j, a, b, cw, &sw);
                    uint64_t expected[] = {result.sig, result.se, sw & 0x23f};
                    check(j < 4 ? binary[j] : "x87_scale", args, 5, expected, 3);
                    if (j == 0) {
                        for (unsigned nearest = 0; nearest < 2; ++nearest) {
                            raw80 remainder = native_remainder(nearest, a, b, cw, &sw);
                            remainder_check(nearest ? "x87_prem1" : "x87_prem", args, remainder, sw);
                        }
                    }
                    for (unsigned quiet = 0; quiet < 2; ++quiet) {
                        sw = native_compare(a, b, cw, quiet);
                        args[5] = quiet;
                        uint64_t cmp[] = {sw & 0x4500, sw & 0x23f};
                        check("x87_compare", args, 6, cmp, 2);
                    }
                }
                uint64_t args[] = {a.sig, a.se, cw};
                for (unsigned j = 0; j < 2; ++j) {
                    uint16_t sw;
                    raw80 result = native_unary(j, a, cw, &sw);
                    uint64_t expected[] = {result.sig, result.se, sw & 0x23f};
                    check(unary[j], args, 3, expected, 3);
                }
                for (unsigned j = 0; j < 8; ++j) {
                    if (j >= 5 && !__builtin_cpu_supports("sse3")) continue;
                    uint16_t sw;
                    uint64_t value = native_store(j, a, cw, &sw);
                    uint64_t expected[] = {value, sw & 0x23f};
                    check(store[j], args, 3, expected, 2);
                }
                for (unsigned j = 0; j < 5; ++j) {
                    uint16_t sw;
                    const uint64_t bits = iteration < 20 ? (iteration == 0 ? 0 : iteration == 1 ? 1 : iteration == 2 ? UINT64_MAX : a.sig) : next_random();
                    raw80 result = native_load(j, bits, cw, &sw);
                    uint64_t input[] = {bits, cw}, expected[] = {result.sig, result.se, sw & 0x23f};
                    check(load[j], input, 2, expected, 3);
                }
            }
        }
    }
}
#endif

int main(void) {
    fixed_vectors();
#if defined(__x86_64__) || defined(__i386__)
    native_vectors();
    unmasked_vectors();
#endif
    if (failures) { fprintf(stderr, "%u/%u x87 comparisons failed\n", failures, checks); return 1; }
    printf("%u x87 runtime comparisons passed\n", checks);
    return 0;
}
