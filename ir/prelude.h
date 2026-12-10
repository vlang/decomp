/* Copyright (c) 2026 fast-decomp and V decomp contributors. MIT license.
 * Scalar pseudocode operations: widths are 1..64, all values are raw bits.
 * Input/output memory and unknown machine state are supplied by the consumer.
 * Floating operations assume default IEEE rounding with masked exceptions.
 */
#ifndef V_DECOMP_PRELUDE_H
#define V_DECOMP_PRELUDE_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <math.h>

typedef struct { uint64_t words[2]; } uint80_t;
typedef struct { uint64_t words[2]; } uint128_t;
typedef struct { uint64_t words[8]; } uint512_t;
typedef struct { uint64_t integer, vector; } fd_result;
typedef struct { uint64_t lanes[3]; } fd_result3;
typedef struct { uint64_t lanes[4]; } fd_result4;
typedef struct { uint64_t lanes[8]; } fd_result8;
static inline fd_result fd_make_result(uint64_t integer, uint64_t vector) {
    return (fd_result){ integer, vector };
}

uint64_t __entry_register(const char *);
uint64_t __unknown_register(const char *);
uint64_t __clobbered_register(const char *);
uint64_t __call_result(const char *);
uint64_t __undef(uint64_t);
uint64_t __unknown_target(void);
uint64_t __invalid_value(void);
uint64_t __noarg(void);
uint64_t __unset_stack(int64_t);
uint64_t __intrinsic(const char *name, int pure, int results, int argc, ...);
uint64_t __intrinsic_result(uint64_t tuple, unsigned index, unsigned bits);
void __unknown(const char *, ...);
void __indirect_jump(uint64_t);
void __invalid_instruction(uint64_t);
void __unreachable(void);
#define FD_WIDE_STATE(bits) \
    uint##bits##_t __entry_register##bits(const char *); \
    uint##bits##_t __unknown_register##bits(const char *); \
    uint##bits##_t __clobbered_register##bits(const char *); \
    uint##bits##_t __call_result##bits(const char *);
FD_WIDE_STATE(80)
FD_WIDE_STATE(128)
FD_WIDE_STATE(512)
#undef FD_WIDE_STATE

uint64_t __load8(uint64_t);
uint64_t __load16(uint64_t);
uint64_t __load32(uint64_t);
uint64_t __load64(uint64_t);
void __store8(uint64_t, uint64_t);
void __store16(uint64_t, uint64_t);
void __store32(uint64_t, uint64_t);
void __store64(uint64_t, uint64_t);

static inline void __trap(const char *reason) { (void)reason; abort(); }
static inline uint64_t __width_mask(unsigned bits) {
    return bits >= 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
}
static inline int64_t __sign_extend(uint64_t x, unsigned bits) {
    x &= __width_mask(bits);
    if (bits >= 64) return (int64_t)x;
    const uint64_t sign = UINT64_C(1) << (bits - 1);
    return (int64_t)((x ^ sign) - sign);
}
static inline uint64_t __shl(uint64_t a, uint64_t b, unsigned bits) {
    return b >= bits ? 0 : (a << b) & __width_mask(bits);
}
static inline uint64_t __lshr(uint64_t a, uint64_t b, unsigned bits) {
    return b >= bits ? 0 : (a & __width_mask(bits)) >> b;
}
static inline uint64_t __ashr(uint64_t a, uint64_t b, unsigned bits) {
    const uint64_t mask = __width_mask(bits);
    a &= mask;
    const int negative = (a >> (bits - 1)) & 1;
    if (b >= bits) return negative ? mask : 0;
    if (!b) return a;
    return (a >> b) | (negative ? mask ^ (mask >> b) : 0);
}
static inline uint64_t __rol(uint64_t a, uint64_t b, unsigned bits) {
    const unsigned n = (unsigned)(b % bits);
    a &= __width_mask(bits);
    return n ? ((a << n) | (a >> (bits - n))) & __width_mask(bits) : a;
}
static inline uint64_t __ror(uint64_t a, uint64_t b, unsigned bits) {
    const unsigned n = (unsigned)(b % bits);
    return __rol(a, n ? bits - n : 0, bits);
}
static inline uint64_t __mul_hi_u(uint64_t a, uint64_t b, unsigned bits) {
    a &= __width_mask(bits); b &= __width_mask(bits);
    const uint64_t al = a & UINT32_MAX, ah = a >> 32;
    const uint64_t bl = b & UINT32_MAX, bh = b >> 32;
    const uint64_t low = al * bl;
    const uint64_t mid = ah * bl + (low >> 32);
    const uint64_t carry = (mid & UINT32_MAX) + al * bh;
    const uint64_t high = ah * bh + (mid >> 32) + (carry >> 32);
    return (bits == 64 ? high : ((a * b) >> bits) | (high << (64 - bits))) & __width_mask(bits);
}
static inline uint64_t __mul_hi_s(uint64_t a, uint64_t b, unsigned bits) {
    a &= __width_mask(bits); b &= __width_mask(bits);
    uint64_t high = __mul_hi_u(a, b, bits);
    if (__sign_extend(a, bits) < 0) high -= b;
    if (__sign_extend(b, bits) < 0) high -= a;
    return high & __width_mask(bits);
}
static inline uint64_t __udiv(uint64_t a, uint64_t b, unsigned bits) {
    a &= __width_mask(bits); b &= __width_mask(bits);
    if (!b) __trap("integer divide error");
    return a / b;
}
static inline uint64_t __urem(uint64_t a, uint64_t b, unsigned bits) {
    a &= __width_mask(bits); b &= __width_mask(bits);
    if (!b) __trap("integer divide error");
    return a % b;
}
static inline uint64_t __sdiv(uint64_t a, uint64_t b, unsigned bits) {
    const int64_t x = __sign_extend(a, bits), y = __sign_extend(b, bits);
    if (!y || (y == -1 && x == __sign_extend(UINT64_C(1) << (bits - 1), bits)))
        __trap("integer divide error");
    return (uint64_t)(x / y) & __width_mask(bits);
}
static inline uint64_t __srem(uint64_t a, uint64_t b, unsigned bits) {
    const int64_t x = __sign_extend(a, bits), y = __sign_extend(b, bits);
    if (!y || (y == -1 && x == __sign_extend(UINT64_C(1) << (bits - 1), bits)))
        __trap("integer divide error");
    return (uint64_t)(x % y) & __width_mask(bits);
}
typedef struct { uint64_t quotient, remainder; } fd_division;
static inline fd_division fd_divide_wide(uint64_t high, uint64_t low, uint64_t divisor,
                                          unsigned bits, int is_signed) {
    const uint64_t mask = __width_mask(bits);
    high &= mask; low &= mask; divisor &= mask;
    if (!divisor) __trap("integer divide error");
    const int nneg = is_signed && ((high >> (bits - 1)) & 1);
    const int dneg = is_signed && ((divisor >> (bits - 1)) & 1);
    if (nneg) { low = (0 - low) & mask; high = (~high + (low == 0)) & mask; }
    if (dneg) divisor = (0 - divisor) & mask;
    if (high >= divisor) __trap("integer quotient overflow");
    fd_division out = {0, high};
    for (unsigned bit = bits; bit-- > 0;) {
        const uint64_t carry = out.remainder >> (bits - 1);
        out.remainder = ((out.remainder << 1) | ((low >> bit) & 1)) & mask;
        if (carry || out.remainder >= divisor) {
            out.remainder = (out.remainder - divisor) & mask;
            out.quotient |= UINT64_C(1) << bit;
        }
    }
    if (is_signed) {
        const int negative = nneg != dneg;
        const uint64_t limit = (UINT64_C(1) << (bits - 1)) - !negative;
        if (out.quotient > limit) __trap("integer quotient overflow");
        if (negative) out.quotient = (0 - out.quotient) & mask;
        if (nneg) out.remainder = (0 - out.remainder) & mask;
    }
    return out;
}
static inline uint64_t __udiv_wide(uint64_t h, uint64_t l, uint64_t d, unsigned bits) {
    return fd_divide_wide(h, l, d, bits, 0).quotient;
}
static inline uint64_t __urem_wide(uint64_t h, uint64_t l, uint64_t d, unsigned bits) {
    return fd_divide_wide(h, l, d, bits, 0).remainder;
}
static inline uint64_t __sdiv_wide(uint64_t h, uint64_t l, uint64_t d, unsigned bits) {
    return fd_divide_wide(h, l, d, bits, 1).quotient;
}
static inline uint64_t __srem_wide(uint64_t h, uint64_t l, uint64_t d, unsigned bits) {
    return fd_divide_wide(h, l, d, bits, 1).remainder;
}
static inline uint64_t __umin(uint64_t a, uint64_t b, unsigned bits) { (void)bits; return a < b ? a : b; }
static inline uint64_t __umax(uint64_t a, uint64_t b, unsigned bits) { (void)bits; return a > b ? a : b; }
static inline uint64_t __smin(uint64_t a, uint64_t b, unsigned bits) { return __sign_extend(a, bits) < __sign_extend(b, bits) ? a : b; }
static inline uint64_t __smax(uint64_t a, uint64_t b, unsigned bits) { return __sign_extend(a, bits) > __sign_extend(b, bits) ? a : b; }
static inline uint64_t __insert(uint64_t a, uint64_t b, unsigned offset, unsigned width) {
    const uint64_t field = offset >= 64 ? 0 : __width_mask(width) << offset;
    return (a & ~field) | ((offset >= 64 ? 0 : b << offset) & field);
}
static inline uint64_t __add_carry(uint64_t a, uint64_t b, uint64_t c, unsigned bits) {
    return bits == 64 ? (a + b < a || a + b + (c & 1) < a + b) : ((a + b + (c & 1)) >> bits) & 1;
}
static inline uint64_t __sub_borrow(uint64_t a, uint64_t b, uint64_t c, unsigned bits) {
    (void)bits; return a < b || (a == b && (c & 1));
}
static inline uint64_t __add_overflow(uint64_t a, uint64_t b, uint64_t c, unsigned bits) {
    return (~(a ^ b) & (a ^ (a + b + (c & 1)))) >> (bits - 1) & 1;
}
static inline uint64_t __sub_overflow(uint64_t a, uint64_t b, uint64_t c, unsigned bits) {
    return ((a ^ b) & (a ^ (a - b - (c & 1)))) >> (bits - 1) & 1;
}
static inline uint64_t __bswap(uint64_t a, unsigned bits) {
    uint64_t result = 0;
    for (unsigned i = 0; i < bits / 8; ++i) result = (result << 8) | ((a >> (8 * i)) & 255);
    return result;
}
static inline uint64_t __ctz(uint64_t a, unsigned bits) {
    for (unsigned i = 0; i < bits; ++i) if ((a >> i) & 1) return i;
    return bits;
}
static inline uint64_t __clz(uint64_t a, unsigned bits) {
    for (unsigned i = 0; i < bits; ++i) if ((a >> (bits - 1 - i)) & 1) return i;
    return bits;
}
static inline uint64_t __popcount(uint64_t a, unsigned bits) {
    uint64_t result = 0;
    for (unsigned i = 0; i < bits; ++i) result += (a >> i) & 1;
    return result;
}
static inline uint64_t __parity8(uint64_t a) { return (__popcount(a, 8) & 1) == 0; }

static inline float fd_float32(uint64_t raw) { uint32_t bits = (uint32_t)raw; float f; memcpy(&f, &bits, sizeof(f)); return f; }
static inline double fd_float64(uint64_t raw) { double f; memcpy(&f, &raw, sizeof(f)); return f; }
static inline uint64_t fd_bits32(float f) { uint32_t raw; memcpy(&raw, &f, sizeof(raw)); return raw; }
static inline uint64_t fd_bits64(double f) { uint64_t raw; memcpy(&raw, &f, sizeof(raw)); return raw; }
static inline int fd_is_nan_bits(uint64_t value, unsigned bits) {
    const uint64_t exponent = bits == 32 ? UINT64_C(0x7f800000) : UINT64_C(0x7ff0000000000000);
    const uint64_t fraction = bits == 32 ? UINT64_C(0x007fffff) : UINT64_C(0x000fffffffffffff);
    return (value & exponent) == exponent && (value & fraction) != 0;
}
static inline uint64_t fd_quiet_nan(uint64_t value, unsigned bits) {
    return (value | (bits == 32 ? UINT64_C(0x00400000) : UINT64_C(0x0008000000000000))) & __width_mask(bits);
}
static inline uint64_t fd_float_result(uint64_t value, unsigned bits) {
    if (!fd_is_nan_bits(value, bits)) return value;
    return bits == 32 ? UINT64_C(0xffc00000) : UINT64_C(0xfff8000000000000);
}
#define FD_FLOAT_ARITH(name, op) \
static inline uint64_t name(uint64_t a, uint64_t b, unsigned bits) { \
    if (fd_is_nan_bits(a, bits)) return fd_quiet_nan(a, bits); \
    if (fd_is_nan_bits(b, bits)) return fd_quiet_nan(b, bits); \
    uint64_t result = bits == 32 ? fd_bits32(fd_float32(a) op fd_float32(b)) : fd_bits64(fd_float64(a) op fd_float64(b)); \
    return fd_float_result(result, bits); \
}
FD_FLOAT_ARITH(__fadd, +)
FD_FLOAT_ARITH(__fsub, -)
FD_FLOAT_ARITH(__fmul, *)
FD_FLOAT_ARITH(__fdiv, /)
#undef FD_FLOAT_ARITH
static inline uint64_t __fsqrt(uint64_t a, unsigned bits) {
    if (fd_is_nan_bits(a, bits)) return fd_quiet_nan(a, bits);
    return fd_float_result(bits == 32 ? fd_bits32(sqrtf(fd_float32(a))) : fd_bits64(sqrt(fd_float64(a))), bits);
}
static inline uint64_t __ffma(uint64_t a, uint64_t b, uint64_t c, unsigned bits) {
    if (fd_is_nan_bits(a, bits)) return fd_quiet_nan(a, bits);
    if (fd_is_nan_bits(b, bits)) return fd_quiet_nan(b, bits);
    if (fd_is_nan_bits(c, bits)) return fd_quiet_nan(c, bits);
    return fd_float_result(bits == 32 ? fd_bits32(fmaf(fd_float32(a), fd_float32(b), fd_float32(c)))
                                    : fd_bits64(fma(fd_float64(a), fd_float64(b), fd_float64(c))), bits);
}
static inline uint64_t __fround(uint64_t a, unsigned bits, unsigned mode) {
    if (fd_is_nan_bits(a, bits)) return fd_quiet_nan(a, bits);
    double value = bits == 32 ? (double)fd_float32(a) : fd_float64(a), rounded;
    if (!isfinite(value) || value == 0.0) return a;
    switch (mode & 3) {
        case 1: rounded = floor(value); break;
        case 2: rounded = ceil(value); break;
        case 3: rounded = trunc(value); break;
        default: {
            const double lower = floor(value), part = value - lower;
            rounded = part > 0.5 || (part == 0.5 && fmod(lower, 2.0) != 0.0)
                      ? lower + 1.0 : lower;
        }
    }
    if (rounded == 0.0) rounded = copysign(0.0, value);
    return bits == 32 ? fd_bits32((float)rounded) : fd_bits64(rounded);
}
static inline uint64_t __feq(uint64_t a, uint64_t b, unsigned bits) {
    return bits == 32 ? fd_float32(a) == fd_float32(b) : fd_float64(a) == fd_float64(b);
}
static inline uint64_t __flt(uint64_t a, uint64_t b, unsigned bits) {
    return bits == 32 ? fd_float32(a) < fd_float32(b) : fd_float64(a) < fd_float64(b);
}
static inline uint64_t __fle(uint64_t a, uint64_t b, unsigned bits) {
    return bits == 32 ? fd_float32(a) <= fd_float32(b) : fd_float64(a) <= fd_float64(b);
}
static inline uint64_t __funordered(uint64_t a, uint64_t b, unsigned bits) {
    return bits == 32 ? isnan(fd_float32(a)) || isnan(fd_float32(b)) : isnan(fd_float64(a)) || isnan(fd_float64(b));
}
static inline uint64_t __sitofp(uint64_t a, unsigned from, unsigned to) {
    const int64_t value = __sign_extend(a, from);
    return to == 32 ? fd_bits32((float)value) : fd_bits64((double)value);
}
static inline uint64_t __fconvert(uint64_t a, unsigned from, unsigned to) {
    if (fd_is_nan_bits(a, from)) {
        if (from == to) return fd_quiet_nan(a, to);
        if (to == 64) return (a >> 31) << 63 | UINT64_C(0x7ff8000000000000) | (a & UINT64_C(0x007fffff)) << 29;
        return (a >> 63) << 31 | UINT64_C(0x7fc00000) | (a >> 29 & UINT64_C(0x007fffff));
    }
    const double value = from == 32 ? (double)fd_float32(a) : fd_float64(a);
    return to == 32 ? fd_bits32((float)value) : fd_bits64(value);
}
static inline uint64_t fd_to_signed(uint64_t a, unsigned from, unsigned to, int truncate) {
    const double value = from == 32 ? (double)fd_float32(a) : fd_float64(a);
    const uint64_t indefinite = UINT64_C(1) << (to - 1);
    if (!isfinite(value)) return indefinite;
    double rounded;
    if (truncate) rounded = trunc(value);
    else {
        const double lower = floor(value), fraction = value - lower;
        rounded = fraction > 0.5 || (fraction == 0.5 && fmod(lower, 2.0) != 0.0) ? lower + 1.0 : lower;
    }
    const double limit = to == 32 ? 2147483648.0 : 9223372036854775808.0;
    if (rounded < -limit || rounded >= limit) return indefinite;
    return (uint64_t)(int64_t)rounded & __width_mask(to);
}
static inline uint64_t __fptosi_trunc(uint64_t a, unsigned from, unsigned to) { return fd_to_signed(a, from, to, 1); }
static inline uint64_t __fptosi_round(uint64_t a, unsigned from, unsigned to) { return fd_to_signed(a, from, to, 0); }
#endif
