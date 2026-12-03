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

/* SPDX-License-Identifier: MIT
 * Concrete scalar AArch64 LSE helper. The call returns the old value exactly
 * once, and the token's projections reuse that value. GCC/Clang atomics retain
 * acquire/release ordering even when output is compiled without optimization.
 * This models ordinary, naturally aligned memory, not device-memory accesses.
 */
#ifndef FD_ARM64_ATOMICS_H
#define FD_ARM64_ATOMICS_H

#define FD_ARM64_ATOMIC_BODY(T, MO, FAIL) do { \
    T *p = (T *)(uintptr_t)address; \
    T input_value = (T)input; \
    switch (operation) { \
    case 0: return __atomic_fetch_add(p, input_value, MO); \
    case 1: return __atomic_fetch_and(p, (T)~input_value, MO); \
    case 2: return __atomic_fetch_xor(p, input_value, MO); \
    case 3: return __atomic_fetch_or(p, input_value, MO); \
    case 8: return __atomic_exchange_n(p, input_value, MO); \
    case 9: { \
        T observed = (T)expected; \
        (void)__atomic_compare_exchange_n(p, &observed, input_value, 0, MO, FAIL); \
        return observed; \
    } \
    case 4: case 5: case 6: case 7: { \
        T old = __atomic_load_n(p, FAIL); \
        for (;;) { \
            T next = old; \
            if ((operation == 4 && __sign_extend(old, bits) < __sign_extend(input_value, bits)) || \
                (operation == 5 && __sign_extend(old, bits) > __sign_extend(input_value, bits)) || \
                (operation == 6 && old < input_value) || \
                (operation == 7 && old > input_value)) next = input_value; \
            T observed = old; \
            if (__atomic_compare_exchange_n(p, &observed, next, 0, MO, FAIL)) return old; \
            old = observed; \
        } \
    } \
    default: __trap("unsupported AArch64 atomic operation"); return 0; \
    } \
} while (0)

#define FD_ARM64_ATOMIC_WIDTHS(MO, FAIL) do { \
    switch (bits) { \
    case 8: FD_ARM64_ATOMIC_BODY(uint8_t, MO, FAIL); \
    case 16: FD_ARM64_ATOMIC_BODY(uint16_t, MO, FAIL); \
    case 32: FD_ARM64_ATOMIC_BODY(uint32_t, MO, FAIL); \
    case 64: FD_ARM64_ATOMIC_BODY(uint64_t, MO, FAIL); \
    default: __trap("unsupported AArch64 atomic width"); return 0; \
    } \
} while (0)

static inline uint64_t fd_arm64_atomic_rmw(uint64_t address, uint64_t operation,
                                         uint64_t bits, uint64_t order,
                                         uint64_t input, uint64_t expected) {
    if ((bits != 8 && bits != 16 && bits != 32 && bits != 64) ||
        (address & (bits / 8 - 1))) {
        __trap("unaligned or invalid AArch64 atomic access");
        return 0;
    }
    switch (order) {
    case 0: FD_ARM64_ATOMIC_WIDTHS(__ATOMIC_RELAXED, __ATOMIC_RELAXED);
    case 1: FD_ARM64_ATOMIC_WIDTHS(__ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE);
    case 2: FD_ARM64_ATOMIC_WIDTHS(__ATOMIC_RELEASE, __ATOMIC_RELAXED);
    case 3: FD_ARM64_ATOMIC_WIDTHS(__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    default: __trap("unsupported AArch64 atomic ordering"); return 0;
    }
}

#undef FD_ARM64_ATOMIC_BODY
#undef FD_ARM64_ATOMIC_WIDTHS
#endif

/* BEGIN GENERATED X87 RUNTIME */
/* Generated by thirdparty/softfloat/amalgamate.py; do not edit. */
#ifndef FD_X87_RUNTIME_H
#define FD_X87_RUNTIME_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#define fd_sf_LITTLEENDIAN 1
#define fd_sf_SOFTFLOAT_FAST_INT64 1
#define fd_sf_INLINE_LEVEL 0
#define fd_sf_INLINE static inline
#if defined(_MSC_VER)
#define fd_sf_THREAD_LOCAL __declspec(thread)
#else
#define fd_sf_THREAD_LOCAL _Thread_local
#endif
typedef struct { int tiny, overflow, inexact, upward; } fd_x87_rounding_info;
static fd_sf_THREAD_LOCAL fd_x87_rounding_info fd_x87_unbounded;

/* Upstream: source/include/primitiveTypes.h */

/*============================================================================

This C header file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#ifndef fd_sf_primitiveTypes_h
#define fd_sf_primitiveTypes_h 1

#include <stdint.h>

#ifdef fd_sf_SOFTFLOAT_FAST_INT64

#ifdef fd_sf_LITTLEENDIAN
struct fd_sf_uint128 { uint64_t v0, v64; };
struct fd_sf_uint64_extra { uint64_t extra, v; };
struct fd_sf_uint128_extra { uint64_t extra; struct fd_sf_uint128 v; };
#else
struct fd_sf_uint128 { uint64_t v64, v0; };
struct fd_sf_uint64_extra { uint64_t v, extra; };
struct fd_sf_uint128_extra { struct fd_sf_uint128 v; uint64_t extra; };
#endif

#endif

/*----------------------------------------------------------------------------
| These macros are used to isolate the differences in word order between big-
| endian and little-endian platforms.
*----------------------------------------------------------------------------*/
#ifdef fd_sf_LITTLEENDIAN
#define fd_sf_wordIncr 1
#define fd_sf_indexWord( total, n ) (n)
#define fd_sf_indexWordHi( total ) ((total) - 1)
#define fd_sf_indexWordLo( total ) 0
#define fd_sf_indexMultiword( total, m, n ) (n)
#define fd_sf_indexMultiwordHi( total, n ) ((total) - (n))
#define fd_sf_indexMultiwordLo( total, n ) 0
#define fd_sf_indexMultiwordHiBut( total, n ) (n)
#define fd_sf_indexMultiwordLoBut( total, n ) 0
#define fd_sf_INIT_UINTM4( v3, v2, v1, v0 ) { v0, v1, v2, v3 }
#else
#define fd_sf_wordIncr -1
#define fd_sf_indexWord( total, n ) ((total) - 1 - (n))
#define fd_sf_indexWordHi( total ) 0
#define fd_sf_indexWordLo( total ) ((total) - 1)
#define fd_sf_indexMultiword( total, m, n ) ((total) - 1 - (m))
#define fd_sf_indexMultiwordHi( total, n ) 0
#define fd_sf_indexMultiwordLo( total, n ) ((total) - (n))
#define fd_sf_indexMultiwordHiBut( total, n ) 0
#define fd_sf_indexMultiwordLoBut( total, n ) (n)
#define fd_sf_INIT_UINTM4( v3, v2, v1, v0 ) { v3, v2, v1, v0 }
#endif

#endif


/* Upstream: source/include/softfloat_types.h */

/*============================================================================

This C header file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2017 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#ifndef fd_sf_softfloat_types_h
#define fd_sf_softfloat_types_h 1

#include <stdint.h>

/*----------------------------------------------------------------------------
| Types used to pass 16-bit, 32-bit, 64-bit, and 128-bit floating-point
| arguments and results to/from functions.  These types must be exactly
| 16 bits, 32 bits, 64 bits, and 128 bits in size, respectively.  Where a
| platform has "native" support for IEEE-Standard floating-point formats,
| the types below may, if desired, be defined as aliases for the native types
| (typically 'float' and 'double', and possibly 'long double').
*----------------------------------------------------------------------------*/
typedef struct { uint16_t v; } fd_sf_float16_t;
typedef struct { uint16_t v; } fd_sf_bfloat16_t;
typedef struct { uint32_t v; } fd_sf_float32_t;
typedef struct { uint64_t v; } fd_sf_float64_t;
typedef struct { uint64_t v[2]; } fd_sf_float128_t;

/*----------------------------------------------------------------------------
| The format of an 80-bit extended floating-point number in memory.  This
| structure must contain a 16-bit field named 'signExp' and a 64-bit field
| named 'signif'.
*----------------------------------------------------------------------------*/
#ifdef fd_sf_LITTLEENDIAN
struct fd_sf_extFloat80M { uint64_t signif; uint16_t signExp; };
#else
struct fd_sf_extFloat80M { uint16_t signExp; uint64_t signif; };
#endif

/*----------------------------------------------------------------------------
| The type used to pass 80-bit extended floating-point arguments and
| results to/from functions.  This type must have size identical to
| 'struct fd_sf_extFloat80M'.  Type 'fd_sf_extFloat80_t' can be defined as an alias for
| 'struct fd_sf_extFloat80M'.  Alternatively, if a platform has "native" support
| for IEEE-Standard 80-bit extended floating-point, it may be possible,
| if desired, to define 'fd_sf_extFloat80_t' as an alias for the native type
| (presumably either 'long double' or a nonstandard compiler-intrinsic type).
| In that case, the 'signif' and 'signExp' fields of 'struct fd_sf_extFloat80M'
| must align exactly with the locations in memory of the sign, exponent, and
| significand of the native type.
*----------------------------------------------------------------------------*/
typedef struct fd_sf_extFloat80M fd_sf_extFloat80_t;

#endif


/* Upstream: source/include/primitives.h */

/*============================================================================

This C header file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#ifndef fd_sf_primitives_h
#define fd_sf_primitives_h 1

#include <stdbool.h>
#include <stdint.h>

#ifndef fd_sf_softfloat_shortShiftRightJam64
/*----------------------------------------------------------------------------
| Shifts 'a' right by the number of bits given in 'dist', which must be in
| the range 1 to 63.  If any nonzero bits are shifted off, they are "jammed"
| into the least-significant bit of the shifted value by setting the least-
| significant bit to 1.  This shifted-and-jammed value is returned.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline uint64_t fd_sf_softfloat_shortShiftRightJam64( uint64_t a, uint_fast8_t dist )
    { return a>>dist | ((a & (((uint_fast64_t) 1<<dist) - 1)) != 0); }
#else
static inline uint64_t fd_sf_softfloat_shortShiftRightJam64( uint64_t a, uint_fast8_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shiftRightJam32
/*----------------------------------------------------------------------------
| Shifts 'a' right by the number of bits given in 'dist', which must not
| be zero.  If any nonzero bits are shifted off, they are "jammed" into the
| least-significant bit of the shifted value by setting the least-significant
| bit to 1.  This shifted-and-jammed value is returned.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist' is
| greater than 32, the result will be either 0 or 1, depending on whether 'a'
| is zero or nonzero.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE uint32_t fd_sf_softfloat_shiftRightJam32( uint32_t a, uint_fast16_t dist )
{
    return
        (dist < 31) ? a>>dist | ((uint32_t) (a<<(-dist & 31)) != 0) : (a != 0);
}
#else
static inline uint32_t fd_sf_softfloat_shiftRightJam32( uint32_t a, uint_fast16_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shiftRightJam64
/*----------------------------------------------------------------------------
| Shifts 'a' right by the number of bits given in 'dist', which must not
| be zero.  If any nonzero bits are shifted off, they are "jammed" into the
| least-significant bit of the shifted value by setting the least-significant
| bit to 1.  This shifted-and-jammed value is returned.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist' is
| greater than 64, the result will be either 0 or 1, depending on whether 'a'
| is zero or nonzero.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (3 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE uint64_t fd_sf_softfloat_shiftRightJam64( uint64_t a, uint_fast32_t dist )
{
    return
        (dist < 63) ? a>>dist | ((uint64_t) (a<<(-dist & 63)) != 0) : (a != 0);
}
#else
static inline uint64_t fd_sf_softfloat_shiftRightJam64( uint64_t a, uint_fast32_t dist );
#endif
#endif

/*----------------------------------------------------------------------------
| A constant table that translates an 8-bit unsigned integer (the array index)
| into the number of leading 0 bits before the most-significant 1 of that
| integer.  For integer zero (index 0), the corresponding table element is 8.
*----------------------------------------------------------------------------*/
static const uint_least8_t fd_sf_softfloat_countLeadingZeros8[256];

#ifndef fd_sf_softfloat_countLeadingZeros16
/*----------------------------------------------------------------------------
| Returns the number of leading 0 bits before the most-significant 1 bit of
| 'a'.  If 'a' is zero, 16 is returned.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE uint_fast8_t fd_sf_softfloat_countLeadingZeros16( uint16_t a )
{
    uint_fast8_t count = 8;
    if ( 0x100 <= a ) {
        count = 0;
        a >>= 8;
    }
    count += fd_sf_softfloat_countLeadingZeros8[a];
    return count;
}
#else
uint_fast8_t fd_sf_softfloat_countLeadingZeros16( uint16_t a );
#endif
#endif

#ifndef fd_sf_softfloat_countLeadingZeros32
/*----------------------------------------------------------------------------
| Returns the number of leading 0 bits before the most-significant 1 bit of
| 'a'.  If 'a' is zero, 32 is returned.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (3 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE uint_fast8_t fd_sf_softfloat_countLeadingZeros32( uint32_t a )
{
    uint_fast8_t count = 0;
    if ( a < 0x10000 ) {
        count = 16;
        a <<= 16;
    }
    if ( a < 0x1000000 ) {
        count += 8;
        a <<= 8;
    }
    count += fd_sf_softfloat_countLeadingZeros8[a>>24];
    return count;
}
#else
static inline uint_fast8_t fd_sf_softfloat_countLeadingZeros32( uint32_t a );
#endif
#endif

#ifndef fd_sf_softfloat_countLeadingZeros64
/*----------------------------------------------------------------------------
| Returns the number of leading 0 bits before the most-significant 1 bit of
| 'a'.  If 'a' is zero, 64 is returned.
*----------------------------------------------------------------------------*/
static inline uint_fast8_t fd_sf_softfloat_countLeadingZeros64( uint64_t a );
#endif

static const uint16_t fd_sf_softfloat_approxRecip_1k0s[16];
static const uint16_t fd_sf_softfloat_approxRecip_1k1s[16];

#ifndef fd_sf_softfloat_approxRecip32_1
/*----------------------------------------------------------------------------
| Returns an approximation to the reciprocal of the number represented by 'a',
| where 'a' is interpreted as an unsigned fixed-point number with one integer
| bit and 31 fraction bits.  The 'a' input must be "normalized", meaning that
| its most-significant bit (bit 31) must be 1.  Thus, if A is the value of
| the fixed-point interpretation of 'a', then 1 <= A < 2.  The returned value
| is interpreted as a pure unsigned fraction, having no integer bits and 32
| fraction bits.  The approximation returned is never greater than the true
| reciprocal 1/A, and it differs from the true reciprocal by at most 2.006 ulp
| (units in the last place).
*----------------------------------------------------------------------------*/
#ifdef SOFTFLOAT_FAST_DIV64TO32
#define fd_sf_softfloat_approxRecip32_1( a ) ((uint32_t) (UINT64_C( 0x7FFFFFFFFFFFFFFF ) / (uint32_t) (a)))
#else
static inline uint32_t fd_sf_softfloat_approxRecip32_1( uint32_t a );
#endif
#endif

static const uint16_t fd_sf_softfloat_approxRecipSqrt_1k0s[16];
static const uint16_t fd_sf_softfloat_approxRecipSqrt_1k1s[16];

#ifndef fd_sf_softfloat_approxRecipSqrt32_1
/*----------------------------------------------------------------------------
| Returns an approximation to the reciprocal of the square root of the number
| represented by 'a', where 'a' is interpreted as an unsigned fixed-point
| number either with one integer bit and 31 fraction bits or with two integer
| bits and 30 fraction bits.  The format of 'a' is determined by 'oddExpA',
| which must be either 0 or 1.  If 'oddExpA' is 1, 'a' is interpreted as
| having one integer bit, and if 'oddExpA' is 0, 'a' is interpreted as having
| two integer bits.  The 'a' input must be "normalized", meaning that its
| most-significant bit (bit 31) must be 1.  Thus, if A is the value of the
| fixed-point interpretation of 'a', it follows that 1 <= A < 2 when 'oddExpA'
| is 1, and 2 <= A < 4 when 'oddExpA' is 0.
|   The returned value is interpreted as a pure unsigned fraction, having
| no integer bits and 32 fraction bits.  The approximation returned is never
| greater than the true reciprocal 1/sqrt(A), and it differs from the true
| reciprocal by at most 2.06 ulp (units in the last place).  The approximation
| returned is also always within the range 0.5 to 1; thus, the most-
| significant bit of the result is always set.
*----------------------------------------------------------------------------*/
static inline uint32_t fd_sf_softfloat_approxRecipSqrt32_1( unsigned int oddExpA, uint32_t a );
#endif

#ifdef fd_sf_SOFTFLOAT_FAST_INT64

/*----------------------------------------------------------------------------
| The following functions are needed only when 'fd_sf_SOFTFLOAT_FAST_INT64' is
| defined.
*----------------------------------------------------------------------------*/

#ifndef fd_sf_softfloat_eq128
/*----------------------------------------------------------------------------
| Returns true if the 128-bit unsigned integer formed by concatenating 'a64'
| and 'a0' is equal to the 128-bit unsigned integer formed by concatenating
| 'b64' and 'b0'.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (1 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
bool fd_sf_softfloat_eq128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
    { return (a64 == b64) && (a0 == b0); }
#else
bool fd_sf_softfloat_eq128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 );
#endif
#endif

#ifndef fd_sf_softfloat_le128
/*----------------------------------------------------------------------------
| Returns true if the 128-bit unsigned integer formed by concatenating 'a64'
| and 'a0' is less than or equal to the 128-bit unsigned integer formed by
| concatenating 'b64' and 'b0'.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline bool fd_sf_softfloat_le128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
    { return (a64 < b64) || ((a64 == b64) && (a0 <= b0)); }
#else
static inline bool fd_sf_softfloat_le128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 );
#endif
#endif

#ifndef fd_sf_softfloat_lt128
/*----------------------------------------------------------------------------
| Returns true if the 128-bit unsigned integer formed by concatenating 'a64'
| and 'a0' is less than the 128-bit unsigned integer formed by concatenating
| 'b64' and 'b0'.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline bool fd_sf_softfloat_lt128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
    { return (a64 < b64) || ((a64 == b64) && (a0 < b0)); }
#else
static inline bool fd_sf_softfloat_lt128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 );
#endif
#endif

#ifndef fd_sf_softfloat_shortShiftLeft128
/*----------------------------------------------------------------------------
| Shifts the 128 bits formed by concatenating 'a64' and 'a0' left by the
| number of bits given in 'dist', which must be in the range 1 to 63.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline struct fd_sf_uint128
 fd_sf_softfloat_shortShiftLeft128( uint64_t a64, uint64_t a0, uint_fast8_t dist )
{
    struct fd_sf_uint128 z;
    z.v64 = a64<<dist | a0>>(-dist & 63);
    z.v0 = a0<<dist;
    return z;
}
#else
static inline struct fd_sf_uint128
 fd_sf_softfloat_shortShiftLeft128( uint64_t a64, uint64_t a0, uint_fast8_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shortShiftRight128
/*----------------------------------------------------------------------------
| Shifts the 128 bits formed by concatenating 'a64' and 'a0' right by the
| number of bits given in 'dist', which must be in the range 1 to 63.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
struct fd_sf_uint128
 fd_sf_softfloat_shortShiftRight128( uint64_t a64, uint64_t a0, uint_fast8_t dist )
{
    struct fd_sf_uint128 z;
    z.v64 = a64>>dist;
    z.v0 = a64<<(-dist & 63) | a0>>dist;
    return z;
}
#else
struct fd_sf_uint128
 fd_sf_softfloat_shortShiftRight128( uint64_t a64, uint64_t a0, uint_fast8_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shortShiftRightJam64Extra
/*----------------------------------------------------------------------------
| This function is the same as 'fd_sf_softfloat_shiftRightJam64Extra' (below),
| except that 'dist' must be in the range 1 to 63.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline struct fd_sf_uint64_extra
 fd_sf_softfloat_shortShiftRightJam64Extra(
     uint64_t a, uint64_t extra, uint_fast8_t dist )
{
    struct fd_sf_uint64_extra z;
    z.v = a>>dist;
    z.extra = a<<(-dist & 63) | (extra != 0);
    return z;
}
#else
static inline struct fd_sf_uint64_extra
 fd_sf_softfloat_shortShiftRightJam64Extra(
     uint64_t a, uint64_t extra, uint_fast8_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shortShiftRightJam128
/*----------------------------------------------------------------------------
| Shifts the 128 bits formed by concatenating 'a64' and 'a0' right by the
| number of bits given in 'dist', which must be in the range 1 to 63.  If any
| nonzero bits are shifted off, they are "jammed" into the least-significant
| bit of the shifted value by setting the least-significant bit to 1.  This
| shifted-and-jammed value is returned.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (3 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
struct fd_sf_uint128
 fd_sf_softfloat_shortShiftRightJam128(
     uint64_t a64, uint64_t a0, uint_fast8_t dist )
{
    uint_fast8_t negDist = -dist;
    struct fd_sf_uint128 z;
    z.v64 = a64>>dist;
    z.v0 =
        a64<<(negDist & 63) | a0>>dist
            | ((uint64_t) (a0<<(negDist & 63)) != 0);
    return z;
}
#else
struct fd_sf_uint128
 fd_sf_softfloat_shortShiftRightJam128(
     uint64_t a64, uint64_t a0, uint_fast8_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shortShiftRightJam128Extra
/*----------------------------------------------------------------------------
| This function is the same as 'fd_sf_softfloat_shiftRightJam128Extra' (below),
| except that 'dist' must be in the range 1 to 63.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (3 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
struct fd_sf_uint128_extra
 fd_sf_softfloat_shortShiftRightJam128Extra(
     uint64_t a64, uint64_t a0, uint64_t extra, uint_fast8_t dist )
{
    uint_fast8_t negDist = -dist;
    struct fd_sf_uint128_extra z;
    z.v.v64 = a64>>dist;
    z.v.v0 = a64<<(negDist & 63) | a0>>dist;
    z.extra = a0<<(negDist & 63) | (extra != 0);
    return z;
}
#else
struct fd_sf_uint128_extra
 fd_sf_softfloat_shortShiftRightJam128Extra(
     uint64_t a64, uint64_t a0, uint64_t extra, uint_fast8_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shiftRightJam64Extra
/*----------------------------------------------------------------------------
| Shifts the 128 bits formed by concatenating 'a' and 'extra' right by 64
| _plus_ the number of bits given in 'dist', which must not be zero.  This
| shifted value is at most 64 nonzero bits and is returned in the 'v' field
| of the 'struct fd_sf_uint64_extra' result.  The 64-bit 'extra' field of the result
| contains a value formed as follows from the bits that were shifted off:  The
| _last_ bit shifted off is the most-significant bit of the 'extra' field, and
| the other 63 bits of the 'extra' field are all zero if and only if _all_but_
| _the_last_ bits shifted off were all zero.
|   (This function makes more sense if 'a' and 'extra' are considered to form
| an unsigned fixed-point number with binary point between 'a' and 'extra'.
| This fixed-point value is shifted right by the number of bits given in
| 'dist', and the integer part of this shifted value is returned in the 'v'
| field of the result.  The fractional part of the shifted value is modified
| as described above and returned in the 'extra' field of the result.)
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (4 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline struct fd_sf_uint64_extra
 fd_sf_softfloat_shiftRightJam64Extra(
     uint64_t a, uint64_t extra, uint_fast32_t dist )
{
    struct fd_sf_uint64_extra z;
    if ( dist < 64 ) {
        z.v = a>>dist;
        z.extra = a<<(-dist & 63);
    } else {
        z.v = 0;
        z.extra = (dist == 64) ? a : (a != 0);
    }
    z.extra |= (extra != 0);
    return z;
}
#else
static inline struct fd_sf_uint64_extra
 fd_sf_softfloat_shiftRightJam64Extra(
     uint64_t a, uint64_t extra, uint_fast32_t dist );
#endif
#endif

#ifndef fd_sf_softfloat_shiftRightJam128
/*----------------------------------------------------------------------------
| Shifts the 128 bits formed by concatenating 'a64' and 'a0' right by the
| number of bits given in 'dist', which must not be zero.  If any nonzero bits
| are shifted off, they are "jammed" into the least-significant bit of the
| shifted value by setting the least-significant bit to 1.  This shifted-and-
| jammed value is returned.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist' is
| greater than 128, the result will be either 0 or 1, depending on whether the
| original 128 bits are all zeros.
*----------------------------------------------------------------------------*/
static inline struct fd_sf_uint128
 fd_sf_softfloat_shiftRightJam128( uint64_t a64, uint64_t a0, uint_fast32_t dist );
#endif

#ifndef fd_sf_softfloat_shiftRightJam128Extra
/*----------------------------------------------------------------------------
| Shifts the 192 bits formed by concatenating 'a64', 'a0', and 'extra' right
| by 64 _plus_ the number of bits given in 'dist', which must not be zero.
| This shifted value is at most 128 nonzero bits and is returned in the 'v'
| field of the 'struct fd_sf_uint128_extra' result.  The 64-bit 'extra' field of the
| result contains a value formed as follows from the bits that were shifted
| off:  The _last_ bit shifted off is the most-significant bit of the 'extra'
| field, and the other 63 bits of the 'extra' field are all zero if and only
| if _all_but_the_last_ bits shifted off were all zero.
|   (This function makes more sense if 'a64', 'a0', and 'extra' are considered
| to form an unsigned fixed-point number with binary point between 'a0' and
| 'extra'.  This fixed-point value is shifted right by the number of bits
| given in 'dist', and the integer part of this shifted value is returned
| in the 'v' field of the result.  The fractional part of the shifted value
| is modified as described above and returned in the 'extra' field of the
| result.)
*----------------------------------------------------------------------------*/
struct fd_sf_uint128_extra
 fd_sf_softfloat_shiftRightJam128Extra(
     uint64_t a64, uint64_t a0, uint64_t extra, uint_fast32_t dist );
#endif

#ifndef fd_sf_softfloat_shiftRightJam256M
/*----------------------------------------------------------------------------
| Shifts the 256-bit unsigned integer pointed to by 'aPtr' right by the number
| of bits given in 'dist', which must not be zero.  If any nonzero bits are
| shifted off, they are "jammed" into the least-significant bit of the shifted
| value by setting the least-significant bit to 1.  This shifted-and-jammed
| value is stored at the location pointed to by 'zPtr'.  Each of 'aPtr' and
| 'zPtr' points to an array of four 64-bit elements that concatenate in the
| platform's normal endian order to form a 256-bit integer.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist'
| is greater than 256, the stored result will be either 0 or 1, depending on
| whether the original 256 bits are all zeros.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shiftRightJam256M(
     const uint64_t *aPtr, uint_fast32_t dist, uint64_t *zPtr );
#endif

#ifndef fd_sf_softfloat_add128
/*----------------------------------------------------------------------------
| Returns the sum of the 128-bit integer formed by concatenating 'a64' and
| 'a0' and the 128-bit integer formed by concatenating 'b64' and 'b0'.  The
| addition is modulo 2^128, so any carry out is lost.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline struct fd_sf_uint128
 fd_sf_softfloat_add128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
{
    struct fd_sf_uint128 z;
    z.v0 = a0 + b0;
    z.v64 = a64 + b64 + (z.v0 < a0);
    return z;
}
#else
static inline struct fd_sf_uint128
 fd_sf_softfloat_add128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 );
#endif
#endif

#ifndef fd_sf_softfloat_add256M
/*----------------------------------------------------------------------------
| Adds the two 256-bit integers pointed to by 'aPtr' and 'bPtr'.  The addition
| is modulo 2^256, so any carry out is lost.  The sum is stored at the
| location pointed to by 'zPtr'.  Each of 'aPtr', 'bPtr', and 'zPtr' points to
| an array of four 64-bit elements that concatenate in the platform's normal
| endian order to form a 256-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_add256M(
     const uint64_t *aPtr, const uint64_t *bPtr, uint64_t *zPtr );
#endif

#ifndef fd_sf_softfloat_sub128
/*----------------------------------------------------------------------------
| Returns the difference of the 128-bit integer formed by concatenating 'a64'
| and 'a0' and the 128-bit integer formed by concatenating 'b64' and 'b0'.
| The subtraction is modulo 2^128, so any borrow out (carry out) is lost.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
static inline struct fd_sf_uint128
 fd_sf_softfloat_sub128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
{
    struct fd_sf_uint128 z;
    z.v0 = a0 - b0;
    z.v64 = a64 - b64;
    z.v64 -= (a0 < b0);
    return z;
}
#else
static inline struct fd_sf_uint128
 fd_sf_softfloat_sub128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 );
#endif
#endif

#ifndef fd_sf_softfloat_sub256M
/*----------------------------------------------------------------------------
| Subtracts the 256-bit integer pointed to by 'bPtr' from the 256-bit integer
| pointed to by 'aPtr'.  The addition is modulo 2^256, so any borrow out
| (carry out) is lost.  The difference is stored at the location pointed to
| by 'zPtr'.  Each of 'aPtr', 'bPtr', and 'zPtr' points to an array of four
| 64-bit elements that concatenate in the platform's normal endian order to
| form a 256-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_sub256M(
     const uint64_t *aPtr, const uint64_t *bPtr, uint64_t *zPtr );
#endif

#ifndef fd_sf_softfloat_mul64ByShifted32To128
/*----------------------------------------------------------------------------
| Returns the 128-bit product of 'a', 'b', and 2^32.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (3 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE struct fd_sf_uint128 fd_sf_softfloat_mul64ByShifted32To128( uint64_t a, uint32_t b )
{
    uint_fast64_t mid;
    struct fd_sf_uint128 z;
    mid = (uint_fast64_t) (uint32_t) a * b;
    z.v0 = mid<<32;
    z.v64 = (uint_fast64_t) (uint32_t) (a>>32) * b + (mid>>32);
    return z;
}
#else
static inline struct fd_sf_uint128 fd_sf_softfloat_mul64ByShifted32To128( uint64_t a, uint32_t b );
#endif
#endif

#ifndef fd_sf_softfloat_mul64To128
/*----------------------------------------------------------------------------
| Returns the 128-bit product of 'a' and 'b'.
*----------------------------------------------------------------------------*/
static inline struct fd_sf_uint128 fd_sf_softfloat_mul64To128( uint64_t a, uint64_t b );
#endif

#ifndef fd_sf_softfloat_mul128By32
/*----------------------------------------------------------------------------
| Returns the product of the 128-bit integer formed by concatenating 'a64' and
| 'a0', multiplied by 'b'.  The multiplication is modulo 2^128; any overflow
| bits are discarded.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (4 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
struct fd_sf_uint128 fd_sf_softfloat_mul128By32( uint64_t a64, uint64_t a0, uint32_t b )
{
    struct fd_sf_uint128 z;
    uint_fast64_t mid;
    uint_fast32_t carry;
    z.v0 = a0 * b;
    mid = (uint_fast64_t) (uint32_t) (a0>>32) * b;
    carry = (uint32_t) ((uint_fast32_t) (z.v0>>32) - (uint_fast32_t) mid);
    z.v64 = a64 * b + (uint_fast32_t) ((mid + carry)>>32);
    return z;
}
#else
struct fd_sf_uint128 fd_sf_softfloat_mul128By32( uint64_t a64, uint64_t a0, uint32_t b );
#endif
#endif

#ifndef fd_sf_softfloat_mul128To256M
/*----------------------------------------------------------------------------
| Multiplies the 128-bit unsigned integer formed by concatenating 'a64' and
| 'a0' by the 128-bit unsigned integer formed by concatenating 'b64' and
| 'b0'.  The 256-bit product is stored at the location pointed to by 'zPtr'.
| Argument 'zPtr' points to an array of four 64-bit elements that concatenate
| in the platform's normal endian order to form a 256-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_mul128To256M(
     uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0, uint64_t *zPtr );
#endif

#else

/*----------------------------------------------------------------------------
| The following functions are needed only when 'fd_sf_SOFTFLOAT_FAST_INT64' is not
| defined.
*----------------------------------------------------------------------------*/

#ifndef fd_sf_softfloat_compare96M
/*----------------------------------------------------------------------------
| Compares the two 96-bit unsigned integers pointed to by 'aPtr' and 'bPtr'.
| Returns -1 if the first integer (A) is less than the second (B); returns 0
| if the two integers are equal; and returns +1 if the first integer (A)
| is greater than the second (B).  (The result is thus the signum of A - B.)
| Each of 'aPtr' and 'bPtr' points to an array of three 32-bit elements that
| concatenate in the platform's normal endian order to form a 96-bit integer.
*----------------------------------------------------------------------------*/
int_fast8_t fd_sf_softfloat_compare96M( const uint32_t *aPtr, const uint32_t *bPtr );
#endif

#ifndef fd_sf_softfloat_compare128M
/*----------------------------------------------------------------------------
| Compares the two 128-bit unsigned integers pointed to by 'aPtr' and 'bPtr'.
| Returns -1 if the first integer (A) is less than the second (B); returns 0
| if the two integers are equal; and returns +1 if the first integer (A)
| is greater than the second (B).  (The result is thus the signum of A - B.)
| Each of 'aPtr' and 'bPtr' points to an array of four 32-bit elements that
| concatenate in the platform's normal endian order to form a 128-bit integer.
*----------------------------------------------------------------------------*/
int_fast8_t
 fd_sf_softfloat_compare128M( const uint32_t *aPtr, const uint32_t *bPtr );
#endif

#ifndef fd_sf_softfloat_shortShiftLeft64To96M
/*----------------------------------------------------------------------------
| Extends 'a' to 96 bits and shifts the value left by the number of bits given
| in 'dist', which must be in the range 1 to 31.  The result is stored at the
| location pointed to by 'zPtr'.  Argument 'zPtr' points to an array of three
| 32-bit elements that concatenate in the platform's normal endian order to
| form a 96-bit integer.
*----------------------------------------------------------------------------*/
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
fd_sf_INLINE
void
 fd_sf_softfloat_shortShiftLeft64To96M(
     uint64_t a, uint_fast8_t dist, uint32_t *zPtr )
{
    zPtr[fd_sf_indexWord( 3, 0 )] = (uint32_t) a<<dist;
    a >>= 32 - dist;
    zPtr[fd_sf_indexWord( 3, 2 )] = a>>32;
    zPtr[fd_sf_indexWord( 3, 1 )] = a;
}
#else
void
 fd_sf_softfloat_shortShiftLeft64To96M(
     uint64_t a, uint_fast8_t dist, uint32_t *zPtr );
#endif
#endif

#ifndef fd_sf_softfloat_shortShiftLeftM
/*----------------------------------------------------------------------------
| Shifts the N-bit unsigned integer pointed to by 'aPtr' left by the number
| of bits given in 'dist', where N = 'size_words' * 32.  The value of 'dist'
| must be in the range 1 to 31.  Any nonzero bits shifted off are lost.  The
| shifted N-bit result is stored at the location pointed to by 'zPtr'.  Each
| of 'aPtr' and 'zPtr' points to a 'size_words'-long array of 32-bit elements
| that concatenate in the platform's normal endian order to form an N-bit
| integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shortShiftLeftM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     uint_fast8_t dist,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_shortShiftLeft96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shortShiftLeftM' with
| 'size_words' = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shortShiftLeft96M( aPtr, dist, zPtr ) fd_sf_softfloat_shortShiftLeftM( 3, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shortShiftLeft128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shortShiftLeftM' with
| 'size_words' = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shortShiftLeft128M( aPtr, dist, zPtr ) fd_sf_softfloat_shortShiftLeftM( 4, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shortShiftLeft160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shortShiftLeftM' with
| 'size_words' = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shortShiftLeft160M( aPtr, dist, zPtr ) fd_sf_softfloat_shortShiftLeftM( 5, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftLeftM
/*----------------------------------------------------------------------------
| Shifts the N-bit unsigned integer pointed to by 'aPtr' left by the number
| of bits given in 'dist', where N = 'size_words' * 32.  The value of 'dist'
| must not be zero.  Any nonzero bits shifted off are lost.  The shifted
| N-bit result is stored at the location pointed to by 'zPtr'.  Each of 'aPtr'
| and 'zPtr' points to a 'size_words'-long array of 32-bit elements that
| concatenate in the platform's normal endian order to form an N-bit integer.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist' is
| greater than N, the stored result will be 0.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shiftLeftM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     uint32_t dist,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_shiftLeft96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftLeftM' with
| 'size_words' = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftLeft96M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftLeftM( 3, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftLeft128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftLeftM' with
| 'size_words' = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftLeft128M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftLeftM( 4, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftLeft160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftLeftM' with
| 'size_words' = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftLeft160M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftLeftM( 5, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shortShiftRightM
/*----------------------------------------------------------------------------
| Shifts the N-bit unsigned integer pointed to by 'aPtr' right by the number
| of bits given in 'dist', where N = 'size_words' * 32.  The value of 'dist'
| must be in the range 1 to 31.  Any nonzero bits shifted off are lost.  The
| shifted N-bit result is stored at the location pointed to by 'zPtr'.  Each
| of 'aPtr' and 'zPtr' points to a 'size_words'-long array of 32-bit elements
| that concatenate in the platform's normal endian order to form an N-bit
| integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shortShiftRightM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     uint_fast8_t dist,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_shortShiftRight128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shortShiftRightM' with
| 'size_words' = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shortShiftRight128M( aPtr, dist, zPtr ) fd_sf_softfloat_shortShiftRightM( 4, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shortShiftRight160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shortShiftRightM' with
| 'size_words' = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shortShiftRight160M( aPtr, dist, zPtr ) fd_sf_softfloat_shortShiftRightM( 5, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shortShiftRightJamM
/*----------------------------------------------------------------------------
| Shifts the N-bit unsigned integer pointed to by 'aPtr' right by the number
| of bits given in 'dist', where N = 'size_words' * 32.  The value of 'dist'
| must be in the range 1 to 31.  If any nonzero bits are shifted off, they are
| "jammed" into the least-significant bit of the shifted value by setting the
| least-significant bit to 1.  This shifted-and-jammed N-bit result is stored
| at the location pointed to by 'zPtr'.  Each of 'aPtr' and 'zPtr' points
| to a 'size_words'-long array of 32-bit elements that concatenate in the
| platform's normal endian order to form an N-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shortShiftRightJamM(
     uint_fast8_t, const uint32_t *, uint_fast8_t, uint32_t * );
#endif

#ifndef fd_sf_softfloat_shortShiftRightJam160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shortShiftRightJamM' with
| 'size_words' = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shortShiftRightJam160M( aPtr, dist, zPtr ) fd_sf_softfloat_shortShiftRightJamM( 5, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftRightM
/*----------------------------------------------------------------------------
| Shifts the N-bit unsigned integer pointed to by 'aPtr' right by the number
| of bits given in 'dist', where N = 'size_words' * 32.  The value of 'dist'
| must not be zero.  Any nonzero bits shifted off are lost.  The shifted
| N-bit result is stored at the location pointed to by 'zPtr'.  Each of 'aPtr'
| and 'zPtr' points to a 'size_words'-long array of 32-bit elements that
| concatenate in the platform's normal endian order to form an N-bit integer.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist' is
| greater than N, the stored result will be 0.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shiftRightM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     uint32_t dist,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_shiftRight96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftRightM' with
| 'size_words' = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftRight96M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftRightM( 3, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftRightJamM
/*----------------------------------------------------------------------------
| Shifts the N-bit unsigned integer pointed to by 'aPtr' right by the number
| of bits given in 'dist', where N = 'size_words' * 32.  The value of 'dist'
| must not be zero.  If any nonzero bits are shifted off, they are "jammed"
| into the least-significant bit of the shifted value by setting the least-
| significant bit to 1.  This shifted-and-jammed N-bit result is stored
| at the location pointed to by 'zPtr'.  Each of 'aPtr' and 'zPtr' points
| to a 'size_words'-long array of 32-bit elements that concatenate in the
| platform's normal endian order to form an N-bit integer.
|   The value of 'dist' can be arbitrarily large.  In particular, if 'dist'
| is greater than N, the stored result will be either 0 or 1, depending on
| whether the original N bits are all zeros.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_shiftRightJamM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     uint32_t dist,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_shiftRightJam96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftRightJamM' with
| 'size_words' = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftRightJam96M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftRightJamM( 3, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftRightJam128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftRightJamM' with
| 'size_words' = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftRightJam128M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftRightJamM( 4, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_shiftRightJam160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_shiftRightJamM' with
| 'size_words' = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_shiftRightJam160M( aPtr, dist, zPtr ) fd_sf_softfloat_shiftRightJamM( 5, aPtr, dist, zPtr )
#endif

#ifndef fd_sf_softfloat_addM
/*----------------------------------------------------------------------------
| Adds the two N-bit integers pointed to by 'aPtr' and 'bPtr', where N =
| 'size_words' * 32.  The addition is modulo 2^N, so any carry out is lost.
| The N-bit sum is stored at the location pointed to by 'zPtr'.  Each of
| 'aPtr', 'bPtr', and 'zPtr' points to a 'size_words'-long array of 32-bit
| elements that concatenate in the platform's normal endian order to form an
| N-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_addM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     const uint32_t *bPtr,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_add96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_addM' with 'size_words'
| = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_add96M( aPtr, bPtr, zPtr ) fd_sf_softfloat_addM( 3, aPtr, bPtr, zPtr )
#endif

#ifndef fd_sf_softfloat_add128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_addM' with 'size_words'
| = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_add128M( aPtr, bPtr, zPtr ) fd_sf_softfloat_addM( 4, aPtr, bPtr, zPtr )
#endif

#ifndef fd_sf_softfloat_add160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_addM' with 'size_words'
| = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_add160M( aPtr, bPtr, zPtr ) fd_sf_softfloat_addM( 5, aPtr, bPtr, zPtr )
#endif

#ifndef fd_sf_softfloat_addCarryM
/*----------------------------------------------------------------------------
| Adds the two N-bit unsigned integers pointed to by 'aPtr' and 'bPtr', where
| N = 'size_words' * 32, plus 'carry', which must be either 0 or 1.  The N-bit
| sum (modulo 2^N) is stored at the location pointed to by 'zPtr', and any
| carry out is returned as the result.  Each of 'aPtr', 'bPtr', and 'zPtr'
| points to a 'size_words'-long array of 32-bit elements that concatenate in
| the platform's normal endian order to form an N-bit integer.
*----------------------------------------------------------------------------*/
uint_fast8_t
 fd_sf_softfloat_addCarryM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     const uint32_t *bPtr,
     uint_fast8_t carry,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_addComplCarryM
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_addCarryM', except that
| the value of the unsigned integer pointed to by 'bPtr' is bit-wise completed
| before the addition.
*----------------------------------------------------------------------------*/
uint_fast8_t
 fd_sf_softfloat_addComplCarryM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     const uint32_t *bPtr,
     uint_fast8_t carry,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_addComplCarry96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_addComplCarryM' with
| 'size_words' = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_addComplCarry96M( aPtr, bPtr, carry, zPtr ) fd_sf_softfloat_addComplCarryM( 3, aPtr, bPtr, carry, zPtr )
#endif

#ifndef fd_sf_softfloat_negXM
/*----------------------------------------------------------------------------
| Replaces the N-bit unsigned integer pointed to by 'zPtr' by the
| 2s-complement of itself, where N = 'size_words' * 32.  Argument 'zPtr'
| points to a 'size_words'-long array of 32-bit elements that concatenate in
| the platform's normal endian order to form an N-bit integer.
*----------------------------------------------------------------------------*/
void fd_sf_softfloat_negXM( uint_fast8_t size_words, uint32_t *zPtr );
#endif

#ifndef fd_sf_softfloat_negX96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_negXM' with 'size_words'
| = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_negX96M( zPtr ) fd_sf_softfloat_negXM( 3, zPtr )
#endif

#ifndef fd_sf_softfloat_negX128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_negXM' with 'size_words'
| = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_negX128M( zPtr ) fd_sf_softfloat_negXM( 4, zPtr )
#endif

#ifndef fd_sf_softfloat_negX160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_negXM' with 'size_words'
| = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_negX160M( zPtr ) fd_sf_softfloat_negXM( 5, zPtr )
#endif

#ifndef fd_sf_softfloat_negX256M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_negXM' with 'size_words'
| = 8 (N = 256).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_negX256M( zPtr ) fd_sf_softfloat_negXM( 8, zPtr )
#endif

#ifndef fd_sf_softfloat_sub1XM
/*----------------------------------------------------------------------------
| Subtracts 1 from the N-bit integer pointed to by 'zPtr', where N =
| 'size_words' * 32.  The subtraction is modulo 2^N, so any borrow out (carry
| out) is lost.  Argument 'zPtr' points to a 'size_words'-long array of 32-bit
| elements that concatenate in the platform's normal endian order to form an
| N-bit integer.
*----------------------------------------------------------------------------*/
void fd_sf_softfloat_sub1XM( uint_fast8_t size_words, uint32_t *zPtr );
#endif

#ifndef fd_sf_softfloat_sub1X96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_sub1XM' with 'size_words'
| = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_sub1X96M( zPtr ) fd_sf_softfloat_sub1XM( 3, zPtr )
#endif

#ifndef fd_sf_softfloat_sub1X160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_sub1XM' with 'size_words'
| = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_sub1X160M( zPtr ) fd_sf_softfloat_sub1XM( 5, zPtr )
#endif

#ifndef fd_sf_softfloat_subM
/*----------------------------------------------------------------------------
| Subtracts the two N-bit integers pointed to by 'aPtr' and 'bPtr', where N =
| 'size_words' * 32.  The subtraction is modulo 2^N, so any borrow out (carry
| out) is lost.  The N-bit difference is stored at the location pointed to by
| 'zPtr'.  Each of 'aPtr', 'bPtr', and 'zPtr' points to a 'size_words'-long
| array of 32-bit elements that concatenate in the platform's normal endian
| order to form an N-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_subM(
     uint_fast8_t size_words,
     const uint32_t *aPtr,
     const uint32_t *bPtr,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_sub96M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_subM' with 'size_words'
| = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_sub96M( aPtr, bPtr, zPtr ) fd_sf_softfloat_subM( 3, aPtr, bPtr, zPtr )
#endif

#ifndef fd_sf_softfloat_sub128M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_subM' with 'size_words'
| = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_sub128M( aPtr, bPtr, zPtr ) fd_sf_softfloat_subM( 4, aPtr, bPtr, zPtr )
#endif

#ifndef fd_sf_softfloat_sub160M
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_subM' with 'size_words'
| = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_sub160M( aPtr, bPtr, zPtr ) fd_sf_softfloat_subM( 5, aPtr, bPtr, zPtr )
#endif

#ifndef fd_sf_softfloat_mul64To128M
/*----------------------------------------------------------------------------
| Multiplies 'a' and 'b' and stores the 128-bit product at the location
| pointed to by 'zPtr'.  Argument 'zPtr' points to an array of four 32-bit
| elements that concatenate in the platform's normal endian order to form a
| 128-bit integer.
*----------------------------------------------------------------------------*/
void fd_sf_softfloat_mul64To128M( uint64_t a, uint64_t b, uint32_t *zPtr );
#endif

#ifndef fd_sf_softfloat_mul128MTo256M
/*----------------------------------------------------------------------------
| Multiplies the two 128-bit unsigned integers pointed to by 'aPtr' and
| 'bPtr', and stores the 256-bit product at the location pointed to by 'zPtr'.
| Each of 'aPtr' and 'bPtr' points to an array of four 32-bit elements that
| concatenate in the platform's normal endian order to form a 128-bit integer.
| Argument 'zPtr' points to an array of eight 32-bit elements that concatenate
| to form a 256-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_mul128MTo256M(
     const uint32_t *aPtr, const uint32_t *bPtr, uint32_t *zPtr );
#endif

#ifndef fd_sf_softfloat_remStepMBy32
/*----------------------------------------------------------------------------
| Performs a "remainder reduction step" as follows:  Arguments 'remPtr' and
| 'bPtr' both point to N-bit unsigned integers, where N = 'size_words' * 32.
| Defining R and B as the values of those integers, the expression (R<<'dist')
| - B * q is computed modulo 2^N, and the N-bit result is stored at the
| location pointed to by 'zPtr'.  Each of 'remPtr', 'bPtr', and 'zPtr' points
| to a 'size_words'-long array of 32-bit elements that concatenate in the
| platform's normal endian order to form an N-bit integer.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_remStepMBy32(
     uint_fast8_t size_words,
     const uint32_t *remPtr,
     uint_fast8_t dist,
     const uint32_t *bPtr,
     uint32_t q,
     uint32_t *zPtr
 );
#endif

#ifndef fd_sf_softfloat_remStep96MBy32
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_remStepMBy32' with
| 'size_words' = 3 (N = 96).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_remStep96MBy32( remPtr, dist, bPtr, q, zPtr ) fd_sf_softfloat_remStepMBy32( 3, remPtr, dist, bPtr, q, zPtr )
#endif

#ifndef fd_sf_softfloat_remStep128MBy32
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_remStepMBy32' with
| 'size_words' = 4 (N = 128).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_remStep128MBy32( remPtr, dist, bPtr, q, zPtr ) fd_sf_softfloat_remStepMBy32( 4, remPtr, dist, bPtr, q, zPtr )
#endif

#ifndef fd_sf_softfloat_remStep160MBy32
/*----------------------------------------------------------------------------
| This function or macro is the same as 'fd_sf_softfloat_remStepMBy32' with
| 'size_words' = 5 (N = 160).
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_remStep160MBy32( remPtr, dist, bPtr, q, zPtr ) fd_sf_softfloat_remStepMBy32( 5, remPtr, dist, bPtr, q, zPtr )
#endif

#endif

#endif


/* Upstream: source/include/softfloat.h */

/*============================================================================

This C header file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/


/*============================================================================
| Note:  If SoftFloat is made available as a general library for programs to
| use, it is strongly recommended that a platform-specific version of this
| header, "softfloat.h", be created that folds in "fd_sf_softfloat_types.h" and that
| eliminates all dependencies on compile-time macros.
*============================================================================*/


#ifndef fd_sf_softfloat_h
#define fd_sf_softfloat_h 1

#include <stdbool.h>
#include <stdint.h>

#ifndef fd_sf_THREAD_LOCAL
#define fd_sf_THREAD_LOCAL
#endif

/*----------------------------------------------------------------------------
| Software floating-point underflow tininess-detection mode.
*----------------------------------------------------------------------------*/
static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_softfloat_detectTininess;
enum {
    fd_sf_softfloat_tininess_beforeRounding = 0,
    fd_sf_softfloat_tininess_afterRounding  = 1
};

/*----------------------------------------------------------------------------
| Software floating-point rounding mode.  (Mode "odd" is supported only if
| SoftFloat is compiled with macro 'SOFTFLOAT_ROUND_ODD' defined.)
*----------------------------------------------------------------------------*/
static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_softfloat_roundingMode;
enum {
    fd_sf_softfloat_round_near_even   = 0,
    fd_sf_softfloat_round_minMag      = 1,
    fd_sf_softfloat_round_min         = 2,
    fd_sf_softfloat_round_max         = 3,
    fd_sf_softfloat_round_near_maxMag = 4,
    fd_sf_softfloat_round_odd         = 6
};

/*----------------------------------------------------------------------------
| Software floating-point exception flags.
*----------------------------------------------------------------------------*/
static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_softfloat_exceptionFlags;
typedef enum {
    fd_sf_softfloat_flag_inexact   =  1,
    fd_sf_softfloat_flag_underflow =  2,
    fd_sf_softfloat_flag_overflow  =  4,
    fd_sf_softfloat_flag_infinite  =  8,
    fd_sf_softfloat_flag_invalid   = 16
} exceptionFlag_t;

/*----------------------------------------------------------------------------
| Routine to raise any or all of the software floating-point exception flags.
*----------------------------------------------------------------------------*/
static inline void fd_sf_softfloat_raiseFlags( uint_fast8_t );

/*----------------------------------------------------------------------------
| Integer-to-floating-point conversion routines.
*----------------------------------------------------------------------------*/
fd_sf_float16_t fd_sf_ui32_to_f16( uint32_t );
fd_sf_bfloat16_t fd_sf_ui32_to_bf16( uint32_t );
fd_sf_float32_t fd_sf_ui32_to_f32( uint32_t );
fd_sf_float64_t fd_sf_ui32_to_f64( uint32_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
fd_sf_extFloat80_t fd_sf_ui32_to_extF80( uint32_t );
fd_sf_float128_t fd_sf_ui32_to_f128( uint32_t );
#endif
void fd_sf_ui32_to_extF80M( uint32_t, fd_sf_extFloat80_t * );
void fd_sf_ui32_to_f128M( uint32_t, fd_sf_float128_t * );
fd_sf_float16_t fd_sf_ui64_to_f16( uint64_t );
fd_sf_float32_t fd_sf_ui64_to_f32( uint64_t );
fd_sf_float64_t fd_sf_ui64_to_f64( uint64_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
fd_sf_extFloat80_t fd_sf_ui64_to_extF80( uint64_t );
fd_sf_float128_t fd_sf_ui64_to_f128( uint64_t );
#endif
void fd_sf_ui64_to_extF80M( uint64_t, fd_sf_extFloat80_t * );
void fd_sf_ui64_to_f128M( uint64_t, fd_sf_float128_t * );
fd_sf_float16_t fd_sf_i32_to_f16( int32_t );
fd_sf_bfloat16_t fd_sf_i32_to_bf16( int32_t );
fd_sf_float32_t fd_sf_i32_to_f32( int32_t );
fd_sf_float64_t fd_sf_i32_to_f64( int32_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
fd_sf_extFloat80_t fd_sf_i32_to_extF80( int32_t );
fd_sf_float128_t fd_sf_i32_to_f128( int32_t );
#endif
void fd_sf_i32_to_extF80M( int32_t, fd_sf_extFloat80_t * );
void fd_sf_i32_to_f128M( int32_t, fd_sf_float128_t * );
fd_sf_float16_t fd_sf_i64_to_f16( int64_t );
fd_sf_float32_t fd_sf_i64_to_f32( int64_t );
fd_sf_float64_t fd_sf_i64_to_f64( int64_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
static inline fd_sf_extFloat80_t fd_sf_i64_to_extF80( int64_t );
fd_sf_float128_t fd_sf_i64_to_f128( int64_t );
#endif
void fd_sf_i64_to_extF80M( int64_t, fd_sf_extFloat80_t * );
void fd_sf_i64_to_f128M( int64_t, fd_sf_float128_t * );

/*----------------------------------------------------------------------------
| 16-bit (half-precision) floating-point operations.
*----------------------------------------------------------------------------*/
uint_fast32_t fd_sf_f16_to_ui32( fd_sf_float16_t, uint_fast8_t, bool );
uint_fast64_t fd_sf_f16_to_ui64( fd_sf_float16_t, uint_fast8_t, bool );
int_fast32_t fd_sf_f16_to_i32( fd_sf_float16_t, uint_fast8_t, bool );
int_fast64_t fd_sf_f16_to_i64( fd_sf_float16_t, uint_fast8_t, bool );
uint_fast32_t fd_sf_f16_to_ui32_r_minMag( fd_sf_float16_t, bool );
uint_fast64_t fd_sf_f16_to_ui64_r_minMag( fd_sf_float16_t, bool );
int_fast32_t fd_sf_f16_to_i32_r_minMag( fd_sf_float16_t, bool );
int_fast64_t fd_sf_f16_to_i64_r_minMag( fd_sf_float16_t, bool );
fd_sf_float32_t fd_sf_f16_to_f32( fd_sf_float16_t );
fd_sf_float64_t fd_sf_f16_to_f64( fd_sf_float16_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
fd_sf_extFloat80_t fd_sf_f16_to_extF80( fd_sf_float16_t );
fd_sf_float128_t fd_sf_f16_to_f128( fd_sf_float16_t );
#endif
void fd_sf_f16_to_extF80M( fd_sf_float16_t, fd_sf_extFloat80_t * );
void fd_sf_f16_to_f128M( fd_sf_float16_t, fd_sf_float128_t * );
fd_sf_float16_t f16_roundToInt( fd_sf_float16_t, uint_fast8_t, bool );
fd_sf_float16_t f16_add( fd_sf_float16_t, fd_sf_float16_t );
fd_sf_float16_t f16_sub( fd_sf_float16_t, fd_sf_float16_t );
fd_sf_float16_t f16_mul( fd_sf_float16_t, fd_sf_float16_t );
fd_sf_float16_t f16_mulAdd( fd_sf_float16_t, fd_sf_float16_t, fd_sf_float16_t );
fd_sf_float16_t f16_div( fd_sf_float16_t, fd_sf_float16_t );
fd_sf_float16_t f16_rem( fd_sf_float16_t, fd_sf_float16_t );
fd_sf_float16_t f16_sqrt( fd_sf_float16_t );
bool f16_eq( fd_sf_float16_t, fd_sf_float16_t );
bool f16_le( fd_sf_float16_t, fd_sf_float16_t );
bool f16_lt( fd_sf_float16_t, fd_sf_float16_t );
bool f16_eq_signaling( fd_sf_float16_t, fd_sf_float16_t );
bool f16_le_quiet( fd_sf_float16_t, fd_sf_float16_t );
bool f16_lt_quiet( fd_sf_float16_t, fd_sf_float16_t );
bool f16_isSignalingNaN( fd_sf_float16_t );

/*----------------------------------------------------------------------------
| 16-bit (brain float 16) floating-point operations.
*----------------------------------------------------------------------------*/
uint_fast32_t fd_sf_bf16_to_ui32( fd_sf_bfloat16_t, uint_fast8_t, bool );
int_fast32_t fd_sf_bf16_to_i32( fd_sf_bfloat16_t, uint_fast8_t, bool );
fd_sf_float32_t fd_sf_bf16_to_f32( fd_sf_bfloat16_t );
fd_sf_float64_t fd_sf_bf16_to_f64( fd_sf_bfloat16_t );
fd_sf_bfloat16_t fd_sf_f32_to_bf16( fd_sf_float32_t );
fd_sf_bfloat16_t fd_sf_f64_to_bf16( fd_sf_float64_t );
fd_sf_bfloat16_t bf16_add( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
fd_sf_bfloat16_t bf16_sub( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
fd_sf_bfloat16_t bf16_mul( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
fd_sf_bfloat16_t bf16_mulAdd( fd_sf_bfloat16_t, fd_sf_bfloat16_t, fd_sf_bfloat16_t );
fd_sf_bfloat16_t bf16_div( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
fd_sf_bfloat16_t bf16_sqrt( fd_sf_bfloat16_t );
bool bf16_eq( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
bool bf16_le( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
bool bf16_lt( fd_sf_bfloat16_t, fd_sf_bfloat16_t );
bool bf16_isSignalingNaN( fd_sf_bfloat16_t );

/*----------------------------------------------------------------------------
| 32-bit (single-precision) floating-point operations.
*----------------------------------------------------------------------------*/
uint_fast32_t fd_sf_f32_to_ui32( fd_sf_float32_t, uint_fast8_t, bool );
uint_fast64_t fd_sf_f32_to_ui64( fd_sf_float32_t, uint_fast8_t, bool );
int_fast32_t fd_sf_f32_to_i32( fd_sf_float32_t, uint_fast8_t, bool );
int_fast64_t fd_sf_f32_to_i64( fd_sf_float32_t, uint_fast8_t, bool );
uint_fast32_t fd_sf_f32_to_ui32_r_minMag( fd_sf_float32_t, bool );
uint_fast64_t fd_sf_f32_to_ui64_r_minMag( fd_sf_float32_t, bool );
int_fast32_t fd_sf_f32_to_i32_r_minMag( fd_sf_float32_t, bool );
int_fast64_t fd_sf_f32_to_i64_r_minMag( fd_sf_float32_t, bool );
fd_sf_float16_t fd_sf_f32_to_f16( fd_sf_float32_t );
fd_sf_float64_t fd_sf_f32_to_f64( fd_sf_float32_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
static inline fd_sf_extFloat80_t fd_sf_f32_to_extF80( fd_sf_float32_t );
fd_sf_float128_t fd_sf_f32_to_f128( fd_sf_float32_t );
#endif
void fd_sf_f32_to_extF80M( fd_sf_float32_t, fd_sf_extFloat80_t * );
void fd_sf_f32_to_f128M( fd_sf_float32_t, fd_sf_float128_t * );
fd_sf_float32_t f32_roundToInt( fd_sf_float32_t, uint_fast8_t, bool );
fd_sf_float32_t f32_add( fd_sf_float32_t, fd_sf_float32_t );
fd_sf_float32_t f32_sub( fd_sf_float32_t, fd_sf_float32_t );
fd_sf_float32_t f32_mul( fd_sf_float32_t, fd_sf_float32_t );
fd_sf_float32_t f32_mulAdd( fd_sf_float32_t, fd_sf_float32_t, fd_sf_float32_t );
fd_sf_float32_t f32_div( fd_sf_float32_t, fd_sf_float32_t );
fd_sf_float32_t f32_rem( fd_sf_float32_t, fd_sf_float32_t );
fd_sf_float32_t f32_sqrt( fd_sf_float32_t );
bool f32_eq( fd_sf_float32_t, fd_sf_float32_t );
bool f32_le( fd_sf_float32_t, fd_sf_float32_t );
bool f32_lt( fd_sf_float32_t, fd_sf_float32_t );
bool f32_eq_signaling( fd_sf_float32_t, fd_sf_float32_t );
bool f32_le_quiet( fd_sf_float32_t, fd_sf_float32_t );
bool f32_lt_quiet( fd_sf_float32_t, fd_sf_float32_t );
bool f32_isSignalingNaN( fd_sf_float32_t );

/*----------------------------------------------------------------------------
| 64-bit (double-precision) floating-point operations.
*----------------------------------------------------------------------------*/
uint_fast32_t fd_sf_f64_to_ui32( fd_sf_float64_t, uint_fast8_t, bool );
uint_fast64_t fd_sf_f64_to_ui64( fd_sf_float64_t, uint_fast8_t, bool );
int_fast32_t fd_sf_f64_to_i32( fd_sf_float64_t, uint_fast8_t, bool );
int_fast64_t fd_sf_f64_to_i64( fd_sf_float64_t, uint_fast8_t, bool );
uint_fast32_t fd_sf_f64_to_ui32_r_minMag( fd_sf_float64_t, bool );
uint_fast64_t fd_sf_f64_to_ui64_r_minMag( fd_sf_float64_t, bool );
int_fast32_t fd_sf_f64_to_i32_r_minMag( fd_sf_float64_t, bool );
int_fast64_t fd_sf_f64_to_i64_r_minMag( fd_sf_float64_t, bool );
fd_sf_float16_t fd_sf_f64_to_f16( fd_sf_float64_t );
fd_sf_float32_t fd_sf_f64_to_f32( fd_sf_float64_t );
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
static inline fd_sf_extFloat80_t fd_sf_f64_to_extF80( fd_sf_float64_t );
fd_sf_float128_t fd_sf_f64_to_f128( fd_sf_float64_t );
#endif
void fd_sf_f64_to_extF80M( fd_sf_float64_t, fd_sf_extFloat80_t * );
void fd_sf_f64_to_f128M( fd_sf_float64_t, fd_sf_float128_t * );
fd_sf_float64_t f64_roundToInt( fd_sf_float64_t, uint_fast8_t, bool );
fd_sf_float64_t f64_add( fd_sf_float64_t, fd_sf_float64_t );
fd_sf_float64_t f64_sub( fd_sf_float64_t, fd_sf_float64_t );
fd_sf_float64_t f64_mul( fd_sf_float64_t, fd_sf_float64_t );
fd_sf_float64_t f64_mulAdd( fd_sf_float64_t, fd_sf_float64_t, fd_sf_float64_t );
fd_sf_float64_t f64_div( fd_sf_float64_t, fd_sf_float64_t );
fd_sf_float64_t f64_rem( fd_sf_float64_t, fd_sf_float64_t );
fd_sf_float64_t f64_sqrt( fd_sf_float64_t );
bool f64_eq( fd_sf_float64_t, fd_sf_float64_t );
bool f64_le( fd_sf_float64_t, fd_sf_float64_t );
bool f64_lt( fd_sf_float64_t, fd_sf_float64_t );
bool f64_eq_signaling( fd_sf_float64_t, fd_sf_float64_t );
bool f64_le_quiet( fd_sf_float64_t, fd_sf_float64_t );
bool f64_lt_quiet( fd_sf_float64_t, fd_sf_float64_t );
bool f64_isSignalingNaN( fd_sf_float64_t );

/*----------------------------------------------------------------------------
| Rounding precision for 80-bit extended double-precision floating-point.
| Valid values are 32, 64, and 80.
*----------------------------------------------------------------------------*/
static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_extF80_roundingPrecision;

/*----------------------------------------------------------------------------
| 80-bit extended double-precision floating-point operations.
*----------------------------------------------------------------------------*/
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
uint_fast32_t fd_sf_extF80_to_ui32( fd_sf_extFloat80_t, uint_fast8_t, bool );
uint_fast64_t fd_sf_extF80_to_ui64( fd_sf_extFloat80_t, uint_fast8_t, bool );
static inline int_fast32_t fd_sf_extF80_to_i32( fd_sf_extFloat80_t, uint_fast8_t, bool );
static inline int_fast64_t fd_sf_extF80_to_i64( fd_sf_extFloat80_t, uint_fast8_t, bool );
uint_fast32_t fd_sf_extF80_to_ui32_r_minMag( fd_sf_extFloat80_t, bool );
uint_fast64_t fd_sf_extF80_to_ui64_r_minMag( fd_sf_extFloat80_t, bool );
int_fast32_t fd_sf_extF80_to_i32_r_minMag( fd_sf_extFloat80_t, bool );
int_fast64_t fd_sf_extF80_to_i64_r_minMag( fd_sf_extFloat80_t, bool );
fd_sf_float16_t fd_sf_extF80_to_f16( fd_sf_extFloat80_t );
static inline fd_sf_float32_t fd_sf_extF80_to_f32( fd_sf_extFloat80_t );
static inline fd_sf_float64_t fd_sf_extF80_to_f64( fd_sf_extFloat80_t );
fd_sf_float128_t fd_sf_extF80_to_f128( fd_sf_extFloat80_t );
static inline fd_sf_extFloat80_t fd_sf_extF80_roundToInt( fd_sf_extFloat80_t, uint_fast8_t, bool );
static inline fd_sf_extFloat80_t fd_sf_extF80_add( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
static inline fd_sf_extFloat80_t fd_sf_extF80_sub( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
static inline fd_sf_extFloat80_t fd_sf_extF80_mul( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
static inline fd_sf_extFloat80_t fd_sf_extF80_div( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
fd_sf_extFloat80_t fd_sf_extF80_rem( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
static inline fd_sf_extFloat80_t fd_sf_extF80_sqrt( fd_sf_extFloat80_t );
static inline bool fd_sf_extF80_eq( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
bool fd_sf_extF80_le( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
bool fd_sf_extF80_lt( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
bool fd_sf_extF80_eq_signaling( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
bool fd_sf_extF80_le_quiet( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
static inline bool fd_sf_extF80_lt_quiet( fd_sf_extFloat80_t, fd_sf_extFloat80_t );
bool fd_sf_extF80_isSignalingNaN( fd_sf_extFloat80_t );
#endif
uint_fast32_t fd_sf_extF80M_to_ui32( const fd_sf_extFloat80_t *, uint_fast8_t, bool );
uint_fast64_t fd_sf_extF80M_to_ui64( const fd_sf_extFloat80_t *, uint_fast8_t, bool );
int_fast32_t fd_sf_extF80M_to_i32( const fd_sf_extFloat80_t *, uint_fast8_t, bool );
int_fast64_t fd_sf_extF80M_to_i64( const fd_sf_extFloat80_t *, uint_fast8_t, bool );
uint_fast32_t fd_sf_extF80M_to_ui32_r_minMag( const fd_sf_extFloat80_t *, bool );
uint_fast64_t fd_sf_extF80M_to_ui64_r_minMag( const fd_sf_extFloat80_t *, bool );
int_fast32_t fd_sf_extF80M_to_i32_r_minMag( const fd_sf_extFloat80_t *, bool );
int_fast64_t fd_sf_extF80M_to_i64_r_minMag( const fd_sf_extFloat80_t *, bool );
fd_sf_float16_t fd_sf_extF80M_to_f16( const fd_sf_extFloat80_t * );
fd_sf_float32_t fd_sf_extF80M_to_f32( const fd_sf_extFloat80_t * );
fd_sf_float64_t fd_sf_extF80M_to_f64( const fd_sf_extFloat80_t * );
void fd_sf_extF80M_to_f128M( const fd_sf_extFloat80_t *, fd_sf_float128_t * );
void
 fd_sf_extF80M_roundToInt(
     const fd_sf_extFloat80_t *, uint_fast8_t, bool, fd_sf_extFloat80_t * );
void fd_sf_extF80M_add( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t *, fd_sf_extFloat80_t * );
void fd_sf_extF80M_sub( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t *, fd_sf_extFloat80_t * );
void fd_sf_extF80M_mul( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t *, fd_sf_extFloat80_t * );
void fd_sf_extF80M_div( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t *, fd_sf_extFloat80_t * );
void fd_sf_extF80M_rem( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t *, fd_sf_extFloat80_t * );
void fd_sf_extF80M_sqrt( const fd_sf_extFloat80_t *, fd_sf_extFloat80_t * );
bool fd_sf_extF80M_eq( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t * );
bool fd_sf_extF80M_le( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t * );
bool fd_sf_extF80M_lt( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t * );
bool fd_sf_extF80M_eq_signaling( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t * );
bool fd_sf_extF80M_le_quiet( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t * );
bool fd_sf_extF80M_lt_quiet( const fd_sf_extFloat80_t *, const fd_sf_extFloat80_t * );
bool fd_sf_extF80M_isSignalingNaN( const fd_sf_extFloat80_t * );

/*----------------------------------------------------------------------------
| 128-bit (quadruple-precision) floating-point operations.
*----------------------------------------------------------------------------*/
#ifdef fd_sf_SOFTFLOAT_FAST_INT64
uint_fast32_t fd_sf_f128_to_ui32( fd_sf_float128_t, uint_fast8_t, bool );
uint_fast64_t fd_sf_f128_to_ui64( fd_sf_float128_t, uint_fast8_t, bool );
int_fast32_t fd_sf_f128_to_i32( fd_sf_float128_t, uint_fast8_t, bool );
int_fast64_t fd_sf_f128_to_i64( fd_sf_float128_t, uint_fast8_t, bool );
uint_fast32_t fd_sf_f128_to_ui32_r_minMag( fd_sf_float128_t, bool );
uint_fast64_t fd_sf_f128_to_ui64_r_minMag( fd_sf_float128_t, bool );
int_fast32_t fd_sf_f128_to_i32_r_minMag( fd_sf_float128_t, bool );
int_fast64_t fd_sf_f128_to_i64_r_minMag( fd_sf_float128_t, bool );
fd_sf_float16_t fd_sf_f128_to_f16( fd_sf_float128_t );
fd_sf_float32_t fd_sf_f128_to_f32( fd_sf_float128_t );
fd_sf_float64_t fd_sf_f128_to_f64( fd_sf_float128_t );
fd_sf_extFloat80_t fd_sf_f128_to_extF80( fd_sf_float128_t );
fd_sf_float128_t f128_roundToInt( fd_sf_float128_t, uint_fast8_t, bool );
fd_sf_float128_t f128_add( fd_sf_float128_t, fd_sf_float128_t );
fd_sf_float128_t f128_sub( fd_sf_float128_t, fd_sf_float128_t );
fd_sf_float128_t f128_mul( fd_sf_float128_t, fd_sf_float128_t );
fd_sf_float128_t f128_mulAdd( fd_sf_float128_t, fd_sf_float128_t, fd_sf_float128_t );
fd_sf_float128_t f128_div( fd_sf_float128_t, fd_sf_float128_t );
fd_sf_float128_t f128_rem( fd_sf_float128_t, fd_sf_float128_t );
fd_sf_float128_t f128_sqrt( fd_sf_float128_t );
bool f128_eq( fd_sf_float128_t, fd_sf_float128_t );
bool f128_le( fd_sf_float128_t, fd_sf_float128_t );
bool f128_lt( fd_sf_float128_t, fd_sf_float128_t );
bool f128_eq_signaling( fd_sf_float128_t, fd_sf_float128_t );
bool f128_le_quiet( fd_sf_float128_t, fd_sf_float128_t );
bool f128_lt_quiet( fd_sf_float128_t, fd_sf_float128_t );
bool f128_isSignalingNaN( fd_sf_float128_t );
#endif
uint_fast32_t fd_sf_f128M_to_ui32( const fd_sf_float128_t *, uint_fast8_t, bool );
uint_fast64_t fd_sf_f128M_to_ui64( const fd_sf_float128_t *, uint_fast8_t, bool );
int_fast32_t fd_sf_f128M_to_i32( const fd_sf_float128_t *, uint_fast8_t, bool );
int_fast64_t fd_sf_f128M_to_i64( const fd_sf_float128_t *, uint_fast8_t, bool );
uint_fast32_t fd_sf_f128M_to_ui32_r_minMag( const fd_sf_float128_t *, bool );
uint_fast64_t fd_sf_f128M_to_ui64_r_minMag( const fd_sf_float128_t *, bool );
int_fast32_t fd_sf_f128M_to_i32_r_minMag( const fd_sf_float128_t *, bool );
int_fast64_t fd_sf_f128M_to_i64_r_minMag( const fd_sf_float128_t *, bool );
fd_sf_float16_t fd_sf_f128M_to_f16( const fd_sf_float128_t * );
fd_sf_float32_t fd_sf_f128M_to_f32( const fd_sf_float128_t * );
fd_sf_float64_t fd_sf_f128M_to_f64( const fd_sf_float128_t * );
void fd_sf_f128M_to_extF80M( const fd_sf_float128_t *, fd_sf_extFloat80_t * );
void f128M_roundToInt( const fd_sf_float128_t *, uint_fast8_t, bool, fd_sf_float128_t * );
void f128M_add( const fd_sf_float128_t *, const fd_sf_float128_t *, fd_sf_float128_t * );
void f128M_sub( const fd_sf_float128_t *, const fd_sf_float128_t *, fd_sf_float128_t * );
void f128M_mul( const fd_sf_float128_t *, const fd_sf_float128_t *, fd_sf_float128_t * );
void
 f128M_mulAdd(
     const fd_sf_float128_t *, const fd_sf_float128_t *, const fd_sf_float128_t *, fd_sf_float128_t *
 );
void f128M_div( const fd_sf_float128_t *, const fd_sf_float128_t *, fd_sf_float128_t * );
void f128M_rem( const fd_sf_float128_t *, const fd_sf_float128_t *, fd_sf_float128_t * );
void f128M_sqrt( const fd_sf_float128_t *, fd_sf_float128_t * );
bool f128M_eq( const fd_sf_float128_t *, const fd_sf_float128_t * );
bool f128M_le( const fd_sf_float128_t *, const fd_sf_float128_t * );
bool f128M_lt( const fd_sf_float128_t *, const fd_sf_float128_t * );
bool f128M_eq_signaling( const fd_sf_float128_t *, const fd_sf_float128_t * );
bool f128M_le_quiet( const fd_sf_float128_t *, const fd_sf_float128_t * );
bool f128M_lt_quiet( const fd_sf_float128_t *, const fd_sf_float128_t * );
bool f128M_isSignalingNaN( const fd_sf_float128_t * );

#endif


/* Upstream: source/include/internals.h */

/*============================================================================

This C header file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#ifndef fd_sf_internals_h
#define fd_sf_internals_h 1

#include <stdbool.h>
#include <stdint.h>


union ui16_f16 { uint16_t ui; fd_sf_float16_t f; };
union ui16_bf16 { uint16_t ui; fd_sf_bfloat16_t f; };
union ui32_f32 { uint32_t ui; fd_sf_float32_t f; };
union ui64_f64 { uint64_t ui; fd_sf_float64_t f; };

#ifdef fd_sf_SOFTFLOAT_FAST_INT64
union fd_sf_extF80M_extF80 { struct fd_sf_extFloat80M fM; fd_sf_extFloat80_t f; };
union ui128_f128 { struct fd_sf_uint128 ui; fd_sf_float128_t f; };
#endif

enum {
    fd_sf_softfloat_mulAdd_subC    = 1,
    fd_sf_softfloat_mulAdd_subProd = 2
};

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
uint_fast32_t fd_sf_softfloat_roundToUI32( bool, uint_fast64_t, uint_fast8_t, bool );

#ifdef fd_sf_SOFTFLOAT_FAST_INT64
uint_fast64_t
 fd_sf_softfloat_roundToUI64(
     bool, uint_fast64_t, uint_fast64_t, uint_fast8_t, bool );
#else
uint_fast64_t fd_sf_softfloat_roundMToUI64( bool, uint32_t *, uint_fast8_t, bool );
#endif

static inline int_fast32_t fd_sf_softfloat_roundToI32( bool, uint_fast64_t, uint_fast8_t, bool );

#ifdef fd_sf_SOFTFLOAT_FAST_INT64
static inline int_fast64_t
 fd_sf_softfloat_roundToI64(
     bool, uint_fast64_t, uint_fast64_t, uint_fast8_t, bool );
#else
int_fast64_t fd_sf_softfloat_roundMToI64( bool, uint32_t *, uint_fast8_t, bool );
#endif

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signF16UI( a ) ((bool) ((uint16_t) (a)>>15))
#define fd_sf_expF16UI( a ) ((int_fast8_t) ((a)>>10) & 0x1F)
#define fd_sf_fracF16UI( a ) ((a) & 0x03FF)
#define fd_sf_packToF16UI( sign, exp, sig ) (((uint16_t) (sign)<<15) + ((uint16_t) (exp)<<10) + (sig))

#define fd_sf_isNaNF16UI( a ) (((~(a) & 0x7C00) == 0) && ((a) & 0x03FF))

struct fd_sf_exp8_sig16 { int_fast8_t exp; uint_fast16_t sig; };
struct fd_sf_exp8_sig16 fd_sf_softfloat_normSubnormalF16Sig( uint_fast16_t );

fd_sf_float16_t fd_sf_softfloat_roundPackToF16( bool, int_fast16_t, uint_fast16_t );
fd_sf_float16_t fd_sf_softfloat_normRoundPackToF16( bool, int_fast16_t, uint_fast16_t );

fd_sf_float16_t fd_sf_softfloat_addMagsF16( uint_fast16_t, uint_fast16_t );
fd_sf_float16_t fd_sf_softfloat_subMagsF16( uint_fast16_t, uint_fast16_t );
fd_sf_float16_t
 fd_sf_softfloat_mulAddF16(
     uint_fast16_t, uint_fast16_t, uint_fast16_t, uint_fast8_t );

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signBF16UI( a ) ((bool) ((uint16_t) (a)>>15))
#define fd_sf_expBF16UI( a ) ((int_fast16_t) ((a)>>7) & 0xFF)
#define fd_sf_fracBF16UI( a ) ((a) & 0x07F)
#define fd_sf_packToBF16UI( sign, exp, sig ) (((uint16_t) (sign)<<15) + ((uint16_t) (exp)<<7) + (sig))

#define fd_sf_isNaNBF16UI( a ) (((~(a) & 0x7F80) == 0) && ((a) & 0x007F))

fd_sf_bfloat16_t fd_sf_softfloat_roundPackToBF16( bool, int_fast16_t, uint_fast16_t );
struct fd_sf_exp8_sig16 fd_sf_softfloat_normSubnormalBF16Sig( uint_fast16_t );

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signF32UI( a ) ((bool) ((uint32_t) (a)>>31))
#define fd_sf_expF32UI( a ) ((int_fast16_t) ((a)>>23) & 0xFF)
#define fd_sf_fracF32UI( a ) ((a) & 0x007FFFFF)
#define fd_sf_packToF32UI( sign, exp, sig ) (((uint32_t) (sign)<<31) + ((uint32_t) (exp)<<23) + (sig))

#define fd_sf_isNaNF32UI( a ) (((~(a) & 0x7F800000) == 0) && ((a) & 0x007FFFFF))

struct fd_sf_exp16_sig32 { int_fast16_t exp; uint_fast32_t sig; };
static inline struct fd_sf_exp16_sig32 fd_sf_softfloat_normSubnormalF32Sig( uint_fast32_t );

static inline fd_sf_float32_t fd_sf_softfloat_roundPackToF32( bool, int_fast16_t, uint_fast32_t );
fd_sf_float32_t fd_sf_softfloat_normRoundPackToF32( bool, int_fast16_t, uint_fast32_t );

fd_sf_float32_t fd_sf_softfloat_addMagsF32( uint_fast32_t, uint_fast32_t );
fd_sf_float32_t fd_sf_softfloat_subMagsF32( uint_fast32_t, uint_fast32_t );
fd_sf_float32_t
 fd_sf_softfloat_mulAddF32(
     uint_fast32_t, uint_fast32_t, uint_fast32_t, uint_fast8_t );

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signF64UI( a ) ((bool) ((uint64_t) (a)>>63))
#define fd_sf_expF64UI( a ) ((int_fast16_t) ((a)>>52) & 0x7FF)
#define fd_sf_fracF64UI( a ) ((a) & UINT64_C( 0x000FFFFFFFFFFFFF ))
#define fd_sf_packToF64UI( sign, exp, sig ) ((uint64_t) (((uint_fast64_t) (sign)<<63) + ((uint_fast64_t) (exp)<<52) + (sig)))

#define fd_sf_isNaNF64UI( a ) (((~(a) & UINT64_C( 0x7FF0000000000000 )) == 0) && ((a) & UINT64_C( 0x000FFFFFFFFFFFFF )))

struct fd_sf_exp16_sig64 { int_fast16_t exp; uint_fast64_t sig; };
static inline struct fd_sf_exp16_sig64 fd_sf_softfloat_normSubnormalF64Sig( uint_fast64_t );

static inline fd_sf_float64_t fd_sf_softfloat_roundPackToF64( bool, int_fast16_t, uint_fast64_t );
fd_sf_float64_t fd_sf_softfloat_normRoundPackToF64( bool, int_fast16_t, uint_fast64_t );

fd_sf_float64_t fd_sf_softfloat_addMagsF64( uint_fast64_t, uint_fast64_t, bool );
fd_sf_float64_t fd_sf_softfloat_subMagsF64( uint_fast64_t, uint_fast64_t, bool );
fd_sf_float64_t
 fd_sf_softfloat_mulAddF64(
     uint_fast64_t, uint_fast64_t, uint_fast64_t, uint_fast8_t );

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signExtF80UI64( a64 ) ((bool) ((uint16_t) (a64)>>15))
#define fd_sf_expExtF80UI64( a64 ) ((a64) & 0x7FFF)
#define fd_sf_packToExtF80UI64( sign, exp ) ((uint_fast16_t) (sign)<<15 | (exp))

#define fd_sf_isNaNExtF80UI( a64, a0 ) ((((a64) & 0x7FFF) == 0x7FFF) && ((a0) & UINT64_C( 0x7FFFFFFFFFFFFFFF )))

#ifdef fd_sf_SOFTFLOAT_FAST_INT64

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/

struct fd_sf_exp32_sig64 { int_fast32_t exp; uint64_t sig; };
static inline struct fd_sf_exp32_sig64 fd_sf_softfloat_normSubnormalExtF80Sig( uint_fast64_t );

static inline fd_sf_extFloat80_t
 fd_sf_softfloat_roundPackToExtF80(
     bool, int_fast32_t, uint_fast64_t, uint_fast64_t, uint_fast8_t );
static inline fd_sf_extFloat80_t
 fd_sf_softfloat_normRoundPackToExtF80(
     bool, int_fast32_t, uint_fast64_t, uint_fast64_t, uint_fast8_t );

static inline fd_sf_extFloat80_t
 fd_sf_softfloat_addMagsExtF80(
     uint_fast16_t, uint_fast64_t, uint_fast16_t, uint_fast64_t, bool );
static inline fd_sf_extFloat80_t
 fd_sf_softfloat_subMagsExtF80(
     uint_fast16_t, uint_fast64_t, uint_fast16_t, uint_fast64_t, bool );

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signF128UI64( a64 ) ((bool) ((uint64_t) (a64)>>63))
#define fd_sf_expF128UI64( a64 ) ((int_fast32_t) ((a64)>>48) & 0x7FFF)
#define fd_sf_fracF128UI64( a64 ) ((a64) & UINT64_C( 0x0000FFFFFFFFFFFF ))
#define fd_sf_packToF128UI64( sign, exp, sig64 ) (((uint_fast64_t) (sign)<<63) + ((uint_fast64_t) (exp)<<48) + (sig64))

#define fd_sf_isNaNF128UI( a64, a0 ) (((~(a64) & UINT64_C( 0x7FFF000000000000 )) == 0) && (a0 || ((a64) & UINT64_C( 0x0000FFFFFFFFFFFF ))))

struct fd_sf_exp32_sig128 { int_fast32_t exp; struct fd_sf_uint128 sig; };
struct fd_sf_exp32_sig128
 fd_sf_softfloat_normSubnormalF128Sig( uint_fast64_t, uint_fast64_t );

fd_sf_float128_t
 fd_sf_softfloat_roundPackToF128(
     bool, int_fast32_t, uint_fast64_t, uint_fast64_t, uint_fast64_t );
fd_sf_float128_t
 fd_sf_softfloat_normRoundPackToF128(
     bool, int_fast32_t, uint_fast64_t, uint_fast64_t );

fd_sf_float128_t
 fd_sf_softfloat_addMagsF128(
     uint_fast64_t, uint_fast64_t, uint_fast64_t, uint_fast64_t, bool );
fd_sf_float128_t
 fd_sf_softfloat_subMagsF128(
     uint_fast64_t, uint_fast64_t, uint_fast64_t, uint_fast64_t, bool );
fd_sf_float128_t
 fd_sf_softfloat_mulAddF128(
     uint_fast64_t,
     uint_fast64_t,
     uint_fast64_t,
     uint_fast64_t,
     uint_fast64_t,
     uint_fast64_t,
     uint_fast8_t
 );

#else

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/

bool
 fd_sf_softfloat_tryPropagateNaNExtF80M(
     const struct fd_sf_extFloat80M *,
     const struct fd_sf_extFloat80M *,
     struct fd_sf_extFloat80M *
 );
void fd_sf_softfloat_invalidExtF80M( struct fd_sf_extFloat80M * );

int fd_sf_softfloat_normExtF80SigM( uint64_t * );

void
 fd_sf_softfloat_roundPackMToExtF80M(
     bool, int32_t, uint32_t *, uint_fast8_t, struct fd_sf_extFloat80M * );
void
 fd_sf_softfloat_normRoundPackMToExtF80M(
     bool, int32_t, uint32_t *, uint_fast8_t, struct fd_sf_extFloat80M * );

void
 fd_sf_softfloat_addExtF80M(
     const struct fd_sf_extFloat80M *,
     const struct fd_sf_extFloat80M *,
     struct fd_sf_extFloat80M *,
     bool
 );

int
 fd_sf_softfloat_compareNonnormExtF80M(
     const struct fd_sf_extFloat80M *, const struct fd_sf_extFloat80M * );

/*----------------------------------------------------------------------------
*----------------------------------------------------------------------------*/
#define fd_sf_signF128UI96( a96 ) ((bool) ((uint32_t) (a96)>>31))
#define fd_sf_expF128UI96( a96 ) ((int32_t) ((a96)>>16) & 0x7FFF)
#define fd_sf_fracF128UI96( a96 ) ((a96) & 0x0000FFFF)
#define fd_sf_packToF128UI96( sign, exp, sig96 ) (((uint32_t) (sign)<<31) + ((uint32_t) (exp)<<16) + (sig96))

bool fd_sf_softfloat_isNaNF128M( const uint32_t * );

bool
 fd_sf_softfloat_tryPropagateNaNF128M(
     const uint32_t *, const uint32_t *, uint32_t * );
void fd_sf_softfloat_invalidF128M( uint32_t * );

int fd_sf_softfloat_shiftNormSigF128M( const uint32_t *, uint_fast8_t, uint32_t * );

void fd_sf_softfloat_roundPackMToF128M( bool, int32_t, uint32_t *, uint32_t * );
void fd_sf_softfloat_normRoundPackMToF128M( bool, int32_t, uint32_t *, uint32_t * );

void
 fd_sf_softfloat_addF128M( const uint32_t *, const uint32_t *, uint32_t *, bool );
void
 fd_sf_softfloat_mulAddF128M(
     const uint32_t *,
     const uint32_t *,
     const uint32_t *,
     uint32_t *,
     uint_fast8_t
 );

#endif

#endif


/* Upstream: source/8086/specialize.h */

/*============================================================================

This C header file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2018 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#ifndef fd_sf_specialize_h
#define fd_sf_specialize_h 1

#include <stdbool.h>
#include <stdint.h>


/*----------------------------------------------------------------------------
| Default value for 'fd_sf_softfloat_detectTininess'.
*----------------------------------------------------------------------------*/
#define fd_sf_init_detectTininess fd_sf_softfloat_tininess_afterRounding

/*----------------------------------------------------------------------------
| The values to return on conversions to 32-bit integer formats that raise an
| invalid exception.
*----------------------------------------------------------------------------*/
#define fd_sf_ui32_fromPosOverflow 0xFFFFFFFF
#define fd_sf_ui32_fromNegOverflow 0xFFFFFFFF
#define fd_sf_ui32_fromNaN         0xFFFFFFFF
#define fd_sf_i32_fromPosOverflow  (-0x7FFFFFFF - 1)
#define fd_sf_i32_fromNegOverflow  (-0x7FFFFFFF - 1)
#define fd_sf_i32_fromNaN          (-0x7FFFFFFF - 1)

/*----------------------------------------------------------------------------
| The values to return on conversions to 64-bit integer formats that raise an
| invalid exception.
*----------------------------------------------------------------------------*/
#define fd_sf_ui64_fromPosOverflow UINT64_C( 0xFFFFFFFFFFFFFFFF )
#define fd_sf_ui64_fromNegOverflow UINT64_C( 0xFFFFFFFFFFFFFFFF )
#define fd_sf_ui64_fromNaN         UINT64_C( 0xFFFFFFFFFFFFFFFF )
#define fd_sf_i64_fromPosOverflow  (-INT64_C( 0x7FFFFFFFFFFFFFFF ) - 1)
#define fd_sf_i64_fromNegOverflow  (-INT64_C( 0x7FFFFFFFFFFFFFFF ) - 1)
#define fd_sf_i64_fromNaN          (-INT64_C( 0x7FFFFFFFFFFFFFFF ) - 1)

/*----------------------------------------------------------------------------
| "Common NaN" structure, used to transfer NaN representations from one format
| to another.
*----------------------------------------------------------------------------*/
struct fd_sf_commonNaN {
    bool sign;
#ifdef fd_sf_LITTLEENDIAN
    uint64_t v0, v64;
#else
    uint64_t v64, v0;
#endif
};

/*----------------------------------------------------------------------------
| The bit pattern for a default generated 16-bit floating-point NaN.
*----------------------------------------------------------------------------*/
#define fd_sf_defaultNaNF16UI 0xFE00

/*----------------------------------------------------------------------------
| Returns true when 16-bit unsigned integer 'uiA' has the bit pattern of a
| 16-bit floating-point signaling NaN.
| Note:  This macro evaluates its argument more than once.
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_isSigNaNF16UI( uiA ) ((((uiA) & 0x7E00) == 0x7C00) && ((uiA) & 0x01FF))

/*----------------------------------------------------------------------------
| Assuming 'uiA' has the bit pattern of a 16-bit floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by 'zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
void fd_sf_softfloat_f16UIToCommonNaN( uint_fast16_t uiA, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into a 16-bit floating-point
| NaN, and returns the bit pattern of this value as an unsigned integer.
*----------------------------------------------------------------------------*/
uint_fast16_t fd_sf_softfloat_commonNaNToF16UI( const struct fd_sf_commonNaN *aPtr );

/*----------------------------------------------------------------------------
| Interpreting 'uiA' and 'uiB' as the bit patterns of two 16-bit floating-
| point values, at least one of which is a NaN, returns the bit pattern of
| the combined NaN result.  If either 'uiA' or 'uiB' has the pattern of a
| signaling NaN, the invalid exception is raised.
*----------------------------------------------------------------------------*/
uint_fast16_t
 fd_sf_softfloat_propagateNaNF16UI( uint_fast16_t uiA, uint_fast16_t uiB );

/*----------------------------------------------------------------------------
| The bit pattern for a default generated 32-bit floating-point NaN.
*----------------------------------------------------------------------------*/
#define fd_sf_defaultNaNF32UI 0xFFC00000

/*----------------------------------------------------------------------------
| Returns true when 32-bit unsigned integer 'uiA' has the bit pattern of a
| 32-bit floating-point signaling NaN.
| Note:  This macro evaluates its argument more than once.
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_isSigNaNF32UI( uiA ) ((((uiA) & 0x7FC00000) == 0x7F800000) && ((uiA) & 0x003FFFFF))

/*----------------------------------------------------------------------------
| Assuming 'uiA' has the bit pattern of a 32-bit floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by 'zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
static inline void fd_sf_softfloat_f32UIToCommonNaN( uint_fast32_t uiA, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into a 32-bit floating-point
| NaN, and returns the bit pattern of this value as an unsigned integer.
*----------------------------------------------------------------------------*/
static inline uint_fast32_t fd_sf_softfloat_commonNaNToF32UI( const struct fd_sf_commonNaN *aPtr );

/*----------------------------------------------------------------------------
| Interpreting 'uiA' and 'uiB' as the bit patterns of two 32-bit floating-
| point values, at least one of which is a NaN, returns the bit pattern of
| the combined NaN result.  If either 'uiA' or 'uiB' has the pattern of a
| signaling NaN, the invalid exception is raised.
*----------------------------------------------------------------------------*/
uint_fast32_t
 fd_sf_softfloat_propagateNaNF32UI( uint_fast32_t uiA, uint_fast32_t uiB );

/*----------------------------------------------------------------------------
| The bit pattern for a default generated 64-bit floating-point NaN.
*----------------------------------------------------------------------------*/
#define fd_sf_defaultNaNF64UI UINT64_C( 0xFFF8000000000000 )

/*----------------------------------------------------------------------------
| Returns true when 64-bit unsigned integer 'uiA' has the bit pattern of a
| 64-bit floating-point signaling NaN.
| Note:  This macro evaluates its argument more than once.
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_isSigNaNF64UI( uiA ) ((((uiA) & UINT64_C( 0x7FF8000000000000 )) == UINT64_C( 0x7FF0000000000000 )) && ((uiA) & UINT64_C( 0x0007FFFFFFFFFFFF )))

/*----------------------------------------------------------------------------
| Assuming 'uiA' has the bit pattern of a 64-bit floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by 'zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
static inline void fd_sf_softfloat_f64UIToCommonNaN( uint_fast64_t uiA, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into a 64-bit floating-point
| NaN, and returns the bit pattern of this value as an unsigned integer.
*----------------------------------------------------------------------------*/
static inline uint_fast64_t fd_sf_softfloat_commonNaNToF64UI( const struct fd_sf_commonNaN *aPtr );

/*----------------------------------------------------------------------------
| Interpreting 'uiA' and 'uiB' as the bit patterns of two 64-bit floating-
| point values, at least one of which is a NaN, returns the bit pattern of
| the combined NaN result.  If either 'uiA' or 'uiB' has the pattern of a
| signaling NaN, the invalid exception is raised.
*----------------------------------------------------------------------------*/
uint_fast64_t
 fd_sf_softfloat_propagateNaNF64UI( uint_fast64_t uiA, uint_fast64_t uiB );

/*----------------------------------------------------------------------------
| The bit pattern for a default generated 80-bit extended floating-point NaN.
*----------------------------------------------------------------------------*/
#define fd_sf_defaultNaNExtF80UI64 0xFFFF
#define fd_sf_defaultNaNExtF80UI0  UINT64_C( 0xC000000000000000 )

/*----------------------------------------------------------------------------
| Returns true when the 80-bit unsigned integer formed from concatenating
| 16-bit 'uiA64' and 64-bit 'uiA0' has the bit pattern of an 80-bit extended
| floating-point signaling NaN.
| Note:  This macro evaluates its arguments more than once.
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_isSigNaNExtF80UI( uiA64, uiA0 ) ((((uiA64) & 0x7FFF) == 0x7FFF) && ! ((uiA0) & UINT64_C( 0x4000000000000000 )) && ((uiA0) & UINT64_C( 0x3FFFFFFFFFFFFFFF )))

#ifdef fd_sf_SOFTFLOAT_FAST_INT64

/*----------------------------------------------------------------------------
| The following functions are needed only when 'fd_sf_SOFTFLOAT_FAST_INT64' is
| defined.
*----------------------------------------------------------------------------*/

/*----------------------------------------------------------------------------
| Assuming the unsigned integer formed from concatenating 'uiA64' and 'uiA0'
| has the bit pattern of an 80-bit extended floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by 'zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
static inline void
 fd_sf_softfloat_extF80UIToCommonNaN(
     uint_fast16_t uiA64, uint_fast64_t uiA0, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into an 80-bit extended
| floating-point NaN, and returns the bit pattern of this value as an unsigned
| integer.
*----------------------------------------------------------------------------*/
static inline struct fd_sf_uint128 fd_sf_softfloat_commonNaNToExtF80UI( const struct fd_sf_commonNaN *aPtr );

/*----------------------------------------------------------------------------
| Interpreting the unsigned integer formed from concatenating 'uiA64' and
| 'uiA0' as an 80-bit extended floating-point value, and likewise interpreting
| the unsigned integer formed from concatenating 'uiB64' and 'uiB0' as another
| 80-bit extended floating-point value, and assuming at least on of these
| floating-point values is a NaN, returns the bit pattern of the combined NaN
| result.  If either original floating-point value is a signaling NaN, the
| invalid exception is raised.
*----------------------------------------------------------------------------*/
static inline struct fd_sf_uint128
 fd_sf_softfloat_propagateNaNExtF80UI(
     uint_fast16_t uiA64,
     uint_fast64_t uiA0,
     uint_fast16_t uiB64,
     uint_fast64_t uiB0
 );

/*----------------------------------------------------------------------------
| The bit pattern for a default generated 128-bit floating-point NaN.
*----------------------------------------------------------------------------*/
#define fd_sf_defaultNaNF128UI64 UINT64_C( 0xFFFF800000000000 )
#define fd_sf_defaultNaNF128UI0  UINT64_C( 0 )

/*----------------------------------------------------------------------------
| Returns true when the 128-bit unsigned integer formed from concatenating
| 64-bit 'uiA64' and 64-bit 'uiA0' has the bit pattern of a 128-bit floating-
| point signaling NaN.
| Note:  This macro evaluates its arguments more than once.
*----------------------------------------------------------------------------*/
#define fd_sf_softfloat_isSigNaNF128UI( uiA64, uiA0 ) ((((uiA64) & UINT64_C( 0x7FFF800000000000 )) == UINT64_C( 0x7FFF000000000000 )) && ((uiA0) || ((uiA64) & UINT64_C( 0x00007FFFFFFFFFFF ))))

/*----------------------------------------------------------------------------
| Assuming the unsigned integer formed from concatenating 'uiA64' and 'uiA0'
| has the bit pattern of a 128-bit floating-point NaN, converts this NaN to
| the common NaN form, and stores the resulting common NaN at the location
| pointed to by 'zPtr'.  If the NaN is a signaling NaN, the invalid exception
| is raised.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_f128UIToCommonNaN(
     uint_fast64_t uiA64, uint_fast64_t uiA0, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into a 128-bit floating-point
| NaN, and returns the bit pattern of this value as an unsigned integer.
*----------------------------------------------------------------------------*/
struct fd_sf_uint128 fd_sf_softfloat_commonNaNToF128UI( const struct fd_sf_commonNaN * );

/*----------------------------------------------------------------------------
| Interpreting the unsigned integer formed from concatenating 'uiA64' and
| 'uiA0' as a 128-bit floating-point value, and likewise interpreting the
| unsigned integer formed from concatenating 'uiB64' and 'uiB0' as another
| 128-bit floating-point value, and assuming at least on of these floating-
| point values is a NaN, returns the bit pattern of the combined NaN result.
| If either original floating-point value is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
struct fd_sf_uint128
 fd_sf_softfloat_propagateNaNF128UI(
     uint_fast64_t uiA64,
     uint_fast64_t uiA0,
     uint_fast64_t uiB64,
     uint_fast64_t uiB0
 );

#else

/*----------------------------------------------------------------------------
| The following functions are needed only when 'fd_sf_SOFTFLOAT_FAST_INT64' is not
| defined.
*----------------------------------------------------------------------------*/

/*----------------------------------------------------------------------------
| Assuming the 80-bit extended floating-point value pointed to by 'aSPtr' is
| a NaN, converts this NaN to the common NaN form, and stores the resulting
| common NaN at the location pointed to by 'zPtr'.  If the NaN is a signaling
| NaN, the invalid exception is raised.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_extF80MToCommonNaN(
     const struct fd_sf_extFloat80M *aSPtr, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into an 80-bit extended
| floating-point NaN, and stores this NaN at the location pointed to by
| 'zSPtr'.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_commonNaNToExtF80M(
     const struct fd_sf_commonNaN *aPtr, struct fd_sf_extFloat80M *zSPtr );

/*----------------------------------------------------------------------------
| Assuming at least one of the two 80-bit extended floating-point values
| pointed to by 'aSPtr' and 'bSPtr' is a NaN, stores the combined NaN result
| at the location pointed to by 'zSPtr'.  If either original floating-point
| value is a signaling NaN, the invalid exception is raised.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_propagateNaNExtF80M(
     const struct fd_sf_extFloat80M *aSPtr,
     const struct fd_sf_extFloat80M *bSPtr,
     struct fd_sf_extFloat80M *zSPtr
 );

/*----------------------------------------------------------------------------
| The bit pattern for a default generated 128-bit floating-point NaN.
*----------------------------------------------------------------------------*/
#define fd_sf_defaultNaNF128UI96 0xFFFF8000
#define fd_sf_defaultNaNF128UI64 0
#define fd_sf_defaultNaNF128UI32 0
#define fd_sf_defaultNaNF128UI0  0

/*----------------------------------------------------------------------------
| Assuming the 128-bit floating-point value pointed to by 'aWPtr' is a NaN,
| converts this NaN to the common NaN form, and stores the resulting common
| NaN at the location pointed to by 'zPtr'.  If the NaN is a signaling NaN,
| the invalid exception is raised.  Argument 'aWPtr' points to an array of
| four 32-bit elements that concatenate in the platform's normal endian order
| to form a 128-bit floating-point value.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_f128MToCommonNaN( const uint32_t *aWPtr, struct fd_sf_commonNaN *zPtr );

/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by 'aPtr' into a 128-bit floating-point
| NaN, and stores this NaN at the location pointed to by 'zWPtr'.  Argument
| 'zWPtr' points to an array of four 32-bit elements that concatenate in the
| platform's normal endian order to form a 128-bit floating-point value.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_commonNaNToF128M( const struct fd_sf_commonNaN *aPtr, uint32_t *zWPtr );

/*----------------------------------------------------------------------------
| Assuming at least one of the two 128-bit floating-point values pointed to by
| 'aWPtr' and 'bWPtr' is a NaN, stores the combined NaN result at the location
| pointed to by 'zWPtr'.  If either original floating-point value is a
| signaling NaN, the invalid exception is raised.  Each of 'aWPtr', 'bWPtr',
| and 'zWPtr' points to an array of four 32-bit elements that concatenate in
| the platform's normal endian order to form a 128-bit floating-point value.
*----------------------------------------------------------------------------*/
void
 fd_sf_softfloat_propagateNaNF128M(
     const uint32_t *aWPtr, const uint32_t *bWPtr, uint32_t *zWPtr );

#endif

#endif


/* Upstream: source/8086/s_commonNaNToExtF80UI.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>



/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by `aPtr' into an 80-bit extended
| floating-point NaN, and returns the bit pattern of this value as an unsigned
| integer.
*----------------------------------------------------------------------------*/
static inline struct fd_sf_uint128 fd_sf_softfloat_commonNaNToExtF80UI( const struct fd_sf_commonNaN *aPtr )
{
    struct fd_sf_uint128 uiZ;

    uiZ.v64 = (uint_fast16_t) aPtr->sign<<15 | 0x7FFF;
    uiZ.v0 = UINT64_C( 0xC000000000000000 ) | aPtr->v64>>1;
    return uiZ;

}


/* Upstream: source/8086/s_commonNaNToF32UI.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by `aPtr' into a 32-bit floating-point
| NaN, and returns the bit pattern of this value as an unsigned integer.
*----------------------------------------------------------------------------*/
static inline uint_fast32_t fd_sf_softfloat_commonNaNToF32UI( const struct fd_sf_commonNaN *aPtr )
{

    return (uint_fast32_t) aPtr->sign<<31 | 0x7FC00000 | aPtr->v64>>41;

}


/* Upstream: source/8086/s_commonNaNToF64UI.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


/*----------------------------------------------------------------------------
| Converts the common NaN pointed to by `aPtr' into a 64-bit floating-point
| NaN, and returns the bit pattern of this value as an unsigned integer.
*----------------------------------------------------------------------------*/
static inline uint_fast64_t fd_sf_softfloat_commonNaNToF64UI( const struct fd_sf_commonNaN *aPtr )
{

    return
        (uint_fast64_t) aPtr->sign<<63 | UINT64_C( 0x7FF8000000000000 )
            | aPtr->v64>>12;

}


/* Upstream: source/8086/s_extF80UIToCommonNaN.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>



/*----------------------------------------------------------------------------
| Assuming the unsigned integer formed from concatenating `uiA64' and `uiA0'
| has the bit pattern of an 80-bit extended floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by `zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
static inline void
 fd_sf_softfloat_extF80UIToCommonNaN(
     uint_fast16_t uiA64, uint_fast64_t uiA0, struct fd_sf_commonNaN *zPtr )
{

    if ( fd_sf_softfloat_isSigNaNExtF80UI( uiA64, uiA0 ) ) {
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    }
    zPtr->sign = uiA64>>15;
    zPtr->v64  = uiA0<<1;
    zPtr->v0   = 0;

}


/* Upstream: source/8086/s_f32UIToCommonNaN.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>



/*----------------------------------------------------------------------------
| Assuming `uiA' has the bit pattern of a 32-bit floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by `zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
static inline void fd_sf_softfloat_f32UIToCommonNaN( uint_fast32_t uiA, struct fd_sf_commonNaN *zPtr )
{

    if ( fd_sf_softfloat_isSigNaNF32UI( uiA ) ) {
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    }
    zPtr->sign = uiA>>31;
    zPtr->v64  = (uint_fast64_t) uiA<<41;
    zPtr->v0   = 0;

}


/* Upstream: source/8086/s_f64UIToCommonNaN.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>



/*----------------------------------------------------------------------------
| Assuming `uiA' has the bit pattern of a 64-bit floating-point NaN, converts
| this NaN to the common NaN form, and stores the resulting common NaN at the
| location pointed to by `zPtr'.  If the NaN is a signaling NaN, the invalid
| exception is raised.
*----------------------------------------------------------------------------*/
static inline void fd_sf_softfloat_f64UIToCommonNaN( uint_fast64_t uiA, struct fd_sf_commonNaN *zPtr )
{

    if ( fd_sf_softfloat_isSigNaNF64UI( uiA ) ) {
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    }
    zPtr->sign = uiA>>63;
    zPtr->v64  = uiA<<12;
    zPtr->v0   = 0;

}


/* Upstream: source/8086/s_propagateNaNExtF80UI.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2018 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




/*----------------------------------------------------------------------------
| Interpreting the unsigned integer formed from concatenating 'uiA64' and
| 'uiA0' as an 80-bit extended floating-point value, and likewise interpreting
| the unsigned integer formed from concatenating 'uiB64' and 'uiB0' as another
| 80-bit extended floating-point value, and assuming at least on of these
| floating-point values is a NaN, returns the bit pattern of the combined NaN
| result.  If either original floating-point value is a signaling NaN, the
| invalid exception is raised.
*----------------------------------------------------------------------------*/
static inline struct fd_sf_uint128
 fd_sf_softfloat_propagateNaNExtF80UI(
     uint_fast16_t uiA64,
     uint_fast64_t uiA0,
     uint_fast16_t uiB64,
     uint_fast64_t uiB0
 )
{
    bool isSigNaNA, isSigNaNB;
    uint_fast64_t uiNonsigA0, uiNonsigB0;
    uint_fast16_t uiMagA64, uiMagB64;
    struct fd_sf_uint128 uiZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    isSigNaNA = fd_sf_softfloat_isSigNaNExtF80UI( uiA64, uiA0 );
    isSigNaNB = fd_sf_softfloat_isSigNaNExtF80UI( uiB64, uiB0 );
    /*------------------------------------------------------------------------
    | Make NaNs non-signaling.
    *------------------------------------------------------------------------*/
    uiNonsigA0 = uiA0 | UINT64_C( 0xC000000000000000 );
    uiNonsigB0 = uiB0 | UINT64_C( 0xC000000000000000 );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( isSigNaNA | isSigNaNB ) {
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
        if ( isSigNaNA ) {
            if ( isSigNaNB ) goto returnLargerMag;
            if ( fd_sf_isNaNExtF80UI( uiB64, uiB0 ) ) goto returnB;
            goto returnA;
        } else {
            if ( fd_sf_isNaNExtF80UI( uiA64, uiA0 ) ) goto returnA;
            goto returnB;
        }
    }
 returnLargerMag:
    uiMagA64 = uiA64 & 0x7FFF;
    uiMagB64 = uiB64 & 0x7FFF;
    if ( uiMagA64 < uiMagB64 ) goto returnB;
    if ( uiMagB64 < uiMagA64 ) goto returnA;
    if ( uiA0 < uiB0 ) goto returnB;
    if ( uiB0 < uiA0 ) goto returnA;
    if ( uiA64 < uiB64 ) goto returnA;
 returnB:
    uiZ.v64 = uiB64;
    uiZ.v0  = uiNonsigB0;
    return uiZ;
 returnA:
    uiZ.v64 = uiA64;
    uiZ.v0  = uiNonsigA0;
    return uiZ;

}


/* Upstream: source/8086/softfloat_raiseFlags.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/


/*----------------------------------------------------------------------------
| Raises the exceptions specified by `flags'.  Floating-point traps can be
| defined here if desired.  It is currently not possible for such a trap
| to substitute a result value.  If traps are not implemented, this routine
| should be simply `fd_sf_softfloat_exceptionFlags |= flags;'.
*----------------------------------------------------------------------------*/
static inline void fd_sf_softfloat_raiseFlags( uint_fast8_t flags )
{

    fd_sf_softfloat_exceptionFlags |= flags;

}


/* Upstream: source/extF80_add.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>



static inline fd_sf_extFloat80_t fd_sf_extF80_add( fd_sf_extFloat80_t a, fd_sf_extFloat80_t b )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool signA;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uB;
    uint_fast16_t uiB64;
    uint_fast64_t uiB0;
    bool signB;
#if ! defined fd_sf_INLINE_LEVEL || (fd_sf_INLINE_LEVEL < 2)
    fd_sf_extFloat80_t
        (*magsFuncPtr)(
            uint_fast16_t, uint_fast64_t, uint_fast16_t, uint_fast64_t, bool );
#endif

    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    signA = fd_sf_signExtF80UI64( uiA64 );
    uB.f = b;
    uiB64 = uB.s.signExp;
    uiB0  = uB.s.signif;
    signB = fd_sf_signExtF80UI64( uiB64 );
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
    if ( signA == signB ) {
        return fd_sf_softfloat_addMagsExtF80( uiA64, uiA0, uiB64, uiB0, signA );
    } else {
        return fd_sf_softfloat_subMagsExtF80( uiA64, uiA0, uiB64, uiB0, signA );
    }
#else
    magsFuncPtr =
        (signA == signB) ? fd_sf_softfloat_addMagsExtF80 : fd_sf_softfloat_subMagsExtF80;
    return (*magsFuncPtr)( uiA64, uiA0, uiB64, uiB0, signA );
#endif

}


/* Upstream: source/extF80_div.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t fd_sf_extF80_div( fd_sf_extFloat80_t a, fd_sf_extFloat80_t b )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool signA;
    int_fast32_t expA;
    uint_fast64_t sigA;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uB;
    uint_fast16_t uiB64;
    uint_fast64_t uiB0;
    bool signB;
    int_fast32_t expB;
    uint_fast64_t sigB;
    bool signZ;
    struct fd_sf_exp32_sig64 normExpSig;
    int_fast32_t expZ;
    struct fd_sf_uint128 rem;
    uint_fast32_t recip32;
    uint_fast64_t sigZ;
    int ix;
    uint_fast64_t q64;
    uint_fast32_t q;
    struct fd_sf_uint128 term;
    uint_fast64_t sigZExtra;
    struct fd_sf_uint128 uiZ;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    signA = fd_sf_signExtF80UI64( uiA64 );
    expA  = fd_sf_expExtF80UI64( uiA64 );
    sigA  = uiA0;
    uB.f = b;
    uiB64 = uB.s.signExp;
    uiB0  = uB.s.signif;
    signB = fd_sf_signExtF80UI64( uiB64 );
    expB  = fd_sf_expExtF80UI64( uiB64 );
    sigB  = uiB0;
    signZ = signA ^ signB;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( expA == 0x7FFF ) {
        if ( sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
        if ( expB == 0x7FFF ) {
            if ( sigB & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
            goto invalid;
        }
        goto infinity;
    }
    if ( expB == 0x7FFF ) {
        if ( sigB & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
        goto zero;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ! expB ) expB = 1;
    if ( ! (sigB & UINT64_C( 0x8000000000000000 )) ) {
        if ( ! sigB ) {
            if ( ! sigA ) goto invalid;
            fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_infinite );
            goto infinity;
        }
        normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigB );
        expB += normExpSig.exp;
        sigB = normExpSig.sig;
    }
    if ( ! expA ) expA = 1;
    if ( ! (sigA & UINT64_C( 0x8000000000000000 )) ) {
        if ( ! sigA ) goto zero;
        normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigA );
        expA += normExpSig.exp;
        sigA = normExpSig.sig;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expZ = expA - expB + 0x3FFF;
    if ( sigA < sigB ) {
        --expZ;
        rem = fd_sf_softfloat_shortShiftLeft128( 0, sigA, 32 );
    } else {
        rem = fd_sf_softfloat_shortShiftLeft128( 0, sigA, 31 );
    }
    recip32 = fd_sf_softfloat_approxRecip32_1( sigB>>32 );
    sigZ = 0;
    ix = 2;
    for (;;) {
        q64 = (uint_fast64_t) (uint32_t) (rem.v64>>2) * recip32;
        q = (q64 + 0x80000000)>>32;
        --ix;
        if ( ix < 0 ) break;
        rem = fd_sf_softfloat_shortShiftLeft128( rem.v64, rem.v0, 29 );
        term = fd_sf_softfloat_mul64ByShifted32To128( sigB, q );
        rem = fd_sf_softfloat_sub128( rem.v64, rem.v0, term.v64, term.v0 );
        if ( rem.v64 & UINT64_C( 0x8000000000000000 ) ) {
            --q;
            rem = fd_sf_softfloat_add128( rem.v64, rem.v0, sigB>>32, sigB<<32 );
        }
        sigZ = (sigZ<<29) + q;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ((q + 1) & 0x3FFFFF) < 2 ) {
        rem = fd_sf_softfloat_shortShiftLeft128( rem.v64, rem.v0, 29 );
        term = fd_sf_softfloat_mul64ByShifted32To128( sigB, q );
        rem = fd_sf_softfloat_sub128( rem.v64, rem.v0, term.v64, term.v0 );
        term = fd_sf_softfloat_shortShiftLeft128( 0, sigB, 32 );
        if ( rem.v64 & UINT64_C( 0x8000000000000000 ) ) {
            --q;
            rem = fd_sf_softfloat_add128( rem.v64, rem.v0, term.v64, term.v0 );
        } else if ( fd_sf_softfloat_le128( term.v64, term.v0, rem.v64, rem.v0 ) ) {
            ++q;
            rem = fd_sf_softfloat_sub128( rem.v64, rem.v0, term.v64, term.v0 );
        }
        if ( rem.v64 | rem.v0 ) q |= 1;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    sigZ = (sigZ<<6) + (q>>23);
    sigZExtra = (uint64_t) ((uint_fast64_t) q<<41);
    return
        fd_sf_softfloat_roundPackToExtF80(
            signZ, expZ, sigZ, sigZExtra, fd_sf_extF80_roundingPrecision );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 propagateNaN:
    uiZ = fd_sf_softfloat_propagateNaNExtF80UI( uiA64, uiA0, uiB64, uiB0 );
    uiZ64 = uiZ.v64;
    uiZ0  = uiZ.v0;
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 invalid:
    fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    uiZ64 = fd_sf_defaultNaNExtF80UI64;
    uiZ0  = fd_sf_defaultNaNExtF80UI0;
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 infinity:
    uiZ64 = fd_sf_packToExtF80UI64( signZ, 0x7FFF );
    uiZ0  = UINT64_C( 0x8000000000000000 );
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 zero:
    uiZ64 = fd_sf_packToExtF80UI64( signZ, 0 );
    uiZ0  = 0;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/extF80_eq.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline bool fd_sf_extF80_eq( fd_sf_extFloat80_t a, fd_sf_extFloat80_t b )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uB;
    uint_fast16_t uiB64;
    uint_fast64_t uiB0;

    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    uB.f = b;
    uiB64 = uB.s.signExp;
    uiB0  = uB.s.signif;
    if ( fd_sf_isNaNExtF80UI( uiA64, uiA0 ) || fd_sf_isNaNExtF80UI( uiB64, uiB0 ) ) {
        if (
               fd_sf_softfloat_isSigNaNExtF80UI( uiA64, uiA0 )
            || fd_sf_softfloat_isSigNaNExtF80UI( uiB64, uiB0 )
        ) {
            fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
        }
        return false;
    }
    return
           (uiA0 == uiB0)
        && ((uiA64 == uiB64) || (! uiA0 && ! ((uiA64 | uiB64) & 0x7FFF)));

}


/* Upstream: source/extF80_lt_quiet.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline bool fd_sf_extF80_lt_quiet( fd_sf_extFloat80_t a, fd_sf_extFloat80_t b )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uB;
    uint_fast16_t uiB64;
    uint_fast64_t uiB0;
    bool signA, signB;

    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    uB.f = b;
    uiB64 = uB.s.signExp;
    uiB0  = uB.s.signif;
    if ( fd_sf_isNaNExtF80UI( uiA64, uiA0 ) || fd_sf_isNaNExtF80UI( uiB64, uiB0 ) ) {
        if (
               fd_sf_softfloat_isSigNaNExtF80UI( uiA64, uiA0 )
            || fd_sf_softfloat_isSigNaNExtF80UI( uiB64, uiB0 )
        ) {
            fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
        }
        return false;
    }
    signA = fd_sf_signExtF80UI64( uiA64 );
    signB = fd_sf_signExtF80UI64( uiB64 );
    return
        (signA != signB)
            ? signA && (((uiA64 | uiB64) & 0x7FFF) | uiA0 | uiB0)
            : ((uiA64 != uiB64) || (uiA0 != uiB0))
                  && (signA ^ fd_sf_softfloat_lt128( uiA64, uiA0, uiB64, uiB0 ));

}


/* Upstream: source/extF80_mul.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t fd_sf_extF80_mul( fd_sf_extFloat80_t a, fd_sf_extFloat80_t b )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool signA;
    int_fast32_t expA;
    uint_fast64_t sigA;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uB;
    uint_fast16_t uiB64;
    uint_fast64_t uiB0;
    bool signB;
    int_fast32_t expB;
    uint_fast64_t sigB;
    bool signZ;
    uint_fast64_t magBits;
    struct fd_sf_exp32_sig64 normExpSig;
    int_fast32_t expZ;
    struct fd_sf_uint128 sig128Z, uiZ;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    signA = fd_sf_signExtF80UI64( uiA64 );
    expA  = fd_sf_expExtF80UI64( uiA64 );
    sigA  = uiA0;
    uB.f = b;
    uiB64 = uB.s.signExp;
    uiB0  = uB.s.signif;
    signB = fd_sf_signExtF80UI64( uiB64 );
    expB  = fd_sf_expExtF80UI64( uiB64 );
    sigB  = uiB0;
    signZ = signA ^ signB;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( expA == 0x7FFF ) {
        if (
               (sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF ))
            || ((expB == 0x7FFF) && (sigB & UINT64_C( 0x7FFFFFFFFFFFFFFF )))
        ) {
            goto propagateNaN;
        }
        magBits = expB | sigB;
        goto infArg;
    }
    if ( expB == 0x7FFF ) {
        if ( sigB & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
        magBits = expA | sigA;
        goto infArg;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ! expA ) expA = 1;
    if ( ! (sigA & UINT64_C( 0x8000000000000000 )) ) {
        if ( ! sigA ) goto zero;
        normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigA );
        expA += normExpSig.exp;
        sigA = normExpSig.sig;
    }
    if ( ! expB ) expB = 1;
    if ( ! (sigB & UINT64_C( 0x8000000000000000 )) ) {
        if ( ! sigB ) goto zero;
        normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigB );
        expB += normExpSig.exp;
        sigB = normExpSig.sig;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expZ = expA + expB - 0x3FFE;
    sig128Z = fd_sf_softfloat_mul64To128( sigA, sigB );
    if ( sig128Z.v64 < UINT64_C( 0x8000000000000000 ) ) {
        --expZ;
        sig128Z =
            fd_sf_softfloat_add128(
                sig128Z.v64, sig128Z.v0, sig128Z.v64, sig128Z.v0 );
    }
    return
        fd_sf_softfloat_roundPackToExtF80(
            signZ, expZ, sig128Z.v64, sig128Z.v0, fd_sf_extF80_roundingPrecision );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 propagateNaN:
    uiZ = fd_sf_softfloat_propagateNaNExtF80UI( uiA64, uiA0, uiB64, uiB0 );
    uiZ64 = uiZ.v64;
    uiZ0  = uiZ.v0;
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 infArg:
    if ( ! magBits ) {
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
        uiZ64 = fd_sf_defaultNaNExtF80UI64;
        uiZ0  = fd_sf_defaultNaNExtF80UI0;
    } else {
        uiZ64 = fd_sf_packToExtF80UI64( signZ, 0x7FFF );
        uiZ0  = UINT64_C( 0x8000000000000000 );
    }
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 zero:
    uiZ64 = fd_sf_packToExtF80UI64( signZ, 0 );
    uiZ0  = 0;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/extF80_roundToInt.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2017 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t
 fd_sf_extF80_roundToInt( fd_sf_extFloat80_t a, uint_fast8_t roundingMode, bool exact )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64, signUI64;
    int_fast32_t exp;
    uint_fast64_t sigA;
    uint_fast16_t uiZ64;
    uint_fast64_t sigZ;
    struct fd_sf_exp32_sig64 normExpSig;
    struct fd_sf_uint128 uiZ;
    uint_fast64_t lastBitMask, roundBitsMask;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    signUI64 = uiA64 & fd_sf_packToExtF80UI64( 1, 0 );
    exp = fd_sf_expExtF80UI64( uiA64 );
    sigA = uA.s.signif;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( !(sigA & UINT64_C( 0x8000000000000000 )) && (exp != 0x7FFF) ) {
        if ( !sigA ) {
            uiZ64 = signUI64;
            sigZ = 0;
            goto uiZ;
        }
        normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigA );
        exp += normExpSig.exp;
        sigA = normExpSig.sig;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( 0x403E <= exp ) {
        if ( exp == 0x7FFF ) {
            if ( sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) {
                uiZ = fd_sf_softfloat_propagateNaNExtF80UI( uiA64, sigA, 0, 0 );
                uiZ64 = uiZ.v64;
                sigZ  = uiZ.v0;
                goto uiZ;
            }
            sigZ = UINT64_C( 0x8000000000000000 );
        } else {
            sigZ = sigA;
        }
        uiZ64 = signUI64 | exp;
        goto uiZ;
    }
    if ( exp <= 0x3FFE ) {
        if ( exact ) fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
        switch ( roundingMode ) {
         case fd_sf_softfloat_round_near_even:
            if ( !(sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF )) ) break;
         case fd_sf_softfloat_round_near_maxMag:
            if ( exp == 0x3FFE ) goto mag1;
            break;
         case fd_sf_softfloat_round_min:
            if ( signUI64 ) goto mag1;
            break;
         case fd_sf_softfloat_round_max:
            if ( !signUI64 ) goto mag1;
            break;
#ifdef SOFTFLOAT_ROUND_ODD
         case fd_sf_softfloat_round_odd:
            goto mag1;
#endif
        }
        uiZ64 = signUI64;
        sigZ  = 0;
        goto uiZ;
     mag1:
        uiZ64 = signUI64 | 0x3FFF;
        sigZ  = UINT64_C( 0x8000000000000000 );
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uiZ64 = signUI64 | exp;
    lastBitMask = (uint_fast64_t) 1<<(0x403E - exp);
    roundBitsMask = lastBitMask - 1;
    sigZ = sigA;
    if ( roundingMode == fd_sf_softfloat_round_near_maxMag ) {
        sigZ += lastBitMask>>1;
    } else if ( roundingMode == fd_sf_softfloat_round_near_even ) {
        sigZ += lastBitMask>>1;
        if ( !(sigZ & roundBitsMask) ) sigZ &= ~lastBitMask;
    } else if (
        roundingMode == (signUI64 ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max)
    ) {
        sigZ += roundBitsMask;
    }
    sigZ &= ~roundBitsMask;
    if ( !sigZ ) {
        ++uiZ64;
        sigZ = UINT64_C( 0x8000000000000000 );
    }
    if ( sigZ != sigA ) {
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) sigZ |= lastBitMask;
#endif
        if ( exact ) fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
    }
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif = sigZ;
    return uZ.f;

}


/* Upstream: source/extF80_sqrt.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t fd_sf_extF80_sqrt( fd_sf_extFloat80_t a )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool signA;
    int_fast32_t expA;
    uint_fast64_t sigA;
    struct fd_sf_uint128 uiZ;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0;
    struct fd_sf_exp32_sig64 normExpSig;
    int_fast32_t expZ;
    uint_fast32_t sig32A, recipSqrt32, sig32Z;
    struct fd_sf_uint128 rem;
    uint_fast64_t q, x64, sigZ;
    struct fd_sf_uint128 y, term;
    uint_fast64_t sigZExtra;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    signA = fd_sf_signExtF80UI64( uiA64 );
    expA  = fd_sf_expExtF80UI64( uiA64 );
    sigA  = uiA0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( expA == 0x7FFF ) {
        if ( sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) {
            uiZ = fd_sf_softfloat_propagateNaNExtF80UI( uiA64, uiA0, 0, 0 );
            uiZ64 = uiZ.v64;
            uiZ0  = uiZ.v0;
            goto uiZ;
        }
        if ( ! signA ) return a;
        goto invalid;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( signA ) {
        if ( ! sigA ) goto zero;
        goto invalid;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ! expA ) expA = 1;
    if ( ! (sigA & UINT64_C( 0x8000000000000000 )) ) {
        if ( ! sigA ) goto zero;
        normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigA );
        expA += normExpSig.exp;
        sigA = normExpSig.sig;
    }
    /*------------------------------------------------------------------------
    | (`sig32Z' is guaranteed to be a lower bound on the square root of
    | `sig32A', which makes `sig32Z' also a lower bound on the square root of
    | `sigA'.)
    *------------------------------------------------------------------------*/
    expZ = ((expA - 0x3FFF)>>1) + 0x3FFF;
    expA &= 1;
    sig32A = sigA>>32;
    recipSqrt32 = fd_sf_softfloat_approxRecipSqrt32_1( expA, sig32A );
    sig32Z = ((uint_fast64_t) sig32A * recipSqrt32)>>32;
    if ( expA ) {
        sig32Z >>= 1;
        rem = fd_sf_softfloat_shortShiftLeft128( 0, sigA, 61 );
    } else {
        rem = fd_sf_softfloat_shortShiftLeft128( 0, sigA, 62 );
    }
    rem.v64 -= (uint_fast64_t) sig32Z * sig32Z;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    q = ((uint32_t) (rem.v64>>2) * (uint_fast64_t) recipSqrt32)>>32;
    x64 = (uint_fast64_t) sig32Z<<32;
    sigZ = x64 + (q<<3);
    y = fd_sf_softfloat_shortShiftLeft128( rem.v64, rem.v0, 29 );
    /*------------------------------------------------------------------------
    | (Repeating this loop is a rare occurrence.)
    *------------------------------------------------------------------------*/
    for (;;) {
        term = fd_sf_softfloat_mul64ByShifted32To128( x64 + sigZ, q );
        rem = fd_sf_softfloat_sub128( y.v64, y.v0, term.v64, term.v0 );
        if ( ! (rem.v64 & UINT64_C( 0x8000000000000000 )) ) break;
        --q;
        sigZ -= 1<<3;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    q = (((rem.v64>>2) * recipSqrt32)>>32) + 2;
    x64 = sigZ;
    sigZ = (sigZ<<1) + (q>>25);
    sigZExtra = (uint64_t) (q<<39);
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( (q & 0xFFFFFF) <= 2 ) {
        q &= ~(uint_fast64_t) 0xFFFF;
        sigZExtra = (uint64_t) (q<<39);
        term = fd_sf_softfloat_mul64ByShifted32To128( x64 + (q>>27), q );
        x64 = (uint32_t) (q<<5) * (uint_fast64_t) (uint32_t) q;
        term = fd_sf_softfloat_add128( term.v64, term.v0, 0, x64 );
        rem = fd_sf_softfloat_shortShiftLeft128( rem.v64, rem.v0, 28 );
        rem = fd_sf_softfloat_sub128( rem.v64, rem.v0, term.v64, term.v0 );
        if ( rem.v64 & UINT64_C( 0x8000000000000000 ) ) {
            if ( ! sigZExtra ) --sigZ;
            --sigZExtra;
        } else {
            if ( rem.v64 | rem.v0 ) sigZExtra |= 1;
        }
    }
    return
        fd_sf_softfloat_roundPackToExtF80(
            0, expZ, sigZ, sigZExtra, fd_sf_extF80_roundingPrecision );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 invalid:
    fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    uiZ64 = fd_sf_defaultNaNExtF80UI64;
    uiZ0  = fd_sf_defaultNaNExtF80UI0;
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 zero:
    uiZ64 = fd_sf_packToExtF80UI64( signA, 0 );
    uiZ0  = 0;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/extF80_sub.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>



static inline fd_sf_extFloat80_t fd_sf_extF80_sub( fd_sf_extFloat80_t a, fd_sf_extFloat80_t b )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool signA;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uB;
    uint_fast16_t uiB64;
    uint_fast64_t uiB0;
    bool signB;
#if ! defined fd_sf_INLINE_LEVEL || (fd_sf_INLINE_LEVEL < 2)
    fd_sf_extFloat80_t
        (*magsFuncPtr)(
            uint_fast16_t, uint_fast64_t, uint_fast16_t, uint_fast64_t, bool );
#endif

    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    signA = fd_sf_signExtF80UI64( uiA64 );
    uB.f = b;
    uiB64 = uB.s.signExp;
    uiB0  = uB.s.signif;
    signB = fd_sf_signExtF80UI64( uiB64 );
#if defined fd_sf_INLINE_LEVEL && (2 <= fd_sf_INLINE_LEVEL)
    if ( signA == signB ) {
        return fd_sf_softfloat_subMagsExtF80( uiA64, uiA0, uiB64, uiB0, signA );
    } else {
        return fd_sf_softfloat_addMagsExtF80( uiA64, uiA0, uiB64, uiB0, signA );
    }
#else
    magsFuncPtr =
        (signA == signB) ? fd_sf_softfloat_subMagsExtF80 : fd_sf_softfloat_addMagsExtF80;
    return (*magsFuncPtr)( uiA64, uiA0, uiB64, uiB0, signA );
#endif

}


/* Upstream: source/extF80_to_f32.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_float32_t fd_sf_extF80_to_f32( fd_sf_extFloat80_t a )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool sign;
    int_fast32_t exp;
    uint_fast64_t sig;
    struct fd_sf_commonNaN fd_sf_commonNaN;
    uint_fast32_t uiZ, sig32;
    union ui32_f32 uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    sign = fd_sf_signExtF80UI64( uiA64 );
    exp  = fd_sf_expExtF80UI64( uiA64 );
    sig  = uiA0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( exp == 0x7FFF ) {
        if ( sig & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) {
            fd_sf_softfloat_extF80UIToCommonNaN( uiA64, uiA0, &fd_sf_commonNaN );
            uiZ = fd_sf_softfloat_commonNaNToF32UI( &fd_sf_commonNaN );
        } else {
            uiZ = fd_sf_packToF32UI( sign, 0xFF, 0 );
        }
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    sig32 = fd_sf_softfloat_shortShiftRightJam64( sig, 33 );
    if ( ! (exp | sig32) ) {
        uiZ = fd_sf_packToF32UI( sign, 0, 0 );
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    exp -= 0x3F81;
    if ( sizeof (int_fast16_t) < sizeof (int_fast32_t) ) {
        if ( exp < -0x1000 ) exp = -0x1000;
    }
    return fd_sf_softfloat_roundPackToF32( sign, exp, sig32 );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 uiZ:
    uZ.ui = uiZ;
    return uZ.f;

}


/* Upstream: source/extF80_to_f64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_float64_t fd_sf_extF80_to_f64( fd_sf_extFloat80_t a )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    uint_fast64_t uiA0;
    bool sign;
    int_fast32_t exp;
    uint_fast64_t sig;
    struct fd_sf_commonNaN fd_sf_commonNaN;
    uint_fast64_t uiZ;
    union ui64_f64 uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    uiA0  = uA.s.signif;
    sign = fd_sf_signExtF80UI64( uiA64 );
    exp  = fd_sf_expExtF80UI64( uiA64 );
    sig  = uiA0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ! (exp | sig) ) {
        uiZ = fd_sf_packToF64UI( sign, 0, 0 );
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( exp == 0x7FFF ) {
        if ( sig & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) {
            fd_sf_softfloat_extF80UIToCommonNaN( uiA64, uiA0, &fd_sf_commonNaN );
            uiZ = fd_sf_softfloat_commonNaNToF64UI( &fd_sf_commonNaN );
        } else {
            uiZ = fd_sf_packToF64UI( sign, 0x7FF, 0 );
        }
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    sig = fd_sf_softfloat_shortShiftRightJam64( sig, 1 );
    exp -= 0x3C01;
    if ( sizeof (int_fast16_t) < sizeof (int_fast32_t) ) {
        if ( exp < -0x1000 ) exp = -0x1000;
    }
    return fd_sf_softfloat_roundPackToF64( sign, exp, sig );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 uiZ:
    uZ.ui = uiZ;
    return uZ.f;

}


/* Upstream: source/extF80_to_i32.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline int_fast32_t
 fd_sf_extF80_to_i32( fd_sf_extFloat80_t a, uint_fast8_t roundingMode, bool exact )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    bool sign;
    int_fast32_t exp;
    uint_fast64_t sig;
    int_fast32_t shiftDist;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    sign = fd_sf_signExtF80UI64( uiA64 );
    exp  = fd_sf_expExtF80UI64( uiA64 );
    sig = uA.s.signif;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
#if (fd_sf_i32_fromNaN != fd_sf_i32_fromPosOverflow) || (fd_sf_i32_fromNaN != fd_sf_i32_fromNegOverflow)
    if ( (exp == 0x7FFF) && (sig & UINT64_C( 0x7FFFFFFFFFFFFFFF )) ) {
#if (fd_sf_i32_fromNaN == fd_sf_i32_fromPosOverflow)
        sign = 0;
#elif (fd_sf_i32_fromNaN == fd_sf_i32_fromNegOverflow)
        sign = 1;
#else
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
        return fd_sf_i32_fromNaN;
#endif
    }
#endif
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    shiftDist = 0x4032 - exp;
    if ( shiftDist <= 0 ) shiftDist = 1;
    sig = fd_sf_softfloat_shiftRightJam64( sig, shiftDist );
    return fd_sf_softfloat_roundToI32( sign, sig, roundingMode, exact );

}


/* Upstream: source/extF80_to_i64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline int_fast64_t
 fd_sf_extF80_to_i64( fd_sf_extFloat80_t a, uint_fast8_t roundingMode, bool exact )
{
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uA;
    uint_fast16_t uiA64;
    bool sign;
    int_fast32_t exp;
    uint_fast64_t sig;
    int_fast32_t shiftDist;
    uint_fast64_t sigExtra;
    struct fd_sf_uint64_extra sig64Extra;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA64 = uA.s.signExp;
    sign = fd_sf_signExtF80UI64( uiA64 );
    exp  = fd_sf_expExtF80UI64( uiA64 );
    sig = uA.s.signif;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    shiftDist = 0x403E - exp;
    if ( shiftDist <= 0 ) {
        /*--------------------------------------------------------------------
        *--------------------------------------------------------------------*/
        if ( shiftDist ) {
            fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
            return
                (exp == 0x7FFF) && (sig & UINT64_C( 0x7FFFFFFFFFFFFFFF ))
                    ? fd_sf_i64_fromNaN
                    : sign ? fd_sf_i64_fromNegOverflow : fd_sf_i64_fromPosOverflow;
        }
        /*--------------------------------------------------------------------
        *--------------------------------------------------------------------*/
        sigExtra = 0;
    } else {
        /*--------------------------------------------------------------------
        *--------------------------------------------------------------------*/
        sig64Extra = fd_sf_softfloat_shiftRightJam64Extra( sig, 0, shiftDist );
        sig = sig64Extra.v;
        sigExtra = sig64Extra.extra;
    }
    return fd_sf_softfloat_roundToI64( sign, sig, sigExtra, roundingMode, exact );

}


/* Upstream: source/f32_to_extF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t fd_sf_f32_to_extF80( fd_sf_float32_t a )
{
    union ui32_f32 uA;
    uint_fast32_t uiA;
    bool sign;
    int_fast16_t exp;
    uint_fast32_t frac;
    struct fd_sf_commonNaN fd_sf_commonNaN;
    struct fd_sf_uint128 uiZ;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0;
    struct fd_sf_exp16_sig32 normExpSig;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA = uA.ui;
    sign = fd_sf_signF32UI( uiA );
    exp  = fd_sf_expF32UI( uiA );
    frac = fd_sf_fracF32UI( uiA );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( exp == 0xFF ) {
        if ( frac ) {
            fd_sf_softfloat_f32UIToCommonNaN( uiA, &fd_sf_commonNaN );
            uiZ = fd_sf_softfloat_commonNaNToExtF80UI( &fd_sf_commonNaN );
            uiZ64 = uiZ.v64;
            uiZ0  = uiZ.v0;
        } else {
            uiZ64 = fd_sf_packToExtF80UI64( sign, 0x7FFF );
            uiZ0  = UINT64_C( 0x8000000000000000 );
        }
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ! exp ) {
        if ( ! frac ) {
            uiZ64 = fd_sf_packToExtF80UI64( sign, 0 );
            uiZ0  = 0;
            goto uiZ;
        }
        normExpSig = fd_sf_softfloat_normSubnormalF32Sig( frac );
        exp = normExpSig.exp;
        frac = normExpSig.sig;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uiZ64 = fd_sf_packToExtF80UI64( sign, exp + 0x3F80 );
    uiZ0  = (uint_fast64_t) (frac | 0x00800000)<<40;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/f64_to_extF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t fd_sf_f64_to_extF80( fd_sf_float64_t a )
{
    union ui64_f64 uA;
    uint_fast64_t uiA;
    bool sign;
    int_fast16_t exp;
    uint_fast64_t frac;
    struct fd_sf_commonNaN fd_sf_commonNaN;
    struct fd_sf_uint128 uiZ;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0;
    struct fd_sf_exp16_sig64 normExpSig;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uA.f = a;
    uiA = uA.ui;
    sign = fd_sf_signF64UI( uiA );
    exp  = fd_sf_expF64UI( uiA );
    frac = fd_sf_fracF64UI( uiA );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( exp == 0x7FF ) {
        if ( frac ) {
            fd_sf_softfloat_f64UIToCommonNaN( uiA, &fd_sf_commonNaN );
            uiZ = fd_sf_softfloat_commonNaNToExtF80UI( &fd_sf_commonNaN );
            uiZ64 = uiZ.v64;
            uiZ0  = uiZ.v0;
        } else {
            uiZ64 = fd_sf_packToExtF80UI64( sign, 0x7FFF );
            uiZ0  = UINT64_C( 0x8000000000000000 );
        }
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( ! exp ) {
        if ( ! frac ) {
            uiZ64 = fd_sf_packToExtF80UI64( sign, 0 );
            uiZ0  = 0;
            goto uiZ;
        }
        normExpSig = fd_sf_softfloat_normSubnormalF64Sig( frac );
        exp = normExpSig.exp;
        frac = normExpSig.sig;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    uiZ64 = fd_sf_packToExtF80UI64( sign, exp + 0x3C00 );
    uiZ0  = (frac | UINT64_C( 0x0010000000000000 ))<<11;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/i64_to_extF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>



static inline fd_sf_extFloat80_t fd_sf_i64_to_extF80( int64_t a )
{
    uint_fast16_t uiZ64;
    uint_fast64_t absA;
    bool sign;
    int_fast8_t shiftDist;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    uiZ64 = 0;
    absA = 0;
    if ( a ) {
        sign = (a < 0);
        absA = sign ? -(uint_fast64_t) a : (uint_fast64_t) a;
        shiftDist = fd_sf_softfloat_countLeadingZeros64( absA );
        uiZ64 = fd_sf_packToExtF80UI64( sign, 0x403E - shiftDist );
        absA <<= shiftDist;
    }
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = absA;
    return uZ.f;

}


/* Upstream: source/s_add128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_add128

static inline struct fd_sf_uint128
 fd_sf_softfloat_add128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
{
    struct fd_sf_uint128 z;

    z.v0 = a0 + b0;
    z.v64 = a64 + b64 + (z.v0 < a0);
    return z;

}

#endif


/* Upstream: source/s_addMagsExtF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t
 fd_sf_softfloat_addMagsExtF80(
     uint_fast16_t uiA64,
     uint_fast64_t uiA0,
     uint_fast16_t uiB64,
     uint_fast64_t uiB0,
     bool signZ
 )
{
    int_fast32_t expA;
    uint_fast64_t sigA;
    int_fast32_t expB;
    uint_fast64_t sigB;
    int_fast32_t expDiff;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0, sigZ, sigZExtra;
    struct fd_sf_exp32_sig64 normExpSig;
    int_fast32_t expZ;
    struct fd_sf_uint64_extra sig64Extra;
    struct fd_sf_uint128 uiZ;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expA = fd_sf_expExtF80UI64( uiA64 );
    sigA = uiA0;
    expB = fd_sf_expExtF80UI64( uiB64 );
    sigB = uiB0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expDiff = expA - expB;
    if ( ! expDiff ) {
        if ( expA == 0x7FFF ) {
            if ( (sigA | sigB) & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) {
                goto propagateNaN;
            }
            uiZ64 = uiA64;
            uiZ0  = uiA0;
            goto uiZ;
        }
        sigZ = sigA + sigB;
        sigZExtra = 0;
        if ( ! expA ) {
            normExpSig = fd_sf_softfloat_normSubnormalExtF80Sig( sigZ );
            expZ = normExpSig.exp + 1;
            sigZ = normExpSig.sig;
            goto roundAndPack;
        }
        expZ = expA;
        goto shiftRight1;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( expDiff < 0 ) {
        if ( expB == 0x7FFF ) {
            if ( sigB & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
            uiZ64 = fd_sf_packToExtF80UI64( signZ, 0x7FFF );
            uiZ0  = uiB0;
            goto uiZ;
        }
        expZ = expB;
        if ( ! expA ) {
            ++expDiff;
            sigZExtra = 0;
            if ( ! expDiff ) goto newlyAligned;
        }
        sig64Extra = fd_sf_softfloat_shiftRightJam64Extra( sigA, 0, -expDiff );
        sigA = sig64Extra.v;
        sigZExtra = sig64Extra.extra;
    } else {
        if ( expA == 0x7FFF ) {
            if ( sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
            uiZ64 = uiA64;
            uiZ0  = uiA0;
            goto uiZ;
        }
        expZ = expA;
        if ( ! expB ) {
            --expDiff;
            sigZExtra = 0;
            if ( ! expDiff ) goto newlyAligned;
        }
        sig64Extra = fd_sf_softfloat_shiftRightJam64Extra( sigB, 0, expDiff );
        sigB = sig64Extra.v;
        sigZExtra = sig64Extra.extra;
    }
 newlyAligned:
    sigZ = sigA + sigB;
    if ( sigZ & UINT64_C( 0x8000000000000000 ) ) goto roundAndPack;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 shiftRight1:
    sig64Extra = fd_sf_softfloat_shortShiftRightJam64Extra( sigZ, sigZExtra, 1 );
    sigZ = sig64Extra.v | UINT64_C( 0x8000000000000000 );
    sigZExtra = sig64Extra.extra;
    ++expZ;
 roundAndPack:
    return
        fd_sf_softfloat_roundPackToExtF80(
            signZ, expZ, sigZ, sigZExtra, fd_sf_extF80_roundingPrecision );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 propagateNaN:
    uiZ = fd_sf_softfloat_propagateNaNExtF80UI( uiA64, uiA0, uiB64, uiB0 );
    uiZ64 = uiZ.v64;
    uiZ0  = uiZ.v0;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/s_approxRecip32_1.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_approxRecip32_1

static const uint16_t fd_sf_softfloat_approxRecip_1k0s[16];
static const uint16_t fd_sf_softfloat_approxRecip_1k1s[16];

static inline uint32_t fd_sf_softfloat_approxRecip32_1( uint32_t a )
{
    int index;
    uint16_t eps, r0;
    uint32_t sigma0;
    uint_fast32_t r;
    uint32_t sqrSigma0;

    index = a>>27 & 0xF;
    eps = (uint16_t) (a>>11);
    r0 = fd_sf_softfloat_approxRecip_1k0s[index]
             - ((fd_sf_softfloat_approxRecip_1k1s[index] * (uint_fast32_t) eps)>>20);
    sigma0 = ~(uint_fast32_t) ((r0 * (uint_fast64_t) a)>>7);
    r = ((uint_fast32_t) r0<<16) + ((r0 * (uint_fast64_t) sigma0)>>24);
    sqrSigma0 = ((uint_fast64_t) sigma0 * sigma0)>>32;
    r += ((uint32_t) r * (uint_fast64_t) sqrSigma0)>>48;
    return r;

}

#endif


/* Upstream: source/s_approxRecipSqrt32_1.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_approxRecipSqrt32_1

static const uint16_t fd_sf_softfloat_approxRecipSqrt_1k0s[];
static const uint16_t fd_sf_softfloat_approxRecipSqrt_1k1s[];

static inline uint32_t fd_sf_softfloat_approxRecipSqrt32_1( unsigned int oddExpA, uint32_t a )
{
    int index;
    uint16_t eps, r0;
    uint_fast32_t ESqrR0;
    uint32_t sigma0;
    uint_fast32_t r;
    uint32_t sqrSigma0;

    index = (a>>27 & 0xE) + oddExpA;
    eps = (uint16_t) (a>>12);
    r0 = fd_sf_softfloat_approxRecipSqrt_1k0s[index]
             - ((fd_sf_softfloat_approxRecipSqrt_1k1s[index] * (uint_fast32_t) eps)
                    >>20);
    ESqrR0 = (uint_fast32_t) r0 * r0;
    if ( ! oddExpA ) ESqrR0 <<= 1;
    sigma0 = ~(uint_fast32_t) (((uint32_t) ESqrR0 * (uint_fast64_t) a)>>23);
    r = ((uint_fast32_t) r0<<16) + ((r0 * (uint_fast64_t) sigma0)>>25);
    sqrSigma0 = ((uint_fast64_t) sigma0 * sigma0)>>32;
    r += ((uint32_t) ((r>>1) + (r>>3) - ((uint_fast32_t) r0<<14))
              * (uint_fast64_t) sqrSigma0)
             >>48;
    if ( ! (r & 0x80000000) ) r = 0x80000000;
    return r;

}

#endif


/* Upstream: source/s_approxRecipSqrt_1Ks.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


static const uint16_t fd_sf_softfloat_approxRecipSqrt_1k0s[16] = {
    0xB4C9, 0xFFAB, 0xAA7D, 0xF11C, 0xA1C5, 0xE4C7, 0x9A43, 0xDA29,
    0x93B5, 0xD0E5, 0x8DED, 0xC8B7, 0x88C6, 0xC16D, 0x8424, 0xBAE1
};
static const uint16_t fd_sf_softfloat_approxRecipSqrt_1k1s[16] = {
    0xA5A5, 0xEA42, 0x8C21, 0xC62D, 0x788F, 0xAA7F, 0x6928, 0x94B6,
    0x5CC7, 0x8335, 0x52A6, 0x74E2, 0x4A3E, 0x68FE, 0x432B, 0x5EFD
};


/* Upstream: source/s_approxRecip_1Ks.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


static const uint16_t fd_sf_softfloat_approxRecip_1k0s[16] = {
    0xFFC4, 0xF0BE, 0xE363, 0xD76F, 0xCCAD, 0xC2F0, 0xBA16, 0xB201,
    0xAA97, 0xA3C6, 0x9D7A, 0x97A6, 0x923C, 0x8D32, 0x887E, 0x8417
};
static const uint16_t fd_sf_softfloat_approxRecip_1k1s[16] = {
    0xF0F1, 0xD62C, 0xBFA1, 0xAC77, 0x9C0A, 0x8DDB, 0x8185, 0x76BA,
    0x6D3B, 0x64D4, 0x5D5C, 0x56B1, 0x50B6, 0x4B55, 0x4679, 0x4211
};


/* Upstream: source/s_countLeadingZeros32.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_countLeadingZeros32

#define fd_sf_softfloat_countLeadingZeros32 fd_sf_softfloat_countLeadingZeros32

static inline uint_fast8_t fd_sf_softfloat_countLeadingZeros32( uint32_t a )
{
    uint_fast8_t count;

    count = 0;
    if ( a < 0x10000 ) {
        count = 16;
        a <<= 16;
    }
    if ( a < 0x1000000 ) {
        count += 8;
        a <<= 8;
    }
    count += fd_sf_softfloat_countLeadingZeros8[a>>24];
    return count;

}

#endif


/* Upstream: source/s_countLeadingZeros64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_countLeadingZeros64

#define fd_sf_softfloat_countLeadingZeros64 fd_sf_softfloat_countLeadingZeros64

static inline uint_fast8_t fd_sf_softfloat_countLeadingZeros64( uint64_t a )
{
    uint_fast8_t count;
    uint32_t a32;

    count = 0;
    a32 = a>>32;
    if ( ! a32 ) {
        count = 32;
        a32 = a;
    }
    /*------------------------------------------------------------------------
    | From here, result is current count + count leading zeros of `a32'.
    *------------------------------------------------------------------------*/
    if ( a32 < 0x10000 ) {
        count += 16;
        a32 <<= 16;
    }
    if ( a32 < 0x1000000 ) {
        count += 8;
        a32 <<= 8;
    }
    count += fd_sf_softfloat_countLeadingZeros8[a32>>24];
    return count;

}

#endif


/* Upstream: source/s_countLeadingZeros8.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014 The Regents of the University of California.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


static const uint_least8_t fd_sf_softfloat_countLeadingZeros8[256] = {
    8, 7, 6, 6, 5, 5, 5, 5, 4, 4, 4, 4, 4, 4, 4, 4,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};


/* Upstream: source/s_le128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>

#ifndef fd_sf_softfloat_le128

static inline bool fd_sf_softfloat_le128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
{

    return (a64 < b64) || ((a64 == b64) && (a0 <= b0));

}

#endif


/* Upstream: source/s_lt128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>

#ifndef fd_sf_softfloat_lt128

static inline bool fd_sf_softfloat_lt128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
{

    return (a64 < b64) || ((a64 == b64) && (a0 < b0));

}

#endif


/* Upstream: source/s_mul64ByShifted32To128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_mul64ByShifted32To128

static inline struct fd_sf_uint128 fd_sf_softfloat_mul64ByShifted32To128( uint64_t a, uint32_t b )
{
    uint_fast64_t mid;
    struct fd_sf_uint128 z;

    mid = (uint_fast64_t) (uint32_t) a * b;
    z.v0 = mid<<32;
    z.v64 = (uint_fast64_t) (uint32_t) (a>>32) * b + (mid>>32);
    return z;

}

#endif


/* Upstream: source/s_mul64To128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_mul64To128

static inline struct fd_sf_uint128 fd_sf_softfloat_mul64To128( uint64_t a, uint64_t b )
{
    uint32_t a32, a0, b32, b0;
    struct fd_sf_uint128 z;
    uint64_t mid1, mid;

    a32 = a>>32;
    a0 = a;
    b32 = b>>32;
    b0 = b;
    z.v0 = (uint_fast64_t) a0 * b0;
    mid1 = (uint_fast64_t) a32 * b0;
    mid = mid1 + (uint_fast64_t) a0 * b32;
    z.v64 = (uint_fast64_t) a32 * b32;
    z.v64 += (uint_fast64_t) (mid < mid1)<<32 | mid>>32;
    mid <<= 32;
    z.v0 += mid;
    z.v64 += (z.v0 < mid);
    return z;

}

#endif


/* Upstream: source/s_normRoundPackToExtF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>


static inline fd_sf_extFloat80_t
 fd_sf_softfloat_normRoundPackToExtF80(
     bool sign,
     int_fast32_t exp,
     uint_fast64_t sig,
     uint_fast64_t sigExtra,
     uint_fast8_t roundingPrecision
 )
{
    int_fast8_t shiftDist;
    struct fd_sf_uint128 sig128;

    if ( ! sig ) {
        exp -= 64;
        sig = sigExtra;
        sigExtra = 0;
    }
    shiftDist = fd_sf_softfloat_countLeadingZeros64( sig );
    exp -= shiftDist;
    if ( shiftDist ) {
        sig128 = fd_sf_softfloat_shortShiftLeft128( sig, sigExtra, shiftDist );
        sig = sig128.v64;
        sigExtra = sig128.v0;
    }
    return
        fd_sf_softfloat_roundPackToExtF80(
            sign, exp, sig, sigExtra, roundingPrecision );

}


/* Upstream: source/s_normSubnormalExtF80Sig.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


static inline struct fd_sf_exp32_sig64 fd_sf_softfloat_normSubnormalExtF80Sig( uint_fast64_t sig )
{
    int_fast8_t shiftDist;
    struct fd_sf_exp32_sig64 z;

    shiftDist = fd_sf_softfloat_countLeadingZeros64( sig );
    z.exp = -shiftDist;
    z.sig = sig<<shiftDist;
    return z;

}


/* Upstream: source/s_normSubnormalF32Sig.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


static inline struct fd_sf_exp16_sig32 fd_sf_softfloat_normSubnormalF32Sig( uint_fast32_t sig )
{
    int_fast8_t shiftDist;
    struct fd_sf_exp16_sig32 z;

    shiftDist = fd_sf_softfloat_countLeadingZeros32( sig ) - 8;
    z.exp = 1 - shiftDist;
    z.sig = sig<<shiftDist;
    return z;

}


/* Upstream: source/s_normSubnormalF64Sig.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


static inline struct fd_sf_exp16_sig64 fd_sf_softfloat_normSubnormalF64Sig( uint_fast64_t sig )
{
    int_fast8_t shiftDist;
    struct fd_sf_exp16_sig64 z;

    shiftDist = fd_sf_softfloat_countLeadingZeros64( sig ) - 11;
    z.exp = 1 - shiftDist;
    z.sig = sig<<shiftDist;
    return z;

}


/* Upstream: source/s_roundPackToExtF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2017 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>



static inline fd_sf_extFloat80_t
 fd_sf_softfloat_roundPackToExtF80_raw(
     bool sign,
     int_fast32_t exp,
     uint_fast64_t sig,
     uint_fast64_t sigExtra,
     uint_fast8_t roundingPrecision
 )
{
    uint_fast8_t roundingMode;
    bool roundNearEven;
    uint_fast64_t roundIncrement, roundMask, roundBits;
    bool isTiny, doIncrement;
    struct fd_sf_uint64_extra sig64Extra;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    roundingMode = fd_sf_softfloat_roundingMode;
    roundNearEven = (roundingMode == fd_sf_softfloat_round_near_even);
    if ( roundingPrecision == 80 ) goto precision80;
    if ( roundingPrecision == 64 ) {
        roundIncrement = UINT64_C( 0x0000000000000400 );
        roundMask = UINT64_C( 0x00000000000007FF );
    } else if ( roundingPrecision == 32 ) {
        roundIncrement = UINT64_C( 0x0000008000000000 );
        roundMask = UINT64_C( 0x000000FFFFFFFFFF );
    } else {
        goto precision80;
    }
    sig |= (sigExtra != 0);
    if ( ! roundNearEven && (roundingMode != fd_sf_softfloat_round_near_maxMag) ) {
        roundIncrement =
            (roundingMode
                 == (sign ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max))
                ? roundMask
                : 0;
    }
    roundBits = sig & roundMask;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( 0x7FFD <= (uint32_t) (exp - 1) ) {
        if ( exp <= 0 ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            isTiny =
                   (fd_sf_softfloat_detectTininess
                        == fd_sf_softfloat_tininess_beforeRounding)
                || (exp < 0)
                || (sig <= (uint64_t) (sig + roundIncrement));
            sig = fd_sf_softfloat_shiftRightJam64( sig, 1 - exp );
            roundBits = sig & roundMask;
            if ( roundBits ) {
                if ( isTiny ) fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_underflow );
                fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
#ifdef SOFTFLOAT_ROUND_ODD
                if ( roundingMode == fd_sf_softfloat_round_odd ) {
                    sig |= roundMask + 1;
                }
#endif
            }
            sig += roundIncrement;
            exp = ((sig & UINT64_C( 0x8000000000000000 )) != 0);
            roundIncrement = roundMask + 1;
            if ( roundNearEven && (roundBits<<1 == roundIncrement) ) {
                roundMask |= roundIncrement;
            }
            sig &= ~roundMask;
            goto packReturn;
        }
        if (
               (0x7FFE < exp)
            || ((exp == 0x7FFE) && ((uint64_t) (sig + roundIncrement) < sig))
        ) {
            goto overflow;
        }
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( roundBits ) {
        fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) {
            sig = (sig & ~roundMask) | (roundMask + 1);
            goto packReturn;
        }
#endif
    }
    sig = (uint64_t) (sig + roundIncrement);
    if ( sig < roundIncrement ) {
        ++exp;
        sig = UINT64_C( 0x8000000000000000 );
    }
    roundIncrement = roundMask + 1;
    if ( roundNearEven && (roundBits<<1 == roundIncrement) ) {
        roundMask |= roundIncrement;
    }
    sig &= ~roundMask;
    goto packReturn;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 precision80:
    doIncrement = (UINT64_C( 0x8000000000000000 ) <= sigExtra);
    if ( ! roundNearEven && (roundingMode != fd_sf_softfloat_round_near_maxMag) ) {
        doIncrement =
            (roundingMode
                 == (sign ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max))
                && sigExtra;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( 0x7FFD <= (uint32_t) (exp - 1) ) {
        if ( exp <= 0 ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            isTiny =
                   (fd_sf_softfloat_detectTininess
                        == fd_sf_softfloat_tininess_beforeRounding)
                || (exp < 0)
                || ! doIncrement
                || (sig < UINT64_C( 0xFFFFFFFFFFFFFFFF ));
            sig64Extra =
                fd_sf_softfloat_shiftRightJam64Extra( sig, sigExtra, 1 - exp );
            exp = 0;
            sig = sig64Extra.v;
            sigExtra = sig64Extra.extra;
            if ( sigExtra ) {
                if ( isTiny ) fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_underflow );
                fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
#ifdef SOFTFLOAT_ROUND_ODD
                if ( roundingMode == fd_sf_softfloat_round_odd ) {
                    sig |= 1;
                    goto packReturn;
                }
#endif
            }
            doIncrement = (UINT64_C( 0x8000000000000000 ) <= sigExtra);
            if (
                ! roundNearEven
                    && (roundingMode != fd_sf_softfloat_round_near_maxMag)
            ) {
                doIncrement =
                    (roundingMode
                         == (sign ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max))
                        && sigExtra;
            }
            if ( doIncrement ) {
                ++sig;
                sig &=
                    ~(uint_fast64_t)
                         (! (sigExtra & UINT64_C( 0x7FFFFFFFFFFFFFFF ))
                              & roundNearEven);
                exp = ((sig & UINT64_C( 0x8000000000000000 )) != 0);
            }
            goto packReturn;
        }
        if (
               (0x7FFE < exp)
            || ((exp == 0x7FFE) && (sig == UINT64_C( 0xFFFFFFFFFFFFFFFF ))
                    && doIncrement)
        ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            roundMask = 0;
 overflow:
            fd_sf_softfloat_raiseFlags(
                fd_sf_softfloat_flag_overflow | fd_sf_softfloat_flag_inexact );
            if (
                   roundNearEven
                || (roundingMode == fd_sf_softfloat_round_near_maxMag)
                || (roundingMode
                        == (sign ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max))
            ) {
                exp = 0x7FFF;
                sig = UINT64_C( 0x8000000000000000 );
            } else {
                exp = 0x7FFE;
                sig = ~roundMask;
            }
            goto packReturn;
        }
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( sigExtra ) {
        fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) {
            sig |= 1;
            goto packReturn;
        }
#endif
    }
    if ( doIncrement ) {
        ++sig;
        if ( ! sig ) {
            ++exp;
            sig = UINT64_C( 0x8000000000000000 );
        } else {
            sig &=
                ~(uint_fast64_t)
                     (! (sigExtra & UINT64_C( 0x7FFFFFFFFFFFFFFF ))
                          & roundNearEven);
        }
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 packReturn:
    uZ.s.signExp = fd_sf_packToExtF80UI64( sign, exp );
    uZ.s.signif = sig;
    return uZ.f;

}


/* Decomp unbounded-exponent observation. */
/* SPDX-License-Identifier: MIT
 * x87 tests underflow with an unbounded exponent when UM is clear. IEEE
 * underflow flags alone do not include exact tiny results. Observe the same
 * significand rounding in a safe exponent range; never change SoftFloat's
 * masked result. The wrapper consumes this observation before recomputation.
 */
static inline fd_sf_extFloat80_t fd_sf_softfloat_roundPackToExtF80(
    bool sign, int_fast32_t exp, uint_fast64_t sig, uint_fast64_t extra,
    uint_fast8_t precision) {
    const fd_sf_extFloat80_t result = fd_sf_softfloat_roundPackToExtF80_raw(sign, exp, sig, extra, precision);
    fd_x87_unbounded = (fd_x87_rounding_info){0, 0, 0, 0};
    if ((sig || extra) && (exp <= 0 || exp >= 0x7ffe)) {
        const uint_fast8_t flags = fd_sf_softfloat_exceptionFlags;
        const uint_fast8_t mode = fd_sf_softfloat_roundingMode;
        fd_sf_softfloat_exceptionFlags = 0;
        const fd_sf_extFloat80_t rounded = fd_sf_softfloat_roundPackToExtF80_raw(sign, 0x4000, sig, extra, precision);
        const int_fast32_t rounded_exp = exp + (rounded.signExp & 0x7fff) - 0x4000;
        fd_x87_unbounded.tiny = rounded_exp <= 0;
        fd_x87_unbounded.overflow = rounded_exp >= 0x7fff;
        fd_x87_unbounded.inexact = (fd_sf_softfloat_exceptionFlags & fd_sf_softfloat_flag_inexact) != 0;
        fd_sf_softfloat_roundingMode = fd_sf_softfloat_round_minMag;
        const fd_sf_extFloat80_t chopped = fd_sf_softfloat_roundPackToExtF80_raw(sign, 0x4000, sig, extra, precision);
        fd_x87_unbounded.upward = rounded.signif != chopped.signif || rounded.signExp != chopped.signExp;
        fd_sf_softfloat_roundingMode = mode;
        fd_sf_softfloat_exceptionFlags = flags;
    }
    return result;
}

/* Upstream: source/s_roundPackToF32.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2017 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>



static inline fd_sf_float32_t
 fd_sf_softfloat_roundPackToF32( bool sign, int_fast16_t exp, uint_fast32_t sig )
{
    uint_fast8_t roundingMode;
    bool roundNearEven;
    uint_fast8_t roundIncrement, roundBits;
    bool isTiny;
    uint_fast32_t uiZ;
    union ui32_f32 uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    roundingMode = fd_sf_softfloat_roundingMode;
    roundNearEven = (roundingMode == fd_sf_softfloat_round_near_even);
    roundIncrement = 0x40;
    if ( ! roundNearEven && (roundingMode != fd_sf_softfloat_round_near_maxMag) ) {
        roundIncrement =
            (roundingMode
                 == (sign ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max))
                ? 0x7F
                : 0;
    }
    roundBits = sig & 0x7F;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( 0xFD <= (unsigned int) exp ) {
        if ( exp < 0 ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            isTiny =
                (fd_sf_softfloat_detectTininess == fd_sf_softfloat_tininess_beforeRounding)
                    || (exp < -1) || (sig + roundIncrement < 0x80000000);
            sig = fd_sf_softfloat_shiftRightJam32( sig, -exp );
            exp = 0;
            roundBits = sig & 0x7F;
            if ( isTiny && roundBits ) {
                fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_underflow );
            }
        } else if ( (0xFD < exp) || (0x80000000 <= sig + roundIncrement) ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            fd_sf_softfloat_raiseFlags(
                fd_sf_softfloat_flag_overflow | fd_sf_softfloat_flag_inexact );
            uiZ = fd_sf_packToF32UI( sign, 0xFF, 0 ) - ! roundIncrement;
            goto uiZ;
        }
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    sig = (sig + roundIncrement)>>7;
    if ( roundBits ) {
        fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) {
            sig |= 1;
            goto packReturn;
        }
#endif
    }
    sig &= ~(uint_fast32_t) (! (roundBits ^ 0x40) & roundNearEven);
    if ( ! sig ) exp = 0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 packReturn:
    uiZ = fd_sf_packToF32UI( sign, exp, sig );
 uiZ:
    uZ.ui = uiZ;
    return uZ.f;

}


/* Upstream: source/s_roundPackToF64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2017 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>



static inline fd_sf_float64_t
 fd_sf_softfloat_roundPackToF64( bool sign, int_fast16_t exp, uint_fast64_t sig )
{
    uint_fast8_t roundingMode;
    bool roundNearEven;
    uint_fast16_t roundIncrement, roundBits;
    bool isTiny;
    uint_fast64_t uiZ;
    union ui64_f64 uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    roundingMode = fd_sf_softfloat_roundingMode;
    roundNearEven = (roundingMode == fd_sf_softfloat_round_near_even);
    roundIncrement = 0x200;
    if ( ! roundNearEven && (roundingMode != fd_sf_softfloat_round_near_maxMag) ) {
        roundIncrement =
            (roundingMode
                 == (sign ? fd_sf_softfloat_round_min : fd_sf_softfloat_round_max))
                ? 0x3FF
                : 0;
    }
    roundBits = sig & 0x3FF;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if ( 0x7FD <= (uint16_t) exp ) {
        if ( exp < 0 ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            isTiny =
                (fd_sf_softfloat_detectTininess == fd_sf_softfloat_tininess_beforeRounding)
                    || (exp < -1)
                    || (sig + roundIncrement < UINT64_C( 0x8000000000000000 ));
            sig = fd_sf_softfloat_shiftRightJam64( sig, -exp );
            exp = 0;
            roundBits = sig & 0x3FF;
            if ( isTiny && roundBits ) {
                fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_underflow );
            }
        } else if (
            (0x7FD < exp)
                || (UINT64_C( 0x8000000000000000 ) <= sig + roundIncrement)
        ) {
            /*----------------------------------------------------------------
            *----------------------------------------------------------------*/
            fd_sf_softfloat_raiseFlags(
                fd_sf_softfloat_flag_overflow | fd_sf_softfloat_flag_inexact );
            uiZ = fd_sf_packToF64UI( sign, 0x7FF, 0 ) - ! roundIncrement;
            goto uiZ;
        }
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    sig = (sig + roundIncrement)>>10;
    if ( roundBits ) {
        fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) {
            sig |= 1;
            goto packReturn;
        }
#endif
    }
    sig &= ~(uint_fast64_t) (! (roundBits ^ 0x200) & roundNearEven);
    if ( ! sig ) exp = 0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 packReturn:
    uiZ = fd_sf_packToF64UI( sign, exp, sig );
 uiZ:
    uZ.ui = uiZ;
    return uZ.f;

}


/* Upstream: source/s_roundToI32.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline int_fast32_t
 fd_sf_softfloat_roundToI32(
     bool sign, uint_fast64_t sig, uint_fast8_t roundingMode, bool exact )
{
    uint_fast16_t roundIncrement, roundBits;
    uint_fast32_t sig32;
    union { uint32_t ui; int32_t i; } uZ;
    int_fast32_t z;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    roundIncrement = 0x800;
    if (
        (roundingMode != fd_sf_softfloat_round_near_maxMag)
            && (roundingMode != fd_sf_softfloat_round_near_even)
    ) {
        roundIncrement = 0;
        if (
            sign
                ? (roundingMode == fd_sf_softfloat_round_min)
#ifdef SOFTFLOAT_ROUND_ODD
                      || (roundingMode == fd_sf_softfloat_round_odd)
#endif
                : (roundingMode == fd_sf_softfloat_round_max)
        ) {
            roundIncrement = 0xFFF;
        }
    }
    roundBits = sig & 0xFFF;
    sig += roundIncrement;
    if ( sig & UINT64_C( 0xFFFFF00000000000 ) ) goto invalid;
    sig32 = sig>>12;
    if (
        (roundBits == 0x800) && (roundingMode == fd_sf_softfloat_round_near_even)
    ) {
        sig32 &= ~(uint_fast32_t) 1;
    }
    uZ.ui = sign ? -sig32 : sig32;
    z = uZ.i;
    if ( z && ((z < 0) ^ sign) ) goto invalid;
    if ( roundBits ) {
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) z |= 1;
#endif
        if ( exact ) fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
    }
    return z;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 invalid:
    fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    return sign ? fd_sf_i32_fromNegOverflow : fd_sf_i32_fromPosOverflow;

}


/* Upstream: source/s_roundToI64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline int_fast64_t
 fd_sf_softfloat_roundToI64(
     bool sign,
     uint_fast64_t sig,
     uint_fast64_t sigExtra,
     uint_fast8_t roundingMode,
     bool exact
 )
{
    union { uint64_t ui; int64_t i; } uZ;
    int_fast64_t z;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    if (
        (roundingMode == fd_sf_softfloat_round_near_maxMag)
            || (roundingMode == fd_sf_softfloat_round_near_even)
    ) {
        if ( UINT64_C( 0x8000000000000000 ) <= sigExtra ) goto increment;
    } else {
        if (
            sigExtra
                && (sign
                        ? (roundingMode == fd_sf_softfloat_round_min)
#ifdef SOFTFLOAT_ROUND_ODD
                              || (roundingMode == fd_sf_softfloat_round_odd)
#endif
                        : (roundingMode == fd_sf_softfloat_round_max))
        ) {
 increment:
            ++sig;
            if ( !sig ) goto invalid;
            if (
                (sigExtra == UINT64_C( 0x8000000000000000 ))
                    && (roundingMode == fd_sf_softfloat_round_near_even)
            ) {
                sig &= ~(uint_fast64_t) 1;
            }
        }
    }
    uZ.ui = sign ? -sig : sig;
    z = uZ.i;
    if ( z && ((z < 0) ^ sign) ) goto invalid;
    if ( sigExtra ) {
#ifdef SOFTFLOAT_ROUND_ODD
        if ( roundingMode == fd_sf_softfloat_round_odd ) z |= 1;
#endif
        if ( exact ) fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_inexact;
    }
    return z;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 invalid:
    fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
    return sign ? fd_sf_i64_fromNegOverflow : fd_sf_i64_fromPosOverflow;

}


/* Upstream: source/s_shiftRightJam128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_shiftRightJam128

static inline struct fd_sf_uint128
 fd_sf_softfloat_shiftRightJam128( uint64_t a64, uint64_t a0, uint_fast32_t dist )
{
    uint_fast8_t u8NegDist;
    struct fd_sf_uint128 z;

    if ( dist < 64 ) {
        u8NegDist = -dist;
        z.v64 = a64>>dist;
        z.v0 =
            a64<<(u8NegDist & 63) | a0>>dist
                | ((uint64_t) (a0<<(u8NegDist & 63)) != 0);
    } else {
        z.v64 = 0;
        z.v0 =
            (dist < 127)
                ? a64>>(dist & 63)
                      | (((a64 & (((uint_fast64_t) 1<<(dist & 63)) - 1)) | a0)
                             != 0)
                : ((a64 | a0) != 0);
    }
    return z;

}

#endif


/* Upstream: source/s_shiftRightJam32.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_shiftRightJam32

static inline uint32_t fd_sf_softfloat_shiftRightJam32( uint32_t a, uint_fast16_t dist )
{

    return
        (dist < 31) ? a>>dist | ((uint32_t) (a<<(-dist & 31)) != 0) : (a != 0);

}

#endif


/* Upstream: source/s_shiftRightJam64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_shiftRightJam64

static inline uint64_t fd_sf_softfloat_shiftRightJam64( uint64_t a, uint_fast32_t dist )
{

    return
        (dist < 63) ? a>>dist | ((uint64_t) (a<<(-dist & 63)) != 0) : (a != 0);

}

#endif


/* Upstream: source/s_shiftRightJam64Extra.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_shiftRightJam64Extra

static inline struct fd_sf_uint64_extra
 fd_sf_softfloat_shiftRightJam64Extra(
     uint64_t a, uint64_t extra, uint_fast32_t dist )
{
    struct fd_sf_uint64_extra z;

    if ( dist < 64 ) {
        z.v = a>>dist;
        z.extra = a<<(-dist & 63);
    } else {
        z.v = 0;
        z.extra = (dist == 64) ? a : (a != 0);
    }
    z.extra |= (extra != 0);
    return z;

}

#endif


/* Upstream: source/s_shortShiftLeft128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_shortShiftLeft128

static inline struct fd_sf_uint128
 fd_sf_softfloat_shortShiftLeft128( uint64_t a64, uint64_t a0, uint_fast8_t dist )
{
    struct fd_sf_uint128 z;

    z.v64 = a64<<dist | a0>>(-dist & 63);
    z.v0 = a0<<dist;
    return z;

}

#endif


/* Upstream: source/s_shortShiftRightJam64.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>

#ifndef fd_sf_softfloat_shortShiftRightJam64

static inline uint64_t fd_sf_softfloat_shortShiftRightJam64( uint64_t a, uint_fast8_t dist )
{

    return a>>dist | ((a & (((uint_fast64_t) 1<<dist) - 1)) != 0);

}

#endif


/* Upstream: source/s_shortShiftRightJam64Extra.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_shortShiftRightJam64Extra

static inline struct fd_sf_uint64_extra
 fd_sf_softfloat_shortShiftRightJam64Extra(
     uint64_t a, uint64_t extra, uint_fast8_t dist )
{
    struct fd_sf_uint64_extra z;

    z.v = a>>dist;
    z.extra = a<<(-dist & 63) | (extra != 0);
    return z;

}

#endif


/* Upstream: source/s_sub128.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>


#ifndef fd_sf_softfloat_sub128

static inline struct fd_sf_uint128
 fd_sf_softfloat_sub128( uint64_t a64, uint64_t a0, uint64_t b64, uint64_t b0 )
{
    struct fd_sf_uint128 z;

    z.v0 = a0 - b0;
    z.v64 = a64 - b64 - (a0 < b0);
    return z;

}

#endif


/* Upstream: source/s_subMagsExtF80.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015 The Regents of the University of
California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdbool.h>
#include <stdint.h>




static inline fd_sf_extFloat80_t
 fd_sf_softfloat_subMagsExtF80(
     uint_fast16_t uiA64,
     uint_fast64_t uiA0,
     uint_fast16_t uiB64,
     uint_fast64_t uiB0,
     bool signZ
 )
{
    int_fast32_t expA;
    uint_fast64_t sigA;
    int_fast32_t expB;
    uint_fast64_t sigB;
    int_fast32_t expDiff;
    uint_fast16_t uiZ64;
    uint_fast64_t uiZ0;
    int_fast32_t expZ;
    uint_fast64_t sigExtra;
    struct fd_sf_uint128 sig128, uiZ;
    union { struct fd_sf_extFloat80M s; fd_sf_extFloat80_t f; } uZ;

    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expA = fd_sf_expExtF80UI64( uiA64 );
    sigA = uiA0;
    expB = fd_sf_expExtF80UI64( uiB64 );
    sigB = uiB0;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expDiff = expA - expB;
    if ( 0 < expDiff ) goto expABigger;
    if ( expDiff < 0 ) goto expBBigger;
    if ( expA == 0x7FFF ) {
        if ( (sigA | sigB) & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) {
            goto propagateNaN;
        }
        fd_sf_softfloat_raiseFlags( fd_sf_softfloat_flag_invalid );
        uiZ64 = fd_sf_defaultNaNExtF80UI64;
        uiZ0  = fd_sf_defaultNaNExtF80UI0;
        goto uiZ;
    }
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
    expZ = expA;
    if ( ! expZ ) expZ = 1;
    sigExtra = 0;
    if ( sigB < sigA ) goto aBigger;
    if ( sigA < sigB ) goto bBigger;
    uiZ64 =
        fd_sf_packToExtF80UI64( (fd_sf_softfloat_roundingMode == fd_sf_softfloat_round_min), 0 );
    uiZ0 = 0;
    goto uiZ;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 expBBigger:
    if ( expB == 0x7FFF ) {
        if ( sigB & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
        uiZ64 = fd_sf_packToExtF80UI64( signZ ^ 1, 0x7FFF );
        uiZ0  = UINT64_C( 0x8000000000000000 );
        goto uiZ;
    }
    if ( ! expA ) {
        ++expDiff;
        sigExtra = 0;
        if ( ! expDiff ) goto newlyAlignedBBigger;
    }
    sig128 = fd_sf_softfloat_shiftRightJam128( sigA, 0, -expDiff );
    sigA = sig128.v64;
    sigExtra = sig128.v0;
 newlyAlignedBBigger:
    expZ = expB;
 bBigger:
    signZ = ! signZ;
    sig128 = fd_sf_softfloat_sub128( sigB, 0, sigA, sigExtra );
    goto normRoundPack;
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 expABigger:
    if ( expA == 0x7FFF ) {
        if ( sigA & UINT64_C( 0x7FFFFFFFFFFFFFFF ) ) goto propagateNaN;
        uiZ64 = uiA64;
        uiZ0  = uiA0;
        goto uiZ;
    }
    if ( ! expB ) {
        --expDiff;
        sigExtra = 0;
        if ( ! expDiff ) goto newlyAlignedABigger;
    }
    sig128 = fd_sf_softfloat_shiftRightJam128( sigB, 0, expDiff );
    sigB = sig128.v64;
    sigExtra = sig128.v0;
 newlyAlignedABigger:
    expZ = expA;
 aBigger:
    sig128 = fd_sf_softfloat_sub128( sigA, 0, sigB, sigExtra );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 normRoundPack:
    return
        fd_sf_softfloat_normRoundPackToExtF80(
            signZ, expZ, sig128.v64, sig128.v0, fd_sf_extF80_roundingPrecision );
    /*------------------------------------------------------------------------
    *------------------------------------------------------------------------*/
 propagateNaN:
    uiZ = fd_sf_softfloat_propagateNaNExtF80UI( uiA64, uiA0, uiB64, uiB0 );
    uiZ64 = uiZ.v64;
    uiZ0  = uiZ.v0;
 uiZ:
    uZ.s.signExp = uiZ64;
    uZ.s.signif  = uiZ0;
    return uZ.f;

}


/* Upstream: source/softfloat_state.c */

/*============================================================================

This C source file is part of the SoftFloat IEEE Floating-Point Arithmetic
Package, Release 3e, by John R. Hauser.

Copyright 2011, 2012, 2013, 2014, 2015, 2016 The Regents of the University of
California.  All Rights Reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions, and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors may
    be used to endorse or promote products derived from this software without
    specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=============================================================================*/

#include <stdint.h>




#ifndef fd_sf_THREAD_LOCAL
#define fd_sf_THREAD_LOCAL
#endif

static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_softfloat_roundingMode = fd_sf_softfloat_round_near_even;
static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_softfloat_detectTininess = fd_sf_init_detectTininess;
static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_softfloat_exceptionFlags = 0;

static fd_sf_THREAD_LOCAL uint_fast8_t fd_sf_extF80_roundingPrecision = 80;


/* Decomp x87 wrapper. */
/* Copyright (c) 2026 V decomp contributors. SPDX-License-Identifier: MIT
 * Explicit x87 bit-pattern operations. No host floating-point arithmetic is
 * used. Status returns newly raised exception flags and the C1 round-up bit;
 * ES/B mark an unmasked exception, which the lifter traps before effects.
 */

typedef struct {
    uint_fast8_t rounding, tininess, flags, precision;
    fd_x87_rounding_info unbounded;
} fd_x87_saved_modes;

static inline fd_x87_saved_modes fd_x87_enter(uint16_t cw) {
    fd_x87_saved_modes old = {
        fd_sf_softfloat_roundingMode, fd_sf_softfloat_detectTininess,
        fd_sf_softfloat_exceptionFlags, fd_sf_extF80_roundingPrecision, fd_x87_unbounded
    };
    static const uint_fast8_t modes[4] = {
        fd_sf_softfloat_round_near_even, fd_sf_softfloat_round_min,
        fd_sf_softfloat_round_max, fd_sf_softfloat_round_minMag
    };
    fd_sf_softfloat_roundingMode = modes[(cw >> 10) & 3];
    fd_sf_softfloat_detectTininess = fd_sf_softfloat_tininess_afterRounding;
    fd_sf_softfloat_exceptionFlags = 0;
    fd_x87_unbounded = (fd_x87_rounding_info){0, 0, 0, 0};
    fd_sf_extF80_roundingPrecision = (cw & 0x300) == 0 ? 32 : (cw & 0x300) == 0x200 ? 64 : 80;
    return old;
}

static inline void fd_x87_leave(fd_x87_saved_modes old) {
    fd_sf_softfloat_roundingMode = old.rounding;
    fd_sf_softfloat_detectTininess = old.tininess;
    fd_sf_softfloat_exceptionFlags = old.flags;
    fd_sf_extF80_roundingPrecision = old.precision;
    fd_x87_unbounded = old.unbounded;
}

static inline uint16_t fd_x87_status(uint_fast8_t flags, uint16_t extra, uint16_t cw) {
    uint16_t status = extra;
    if (flags & fd_sf_softfloat_flag_invalid) status |= 1;
    if (flags & fd_sf_softfloat_flag_infinite) status |= 4;
    if (flags & fd_sf_softfloat_flag_overflow) status |= 8;
    if (flags & fd_sf_softfloat_flag_underflow) status |= 16;
    if (flags & fd_sf_softfloat_flag_inexact) status |= 32;
    if ((status & 63) & ~(cw & 63)) status |= 0x8080;
    return status;
}

static inline fd_sf_extFloat80_t fd_x87_raw(uint64_t sig, uint16_t se) {
    fd_sf_extFloat80_t a;
    a.signif = sig;
    a.signExp = se;
    return a;
}

static inline int fd_x87_unsupported(fd_sf_extFloat80_t a) {
    return (a.signExp & 0x7fff) != 0 && !(a.signif >> 63);
}

static inline int fd_x87_nan(fd_sf_extFloat80_t a) {
    return (a.signExp & 0x7fff) == 0x7fff && (a.signif & UINT64_C(0x7fffffffffffffff));
}

static inline int fd_x87_snan(fd_sf_extFloat80_t a) {
    return fd_x87_nan(a) && !(a.signif & UINT64_C(0x4000000000000000));
}

static inline int fd_x87_denormal(fd_sf_extFloat80_t a) {
    return !(a.signExp & 0x7fff) && a.signif;
}

static inline fd_sf_extFloat80_t fd_x87_canonical(fd_sf_extFloat80_t a) {
    /* Pseudo-denormals have exponent one numerically, but still raise #D
     * in arithmetic. Unsupported unnormal encodings are handled separately. */
    if (!(a.signExp & 0x7fff) && (a.signif >> 63)) a.signExp |= 1;
    return a;
}

static inline uint16_t fd_x87_tag(uint64_t sig, uint16_t se) {
    if (!(se & 0x7fff) && !sig) return 1;
    if ((se & 0x7fff) == 0 || (se & 0x7fff) == 0x7fff || !(sig >> 63)) return 2;
    return 0;
}

static inline int fd_x87_equal_bits(fd_sf_extFloat80_t a, fd_sf_extFloat80_t b) {
    return a.signif == b.signif && a.signExp == b.signExp;
}

static inline fd_sf_extFloat80_t fd_x87_scale(fd_sf_extFloat80_t a, fd_sf_extFloat80_t b) {
    if (fd_x87_nan(a) || fd_x87_nan(b)) return fd_sf_extF80_add(a, b);
    const unsigned ae = a.signExp & 0x7fff, be = b.signExp & 0x7fff;
    const bool sign = (a.signExp >> 15) != 0;
    if (be == 0x7fff) {
        if ((!a.signif && !(b.signExp >> 15)) || (ae == 0x7fff && (b.signExp >> 15))) {
            fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_invalid;
            return fd_x87_raw(UINT64_C(0xc000000000000000), 0xffff);
        }
        if (ae == 0x7fff || !a.signif) return a;
        return b.signExp >> 15 ? fd_x87_raw(0, a.signExp & 0x8000) : fd_x87_raw(UINT64_C(0x8000000000000000), (a.signExp & 0x8000) | 0x7fff);
    }
    if (ae == 0x7fff || !a.signif) return a;
    int scale = 0;
    if (be >= 0x3fff) {
        scale = be >= 0x400f ? 65536 : (int)(b.signif >> (63 - (be - 0x3fff)));
        if (b.signExp >> 15) scale = -scale;
    }
    int exp = (int)ae;
    uint64_t sig = a.signif;
    if (!exp) {
        unsigned shift = fd_sf_softfloat_countLeadingZeros64(sig);
        sig <<= shift;
        exp = 1 - (int)shift;
    }
    /* FSCALE changes the exponent at full ext80 precision, irrespective of PC. */
    return fd_sf_softfloat_roundPackToExtF80(sign, exp + scale, sig, 0, 80);
}

static inline fd_sf_extFloat80_t fd_x87_remainder(int nearest, fd_sf_extFloat80_t a,
                                                fd_sf_extFloat80_t b, uint16_t *cc) {
    *cc = 0;
    if (fd_x87_nan(a) || fd_x87_nan(b)) return fd_sf_extF80_add(a, b);
    int ae = a.signExp & 0x7fff, be = b.signExp & 0x7fff;
    const bool sign = (a.signExp >> 15) != 0;
    if (ae == 0x7fff || !b.signif) {
        fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_invalid;
        return fd_x87_raw(UINT64_C(0xc000000000000000), 0xffff);
    }
    if (be == 0x7fff || !a.signif) return a;
    uint64_t numerator = a.signif, divisor = b.signif;
    if (!ae) { unsigned n = fd_sf_softfloat_countLeadingZeros64(numerator); numerator <<= n; ae = 1 - (int)n; }
    if (!be) { unsigned n = fd_sf_softfloat_countLeadingZeros64(divisor); divisor <<= n; be = 1 - (int)n; }
    const int difference = ae - be;
    uint64_t remainder, quotient = 0;
    int base = be;
    bool negative = sign;
    if (difference < 0) {
        if (!nearest || difference < -1 || numerator <= divisor) return a;
        /* The quotient is one; numerator/2 is above half the divisor. Keep
         * the extra low bit by subtracting in the dividend's exponent. */
        remainder = divisor - numerator;
        remainder += divisor;
        base = ae;
        quotient = 1;
        negative = !sign;
    } else {
        const int steps = difference >= 64 ? 32 : difference;
        remainder = numerator;
        unsigned carry = 0;
        for (int i = steps; i >= 0; --i) {
            quotient <<= 1;
            if (carry || remainder >= divisor) { remainder -= divisor; quotient |= 1; }
            if (i) { carry = (unsigned)(remainder >> 63); remainder <<= 1; }
        }
        if (difference >= 64) {
            /* Intel permits an implementation-dependent reduction of 32..63
             * exponent bits. Choose 32 and expose C2 until completion. */
            *cc = 0x400;
            base = ae - 32;
        } else if (nearest) {
            const uint64_t twice = remainder << 1;
            if ((remainder >> 63) || twice > divisor || (twice == divisor && (quotient & 1))) {
                remainder = divisor - remainder;
                quotient++;
                negative = !sign;
            }
        }
    }
    if (!(*cc & 0x400)) {
        *cc = (uint16_t)(((quotient & 4) << 6) | ((quotient & 2) << 13) | ((quotient & 1) << 9));
    }
    if (!remainder) return fd_x87_raw(0, (uint16_t)(sign ? 0x8000 : 0));
    unsigned shift = fd_sf_softfloat_countLeadingZeros64(remainder);
    return fd_sf_softfloat_roundPackToExtF80(negative, base - (int)shift, remainder << shift, 0, 80);
}

static inline fd_sf_extFloat80_t fd_x87_arithmetic(int op, fd_sf_extFloat80_t a, fd_sf_extFloat80_t b) {
    switch (op) {
    case 1: return fd_sf_extF80_add(a, b);
    case 2: return fd_sf_extF80_sub(a, b);
    case 3: return fd_sf_extF80_mul(a, b);
    case 4: return fd_sf_extF80_div(a, b);
    case 5: return fd_sf_extF80_sqrt(a);
    case 7: return fd_x87_scale(a, b);
    default: return fd_sf_extF80_roundToInt(a, fd_sf_softfloat_roundingMode, true);
    }
}

static inline int fd_x87_store_tiny(fd_sf_extFloat80_t a, int bits) {
    int exp = a.signExp & 0x7fff;
    if (!a.signif || exp == 0x7fff) return 0;
    if (!exp) {
        const unsigned shift = fd_sf_softfloat_countLeadingZeros64(a.signif);
        a.signif <<= shift;
        exp = 1 - (int)shift;
    }
    a.signExp = (a.signExp & 0x8000) | 0x3fff;
    const uint_fast8_t flags = fd_sf_softfloat_exceptionFlags;
    const int carry = bits == 32 ? (int)((fd_sf_extF80_to_f32(a).v >> 23) & 255) - 127
                                : (int)((fd_sf_extF80_to_f64(a).v >> 52) & 2047) - 1023;
    fd_sf_softfloat_exceptionFlags = flags;
    return exp + carry < (bits == 32 ? 0x3f81 : 0x3c01);
}

/* Return 0 for an unknown operation or unsupported reserved control mode.
 * Callers may not substitute an execution oracle for this failure. */
static inline int fd_x87_eval(const char *name, const uint64_t *args, size_t argc, uint64_t *out) {
    int op = 0;
    if (!strcmp(name, "x87_classify") && argc == 2) {
        out[0] = fd_x87_tag(args[0], (uint16_t)args[1]);
        return 1;
    }
    if (!strcmp(name, "x87_add")) op = 1;
    else if (!strcmp(name, "x87_sub")) op = 2;
    else if (!strcmp(name, "x87_mul")) op = 3;
    else if (!strcmp(name, "x87_div")) op = 4;
    else if (!strcmp(name, "x87_sqrt")) op = 5;
    else if (!strcmp(name, "x87_round")) op = 6;
    else if (!strcmp(name, "x87_scale")) op = 7;
    else if (!strcmp(name, "x87_prem")) op = 8;
    else if (!strcmp(name, "x87_prem1")) op = 9;
    if (op) {
        const int binary = op <= 4 || op >= 7;
        if (argc != (binary ? 5 : 3)) return 0;
        const uint16_t cw = (uint16_t)args[argc - 1];
        if (op <= 5 && (cw & 0x300) == 0x100) return 0;
        fd_x87_saved_modes saved = fd_x87_enter(cw);
        fd_sf_extFloat80_t a = fd_x87_raw(args[0], (uint16_t)args[1]);
        fd_sf_extFloat80_t b = binary ? fd_x87_raw(args[2], (uint16_t)args[3]) : fd_x87_raw(0, 0);
        uint16_t extra = 0;
        fd_sf_extFloat80_t result;
        if (fd_x87_unsupported(a) || fd_x87_unsupported(b)) {
            fd_sf_softfloat_exceptionFlags = fd_sf_softfloat_flag_invalid;
            result = fd_x87_raw(UINT64_C(0xc000000000000000), 0xffff);
        } else {
            if (!fd_x87_nan(a) && !fd_x87_nan(b) && (fd_x87_denormal(a) || fd_x87_denormal(b))) extra |= 2;
            a = fd_x87_canonical(a);
            b = fd_x87_canonical(b);
            if (op >= 8) {
                uint16_t conditions;
                result = fd_x87_remainder(op == 9, a, b, &conditions);
                extra |= conditions;
            } else result = fd_x87_arithmetic(op, a, b);
            uint_fast8_t flags = fd_sf_softfloat_exceptionFlags;
            const fd_x87_rounding_info unbounded = fd_x87_unbounded;
            if (flags & (fd_sf_softfloat_flag_invalid | fd_sf_softfloat_flag_infinite)) extra &= (uint16_t)~2;
            if ((flags & fd_sf_softfloat_flag_inexact) && !(flags & fd_sf_softfloat_flag_invalid)) {
                fd_sf_softfloat_roundingMode = fd_sf_softfloat_round_minMag;
                const fd_sf_extFloat80_t chopped = fd_x87_arithmetic(op, a, b);
                if (!fd_x87_equal_bits(result, chopped)) extra |= 0x200;
                fd_sf_softfloat_exceptionFlags = flags;
            }
            if (op <= 5 || op == 7) {
                const int trap_underflow = unbounded.tiny && !(cw & 16);
                const int trap_overflow = unbounded.overflow && !(cw & 8);
                if (trap_underflow || trap_overflow) {
                    flags &= (uint_fast8_t)~fd_sf_softfloat_flag_inexact;
                    flags |= trap_underflow ? fd_sf_softfloat_flag_underflow : fd_sf_softfloat_flag_overflow;
                    if (unbounded.inexact) flags |= fd_sf_softfloat_flag_inexact;
                    extra = (extra & (uint16_t)~0x200) | (unbounded.upward ? 0x200 : 0);
                    fd_sf_softfloat_exceptionFlags = flags;
                }
            }
            /* An unmasked denormal operand stops before result exceptions.
             * Invalid and zero-divisor cases above take precedence. */
            if ((extra & 2) && !(cw & 2)) {
                extra &= 2;
                fd_sf_softfloat_exceptionFlags = 0;
            }
        }
        out[0] = result.signif;
        out[1] = result.signExp;
        out[2] = fd_x87_status(fd_sf_softfloat_exceptionFlags, extra, cw);
        fd_x87_leave(saved);
        return 3;
    }
    if (!strncmp(name, "x87_from_", 9) && argc == 2) {
        const uint16_t cw = (uint16_t)args[1];
        fd_x87_saved_modes saved = fd_x87_enter(cw);
        fd_sf_extFloat80_t result;
        uint16_t extra = 0;
        if (!strcmp(name, "x87_from_f32")) {
            fd_sf_float32_t value = { (uint32_t)args[0] };
            if (!(value.v & 0x7f800000) && (value.v & 0x7fffff)) extra = 2;
            result = fd_sf_f32_to_extF80(value);
        } else if (!strcmp(name, "x87_from_f64")) {
            fd_sf_float64_t value = { args[0] };
            if (!(value.v & UINT64_C(0x7ff0000000000000)) && (value.v & UINT64_C(0xfffffffffffff))) extra = 2;
            result = fd_sf_f64_to_extF80(value);
        } else if (!strcmp(name, "x87_from_i16")) result = fd_sf_i64_to_extF80((int16_t)args[0]);
        else if (!strcmp(name, "x87_from_i32")) result = fd_sf_i64_to_extF80((int32_t)args[0]);
        else if (!strcmp(name, "x87_from_i64")) result = fd_sf_i64_to_extF80((int64_t)args[0]);
        else { fd_x87_leave(saved); return 0; }
        out[0] = result.signif;
        out[1] = result.signExp;
        out[2] = fd_x87_status(fd_sf_softfloat_exceptionFlags, extra, cw);
        fd_x87_leave(saved);
        return 3;
    }
    if ((!strncmp(name, "x87_to_", 7) || !strncmp(name, "x87_trunc_", 10)) && argc == 3) {
        const uint16_t cw = (uint16_t)args[2];
        fd_x87_saved_modes saved = fd_x87_enter(cw);
        fd_sf_extFloat80_t raw = fd_x87_raw(args[0], (uint16_t)args[1]);
        const int unsupported = fd_x87_unsupported(raw);
        fd_sf_extFloat80_t a = unsupported ? fd_x87_raw(UINT64_C(0xc000000000000000), 0xffff) : fd_x87_canonical(raw);
        const int truncating = !strncmp(name, "x87_trunc_", 10);
        const uint_fast8_t rounding = truncating ? fd_sf_softfloat_round_minMag : fd_sf_softfloat_roundingMode;
        uint64_t result = 0, chopped = 0;
        uint16_t extra = 0;
        uint_fast8_t flags = 0;
        if (!strcmp(name, "x87_to_f32")) {
            result = fd_sf_extF80_to_f32(a).v;
            flags = fd_sf_softfloat_exceptionFlags;
            fd_sf_softfloat_roundingMode = fd_sf_softfloat_round_minMag;
            chopped = fd_sf_extF80_to_f32(a).v;
        } else if (!strcmp(name, "x87_to_f64")) {
            result = fd_sf_extF80_to_f64(a).v;
            flags = fd_sf_softfloat_exceptionFlags;
            fd_sf_softfloat_roundingMode = fd_sf_softfloat_round_minMag;
            chopped = fd_sf_extF80_to_f64(a).v;
        } else {
            unsigned width;
            if (!strcmp(name, "x87_to_i16") || !strcmp(name, "x87_trunc_i16")) width = 16;
            else if (!strcmp(name, "x87_to_i32") || !strcmp(name, "x87_trunc_i32")) width = 32;
            else if (!strcmp(name, "x87_to_i64") || !strcmp(name, "x87_trunc_i64")) width = 64;
            else { fd_x87_leave(saved); return 0; }
            if (width == 64) {
                result = (uint64_t)fd_sf_extF80_to_i64(a, rounding, true);
                flags = fd_sf_softfloat_exceptionFlags;
                chopped = (uint64_t)fd_sf_extF80_to_i64(a, fd_sf_softfloat_round_minMag, true);
            } else {
                const int_fast32_t integer = fd_sf_extF80_to_i32(a, rounding, true);
                flags = fd_sf_softfloat_exceptionFlags;
                result = (uint32_t)integer;
                chopped = (uint32_t)fd_sf_extF80_to_i32(a, fd_sf_softfloat_round_minMag, true);
                if (width == 16) {
                    if ((flags & fd_sf_softfloat_flag_invalid) || integer < -32768 || integer > 32767) {
                        flags = fd_sf_softfloat_flag_invalid;
                        result = 0x8000;
                    } else { result &= 0xffff; chopped &= 0xffff; }
                }
            }
        }
        if (unsupported) flags = fd_sf_softfloat_flag_invalid;
        if ((flags & fd_sf_softfloat_flag_inexact) && !(flags & fd_sf_softfloat_flag_invalid) && result != chopped) extra |= 0x200;
        if (!unsupported && (!strcmp(name, "x87_to_f32") || !strcmp(name, "x87_to_f64"))) {
            fd_sf_softfloat_roundingMode = rounding;
            const int tiny = !(cw & 16) && fd_x87_store_tiny(a, !strcmp(name, "x87_to_f32") ? 32 : 64);
            if (tiny) flags |= fd_sf_softfloat_flag_underflow;
            if (tiny || ((flags & fd_sf_softfloat_flag_overflow) && !(cw & 8))) {
                /* An unmasked floating store leaves memory untouched and
                 * reports no precision exception or C1 rounding indication. */
                flags &= (uint_fast8_t)~fd_sf_softfloat_flag_inexact;
                extra &= (uint16_t)~0x200;
            }
        }
        out[0] = result;
        out[1] = fd_x87_status(flags, extra, cw);
        fd_x87_leave(saved);
        return 2;
    }
    if (!strcmp(name, "x87_compare") && argc == 6) {
        const uint16_t cw = (uint16_t)args[4];
        fd_x87_saved_modes saved = fd_x87_enter(cw);
        fd_sf_extFloat80_t a = fd_x87_raw(args[0], (uint16_t)args[1]);
        fd_sf_extFloat80_t b = fd_x87_raw(args[2], (uint16_t)args[3]);
        uint16_t extra = 0;
        if (fd_x87_unsupported(a) || fd_x87_unsupported(b) || fd_x87_nan(a) || fd_x87_nan(b)) {
            out[0] = 0x4500;
            if (fd_x87_unsupported(a) || fd_x87_unsupported(b) || !args[5] || fd_x87_snan(a) || fd_x87_snan(b)) fd_sf_softfloat_exceptionFlags |= fd_sf_softfloat_flag_invalid;
        } else {
            if (fd_x87_denormal(a) || fd_x87_denormal(b)) extra = 2;
            a = fd_x87_canonical(a);
            b = fd_x87_canonical(b);
            out[0] = fd_sf_extF80_eq(a, b) ? 0x4000 : fd_sf_extF80_lt_quiet(a, b) ? 0x100 : 0;
        }
        out[1] = fd_x87_status(fd_sf_softfloat_exceptionFlags, extra, cw);
        fd_x87_leave(saved);
        return 2;
    }
    return 0;
}

static inline uint64_t fd_x87_value(const char *name, unsigned index, unsigned argc, ...) {
    if (argc > 6) abort();
    uint64_t args[6], out[3];
    va_list ap;
    va_start(ap, argc);
    for (unsigned i = 0; i < argc; ++i) args[i] = va_arg(ap, uint64_t);
    va_end(ap);
    const int count = fd_x87_eval(name, args, argc, out);
    if (count <= 0 || index >= (unsigned)count) abort();
    return out[index];
}

#undef fd_sf_INIT_UINTM4
#undef fd_sf_INLINE
#undef fd_sf_INLINE_LEVEL
#undef fd_sf_LITTLEENDIAN
#undef fd_sf_SOFTFLOAT_FAST_INT64
#undef fd_sf_THREAD_LOCAL
#undef fd_sf_defaultNaNExtF80UI0
#undef fd_sf_defaultNaNExtF80UI64
#undef fd_sf_defaultNaNF128UI0
#undef fd_sf_defaultNaNF128UI32
#undef fd_sf_defaultNaNF128UI64
#undef fd_sf_defaultNaNF128UI96
#undef fd_sf_defaultNaNF16UI
#undef fd_sf_defaultNaNF32UI
#undef fd_sf_defaultNaNF64UI
#undef fd_sf_expBF16UI
#undef fd_sf_expExtF80UI64
#undef fd_sf_expF128UI64
#undef fd_sf_expF128UI96
#undef fd_sf_expF16UI
#undef fd_sf_expF32UI
#undef fd_sf_expF64UI
#undef fd_sf_fracBF16UI
#undef fd_sf_fracF128UI64
#undef fd_sf_fracF128UI96
#undef fd_sf_fracF16UI
#undef fd_sf_fracF32UI
#undef fd_sf_fracF64UI
#undef fd_sf_i32_fromNaN
#undef fd_sf_i32_fromNegOverflow
#undef fd_sf_i32_fromPosOverflow
#undef fd_sf_i64_fromNaN
#undef fd_sf_i64_fromNegOverflow
#undef fd_sf_i64_fromPosOverflow
#undef fd_sf_indexMultiword
#undef fd_sf_indexMultiwordHi
#undef fd_sf_indexMultiwordHiBut
#undef fd_sf_indexMultiwordLo
#undef fd_sf_indexMultiwordLoBut
#undef fd_sf_indexWord
#undef fd_sf_indexWordHi
#undef fd_sf_indexWordLo
#undef fd_sf_init_detectTininess
#undef fd_sf_internals_h
#undef fd_sf_isNaNBF16UI
#undef fd_sf_isNaNExtF80UI
#undef fd_sf_isNaNF128UI
#undef fd_sf_isNaNF16UI
#undef fd_sf_isNaNF32UI
#undef fd_sf_isNaNF64UI
#undef fd_sf_packToBF16UI
#undef fd_sf_packToExtF80UI64
#undef fd_sf_packToF128UI64
#undef fd_sf_packToF128UI96
#undef fd_sf_packToF16UI
#undef fd_sf_packToF32UI
#undef fd_sf_packToF64UI
#undef fd_sf_primitiveTypes_h
#undef fd_sf_primitives_h
#undef fd_sf_signBF16UI
#undef fd_sf_signExtF80UI64
#undef fd_sf_signF128UI64
#undef fd_sf_signF128UI96
#undef fd_sf_signF16UI
#undef fd_sf_signF32UI
#undef fd_sf_signF64UI
#undef fd_sf_softfloat_add128M
#undef fd_sf_softfloat_add160M
#undef fd_sf_softfloat_add96M
#undef fd_sf_softfloat_addComplCarry96M
#undef fd_sf_softfloat_approxRecip32_1
#undef fd_sf_softfloat_h
#undef fd_sf_softfloat_isSigNaNExtF80UI
#undef fd_sf_softfloat_isSigNaNF128UI
#undef fd_sf_softfloat_isSigNaNF16UI
#undef fd_sf_softfloat_isSigNaNF32UI
#undef fd_sf_softfloat_isSigNaNF64UI
#undef fd_sf_softfloat_negX128M
#undef fd_sf_softfloat_negX160M
#undef fd_sf_softfloat_negX256M
#undef fd_sf_softfloat_negX96M
#undef fd_sf_softfloat_remStep128MBy32
#undef fd_sf_softfloat_remStep160MBy32
#undef fd_sf_softfloat_remStep96MBy32
#undef fd_sf_softfloat_shiftLeft128M
#undef fd_sf_softfloat_shiftLeft160M
#undef fd_sf_softfloat_shiftLeft96M
#undef fd_sf_softfloat_shiftRight96M
#undef fd_sf_softfloat_shiftRightJam128M
#undef fd_sf_softfloat_shiftRightJam160M
#undef fd_sf_softfloat_shiftRightJam96M
#undef fd_sf_softfloat_shortShiftLeft128M
#undef fd_sf_softfloat_shortShiftLeft160M
#undef fd_sf_softfloat_shortShiftLeft96M
#undef fd_sf_softfloat_shortShiftRight128M
#undef fd_sf_softfloat_shortShiftRight160M
#undef fd_sf_softfloat_shortShiftRightJam160M
#undef fd_sf_softfloat_sub128M
#undef fd_sf_softfloat_sub160M
#undef fd_sf_softfloat_sub1X160M
#undef fd_sf_softfloat_sub1X96M
#undef fd_sf_softfloat_sub96M
#undef fd_sf_softfloat_types_h
#undef fd_sf_specialize_h
#undef fd_sf_ui32_fromNaN
#undef fd_sf_ui32_fromNegOverflow
#undef fd_sf_ui32_fromPosOverflow
#undef fd_sf_ui64_fromNaN
#undef fd_sf_ui64_fromNegOverflow
#undef fd_sf_ui64_fromPosOverflow
#undef fd_sf_wordIncr
#endif /* FD_X87_RUNTIME_H */
