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
