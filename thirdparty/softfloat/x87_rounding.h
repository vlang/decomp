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
