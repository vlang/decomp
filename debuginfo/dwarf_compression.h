// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#include <zlib.h>

static int fd_inflate_debug(uint8_t *output, uint32_t size,
                            const uint8_t *input, uint32_t length) {
    uLongf written = (uLongf)size + 1;
    uLong consumed = length;
    return uncompress2(output, &written, input, &consumed) == Z_OK
        && written == size && consumed == length;
}
