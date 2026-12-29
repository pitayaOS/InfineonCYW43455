// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Gzip.hpp
//  InfineonCYW43455
//
//  The gzip format (RFC 1952) around deflate's stored blocks (RFC 1951, 3.2.4), which are not compressed: what IOImageLoader's uncompress()
//  takes, as its compress() is only a stub in the kernel. Plain C++, tested on the Mac against zlib.
//

#ifndef Gzip_hpp
#define Gzip_hpp

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace gzip {

constexpr size_t kBlock = 65535;

/// The room that storing `length` bytes takes.
constexpr size_t storedSize(size_t length)
{
    const size_t blocks = length == 0 ? 1 : (length + kBlock - 1) / kBlock;
    return 10 + blocks * 5 + length + 8;
}

/// Writes `in` as a gzip stream into `out`, which has at least storedSize(length) bytes. `crc` is the CRC-32 of `in` (zlib's, as libkern's
/// crc32() gives it). Returns the length written.
inline size_t store(const uint8_t *in, size_t length, uint32_t crc, uint8_t *out)
{
    static const uint8_t header[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3 }; // deflate, no flags, no time, no extra flags, Unix
    size_t at = sizeof(header);
    memcpy(out, header, sizeof(header));
    size_t done = 0;
    do {
        const size_t now = length - done < kBlock ? length - done : kBlock;
        const bool last = done + now == length;
        out[at++] = last ? 1 : 0; // BFINAL, and BTYPE 00: stored; the rest of the byte is padding
        out[at++] = uint8_t(now);
        out[at++] = uint8_t(now >> 8);
        out[at++] = uint8_t(~now);
        out[at++] = uint8_t(~now >> 8);
        memcpy(out + at, in + done, now);
        at += now;
        done += now;
    } while (done < length);
    for (unsigned i = 0; i < 4; i++) {
        out[at + i] = uint8_t(crc >> 8 * i);
        out[at + 4 + i] = uint8_t(uint32_t(length) >> 8 * i);
    }
    return at + 8;
}

} // namespace gzip

#endif /* Gzip_hpp */
