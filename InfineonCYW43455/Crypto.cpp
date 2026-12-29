// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Crypto.cpp
//  InfineonCYW43455
//

#include "Crypto.hpp"

namespace cyw {

bool same(const uint8_t *a, const uint8_t *b, size_t length)
{
    uint8_t different = 0;
    for (size_t i = 0; i < length; i++) {
        different |= a[i] ^ b[i];
    }
    return different == 0;
}

void wipe(void *secret, size_t length)
{
    volatile uint8_t *p = static_cast<uint8_t *>(secret);
    while (length-- > 0) {
        *p++ = 0;
    }
}

namespace {

#pragma mark - SHA

constexpr size_t kBlock = 64;

uint32_t rotate(uint32_t value, unsigned by) { return value << by | value >> (32 - by); }

void storeBig32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++) {
        p[i] = uint8_t(v >> (24 - 8 * i));
    }
}

/// What SHA-1 and SHA-256 have in common: blocks of 64 bytes, and how the last one is filled. `Kind` has mix().
template <typename Kind, unsigned kWords>
class Hash {
public:
    void add(Bytes data)
    {
        for (size_t i = 0; i < data.length; i++) {
            _block[_length++ % kBlock] = data.data[i];
            if (_length % kBlock == 0) {
                static_cast<Kind *>(this)->mix();
            }
        }
    }

    void finish(uint8_t out[4 * kWords])
    {
        const uint64_t bits = _length * 8;
        static const uint8_t end = 0x80, zero = 0;
        add({ &end, 1 });
        while (_length % kBlock != kBlock - 8) {
            add({ &zero, 1 });
        }
        uint8_t length[8];
        storeBig32(length, uint32_t(bits >> 32));
        storeBig32(length + 4, uint32_t(bits));
        add({ length, sizeof(length) });
        for (unsigned i = 0; i < kWords; i++) {
            storeBig32(out + 4 * i, _state[i]);
        }
    }

protected:
    ~Hash()
    {
        wipe(_state, sizeof(_state));
        wipe(_block, sizeof(_block));
    }

    uint32_t _state[kWords];
    uint64_t _length = 0;
    uint8_t _block[kBlock];
};

class SHA1 : public Hash<SHA1, 5> {
public:
    SHA1()
    {
        static constexpr uint32_t start[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
        memcpy(_state, start, sizeof(_state));
    }

    void mix()
    {
        uint32_t w[80];
        for (unsigned i = 0; i < 80; i++) {
            w[i] = i < 16 ? loadBig32(_block + 4 * i) : rotate(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = _state[0], b = _state[1], c = _state[2], d = _state[3], e = _state[4];
        for (unsigned i = 0; i < 80; i++) {
            const uint32_t f = i < 20 ? ((b & c) | (~b & d)) + 0x5a827999
                : i < 40              ? (b ^ c ^ d) + 0x6ed9eba1
                : i < 60              ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
                                      : (b ^ c ^ d) + 0xca62c1d6;
            const uint32_t next = rotate(a, 5) + f + e + w[i];
            e = d;
            d = c;
            c = rotate(b, 30);
            b = a;
            a = next;
        }
        _state[0] += a;
        _state[1] += b;
        _state[2] += c;
        _state[3] += d;
        _state[4] += e;
        wipe(w, sizeof(w));
    }
};

class SHA256 : public Hash<SHA256, 8> {
public:
    SHA256()
    {
        static constexpr uint32_t start[8] = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        };
        memcpy(_state, start, sizeof(_state));
    }

    void mix()
    {
        static constexpr uint32_t constants[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };
        uint32_t w[64], s[8];
        for (unsigned i = 0; i < 64; i++) {
            if (i < 16) {
                w[i] = loadBig32(_block + 4 * i);
            } else {
                const uint32_t a = w[i - 15], b = w[i - 2];
                w[i] = w[i - 16] + (rotate(a, 25) ^ rotate(a, 14) ^ a >> 3) + w[i - 7] + (rotate(b, 15) ^ rotate(b, 13) ^ b >> 10);
            }
        }
        memcpy(s, _state, sizeof(s));
        for (unsigned i = 0; i < 64; i++) {
            const uint32_t a = s[0], e = s[4];
            const uint32_t one = s[7] + (rotate(e, 26) ^ rotate(e, 21) ^ rotate(e, 7)) + ((e & s[5]) ^ (~e & s[6])) + constants[i] + w[i];
            const uint32_t two = (rotate(a, 30) ^ rotate(a, 19) ^ rotate(a, 10)) + ((a & s[1]) ^ (a & s[2]) ^ (s[1] & s[2]));
            memmove(s + 1, s, 7 * sizeof(s[0]));
            s[4] += one;
            s[0] = one + two;
        }
        for (unsigned i = 0; i < 8; i++) {
            _state[i] += s[i];
        }
        wipe(w, sizeof(w));
        wipe(s, sizeof(s));
    }
};

#pragma mark - AES

/// In the field of AES
constexpr uint8_t times(uint8_t a, uint8_t b)
{
    uint8_t product = 0;
    for (; b != 0; b >>= 1) {
        product ^= (b & 1) != 0 ? a : 0;
        a = uint8_t(a << 1 ^ ((a & 0x80) != 0 ? 0x1b : 0));
    }
    return product;
}

/// The substitution and its reverse, worked out by the compiler from their definition.
struct Boxes {
    uint8_t forward[256] = {}, back[256] = {};

    constexpr Boxes()
    {
        // 3 makes every number but 0 as one of its powers, and 0xf6 is its inverse: so `inverse` is always that of `number`
        uint8_t number = 1, inverse = 1;
        for (unsigned i = 0; i < 255; i++) {
            put(number, inverse);
            number = times(number, 3);
            inverse = times(inverse, 0xf6);
        }
        put(0, 0);
    }

    constexpr void put(uint8_t number, uint8_t inverse)
    {
        uint8_t s = 0x63;
        for (unsigned k = 0; k < 5; k++) {
            s ^= uint8_t(inverse << k | inverse >> (8 - k));
        }
        forward[number] = s;
        back[s] = number;
    }
};
constexpr Boxes kBoxes;
static_assert(kBoxes.forward[0x00] == 0x63 && kBoxes.forward[0x53] == 0xed && kBoxes.back[0xed] == 0x53); // the standard's example

class AES128 {
public:
    explicit AES128(const uint8_t key[16])
    {
        memcpy(_keys, key, 16);
        uint8_t round = 1;
        for (unsigned i = 16; i < sizeof(_keys); i += 4) {
            uint8_t t[4];
            memcpy(t, _keys + i - 4, 4);
            if (i % 16 == 0) {
                const uint8_t first = t[0];
                t[0] = kBoxes.forward[t[1]] ^ round;
                t[1] = kBoxes.forward[t[2]];
                t[2] = kBoxes.forward[t[3]];
                t[3] = kBoxes.forward[first];
                round = times(round, 2);
            }
            for (unsigned k = 0; k < 4; k++) {
                _keys[i + k] = _keys[i + k - 16] ^ t[k];
            }
        }
    }
    ~AES128() { wipe(_keys, sizeof(_keys)); }

    void encrypt(uint8_t block[16]) const
    {
        addKey(block, 0);
        for (unsigned round = 1; round <= 10; round++) {
            uint8_t moved[16];
            for (unsigned i = 0; i < 16; i++) { // row r, which is every fourth byte, goes r places to the left
                moved[i] = kBoxes.forward[block[(i + 4 * (i % 4)) % 16]];
            }
            memcpy(block, moved, 16);
            for (unsigned c = 0; round != 10 && c < 16; c += 4) {
                uint8_t *p = block + c;
                const uint8_t a[4] = { p[0], p[1], p[2], p[3] };
                for (unsigned i = 0; i < 4; i++) {
                    p[i] = times(a[i], 2) ^ times(a[(i + 1) % 4], 3) ^ a[(i + 2) % 4] ^ a[(i + 3) % 4];
                }
            }
            addKey(block, round);
        }
    }

    void decrypt(uint8_t block[16]) const
    {
        addKey(block, 10);
        for (unsigned round = 10; round-- > 0;) {
            uint8_t moved[16];
            for (unsigned i = 0; i < 16; i++) { // row r, which is every fourth byte, goes r places to the right
                moved[(i + 4 * (i % 4)) % 16] = kBoxes.back[block[i]];
            }
            memcpy(block, moved, 16);
            addKey(block, round);
            for (unsigned c = 0; round != 0 && c < 16; c += 4) {
                uint8_t *p = block + c;
                const uint8_t a[4] = { p[0], p[1], p[2], p[3] };
                for (unsigned i = 0; i < 4; i++) {
                    p[i] = times(a[i], 14) ^ times(a[(i + 1) % 4], 11) ^ times(a[(i + 2) % 4], 13) ^ times(a[(i + 3) % 4], 9);
                }
            }
        }
    }

private:
    void addKey(uint8_t block[16], unsigned round) const
    {
        for (unsigned i = 0; i < 16; i++) {
            block[i] ^= _keys[16 * round + i];
        }
    }

    uint8_t _keys[176];
};

} // namespace

/// `Hash` has blocks of 64 bytes and `kSize` bytes of result.
template <typename Hash, size_t kSize>
static void hmac(Bytes key, const Bytes *parts, size_t count, uint8_t out[kSize])
{
    uint8_t pad[kBlock] = {};
    if (key.length > kBlock) {
        Hash hash;
        hash.add(key);
        hash.finish(pad);
    } else if (key.length != 0) {
        memcpy(pad, key.data, key.length);
    }
    Hash inner, outer;
    for (uint8_t &b : pad) {
        b ^= 0x36;
    }
    inner.add({ pad, kBlock });
    for (size_t i = 0; i < count; i++) {
        inner.add(parts[i]);
    }
    uint8_t first[kSize]; // not in `out`: that may be the key
    inner.finish(first);
    for (uint8_t &b : pad) {
        b ^= 0x36 ^ 0x5c;
    }
    outer.add({ pad, kBlock });
    outer.add({ first, kSize });
    outer.finish(out);
    wipe(pad, sizeof(pad));
    wipe(first, sizeof(first));
}

void hmacSHA1(Bytes key, const Bytes *parts, size_t count, uint8_t out[kSHA1])
{
    hmac<SHA1, kSHA1>(key, parts, count, out);
}

void hmacSHA256(Bytes key, const Bytes *parts, size_t count, uint8_t out[kSHA256])
{
    hmac<SHA256, kSHA256>(key, parts, count, out);
}

void expandSHA256(const uint8_t key[kSHA256], const char *info, uint8_t *out, size_t length)
{
    uint8_t block[kSHA256];
    for (uint8_t i = 1; length != 0; i++) {
        const Bytes parts[3] = { { block, i == 1 ? 0 : sizeof(block) }, { reinterpret_cast<const uint8_t *>(info), strlen(info) }, { &i, 1 } };
        hmacSHA256({ key, kSHA256 }, parts, 3, block);
        const size_t some = length < sizeof(block) ? length : sizeof(block);
        memcpy(out, block, some);
        out += some;
        length -= some;
    }
    wipe(block, sizeof(block));
}

void deriveSHA256(Bytes key, const char *label, const Bytes *context, size_t count, uint8_t *out, size_t length)
{
    const uint8_t bits[2] = { uint8_t(length * 8), uint8_t(length * 8 >> 8) };
    uint8_t block[kSHA256];
    for (uint8_t i = 1; length != 0; i++) {
        const uint8_t number[2] = { i, 0 };
        Bytes parts[7] = { { number, 2 }, { reinterpret_cast<const uint8_t *>(label), strlen(label) } };
        size_t used = 2;
        for (size_t j = 0; j < count && j < 4; j++) {
            parts[used++] = context[j];
        }
        parts[used++] = { bits, 2 };
        hmacSHA256(key, parts, used, block);
        const size_t some = length < sizeof(block) ? length : sizeof(block);
        memcpy(out, block, some);
        out += some;
        length -= some;
    }
    wipe(block, sizeof(block));
}

void cmacAES(const uint8_t key[16], const Bytes *parts, size_t count, uint8_t out[16])
{
    const AES128 aes(key);
    uint8_t mask[16] = {}, state[16] = {};
    size_t in = 0; // bytes of the last block; it is only encrypted when another byte comes, as the last one is special
    for (size_t p = 0; p < count; p++) {
        for (size_t i = 0; i < parts[p].length; i++) {
            if (in == 16) {
                aes.encrypt(state);
                in = 0;
            }
            state[in++] ^= parts[p].data[i];
        }
    }
    aes.encrypt(mask);
    for (unsigned turn = 0; turn < (in == 16 ? 1 : 2); turn++) { // doubled once for a full last block, twice for one that is not
        const uint8_t top = mask[0] >> 7;
        for (unsigned i = 0; i < 15; i++) {
            mask[i] = uint8_t(mask[i] << 1 | mask[i + 1] >> 7);
        }
        mask[15] = uint8_t(mask[15] << 1) ^ uint8_t(top * 0x87);
    }
    if (in != 16) {
        state[in] ^= 0x80;
    }
    for (unsigned i = 0; i < 16; i++) {
        state[i] ^= mask[i];
    }
    aes.encrypt(state);
    memcpy(out, state, 16);
    wipe(mask, sizeof(mask));
    wipe(state, sizeof(state));
}

bool wrapKey(const uint8_t key[16], Bytes plain, uint8_t *out)
{
    if (plain.length < 16 || plain.length % 8 != 0) {
        return false;
    }
    const AES128 aes(key);
    const size_t parts = plain.length / 8;
    uint8_t block[16];
    memset(block, 0xa6, 8);
    memmove(out + 8, plain.data, plain.length);
    for (size_t step = 1; step <= 6 * parts; step++) {
        uint8_t *part = out + 8 + 8 * ((step - 1) % parts);
        memcpy(block + 8, part, 8);
        aes.encrypt(block);
        for (unsigned i = 0; i < 4; i++) {
            block[7 - i] ^= uint8_t(step >> 8 * i);
        }
        memcpy(part, block + 8, 8);
    }
    memcpy(out, block, 8);
    wipe(block, sizeof(block));
    return true;
}

bool unwrapKey(const uint8_t key[16], Bytes wrapped, uint8_t *out)
{
    if (wrapped.length < 24 || wrapped.length % 8 != 0) {
        return false;
    }
    const AES128 aes(key);
    const size_t parts = wrapped.length / 8 - 1;
    uint8_t block[16]; // the check value, and the part it is mixed with
    memcpy(block, wrapped.data, 8);
    memmove(out, wrapped.data + 8, 8 * parts);
    for (size_t step = 6 * parts; step > 0; step--) {
        uint8_t *part = out + 8 * ((step - 1) % parts);
        for (unsigned i = 0; i < 4; i++) { // a frame never makes more than 32 bits of steps
            block[7 - i] ^= uint8_t(step >> 8 * i);
        }
        memcpy(block + 8, part, 8);
        aes.decrypt(block);
        memcpy(part, block + 8, 8);
    }
    static const uint8_t right[8] = { 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6 };
    const bool ok = same(block, right, sizeof(right));
    if (!ok) {
        wipe(out, 8 * parts);
    }
    wipe(block, sizeof(block));
    return ok;
}

} // namespace cyw
