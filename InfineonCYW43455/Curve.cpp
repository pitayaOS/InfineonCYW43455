// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Curve.cpp
//  InfineonCYW43455
//

#include "Curve.hpp"
#include "Crypto.hpp"

namespace cyw::curve {

namespace {

__extension__ typedef unsigned __int128 Wide;

constexpr uint64_t kP[4] = { 0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001 };
constexpr uint64_t kQ[4] = { 0xf3b9cac2fc632551, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000 };
constexpr uint64_t kQLess1[4] = { 0xf3b9cac2fc632550, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000 };
constexpr Coordinate kSquare = { { 0x0000000000000003, 0xfffffffbffffffff, 0xfffffffffffffffe, 0x00000004fffffffd } }; // 2^512 mod p
constexpr Coordinate kOne = { { 0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe } };    // 2^256 mod p
constexpr Coordinate kZero = {};
constexpr Coordinate kPlainB = { { 0x3bce3c3e27d2604b, 0x651d06b0cc53b0f6, 0xb3ebbd55769886bc, 0x5ac635d8aa3a93e7 } };

#pragma mark - Words

/// All ones for 1, 0 for 0. The compiler may not see that there are only two, or it could make a branch of it.
uint64_t maskOf(uint64_t bit)
{
    __asm__("" : "+r"(bit));
    return 0 - bit;
}

uint64_t isZero(const uint64_t a[4])
{
    const uint64_t any = a[0] | a[1] | a[2] | a[3];
    return maskOf(1 ^ ((any | (0 - any)) >> 63));
}

/// a - b; returns 1 if b was greater.
uint64_t subtract(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t borrow = 0;
    for (unsigned i = 0; i < 4; i++) {
        const Wide d = Wide(a[i]) - b[i] - borrow;
        out[i] = uint64_t(d);
        borrow = uint64_t(d >> 64) & 1;
    }
    return borrow;
}

/// a + b; returns the 257th bit.
uint64_t sum(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t carry = 0;
    for (unsigned i = 0; i < 4; i++) {
        const Wide s = Wide(a[i]) + b[i] + carry;
        out[i] = uint64_t(s);
        carry = uint64_t(s >> 64);
    }
    return carry;
}

void choose(uint64_t to[4], const uint64_t from[4], uint64_t mask)
{
    for (unsigned i = 0; i < 4; i++) {
        to[i] ^= (to[i] ^ from[i]) & mask;
    }
}

/// Brings a number with the 257th bit `high`, below 2m, under m.
void reduce(uint64_t a[4], uint64_t high, const uint64_t m[4])
{
    uint64_t less[4];
    const uint64_t borrow = subtract(less, a, m);
    choose(a, less, maskOf(high | (borrow ^ 1)));
}

void load(const uint8_t in[32], uint64_t out[4])
{
    for (unsigned i = 0; i < 4; i++) {
        out[i] = 0;
        for (unsigned j = 0; j < 8; j++) {
            out[i] = out[i] << 8 | in[8 * (3 - i) + j];
        }
    }
}

void store(const uint64_t in[4], uint8_t out[32])
{
    for (unsigned i = 0; i < 32; i++) {
        out[i] = uint8_t(in[3 - i / 8] >> (56 - 8 * (i % 8)));
    }
}

#pragma mark - Below p

Coordinate operator+(const Coordinate &a, const Coordinate &b)
{
    Coordinate r;
    const uint64_t high = sum(r.w, a.w, b.w);
    reduce(r.w, high, kP);
    return r;
}

Coordinate operator-(const Coordinate &a, const Coordinate &b)
{
    Coordinate r;
    uint64_t more[4];
    const uint64_t borrow = subtract(r.w, a.w, b.w);
    sum(more, r.w, kP);
    choose(r.w, more, maskOf(borrow));
    return r;
}

/// a * b / 2^256 mod p. One of the two may be any number of 256 bits.
Coordinate operator*(const Coordinate &a, const Coordinate &b)
{
    uint64_t t[6] = {};
    for (unsigned i = 0; i < 4; i++) {
        uint64_t carry = 0;
        for (unsigned j = 0; j < 4; j++) {
            const Wide v = Wide(a.w[j]) * b.w[i] + t[j] + carry;
            t[j] = uint64_t(v);
            carry = uint64_t(v >> 64);
        }
        Wide v = Wide(t[4]) + carry;
        t[4] = uint64_t(v);
        t[5] = uint64_t(v >> 64);
        const uint64_t k = t[0]; // times -1/p mod 2^64, which is 1
        v = Wide(k) * kP[0] + t[0];
        carry = uint64_t(v >> 64);
        for (unsigned j = 1; j < 4; j++) {
            v = Wide(k) * kP[j] + t[j] + carry;
            t[j - 1] = uint64_t(v);
            carry = uint64_t(v >> 64);
        }
        v = Wide(t[4]) + carry;
        t[3] = uint64_t(v);
        t[4] = t[5] + uint64_t(v >> 64);
    }
    Coordinate r = { { t[0], t[1], t[2], t[3] } };
    reduce(r.w, t[4], kP);
    return r;
}

/// The powers are the same for everyone, so they may be seen; the number may not.
Coordinate power(const Coordinate &a, const uint64_t by[4])
{
    Coordinate r = kOne;
    for (unsigned i = 256; i-- > 0;) {
        r = r * r;
        if ((by[i / 64] >> (i % 64) & 1) != 0) {
            r = r * a;
        }
    }
    return r;
}

/// 1/a, and 0 for 0.
Coordinate inverse(const Coordinate &a)
{
    static constexpr uint64_t by[4] = { 0xfffffffffffffffd, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001 }; // p - 2
    return power(a, by);
}

/// The root of a, if there is one: p is 3 mod 4.
Coordinate root(const Coordinate &a)
{
    static constexpr uint64_t by[4] = { 0x0000000000000000, 0x0000000040000000, 0x4000000000000000, 0x3fffffffc0000000 }; // (p + 1) / 4
    return power(a, by);
}

uint64_t areEqual(const Coordinate &a, const Coordinate &b)
{
    const uint64_t d[4] = { a.w[0] ^ b.w[0], a.w[1] ^ b.w[1], a.w[2] ^ b.w[2], a.w[3] ^ b.w[3] };
    return isZero(d);
}

Coordinate fromPlain(const uint64_t in[4])
{
    return Coordinate { { in[0], in[1], in[2], in[3] } } * kSquare;
}

Coordinate toPlain(const Coordinate &a)
{
    return a * Coordinate { { 1, 0, 0, 0 } };
}

Coordinate small(uint64_t number)
{
    const uint64_t in[4] = { number, 0, 0, 0 };
    return fromPlain(in);
}

Coordinate curveB() { return fromPlain(kPlainB.w); }

/// x^3 - 3x + b
Coordinate rightSide(const Coordinate &x)
{
    return x * x * x - (x + x + x) + curveB();
}

/// `y`, or p - y: the one whose lowest bit is `odd`.
Coordinate withSign(const Coordinate &y, uint64_t odd)
{
    Coordinate r = y;
    const Coordinate other = kZero - y;
    choose(r.w, other.w, maskOf((toPlain(y).w[0] ^ odd) & 1));
    return r;
}

} // namespace

#pragma mark - Below q

bool readScalar(const uint8_t in[32], Scalar &out)
{
    load(in, out.w);
    uint64_t rest[4];
    static constexpr uint64_t two[4] = { 2, 0, 0, 0 };
    const uint64_t below = subtract(rest, out.w, kQ), tooSmall = subtract(rest, out.w, two);
    wipe(rest, sizeof(rest));
    return (below & (tooSmall ^ 1)) != 0; // that it is no good may be seen: then another one is taken
}

void writeScalar(const Scalar &in, uint8_t out[32]) { store(in.w, out); }

Scalar add(const Scalar &a, const Scalar &b)
{
    Scalar r;
    const uint64_t high = sum(r.w, a.w, b.w);
    reduce(r.w, high, kQ);
    return r;
}

Scalar scalarOfHash(const uint8_t hash[32])
{
    static constexpr uint64_t one[4] = { 1, 0, 0, 0 };
    Scalar r;
    load(hash, r.w);
    reduce(r.w, 0, kQLess1); // once is enough: 2^256 is less than twice that
    sum(r.w, r.w, one);
    return r;
}

#pragma mark - Points

/// For any two points, equal ones and infinity too (Renes, Costello, Batina: "Complete addition formulas for prime order elliptic curves",
/// algorithm 4, for a = -3).
Point add(const Point &a, const Point &b)
{
    const Coordinate curve = curveB();
    Coordinate t0 = a.x * b.x, t1 = a.y * b.y, t2 = a.z * b.z;
    Coordinate t3 = (a.x + a.y) * (b.x + b.y) - (t0 + t1);
    Coordinate t4 = (a.y + a.z) * (b.y + b.z) - (t1 + t2);
    Coordinate y = (a.x + a.z) * (b.x + b.z) - (t0 + t2);
    Coordinate x = y - curve * t2;
    x = x + (x + x);
    Coordinate z = t1 - x;
    x = t1 + x;
    y = curve * y;
    t2 = t2 + t2 + t2;
    y = y - t2 - t0;
    y = y + y + y;
    t0 = t0 + t0 + t0 - t2;
    t1 = t4 * y;
    t2 = t0 * y;
    return { t3 * x - t1, x * z + t2, t4 * z + t3 * t0 };
}

Point negative(const Point &a) { return { a.x, kZero - a.y, a.z }; }

void take(Point &to, const Point &from, uint64_t mask)
{
    choose(to.x.w, from.x.w, mask);
    choose(to.y.w, from.y.w, mask);
    choose(to.z.w, from.z.w, mask);
}

/// Four bits at a time, and all sixteen multiples are read each time.
Point multiply(const Scalar &by, const Point &point)
{
    static constexpr Point infinity = { kZero, kOne, kZero };
    Point multiples[16];
    multiples[0] = infinity;
    for (unsigned i = 1; i < 16; i++) {
        multiples[i] = add(multiples[i - 1], point);
    }
    Point r = infinity, one;
    for (unsigned i = 64; i-- > 0;) {
        for (unsigned j = 0; j < 4; j++) {
            r = add(r, r);
        }
        const uint64_t digit = by.w[i / 16] >> (4 * (i % 16)) & 15;
        one = infinity;
        for (uint64_t j = 0; j < 16; j++) {
            take(one, multiples[j], maskOf(((digit ^ j) - 1) >> 63));
        }
        r = add(r, one);
    }
    wipe(multiples, sizeof(multiples));
    wipe(&one, sizeof(one));
    return r;
}

bool readPoint(const uint8_t in[64], Point &out)
{
    uint64_t x[4], y[4], rest[4];
    load(in, x);
    load(in + 32, y);
    if (subtract(rest, x, kP) == 0 || subtract(rest, y, kP) == 0) {
        return false;
    }
    out = { fromPlain(x), fromPlain(y), kOne };
    return areEqual(out.y * out.y, rightSide(out.x)) != 0;
}

bool writePoint(const Point &in, uint8_t out[64])
{
    const Coordinate z = inverse(in.z);
    store(toPlain(in.x * z).w, out);
    store(toPlain(in.y * z).w, out + 32);
    return isZero(in.z.w) == 0;
}

Point pointOfHash(const uint8_t hash[48])
{
    // u = the hash mod p. In Montgomery's form, times 2^256 is one more product with the square
    uint8_t top[32] = {};
    memcpy(top + 16, hash, 16);
    uint64_t high[4], low[4];
    load(top, high);
    load(hash + 16, low);
    const Coordinate u = fromPlain(high) * kSquare + fromPlain(low);

    const Coordinate minusZ = small(10), b = curveB(), three = small(3); // z = -10, a = -3
    const Coordinate zu = kZero - minusZ * (u * u);
    const Coordinate m = zu * zu + zu;
    Coordinate x1 = b * inverse(three) * (kOne + inverse(m)); // -b/a (1 + 1/m)
    const Coordinate other = b * inverse(minusZ * three);     // b/(z a), for m = 0
    choose(x1.w, other.w, isZero(m.w));
    const Coordinate x2 = zu * x1, side1 = rightSide(x1), side2 = rightSide(x2);
    // One of the two has a root
    const Coordinate y1 = root(side1), y2 = root(side2);
    const uint64_t second = ~areEqual(y1 * y1, side1);
    Point r = { x1, y1, kOne };
    choose(r.x.w, x2.w, second);
    choose(r.y.w, y2.w, second);
    r.y = withSign(r.y, toPlain(u).w[0] & 1);
    wipe(top, sizeof(top));
    wipe(high, sizeof(high));
    wipe(low, sizeof(low));
    return r;
}

uint64_t pointAt(const uint8_t x[32], uint64_t odd, Point &out)
{
    uint64_t plain[4], rest[4];
    load(x, plain);
    const uint64_t below = maskOf(subtract(rest, plain, kP));
    out.x = fromPlain(plain);
    const Coordinate side = rightSide(out.x), y = root(side);
    out.y = withSign(y, odd & 1);
    out.z = kOne;
    wipe(plain, sizeof(plain));
    wipe(rest, sizeof(rest));
    return below & areEqual(y * y, side);
}

} // namespace cyw::curve
