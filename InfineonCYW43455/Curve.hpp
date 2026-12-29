// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Curve.hpp
//  InfineonCYW43455
//
//  The elliptic curve P-256 (NIST SP 800-186), as far as WPA3's password exchange needs it. Everything that touches a secret runs the same
//  instructions and reads the same addresses whatever the secret is: how long a password takes must tell nothing about it. Integers only, as a
//  kext must not use the FP registers.
//

#ifndef Curve_hpp
#define Curve_hpp

#include "Platform.hpp"

namespace cyw::curve {

/// A number below the prime p, times 2^256 mod p (Montgomery's form). The lowest word first.
struct Coordinate {
    uint64_t w[4];
};

/// (x/z, y/z); z is 0 for the point at infinity.
struct Point {
    Coordinate x, y, z;
};

/// A number below the order q of the curve's points.
struct Scalar {
    uint64_t w[4];
};

/// False unless 1 < number < q. Bytes are always with the highest first.
bool readScalar(const uint8_t in[32], Scalar &out);
void writeScalar(const Scalar &in, uint8_t out[32]);
/// a + b mod q.
Scalar add(const Scalar &a, const Scalar &b);
/// The hash mod (q - 1), plus 1.
Scalar scalarOfHash(const uint8_t hash[32]);

Point add(const Point &a, const Point &b);
Point negative(const Point &a);
Point multiply(const Scalar &by, const Point &point);

/// x and y, 32 bytes each. False if one is not below p, or the point is not on the curve.
bool readPoint(const uint8_t in[64], Point &out);
/// False for the point at infinity.
bool writePoint(const Point &in, uint8_t out[64]);

/// The point that belongs to 48 bytes of a hash (IEEE 802.11-2020, 12.4.4.2.3: the simplified SWU map).
Point pointOfHash(const uint8_t hash[48]);
/// The point with this x, and a y that is odd if `odd` is 1 and even if it is 0. All ones if there is one; else 0, and `out` is of no use.
uint64_t pointAt(const uint8_t x[32], uint64_t odd, Point &out);
/// `to` becomes `from` where `mask` is all ones, and stays where it is 0.
void take(Point &to, const Point &from, uint64_t mask);

} // namespace cyw::curve

#endif /* Curve_hpp */
