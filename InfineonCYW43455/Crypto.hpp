// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Crypto.hpp
//  InfineonCYW43455
//
//  What the handshakes need, and no more. WPA2: HMAC-SHA1 (FIPS 198-1 and 180-4) and the AES key unwrap with 128 bits (FIPS 197, RFC 3394).
//  WPA3 besides: HMAC-SHA256, HKDF (RFC 5869), 802.11's own key derivation, and AES-CMAC (RFC 4493). The curve is in Curve.hpp. In plain integer code, as a kext must not use the processor's AES and SHA instructions: they live in the FP registers. Only for a few short
//  frames per connection. The chip encrypts the traffic itself.
//

#ifndef Crypto_hpp
#define Crypto_hpp

#include "Platform.hpp"

namespace cyw {

constexpr size_t kSHA1 = 20, kSHA256 = 32;

/// HMAC-SHA1 over the parts, one after the other.
void hmacSHA1(Bytes key, const Bytes *parts, size_t count, uint8_t out[kSHA1]);

/// The same with SHA-256. With a salt as the key it is HKDF's first half too.
void hmacSHA256(Bytes key, const Bytes *parts, size_t count, uint8_t out[kSHA256]);
/// HKDF's second half: `length` bytes, 255 * 32 at most.
void expandSHA256(const uint8_t key[kSHA256], const char *info, uint8_t *out, size_t length);
/// IEEE 802.11-2020, 12.7.1.7.2, KDF-Hash-Length with SHA-256. The context may come in up to 4 parts.
void deriveSHA256(Bytes key, const char *label, const Bytes *context, size_t count, uint8_t *out, size_t length);
/// The seal over the parts, one after the other.
void cmacAES(const uint8_t key[16], const Bytes *parts, size_t count, uint8_t out[16]);

/// Unwraps `wrapped`, a multiple of 8 from 24 bytes up, into 8 bytes less at `out`. False if the key is wrong or the data were changed;
/// `out` is then empty.
bool unwrapKey(const uint8_t key[16], Bytes wrapped, uint8_t *out);
/// RFC 3394's AES key wrap: `plain` (16 bytes or more, a multiple of 8) into `out`, 8 bytes longer. For the model's access point.
bool wrapKey(const uint8_t key[16], Bytes plain, uint8_t *out);

/// Compares in a time that does not tell where the difference is.
bool same(const uint8_t *a, const uint8_t *b, size_t length);

/// Clears a secret, also where the compiler thinks that nobody looks any more.
void wipe(void *secret, size_t length);

} // namespace cyw

#endif /* Crypto_hpp */
