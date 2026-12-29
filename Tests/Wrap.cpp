// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Wrap.cpp
//  Tests
//
//  AES key wrap, which the model's access point uses for the group key: RFC 3394's own example, and both ways round.
//

#include "Crypto.hpp"
#include "Test.hpp"

#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>

TEST(aes_key_wrap_is_rfc_3394s)
{
    const uint8_t kek[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const uint8_t key[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    const uint8_t expected[24] = { 0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8,
                                   0xfb, 0x5a, 0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5 }; // RFC 3394, 4.1
    uint8_t wrapped[24];
    CHECK(cyw::wrapKey(kek, { key, sizeof(key) }, wrapped) && memcmp(wrapped, expected, 24) == 0);
    uint8_t back[16];
    CHECK(cyw::unwrapKey(kek, { wrapped, sizeof(wrapped) }, back) && memcmp(back, key, 16) == 0);
    CHECK(!cyw::wrapKey(kek, { key, 12 }, wrapped));

    // A group key as long as an RSN key data field holds, against Apple's implementation
    uint8_t data[40];
    for (unsigned i = 0; i < sizeof(data); i++) {
        data[i] = uint8_t(i * 37 + 11);
    }
    uint8_t ours[48], theirs[48];
    size_t length = sizeof(theirs);
    CHECK(cyw::wrapKey(kek, { data, sizeof(data) }, ours));
    CHECK(CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek, sizeof(kek), data, sizeof(data), theirs, &length) == 0);
    CHECK(length == 48 && memcmp(ours, theirs, 48) == 0);
}
