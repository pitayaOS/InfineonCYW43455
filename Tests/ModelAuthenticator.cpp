// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelAuthenticator.cpp
//  Tests
//
//  The model's access point against our client (Handshake.cpp): both must end with the same keys, and bad frames must not count.
//

#include "Crypto.hpp"
#include "Handshake.hpp"
#include "ModelAuthenticator.hpp"
#include "Test.hpp"

#include <cstring>

namespace {

const uint8_t kAccessPoint[6] = { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x02 }, kClient[6] = { 0x02, 0x00, 0x5e, 0x10, 0x9f, 0xfe };
const uint8_t kElement[22] = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };

struct Pair {
    Board board;
    cyw::Handshake client{ board };
    ModelAuthenticator point;
    uint8_t key[32], ours[32], group[16];

    Pair()
    {
        for (unsigned i = 0; i < 32; i++) {
            key[i] = uint8_t(i * 7 + 1);
            ours[i] = uint8_t(0xa0 + i);
        }
        for (unsigned i = 0; i < 16; i++) {
            group[i] = uint8_t(0x30 + i);
        }
        point.begin(key, kAccessPoint, kClient, kElement, sizeof(kElement), ours, group);
        cyw::Handshake::Parties parties = { key, kClient, kAccessPoint, { kElement, sizeof(kElement) }, { kElement, sizeof(kElement) } };
        CHECK(client.begin(parties) == kIOReturnSuccess);
    }
};

} // namespace

TEST(the_model_access_point_and_our_client_agree_on_the_keys)
{
    Pair pair;
    uint8_t frame[ModelAuthenticator::kMostFrame], answer[cyw::Handshake::kMostAnswer];
    size_t length = pair.point.first(frame, sizeof(frame));
    size_t answered = 0;
    cyw::NewKeys keys;
    CHECK(length == 99 && pair.client.take({ frame, length }, answer, answered, keys) == kIOReturnSuccess && answered != 0);
    // The client's answer is a whole EAPOL frame without an Ethernet header; the access point's reply to it is the third message
    length = pair.point.take(answer, answered, frame, sizeof(frame));
    CHECK(length > 99 && !pair.point.done());
    CHECK(frame[9 + 7] == 2); // the third frame counts one more than the first
    CHECK(pair.client.take({ frame, length }, answer, answered, keys) == kIOReturnSuccess && answered != 0);
    // The fourth with a changed bit, or with the first frame's counter, does not end it
    answer[60] ^= 1;
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && !pair.point.done());
    answer[60] ^= 1;
    for (const uint8_t wrong : { uint8_t(1), uint8_t(3) }) { // older, or newer than ours
        answer[16] = wrong;
        CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && !pair.point.done());
    }
    answer[16] = 2;
    CHECK(keys.complete && keys.hasOwn && memcmp(keys.own, pair.point.temporalKey(), 16) == 0);
    CHECK(keys.groupLength == 16 && keys.groupIndex == 1 && memcmp(keys.group, pair.group, 16) == 0);
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && pair.point.done() && pair.point.refused == 3);
}

/// The keys for all, given at the start and renewed: with their places and with the number of the last frame that was sent with them.
TEST(the_model_access_point_renews_the_keys_for_all)
{
    for (const bool newer : { false, true }) {
        Pair pair;
        if (newer) {
            pair.point.asSHA256();
            cyw::Handshake::Parties parties = { pair.key, kClient, kAccessPoint, { kElement, sizeof(kElement) }, { kElement, sizeof(kElement) }, cyw::Handshake::Way::sha256 };
            CHECK(pair.client.begin(parties) == kIOReturnSuccess);
        }
        uint8_t frame[ModelAuthenticator::kMostFrame], answer[cyw::Handshake::kMostAnswer], management[16] = { 1, 2, 3 };
        size_t answered = 0;
        cyw::NewKeys keys;
        const auto say = [&](size_t length) {
            keys = {};
            CHECK(length > 0 && pair.client.take({ frame, length }, answer, answered, keys) == kIOReturnSuccess && answered != 0);
            return pair.point.take(answer, answered, frame, sizeof(frame));
        };
        const auto has = [&](uint8_t place, const std::vector<uint8_t> &number) {
            return keys.groupIndex == place && memcmp(keys.group, pair.group, 16) == 0 && memcmp(keys.groupCounter, number.data(), 6) == 0;
        };
        CHECK(pair.point.renew(frame, sizeof(frame)) == 0); // not before the handshake
        pair.point.withGroup(pair.group, 1, 0x0a0b0c0d0e0f);
        say(say(pair.point.first(frame, sizeof(frame))));
        CHECK(pair.point.done() && has(1, { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a }) && !keys.hasManagement && !pair.point.renewed());
        pair.group[3] ^= 0x55;
        pair.point.withGroup(pair.group, 2, 0x010203);
        pair.point.guarded(management, 5, 9);
        const size_t length = pair.point.renew(frame, sizeof(frame));
        CHECK(!pair.point.renewed() && say(length) == 0 && pair.point.renewed() && has(2, { 3, 2, 1, 0, 0, 0 }) && !keys.hasOwn && !keys.complete);
        CHECK(keys.hasManagement && keys.managementIndex == 5 && memcmp(keys.management, management, 16) == 0 && keys.managementCounter[0] == 9);
        // An answer that does not fit is none
        CHECK(pair.point.renew(frame, sizeof(frame)) != 0 && !pair.point.renewed());
        const unsigned before = pair.point.refused;
        CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && !pair.point.renewed() && pair.point.refused == before + 1);
    }
}

TEST(the_model_access_point_refuses_a_wrong_key_and_damaged_frames)
{
    Pair pair;
    uint8_t frame[ModelAuthenticator::kMostFrame], answer[cyw::Handshake::kMostAnswer];
    size_t length = pair.point.first(frame, sizeof(frame)), answered = 0;
    cyw::NewKeys keys;
    // A client with another key: its check is wrong
    Board board;
    cyw::Handshake other(board);
    uint8_t wrongKey[32] = {};
    cyw::Handshake::Parties parties = { wrongKey, kClient, kAccessPoint, { kElement, sizeof(kElement) }, { kElement, sizeof(kElement) } };
    CHECK(other.begin(parties) == kIOReturnSuccess);
    CHECK(other.take({ frame, length }, answer, answered, keys) == kIOReturnSuccess && answered != 0);
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && pair.point.refused == 1);
    // A good answer with one bit changed, too short, or with the wrong counter
    length = pair.point.first(frame, sizeof(frame));
    CHECK(pair.client.take({ frame, length }, answer, answered, keys) == kIOReturnSuccess);
    answer[50] ^= 1;
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0);
    answer[50] ^= 1;
    CHECK(pair.point.take(answer, 98, frame, sizeof(frame)) == 0);
    answer[16] ^= 1; // the counter's last byte
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0);
    answer[16] ^= 1;
    CHECK(pair.point.refused == 4);
    // A frame like the fourth (secure) before the second: refused, the keys are not known yet
    const size_t secureKind = 5;
    answer[secureKind] |= 0x02;
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && pair.point.refused == 5 && !pair.point.done());
    // ... even when its check is right for keys of zeros, which is what the access point has before it worked them out
    {
        static const uint8_t none[16] = {};
        uint8_t full[cyw::kSHA1], saved[16];
        memcpy(saved, answer + 81, 16);
        memset(answer + 81, 0, 16);
        const cyw::Bytes all = { answer, answered };
        cyw::hmacSHA1({ none, 16 }, &all, 1, full);
        memcpy(answer + 81, full, 16);
        CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) == 0 && !pair.point.done());
        memcpy(answer + 81, saved, 16);
    }
    answer[secureKind] &= uint8_t(~0x02);
    CHECK(pair.point.take(answer, answered, frame, sizeof(frame)) > 99); // the good one still counts
}
