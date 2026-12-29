// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelAuthenticator.cpp
//  InfineonCYW43455
//

#include "ModelAuthenticator.hpp"

#include "Crypto.hpp"

#include <string.h>

namespace {

constexpr size_t kFixed = 99, kKind = 5, kCounter = 9, kNumber = 17, kGroupCounter = 65, kCheck = 81, kDataLength = 97;
constexpr uint16_t kVersion2 = 2, kPairwise = 1 << 3, kInstall = 1 << 6, kAck = 1 << 7, kMic = 1 << 8, kSecure = 1 << 9,
                   kEncrypted = 1 << 12;

void putBig16(uint8_t *at, uint16_t value)
{
    at[0] = uint8_t(value >> 8);
    at[1] = uint8_t(value);
}

uint16_t big16(const uint8_t *at)
{
    return uint16_t(at[0] << 8 | at[1]);
}

} // namespace

/// The 16-byte check over the frame with its check zeroed.
void ModelAuthenticator::seal(const uint8_t key[16], const uint8_t *frame, size_t length, uint8_t out[16]) const
{
    static const uint8_t none[16] = {};
    const cyw::Bytes parts[3] = { { frame, kCheck }, { none, 16 }, { frame + kCheck + 16, length - kCheck - 16 } };
    if (_newer) {
        cyw::cmacAES(key, parts, 3, out);
        return;
    }
    uint8_t full[cyw::kSHA1];
    cyw::hmacSHA1({ key, 16 }, parts, 3, full);
    memcpy(out, full, 16);
}

void ModelAuthenticator::withGroup(const uint8_t group[16], uint8_t place, uint64_t number)
{
    memcpy(_group, group, sizeof(_group));
    _groupPlace = place;
    _groupNumber = number;
}

void ModelAuthenticator::guarded(const uint8_t management[16], uint8_t place, uint8_t number)
{
    _guarded = true;
    memcpy(_management, management, sizeof(_management));
    _managementPlace = place;
    _managementNumber = number;
}

void ModelAuthenticator::begin(const uint8_t key[32], const uint8_t accessPoint[6], const uint8_t client[6], const uint8_t *element,
    size_t elementLength, const uint8_t ourNumber[32], const uint8_t group[16])
{
    memcpy(_key, key, 32);
    memcpy(_accessPoint, accessPoint, 6);
    memcpy(_client, client, 6);
    _elementLength = elementLength < sizeof(_element) ? elementLength : sizeof(_element);
    memcpy(_element, element, _elementLength);
    memcpy(_ours, ourNumber, 32);
    withGroup(group, 1, 0);
    _counter++;
    _derived = _done = _contradicted = _renewed = _newer = _guarded = false;
    _method = kVersion2;
    _clientsLength = 0;
    refused = 0;
}

void ModelAuthenticator::associated(const uint8_t *elements, size_t length)
{
    _clientsLength = length < sizeof(_clients) ? length : sizeof(_clients);
    memcpy(_clients, elements, _clientsLength);
}

size_t ModelAuthenticator::write(uint8_t *out, size_t room, uint16_t kind, const uint8_t *data, size_t dataLength)
{
    const size_t length = kFixed + dataLength;
    if (room < length) {
        return 0;
    }
    memset(out, 0, kFixed);
    out[0] = 2; // 802.1X-2004
    out[1] = 3; // a key
    putBig16(out + 2, uint16_t(length - 4));
    out[4] = 2; // RSN
    putBig16(out + kKind, (kind & ~7) | _method);
    putBig16(out + 7, 16); // CCMP's key length
    for (unsigned i = 0; i < 8; i++) {
        out[kCounter + i] = uint8_t(_counter >> (56 - 8 * i));
    }
    if (kind & kPairwise) {
        memcpy(out + kNumber, _ours, 32);
    }
    for (unsigned i = 0; i < 6 && (kind & kEncrypted) != 0; i++) { // lowest byte first
        out[kGroupCounter + i] = uint8_t(_groupNumber >> 8 * i);
    }
    putBig16(out + kDataLength, uint16_t(dataLength));
    if (dataLength != 0) {
        memcpy(out + kFixed, data, dataLength);
    }
    if (kind & kMic) {
        uint8_t mark[16];
        seal(_traffic, out, length, mark);
        memcpy(out + kCheck, mark, sizeof(mark));
    }
    return length;
}

size_t ModelAuthenticator::first(uint8_t *out, size_t room)
{
    return write(out, room, kVersion2 | kPairwise | kAck, nullptr, 0);
}

/// The element if there is one, the group key in a GTK KDE and the one for management frames in an IGTK KDE, padded and wrapped with the KEK.
size_t ModelAuthenticator::writeKeys(uint8_t *out, size_t room, uint16_t kind, const uint8_t *element, size_t elementLength)
{
    uint8_t plain[104] = {};
    size_t used = 0;
    const uint8_t group[] = { 0xdd, 22, 0x00, 0x0f, 0xac, 0x01, _groupPlace, 0x00 };
    const uint8_t management[] = { 0xdd, 28, 0x00, 0x0f, 0xac, 0x09, _managementPlace, 0, _managementNumber, 0, 0, 0, 0, 0 }; // its place, and the number of the last frame
    if (elementLength + sizeof(group) + 16 + (_guarded ? sizeof(management) + 16 : 0) + 8 > sizeof(plain)) {
        return 0;
    }
    if (elementLength != 0) {
        memcpy(plain, element, elementLength);
        used += elementLength;
    }
    memcpy(plain + used, group, sizeof(group));
    memcpy(plain + used + sizeof(group), _group, 16);
    used += sizeof(group) + 16;
    if (_guarded) {
        memcpy(plain + used, management, sizeof(management));
        memcpy(plain + used + sizeof(management), _management, 16);
        used += sizeof(management) + 16;
    }
    if (used % 8 != 0) {
        plain[used] = 0xdd; // the padding: 0xdd, then zeros
        used = (used + 8) & ~size_t(7);
    }
    uint8_t wrapped[sizeof(plain) + 8];
    cyw::wrapKey(_traffic + 16, { plain, used }, wrapped);
    cyw::wipe(plain, sizeof(plain));
    _counter++;
    return write(out, room, kind | kVersion2 | kAck | kMic | kSecure | kEncrypted, wrapped, used + 8);
}

size_t ModelAuthenticator::renew(uint8_t *out, size_t room)
{
    _renewed = false;
    return _done ? writeKeys(out, room, 0, nullptr, 0) : 0;
}

size_t ModelAuthenticator::take(const uint8_t *frame, size_t length, uint8_t *out, size_t room)
{
    if (length < kFixed || frame[1] != 3 || frame[4] != 2 || kFixed + big16(frame + kDataLength) > length) {
        refused++;
        return 0;
    }
    const uint16_t kind = big16(frame + kKind);
    uint64_t counter = 0;
    for (unsigned i = 0; i < 8; i++) {
        counter = counter << 8 | frame[kCounter + i];
    }
    if ((kind & (kMic | kAck | 7)) != (kMic | _method) || counter != _counter) {
        refused++;
        return 0;
    }
    if ((kind & kPairwise) == 0) { // the answer to a new group key
        uint8_t mine[16];
        seal(_traffic, frame, length, mine);
        if (!_done || (kind & kSecure) == 0 || !cyw::same(mine, frame + kCheck, 16)) {
            refused++;
            return 0;
        }
        _renewed = true;
        return 0;
    }
    if ((kind & kSecure) == 0) {
        // The second: the client's number gives the keys, which its check must prove (PRF-384, "Pairwise key expansion")
        const uint8_t *theirs = frame + kNumber;
        const bool apFirst = memcmp(_accessPoint, _client, 6) < 0, oursFirst = memcmp(_ours, theirs, 32) < 0;
        uint8_t data[6 + 6 + 32 + 32];
        memcpy(data, apFirst ? _accessPoint : _client, 6);
        memcpy(data + 6, apFirst ? _client : _accessPoint, 6);
        memcpy(data + 12, oursFirst ? _ours : theirs, 32);
        memcpy(data + 44, oursFirst ? theirs : _ours, 32);
        static const char kLabel[] = "Pairwise key expansion"; // with its 0
        uint8_t traffic[3 * cyw::kSHA1];
        if (_newer) {
            const cyw::Bytes context = { data, sizeof(data) };
            cyw::deriveSHA256({ _key, 32 }, kLabel, &context, 1, traffic, 48);
        }
        for (uint8_t i = 0; !_newer && i < 3; i++) {
            const cyw::Bytes parts[3] = { { reinterpret_cast<const uint8_t *>(kLabel), sizeof(kLabel) }, { data, sizeof(data) }, { &i, 1 } };
            cyw::hmacSHA1({ _key, 32 }, parts, 3, traffic + i * cyw::kSHA1);
        }
        uint8_t mine[16];
        seal(traffic, frame, length, mine);
        if (!cyw::same(mine, frame + kCheck, 16)) {
            cyw::wipe(traffic, sizeof(traffic));
            refused++;
            return 0; // keys from a frame that is not proven are not kept
        }
        const size_t given = big16(frame + kDataLength);
        if (_clientsLength != 0 && (given != _clientsLength || memcmp(frame + kFixed, _clients, given) != 0)) {
            cyw::wipe(traffic, sizeof(traffic));
            _contradicted = true;
            refused++;
            return 0;
        }
        memcpy(_traffic, traffic, 48);
        cyw::wipe(traffic, sizeof(traffic));
        _derived = true;
        // The third: our element, and the keys for all
        return writeKeys(out, room, kPairwise | kInstall, _element, _elementLength);
    }
    // The fourth: its check proves that the client installed the keys
    uint8_t mine[16];
    if (!_derived) {
        refused++;
        return 0;
    }
    seal(_traffic, frame, length, mine);
    if (!cyw::same(mine, frame + kCheck, 16)) {
        refused++;
        return 0;
    }
    _done = true;
    return 0;
}
