// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Handshake.cpp
//  InfineonCYW43455
//
//  A frame: version, 3 for "key", the length of what follows; then 95 bytes, and data. Numbers have their upper byte first.
//

#include "Handshake.hpp"
#include "Crypto.hpp"

namespace cyw {

namespace {

constexpr size_t kFixed = 99;
constexpr size_t kKind = 5, kCounter = 9, kNumber = 17, kGroupCounter = 65, kCheck = 81, kDataLength = 97;

// Kinds
constexpr uint32_t kMethod = 7;
constexpr uint32_t kPairwise = 1 << 3;
constexpr uint32_t kInstall = 1 << 6;
constexpr uint32_t kWantsAnswer = 1 << 7;
constexpr uint32_t kSealed = 1 << 8;
constexpr uint32_t kSecure = 1 << 9;
constexpr uint32_t kOdd = 1 << 10 | 1 << 11 | 1 << 13; // an error, a wish, and another protocol: never from an access point to us
constexpr uint32_t kEncrypted = 1 << 12;

constexpr uint8_t kSecurityElement = 48, kSecurityMore = 244;
constexpr size_t kMostData = 512;

void storeBig16(uint8_t *p, uint32_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }

/// The smaller one first.
void putInOrder(Bytes *parts, const uint8_t *a, const uint8_t *b, size_t length)
{
    const bool right = memcmp(a, b, length) < 0;
    parts[0] = { right ? a : b, length };
    parts[1] = { right ? b : a, length };
}

} // namespace

NewKeys::~NewKeys()
{
    wipe(this, sizeof(*this));
}

void Handshake::seal(const Bytes *parts, size_t count, const uint8_t check[16], uint8_t out[16]) const
{
    if (_way != Way::psk) {
        cmacAES(check, parts, count, out);
        return;
    }
    uint8_t full[kSHA1];
    hmacSHA1({ check, 16 }, parts, count, full);
    memcpy(out, full, 16);
}

IOReturn Handshake::begin(const Parties &parties)
{
    if (parties.sameLink) {
        forgetOwn();
    } else {
        forget();
    }
    if (parties.ourElement.length > sizeof(_ourElement) || parties.theirElement.length > sizeof(_theirElement)
        || parties.theirMore.length > sizeof(_theirMore)) {
        return kIOReturnBadArgument;
    }
    memcpy(_key, parties.key, sizeof(_key));
    memcpy(_us, parties.us, sizeof(_us));
    memcpy(_accessPoint, parties.accessPoint, sizeof(_accessPoint));
    _ourLength = parties.ourElement.length;
    _theirLength = parties.theirElement.length;
    memcpy(_ourElement, parties.ourElement.data, _ourLength);
    memcpy(_theirElement, parties.theirElement.data, _theirLength);
    _way = parties.way;
    _theirMoreLength = parties.theirMore.length;
    if (_theirMoreLength != 0) {
        memcpy(_theirMore, parties.theirMore.data, _theirMoreLength);
    }
    _begun = true;
    return kIOReturnSuccess;
}

bool Handshake::setOurElements(Bytes elements)
{
    if (elements.length > sizeof(_ourElement)) {
        return false;
    }
    memcpy(_ourElement, elements.data, elements.length);
    _ourLength = elements.length;
    return true;
}

void Handshake::forget()
{
    forgetOwn();
    wipe(_group, sizeof(_group));
    wipe(_management, sizeof(_management));
    _groupLength = _managementIndex = 0;
}

/// All but the keys for all, which the chip has for as long as the link lasts.
void Handshake::forgetOwn()
{
    wipe(_key, sizeof(_key));
    wipe(_ours, sizeof(_ours));
    wipe(_theirs, sizeof(_theirs));
    wipe(&_next, sizeof(_next));
    wipe(&_current, sizeof(_current));
    _begun = _hasFirst = _hasCurrent = _installed = _hasCounter = false;
}

void Handshake::deriveTraffic(const uint8_t theirs[32])
{
    static const char label[] = "Pairwise key expansion";
    static_assert(sizeof(_next) == 48);
    if (_way != Way::psk) {
        Bytes context[4];
        putInOrder(context, _us, _accessPoint, 6);
        putInOrder(context + 2, _ours, theirs, 32);
        deriveSHA256({ _key, sizeof(_key) }, label, context, 4, reinterpret_cast<uint8_t *>(&_next), sizeof(_next));
        return;
    }
    uint8_t out[3 * kSHA1];
    for (uint8_t i = 0; i < 3; i++) {
        Bytes parts[6] = { { reinterpret_cast<const uint8_t *>(label), sizeof(label) } }; // with its 0, which the standard has there too
        putInOrder(parts + 1, _us, _accessPoint, 6);
        putInOrder(parts + 3, _ours, theirs, 32);
        parts[5] = { &i, 1 };
        hmacSHA1({ _key, sizeof(_key) }, parts, 6, out + kSHA1 * i);
    }
    memcpy(&_next, out, sizeof(_next));
    wipe(out, sizeof(out));
}

void Handshake::writeAnswer(uint8_t *answer, size_t &length, uint32_t kind, const uint8_t counter[8], const uint8_t *number, Bytes data,
    const uint8_t check[16])
{
    length = kFixed + data.length;
    bzero(answer, length);
    answer[0] = 1; // the version that every access point takes
    answer[1] = 3;
    storeBig16(answer + 2, uint32_t(length - 4));
    answer[4] = 2; // WPA2
    storeBig16(answer + kKind, kind | method() | kSealed);
    memcpy(answer + kCounter, counter, 8);
    if (number != nullptr) {
        memcpy(answer + kNumber, number, 32);
    }
    storeBig16(answer + kDataLength, uint32_t(data.length));
    if (data.length != 0) {
        memcpy(answer + kFixed, data.data, data.length);
    }
    uint8_t mark[16]; // over the frame with zeros in the mark's place
    const Bytes all = { answer, length };
    seal(&all, 1, check, mark);
    memcpy(answer + kCheck, mark, sizeof(mark));
}

IOReturn Handshake::take(Bytes frame, uint8_t answer[kMostAnswer], size_t &length, NewKeys &keys)
{
    length = 0;
    if (!_begun || frame.length < kFixed || frame.data[1] != 3 || frame.data[4] != 2) {
        return pass("not a WPA2 key frame");
    }
    // Behind a short frame there can be padding, which is not sealed
    const size_t whole = 4u + loadBig16(frame.data + 2), data = loadBig16(frame.data + kDataLength);
    if (whole > frame.length || whole < kFixed || data > whole - kFixed) {
        return pass("its lengths make no sense");
    }
    frame.length = whole;
    const uint32_t kind = loadBig16(frame.data + kKind);
    if ((kind & kMethod) != method() || (kind & kWantsAnswer) == 0 || (kind & kOdd) != 0) {
        return pass("another method, or not a question to us");
    }
    // Every frame has a higher number than the last that was sealed: what somebody recorded and sends again ends here
    if (_hasCounter && memcmp(frame.data + kCounter, _counter, sizeof(_counter)) <= 0) {
        return pass("an old frame again");
    }
    if ((kind & kSealed) == 0) {
        return (kind & kPairwise) != 0 ? takeFirst(frame.data, answer, length) : pass("a group key without a seal");
    }
    return takeSealed(frame, kind, answer, length, keys);
}

bool Handshake::isFirst(Bytes frame)
{
    return frame.length >= kFixed && frame.data[1] == 3 && (loadBig16(frame.data + kKind) & (kPairwise | kWantsAnswer | kSealed | kOdd)) == (kPairwise | kWantsAnswer);
}

/// Nothing proves yet who sent this one, so it must not touch what is in use.
IOReturn Handshake::takeFirst(const uint8_t *frame, uint8_t *answer, size_t &length)
{
    const uint8_t *theirs = frame + kNumber;
    if (!_hasFirst || _installed) { // a new handshake. One whose first frame only comes again keeps our number
        _platform.random(_ours, sizeof(_ours));
        _installed = false;
        _hasFirst = true;
    }
    memcpy(_theirs, theirs, sizeof(_theirs));
    deriveTraffic(_theirs);
    writeAnswer(answer, length, kPairwise, frame + kCounter, _ours, { _ourElement, _ourLength }, _next.check);
    return pass("1 of 4, answered with 2");
}

IOReturn Handshake::takeSealed(Bytes frame, uint32_t kind, uint8_t *answer, size_t &length, NewKeys &keys)
{
    const bool pairwise = (kind & kPairwise) != 0;
    if (pairwise ? !_hasFirst || (kind & kInstall) == 0 : !_hasCurrent) {
        return pass("a sealed frame before its time");
    }
    const Traffic &traffic = pairwise ? _next : _current;
    static const uint8_t none[16] = {};
    const Bytes parts[3] = { { frame.data, kCheck }, { none, 16 }, frame.from(kCheck + 16) };
    uint8_t mark[16];
    seal(parts, 3, traffic.check, mark);
    if (!same(mark, frame.data + kCheck, sizeof(mark))) {
        return pass("the seal is wrong: another sender or another password"); // somebody else's, or the password is wrong: then the access point gives up, and that tells us
    }
    if (pairwise && !same(frame.data + kNumber, _theirs, sizeof(_theirs))) {
        return pass("3 of 4 of another handshake");
    }
    const size_t wrapped = loadBig16(frame.data + kDataLength);
    uint8_t data[kMostData];
    if ((kind & kEncrypted) == 0 || (kind & kSecure) == 0 || wrapped > sizeof(data)
        || !unwrapKey(traffic.wrap, { frame.data + kFixed, wrapped }, data)) {
        return pass("its keys do not unwrap");
    }
    const IOReturn result = readKeys({ data, wrapped - 8 }, pairwise, keys);
    wipe(data, sizeof(data));
    if (result != kIOReturnSuccess) {
        return result; // readKeys() has said why
    }
    memcpy(_counter, frame.data + kCounter, sizeof(_counter));
    _hasCounter = true;
    memcpy(keys.groupCounter, frame.data + kGroupCounter, sizeof(keys.groupCounter));
    writeAnswer(answer, length, (pairwise ? kPairwise : 0) | kSecure, frame.data + kCounter, nullptr, {}, traffic.check);
    if (pairwise && !_installed) {
        // Only once: a key given to the chip again would start its frame numbers anew, and that breaks the encryption (known as KRACK)
        memcpy(&_current, &_next, sizeof(_current));
        memcpy(keys.own, _next.own, sizeof(keys.own));
        keys.hasOwn = keys.complete = true;
        _hasCurrent = _installed = true;
        return pass("3 of 4, answered with 4: the keys go to the chip");
    }
    return pass(pairwise ? "3 of 4 again, answered with 4" : "a new group key, answered");
}

/// Reads the list of elements that came encrypted.
IOReturn Handshake::readKeys(Bytes data, bool first, NewKeys &keys)
{
    static const uint8_t groupKey[4] = { 0x00, 0x0f, 0xac, 1 }, managementKey[4] = { 0x00, 0x0f, 0xac, 9 };
    bool hasElement = false;
    Bytes key, management, more;
    uint8_t index = 0;
    while (data.length >= 2 && data.length - 2 >= data.data[1]) {
        const Bytes element = { data.data + 2, data.data[1] };
        if (data.data[0] == kSecurityElement && !hasElement) {
            hasElement = true;
            // Else somebody could have told us on the air that the network takes weaker encryption than it does
            if (element.length + 2 != _theirLength || memcmp(data.data, _theirElement, _theirLength) != 0) {
                _remark = "the network's security is not what its beacon says";
                return kIOReturnNotPermitted;
            }
        } else if (data.data[0] == 0xdd && key.length == 0 && element.length > 6 && memcmp(element.data, groupKey, sizeof(groupKey)) == 0) {
            key = element.from(6);
            index = element.data[4] & 3;
        } else if (data.data[0] == 0xdd && management.length == 0 && element.length == 4 + 2 + 6 + 16
            && memcmp(element.data, managementKey, sizeof(managementKey)) == 0) {
            management = element.from(4); // its index, its counter, the key
        } else if (data.data[0] == kSecurityMore && more.length == 0) {
            more = { data.data, 2 + element.length };
        }
        data = data.from(2 + element.length);
    }
    if ((first && !hasElement) || (key.length != 16 && key.length != 32) || index == 0) {
        _remark = "no security element or no usable group key in it";
        return kIOReturnNotPermitted;
    }
    // As above: that it can do hash-to-element, somebody could have taken out of its beacons
    if (first && _way == Way::sae && (more.length != _theirMoreLength || (more.length != 0 && memcmp(more.data, _theirMore, more.length) != 0))) {
        _remark = "the network's security extension is not what its beacon says";
        return kIOReturnNotPermitted;
    }
    const uint8_t managementIndex = management.length != 0 && management.data[1] == 0 ? management.data[0] : 0;
    if ((managementIndex == 4 || managementIndex == 5) // only once, as below
        && (managementIndex != _managementIndex || !same(management.data + 8, _management, sizeof(_management)))) {
        keys.hasManagement = true;
        keys.managementIndex = _managementIndex = managementIndex;
        memcpy(keys.managementCounter, management.data + 2, sizeof(keys.managementCounter));
        memcpy(keys.management, management.data + 8, sizeof(keys.management));
        memcpy(_management, management.data + 8, sizeof(_management));
    }
    if (key.length != _groupLength || index != _groupIndex || !same(key.data, _group, key.length)) { // only once, as above
        keys.groupLength = _groupLength = uint8_t(key.length);
        keys.groupIndex = _groupIndex = index;
        memcpy(keys.group, key.data, key.length);
        memcpy(_group, key.data, key.length);
    }
    return kIOReturnSuccess;
}

} // namespace cyw
