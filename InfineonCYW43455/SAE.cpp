// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SAE.cpp
//  InfineonCYW43455
//
//  A body: the method (3), the step (1 commit, 2 confirm), the status, 2 bytes each with the lowest first. A commit goes on with the group, the
//  older way's token, the scalar and the element; the newer way's token is an element of its own at the end. A confirm goes on with its
//  number and the seal.
//

#include "SAE.hpp"
#include "Crypto.hpp"

namespace cyw {

using namespace curve;

namespace {

constexpr uint16_t kMethod = 3, kGroup = 19;
constexpr uint16_t kWantsToken = 76, kByHash = 126; // the status of the newer way's commits is 126 and not 0
constexpr size_t kFixed = 6, kNumbers = 96;
constexpr uint16_t kOtherPassword = 15; // "challenge failure"
constexpr uint16_t kLast = 0xffff;       // the number of a confirm from one who is done
constexpr unsigned kMostRepeats = 5;     // of one commit, that we answer
constexpr uint8_t kExtended = 255, kTokenElement = 93;

void storeLittle16(uint8_t *p, uint16_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); }
uint16_t little16(const uint8_t *p) { return uint16_t(p[0] | p[1] << 8); }

void writeHead(uint8_t *out, uint16_t step, uint16_t status)
{
    storeLittle16(out, kMethod);
    storeLittle16(out + 2, step);
    storeLittle16(out + 4, status);
}

/// The curve's intermediate values stay on the stack, and two of them give the key: written over from where the caller's other calls had
/// theirs. begin() and take() need 3.0 KB below them in the kext's build.
__attribute__((noinline)) void clearStack()
{
    uint8_t room[4096];
    wipe(room, sizeof(room));
}

/// Both addresses, the greater one first.
void putInOrder(const uint8_t a[6], const uint8_t b[6], uint8_t out[12])
{
    const bool right = memcmp(a, b, 6) > 0;
    memcpy(out, right ? a : b, 6);
    memcpy(out + 6, right ? b : a, 6);
}

} // namespace

Point passwordPoint(Bytes name, Bytes password, Bytes identifier)
{
    uint8_t seed[kSHA256], hash[48];
    const Bytes parts[2] = { password, identifier };
    hmacSHA256(name, parts, 2, seed);
    expandSHA256(seed, "SAE Hash to Element u1 P1", hash, sizeof(hash));
    const Point first = pointOfHash(hash);
    expandSHA256(seed, "SAE Hash to Element u2 P2", hash, sizeof(hash));
    const Point both = add(first, pointOfHash(hash));
    wipe(seed, sizeof(seed));
    wipe(hash, sizeof(hash));
    return both;
}

bool passwordElement(const Point &point, const uint8_t a[6], const uint8_t b[6], Point &out)
{
    static const uint8_t salt[32] = {};
    uint8_t addresses[12], hash[kSHA256], plain[64];
    putInOrder(a, b, addresses);
    const Bytes all = { addresses, sizeof(addresses) };
    hmacSHA256({ salt, sizeof(salt) }, &all, 1, hash);
    out = multiply(scalarOfHash(hash), point);
    const bool good = writePoint(out, plain);
    wipe(plain, sizeof(plain));
    return good;
}

bool huntElement(Bytes password, const uint8_t a[6], const uint8_t b[6], Point &out)
{
    static constexpr uint8_t prime[32] = { 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint8_t addresses[12], seed[kSHA256], x[kSHA256];
    putInOrder(a, b, addresses);
    uint64_t found = 0;
    out = {};
    // Always all 40, although the first few nearly always have one: the number of tries would tell something about the password (Dragonblood)
    for (uint8_t i = 1; i <= 40; i++) {
        const Bytes parts[2] = { password, { &i, 1 } }, context = { prime, sizeof(prime) };
        hmacSHA256({ addresses, sizeof(addresses) }, parts, 2, seed);
        deriveSHA256({ seed, sizeof(seed) }, "SAE Hunting and Pecking", &context, 1, x, sizeof(x));
        Point point;
        const uint64_t good = pointAt(x, seed[sizeof(seed) - 1] & 1, point);
        curve::take(out, point, good & ~found);
        found |= good;
        wipe(&point, sizeof(point));
    }
    wipe(seed, sizeof(seed));
    wipe(x, sizeof(x));
    return found != 0;
}

void SAE::forget()
{
    wipe(&_element, sizeof(_element));
    wipe(&_secret, sizeof(_secret));
    wipe(_check, sizeof(_check));
    wipe(_key, sizeof(_key));
    wipe(_name, sizeof(_name));
    wipe(_ours, sizeof(_ours));
    wipe(_theirs, sizeof(_theirs));
    _step = Step::none;
    _tokenLength = 0;
    _tokens = _repeats = 0;
    _sent = _heard = _status = 0;
}

IOReturn SAE::end(const char *why)
{
    const uint16_t status = _status; // stays, for the log
    forget();
    _status = status;
    _remark = why;
    return kIOReturnNotPermitted;
}

IOReturn SAE::begin(const Parties &parties)
{
    const IOReturn result = start(parties);
    clearStack();
    return result;
}

__attribute__((noinline)) IOReturn SAE::start(const Parties &parties)
{
    forget();
    if (parties.password.length == 0 || parties.name.length == 0 || parties.name.length > 32) {
        return kIOReturnBadArgument;
    }
    _byHash = parties.byHash;
    bool good;
    if (_byHash) {
        Point point = passwordPoint(parties.name, parties.password, {});
        good = passwordElement(point, parties.us, parties.them, _element);
        wipe(&point, sizeof(point));
    } else {
        good = huntElement(parties.password, parties.us, parties.them, _element);
    }
    // The secret and the mask that hides it. Numbers that are too small or too great are as good as never drawn
    uint8_t bytes[32];
    Scalar mask;
    for (unsigned tries = 0; good; tries++) {
        const auto draw = [&](Scalar &out) {
            for (unsigned i = 0; i < 64; i++) {
                _platform.random(bytes, sizeof(bytes));
                if (readScalar(bytes, out)) {
                    return true;
                }
            }
            return false;
        };
        good = tries < 64 && draw(_secret) && draw(mask);
        if (!good) {
            break;
        }
        if (same(reinterpret_cast<const uint8_t *>(&_secret), reinterpret_cast<const uint8_t *>(&mask), sizeof(mask))) {
            continue; // from a source that repeats itself: anybody could work out both, and then try passwords on our commit
        }
        writeScalar(add(_secret, mask), _ours);
        Scalar checked;
        if (readScalar(_ours, checked)) { // 0 and 1 are not allowed
            break;
        }
    }
    good = good && writePoint(negative(multiply(mask, _element)), _ours + 32);
    wipe(&mask, sizeof(mask));
    wipe(bytes, sizeof(bytes));
    if (!good) {
        forget();
        return kIOReturnError;
    }
    _step = Step::committed;
    return kIOReturnSuccess;
}

size_t SAE::commit(uint8_t *out, size_t room)
{
    const size_t token = _tokenLength == 0 ? 0 : _tokenLength + (_byHash ? 3 : 0), length = kFixed + 2 + kNumbers + token;
    if (_step == Step::none || room < length) {
        return 0;
    }
    writeHead(out, 1, _byHash ? kByHash : 0);
    storeLittle16(out + kFixed, kGroup);
    uint8_t *p = out + kFixed + 2;
    if (!_byHash) {
        memcpy(p, _token, _tokenLength);
        p += _tokenLength;
    }
    memcpy(p, _ours, kNumbers);
    p += kNumbers;
    if (_byHash && _tokenLength != 0) {
        p[0] = kExtended;
        p[1] = uint8_t(1 + _tokenLength);
        p[2] = kTokenElement;
        memcpy(p + 3, _token, _tokenLength);
    }
    return length;
}

size_t SAE::again(uint8_t *out, size_t room)
{
    if (_step == Step::none || _step == Step::committed) {
        return commit(out, room);
    }
    size_t length = 0;
    if (room >= kFixed + 2 + 32) {
        confirm(out, length);
    }
    return length;
}

IOReturn SAE::take(Bytes body, uint8_t answer[kMostFrame], size_t &length)
{
    const IOReturn result = takeFrame(body, answer, length);
    clearStack();
    return result;
}

__attribute__((noinline)) IOReturn SAE::takeFrame(Bytes body, uint8_t *answer, size_t &length)
{
    length = 0;
    if (_step == Step::none || body.length < kFixed || little16(body.data) != kMethod) {
        return pass("not a frame of this exchange");
    }
    const uint16_t step = little16(body.data + 2);
    _status = little16(body.data + 4);
    body = body.from(kFixed);
    if (step == 1) {
        if (_status == kWantsToken) {
            return takeToken(body, answer, length);
        }
        if (_status != (_byHash ? kByHash : 0)) {
            return _step == Step::committed ? end("the access point refuses our commit") : pass("a refusal after its time");
        }
        return takeCommit(body, answer, length);
    }
    if (step == 2) {
        if (_step != Step::confirmed && _step != Step::done) {
            return pass("a confirm that nobody waits for");
        }
        if (_status == 0) {
            return takeConfirm(body, answer, length);
        }
        return _step == Step::done ? pass("a refusal after its time")
            : end(_status == kOtherPassword ? "the access point refuses our confirm: another password" : "the access point refuses our confirm");
    }
    return pass("no such step");
}

/// An access point with much to do wants its token back before it calculates anything.
IOReturn SAE::takeToken(Bytes body, uint8_t *answer, size_t &length)
{
    if (_step != Step::committed || body.length < 2 || little16(body.data) != kGroup) {
        return pass("a token that nobody waits for");
    }
    body = body.from(2);
    if (_byHash && body.length >= 3 && body.data[0] == kExtended && body.data[2] == kTokenElement && body.data[1] >= 1 && body.data[1] <= body.length - 2) {
        body = { body.data + 3, size_t(body.data[1] - 1) };
    } else if (_byHash) {
        return pass("a token without its header");
    }
    if (body.length == 0 || body.length > (_byHash ? 254 : kMostToken)) {
        return pass("a token of no use");
    }
    if (++_tokens > 5) {
        return end("the access point asks for tokens without end");
    }
    memcpy(_token, body.data, body.length);
    _tokenLength = body.length;
    length = commit(answer, kMostFrame);
    return pass("the commit again, with the access point's token");
}

IOReturn SAE::takeCommit(Bytes body, uint8_t *answer, size_t &length)
{
    if (body.length < 2 + kNumbers || little16(body.data) != kGroup) {
        return pass("a commit of another group, or too short");
    }
    const uint8_t *numbers = body.data + 2;
    if (_step != Step::committed) { // our confirm was lost
        if (_step == Step::confirmed && memcmp(numbers, _theirs, kNumbers) == 0) {
            if (++_repeats > kMostRepeats) {
                return pass("the same commit again and again");
            }
            confirm(answer, length);
            return pass("the same commit again, confirmed again");
        }
        return pass("a second commit");
    }
    Scalar theirs, own;
    Point element;
    // Ours sent back would be answered with a seal that proves nothing
    if (memcmp(numbers, _ours, 32) == 0 || memcmp(numbers + 32, _ours + 32, 64) == 0) {
        return pass("our own numbers back");
    }
    if (!readScalar(numbers, theirs) || !readPoint(numbers + 32, element)) {
        return pass("numbers that are not allowed: not on the curve, or out of range");
    }
    uint8_t shared[64], seed[kSHA256], sum[32], both[64];
    if (!writePoint(multiply(_secret, add(multiply(theirs, _element), element)), shared)) {
        wipe(shared, sizeof(shared));
        return pass("numbers that lead to no key");
    }
    memcpy(_theirs, numbers, kNumbers);
    readScalar(_ours, own);
    writeScalar(add(own, theirs), sum);
    static const uint8_t salt[32] = {};
    const Bytes x = { shared, 32 }, context = { sum, sizeof(sum) };
    hmacSHA256({ salt, sizeof(salt) }, &x, 1, seed);
    deriveSHA256({ seed, sizeof(seed) }, "SAE KCK and PMK", &context, 1, both, sizeof(both));
    memcpy(_check, both, 32);
    memcpy(_key, both + 32, 32);
    memcpy(_name, sum, 16);
    wipe(shared, sizeof(shared));
    wipe(seed, sizeof(seed));
    wipe(both, sizeof(both));
    wipe(&_secret, sizeof(_secret));
    wipe(&_element, sizeof(_element));
    _step = Step::confirmed;
    confirm(answer, length);
    return pass("a commit, answered with our confirm");
}

void SAE::confirm(uint8_t *answer, size_t &length)
{
    if (_step == Step::done) {
        _sent = kLast;
    } else if (_sent < kLast - 1) {
        _sent++;
    }
    writeHead(answer, 2, 0);
    storeLittle16(answer + kFixed, _sent);
    seal(answer + kFixed, true, answer + kFixed + 2);
    length = kFixed + 2 + 32;
}

void SAE::seal(const uint8_t number[2], bool ours, uint8_t out[32]) const
{
    const Bytes parts[3] = { { number, 2 }, { ours ? _ours : _theirs, kNumbers }, { ours ? _theirs : _ours, kNumbers } };
    hmacSHA256({ _check, sizeof(_check) }, parts, 3, out);
}

IOReturn SAE::takeConfirm(Bytes body, uint8_t *answer, size_t &length)
{
    if (body.length < 2 + 32) {
        return pass("a confirm that is too short");
    }
    uint8_t right[32];
    seal(body.data, false, right);
    if (!same(right, body.data + 2, sizeof(right))) {
        // Anyone can send one, so it does not end the exchange. With another password the access point refuses ours, or stays silent
        return pass("the seal is wrong: another sender or another password");
    }
    const uint16_t number = little16(body.data);
    if (_step == Step::done) { // it did not get ours. But a number that was there before is only somebody's recording
        if (number <= _heard || number == kLast) {
            return pass("a confirm that was there before");
        }
        _heard = number;
        confirm(answer, length);
        return pass("another confirm, confirmed again");
    }
    _heard = number;
    _step = Step::done;
    return pass("the access point knows the password too");
}

} // namespace cyw
