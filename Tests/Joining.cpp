// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Joining.cpp
//  Tests
//
//  The handshake against an access point written from the standard and with Apple's CommonCrypto, so that both sides share no code but
//  AES-CMAC for WPA3, which CommonCrypto does not offer and SAE.cpp checks against RFC 4493.
//

#include "Crypto.hpp"
#include "Gzip.hpp"
#include "Handshake.hpp"
#include "Commands.hpp"
#include "Supplicant.hpp"
#include "Test.hpp"

#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>
#include <zlib.h>

using namespace cyw;

namespace {

Data hex(const std::string &text)
{
    Data out;
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        out.push_back(uint8_t(std::stoul(text.substr(i, 2), nullptr, 16)));
    }
    return out;
}

Bytes lent(const Data &data) { return { data.data(), data.size() }; }

Data operator+(Data a, const Data &b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

Data hmac(const Data &key, const Data &text)
{
    Data out(CC_SHA1_DIGEST_LENGTH);
    CCHmac(kCCHmacAlgSHA1, key.data(), key.size(), text.data(), text.size(), out.data());
    return out;
}

Data hmac256(const Data &key, const Data &text)
{
    Data out(CC_SHA256_DIGEST_LENGTH);
    CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), text.data(), text.size(), out.data());
    return out;
}

/// Which way the access point and the client below go: the tests of the handshake run with both.
bool asWPA3 = false;

const Data kUs = hex("02005e109ffe"), kThem = hex("02005e770001");
const Data kOurs = hex("30140100000fac040100000fac040100000fac020000");
const Data kTheirs = hex("30140100000fac020100000fac040100000fac020c00"); // TKIP for all, as in older networks

/// An access point's side.
struct AccessPoint {
    bool sae = asWPA3;
    Data key = Data(32), number = Data(32, 0x5a), theirNumber, check, wrap, own, element = kTheirs, expected = kOurs;
    Data group = hex("000102030405060708090a0b0c0d0e0f");
    Data sent = hex("a1a2a3a4a5a6"); // the number of the last frame with the group's key, lowest byte first
    Data management, more; // 802.11w's key; the RSN extension
    uint8_t groupIndex = 1;
    uint16_t managementIndex = 4;
    uint64_t counter = 0;

    AccessPoint()
    {
        for (size_t i = 0; i < key.size(); i++) {
            key[i] = uint8_t(0x30 + i);
        }
    }

    /// `kind` as WPA2 has it, with a 2 at its end for the method; WPA3 has 0 there.
    Data frame(uint16_t kind, const Data &number, const Data &data, bool sealed)
    {
        if (sae && (kind & 7) == 2) {
            kind -= 2;
        }
        counter++;
        Data f = { 2, 3, 0, uint8_t(95 + data.size()), 2, uint8_t(kind >> 8), uint8_t(kind), 0, 16 };
        for (int i = 7; i >= 0; i--) {
            f.push_back(uint8_t(counter >> 8 * i));
        }
        f = f + number;
        f.resize(65);
        f = f + sent;
        f.resize(97);
        f = f + Data{ uint8_t(data.size() >> 8), uint8_t(data.size()) } + data;
        f[2] = uint8_t((95 + data.size()) >> 8);
        return sealed ? seal(f) : f;
    }

    Data markOf(const Data &f) const
    {
        if (!sae) {
            return hmac(check, f);
        }
        Data out(16);
        const Bytes all = lent(f);
        cmacAES(check.data(), &all, 1, out.data()); // ours, but checked with RFC 4493's examples: CommonCrypto keeps its own to itself
        return out;
    }

    Data seal(Data f) const
    {
        std::fill_n(f.begin() + 81, 16, 0);
        const Data mark = markOf(f);
        std::copy_n(mark.begin(), 16, f.begin() + 81);
        return f;
    }

    Data first() { return frame(0x008a, number, {}, false); }

    /// Reads the second frame. False if its seal does not fit: another password.
    bool takeSecond(Data f)
    {
        CHECK(f.size() == 99 + kOurs.size() && f[1] == 3 && f[4] == 2 && f[5] == 0x01 && f[6] == (sae ? 0x08 : 0x0a) && f[7] == 0 && f[8] == 0);
        CHECK(f[2] == 0 && f[3] == f.size() - 4 && f[97] == 0 && f[98] == kOurs.size());
        CHECK(Data(f.begin() + 99, f.end()) == expected);
        CHECK(f[16] == uint8_t(counter));
        theirNumber = Data(f.begin() + 17, f.begin() + 49);
        Data text;
        for (const char c : std::string("Pairwise key expansion")) {
            text.push_back(uint8_t(c));
        }
        const Data parties = std::min(kUs, kThem) + std::max(kUs, kThem) + std::min(number, theirNumber) + std::max(number, theirNumber);
        Data all;
        if (sae) {
            text = text + parties + Data{ 0x80, 0x01 }; // 384 bits
            all = hmac256(key, Data{ 1, 0 } + text) + hmac256(key, Data{ 2, 0 } + text);
        } else {
            text.push_back(0);
            text = text + parties;
            all = hmac(key, text + Data{ 0 }) + hmac(key, text + Data{ 1 }) + hmac(key, text + Data{ 2 });
        }
        check = Data(all.begin(), all.begin() + 16);
        wrap = Data(all.begin() + 16, all.begin() + 32);
        own = Data(all.begin() + 32, all.begin() + 48);
        return isSealed(f);
    }

    bool isSealed(Data f) const
    {
        const Data mark(f.begin() + 81, f.begin() + 97);
        std::fill_n(f.begin() + 81, 16, 0);
        const Data right = markOf(f);
        return std::equal(mark.begin(), mark.end(), right.begin());
    }

    Data groupElement() const { return Data{ 0xdd, uint8_t(6 + group.size()), 0x00, 0x0f, 0xac, 1, groupIndex, 0 } + group; }

    Data wrapped(Data data) const
    {
        if (data.size() % 8 != 0 || data.size() < 16) {
            data.push_back(0xdd);
            data.resize(std::max<size_t>(16, roundUp(data.size(), 8)));
        }
        size_t size = data.size() + 8;
        Data out(size);
        CHECK(CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, wrap.data(), wrap.size(), data.data(), data.size(), out.data(), &size) == 0);
        return out;
    }

    Data managementElement() const { return management.empty() ? Data() : Data{ 0xdd, uint8_t(12 + management.size()), 0x00, 0x0f, 0xac, 9, uint8_t(managementIndex), uint8_t(managementIndex >> 8) } + hex("b1b2b3b4b5b6") + management; }
    Data third(uint16_t kind = 0x13ca) { return frame(kind, number, wrapped(element + groupElement() + managementElement() + more), true); }
    Data newGroup() { return frame(0x1382, Data(32), wrapped(groupElement() + managementElement()), true); }

    /// The fourth frame, or the answer to a new group key.
    bool takeLast(const Data &f, bool pairwise) const
    {
        return f.size() == 99 && f[5] == 0x03 && f[6] == (pairwise ? 0x0a : 0x02) - (sae ? 2 : 0) && f[16] == uint8_t(counter) && f[97] == 0 && f[98] == 0 && isSealed(f);
    }
};

struct Client {
    Client() { begin(); }
    void begin(const Data &more = {})
    {
        const Handshake::Way way = asWPA3 ? Handshake::Way::sae : Handshake::Way::psk;
        OK(handshake.begin({ point.key.data(), kUs.data(), kThem.data(), lent(kOurs), lent(kTheirs), way, lent(more) }));
    }

    /// The answer to a frame, from a copy that ends where the frame ends.
    Data take(const Data &frame)
    {
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[frame.size()]);
        std::copy(frame.begin(), frame.end(), exact.get());
        uint8_t answer[Handshake::kMostAnswer];
        size_t length = 1;
        keys = {};
        result = handshake.take({ exact.get(), frame.size() }, answer, length, keys);
        CHECK(result == kIOReturnSuccess || length == 0);
        return Data(answer, answer + length);
    }
    void join()
    {
        CHECK(point.takeSecond(take(point.first())));
        CHECK(point.takeLast(take(point.third()), true));
        CHECK(keys.complete);
    }

    Board board;
    AccessPoint point;
    Handshake handshake{ board };
    NewKeys keys;
    IOReturn result = kIOReturnSuccess;
};

bool is(const uint8_t *key, const Data &wanted) { return std::equal(wanted.begin(), wanted.end(), key); }

} // namespace

/// The examples of RFC 2202 and RFC 3394, and many lengths against CommonCrypto.
TEST(the_ciphers_are_right)
{
    uint8_t out[kSHA1];
    const auto check = [&](const Data &key, const Data &text) {
        const Bytes parts[2] = { { text.data(), text.size() / 3 }, lent(text).from(text.size() / 3) };
        hmacSHA1(lent(key), parts, 2, out);
        return Data(out, out + sizeof(out));
    };
    CHECK(check(Data(20, 0x0b), hex("4869205468657265")) == hex("b617318655057264e28bc0b6fb378c8ef146be00"));
    CHECK(check(Data(80, 0xaa), Data(1, 'T')) == hmac(Data(80, 0xaa), Data(1, 'T')));
    for (size_t i = 0; i < 300; i++) {
        const Data key = noise(i % 90), text = noise(i);
        CHECK(check(key, text) == hmac(key, text));
    }
    const Data key = hex("000102030405060708090a0b0c0d0e0f");
    Data wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
    uint8_t plain[256];
    CHECK(unwrapKey(key.data(), lent(wrapped), plain) && is(plain, hex("00112233445566778899aabbccddeeff")));
    for (size_t i = 0; i < wrapped.size(); i++) {
        wrapped[i] ^= 1;
        CHECK(!unwrapKey(key.data(), lent(wrapped), plain) && is(plain, Data(16)));
        wrapped[i] ^= 1;
    }
    for (size_t size = 16; size <= 248; size += 8) {
        const Data text = noise(size);
        size_t length = size + 8;
        Data sealed(length);
        CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, key.data(), key.size(), text.data(), size, sealed.data(), &length);
        CHECK(unwrapKey(key.data(), lent(sealed), plain) && is(plain, text));
    }
    for (const size_t size : { 0, 8, 16, 23, 25 }) {
        CHECK(!unwrapKey(key.data(), { wrapped.data(), size }, plain));
    }
}

TEST(the_handshake_gives_the_keys)
{
    for (const size_t groupLength : { 16, 32 }) {
        Client client;
        client.point.group = noise(groupLength);
        client.point.groupIndex = 2;
        CHECK(client.point.takeSecond(client.take(client.point.first())));
        CHECK(!client.keys.hasOwn && client.keys.groupLength == 0 && !client.keys.complete);
        CHECK(client.point.takeLast(client.take(client.point.third() + Data(20, 0xee)), true)); // with padding
        CHECK(client.keys.hasOwn && client.keys.complete && is(client.keys.own, client.point.own));
        CHECK(client.keys.groupLength == groupLength && client.keys.groupIndex == 2 && is(client.keys.group, client.point.group));
        CHECK(is(client.keys.groupCounter, hex("a1a2a3a4a5a6")));
    }
}

TEST(handshakes_with_many_numbers)
{
    Client client;
    for (unsigned i = 0; i < 40; i++) { // whichever number is the larger one, and one connection after the other
        client.point = {};
        client.point.number = Data(32, uint8_t(i * 13));
        client.begin();
        client.join();
        CHECK(is(client.keys.own, client.point.own) && client.keys.groupLength == 16);
    }
}

TEST(keys_are_given_only_once)
{
    Client client;
    client.join();
    const Data own = client.point.own;
    // Our answer was lost, so the access point sends the third again: it gets its answer, the chip no key
    CHECK(client.point.takeLast(client.take(client.point.third()), true));
    CHECK(!client.keys.hasOwn && client.keys.groupLength == 0 && !client.keys.complete);
    // A recorded frame, as it was
    const Data old = client.point.newGroup();
    CHECK(client.point.takeLast(client.take(old), false) && client.keys.groupLength == 0); // the same key as before
    CHECK(client.take(old).empty());
    client.point.groupIndex = 3; // and the same one in another place
    CHECK(client.point.takeLast(client.take(client.point.newGroup()), false) && client.keys.groupLength == 16 && client.keys.groupIndex == 3);
    // A new key for all
    client.point.group = noise(16);
    client.point.groupIndex = 2;
    CHECK(client.point.takeLast(client.take(client.point.newGroup()), false));
    CHECK(client.keys.groupLength == 16 && client.keys.groupIndex == 2 && is(client.keys.group, client.point.group) && !client.keys.hasOwn);
    // All new. Until the end the old keys stay
    client.point.number = Data(32, 0x77);
    const Data before = client.point.theirNumber, check = client.point.check, wrap = client.point.wrap;
    const Data second = client.take(client.point.first());
    AccessPoint still = client.point;
    still.group = noise(32);
    CHECK(still.takeLast(client.take(still.newGroup()), false) && client.keys.groupLength == 32);
    client.point.counter = still.counter;
    client.point.group = still.group;
    client.point.counter -= 1;
    CHECK(client.point.takeSecond(second));
    client.point.counter += 1;
    CHECK(client.point.theirNumber != before && client.point.own != own);
    CHECK(client.point.takeLast(client.take(client.point.third()), true));
    CHECK(client.keys.hasOwn && is(client.keys.own, client.point.own));
}

TEST(a_first_frame_that_comes_again_keeps_our_number)
{
    Client client;
    CHECK(client.point.takeSecond(client.take(client.point.first())));
    const Data number = client.point.theirNumber;
    CHECK(client.point.takeSecond(client.take(client.point.first())));
    CHECK(client.point.theirNumber == number && number != Data(32));
    CHECK(client.point.takeLast(client.take(client.point.third()), true) && client.keys.hasOwn);
    Client other;
    other.take(other.point.first());
    other.begin();
    CHECK(other.point.takeSecond(other.take(other.point.first())) && other.point.theirNumber != number); // another connection, another number
}

TEST(a_wrong_password_gives_nothing)
{
    Client client;
    client.point.key[0] ^= 1;
    CHECK(!client.point.takeSecond(client.take(client.point.first())));
    CHECK(client.take(client.point.third()).empty() && client.result == kIOReturnSuccess && !client.keys.hasOwn);
}

TEST(a_network_that_contradicts_itself_is_left)
{
    const auto refuses = [](auto change) {
        Client client;
        CHECK(client.point.takeSecond(client.take(client.point.first())));
        const Data frame = change(client.point);
        const bool refused = client.take(frame).empty() && client.result == kIOReturnNotPermitted && !client.keys.hasOwn && client.keys.groupLength == 0;
        return refused && client.point.takeLast(client.take(client.point.third()), true) == false;
    };
    CHECK(refuses([](AccessPoint &p) { p.element[7] = 4; return p.third(); })); // it says now that it has better encryption for all
    CHECK(refuses([](AccessPoint &p) { p.element.pop_back(); p.element[1]--; return p.third(); }));
    CHECK(refuses([](AccessPoint &p) { p.element.clear(); return p.third(); }));
    CHECK(refuses([](AccessPoint &p) { p.group = noise(13); return p.third(); }));
    CHECK(refuses([](AccessPoint &p) { p.groupIndex = 0; return p.third(); }));
    CHECK(refuses([](AccessPoint &p) { p.group.clear(); p.groupIndex = 1; const Data f = p.frame(0x13ca, p.number, p.wrapped(p.element), true); p.group = noise(13); return f; }));
}

TEST(damaged_frames_do_no_harm)
{
    Client client;
    uint8_t answer[Handshake::kMostAnswer];
    size_t length = 1;
    NewKeys keys;
    Handshake none(client.board);
    const Data first = client.point.first();
    OK(none.take(lent(first), answer, length, keys));
    CHECK(length == 0); // nothing has begun
    CHECK(client.take(client.point.frame(0x1382, Data(32), Data(24), false)).empty());
    client.point.check = client.point.wrap = Data(16); // what our side has before it has worked out anything
    const Data number = client.point.number;
    client.point.number = Data(32);
    CHECK(client.take(client.point.third()).empty() && client.take(client.point.newGroup()).empty()); // before a first
    client.point.number = number;
    CHECK(client.point.takeSecond(client.take(client.point.first())));
    const Data third = client.point.third();
    for (size_t size = 0; size < third.size(); size++) {
        CHECK(client.take(Data(third.begin(), third.begin() + size)).empty());
    }
    for (size_t i = 0; i < third.size() * 8; i++) { // every single bit counts
        Data bad = third;
        bad[i / 8] ^= 1 << i % 8;
        const Data said = client.take(bad);
        // An unsealed frame is a new first one, and gets a second. It gives no key, and the third still fits
        CHECK(!client.keys.hasOwn && client.keys.groupLength == 0 && (said.empty() || said.size() == 99 + kOurs.size() || i < 8));
        if (i < 8) { // the version in front is sealed too, but nobody needs it
            CHECK(said.empty());
        }
    }
    // Other kinds, well sealed
    if (client.point.sae) { // WPA2's method in a WPA3 network, and the other way round
        client.point.sae = false;
        const Data other = client.point.third();
        client.point.sae = true;
        CHECK(client.take(client.point.seal(other)).empty() && !client.keys.hasOwn);
    } else {
        CHECK(client.take(client.point.third(0x13c8)).empty() && !client.keys.hasOwn);
    }
    for (const uint16_t kind : { 0x138a, 0x13c9, 0x13cb, 0x134a, 0x17ca, 0x1bca, 0x33ca, 0x03ca, 0x11ca }) {
        CHECK(client.take(client.point.third(kind)).empty() && !client.keys.hasOwn);
    }
    // Well sealed, and wrong about a length
    Data longer = third;
    longer[97] = 1;
    CHECK(client.take(client.point.seal(longer)).empty());
    const Data element = client.point.element, stub = { 0xdd, 5, 0x00, 0x0f, 0xac, 1, 1 };
    client.point.element = element + stub; // too short for a key: passed over
    CHECK(client.take(client.point.frame(0x13ca, client.point.number, client.point.wrapped(element + Data{ 0x11, 200, 1, 2 }), true)).empty());
    CHECK(client.result == kIOReturnNotPermitted);
    client.point.number[0] ^= 1;
    CHECK(client.take(client.point.third()).empty()); // not the handshake that runs
    client.point.number[0] ^= 1;
    CHECK(client.take(client.point.frame(0x13ca, client.point.number, client.point.wrapped(Data(560, 1)), true)).empty());
    CHECK(client.point.takeLast(client.take(client.point.third()), true) && client.keys.hasOwn); // and after all that it still works
    client.handshake.forget();
    CHECK(client.take(client.point.third()).empty());
}

/// The same tests with the keys and the seal of WPA3's way.
TEST(wpa3s_handshake_passes_the_same_tests)
{
    struct Turn {
        Turn() { asWPA3 = true; }
        ~Turn() { asWPA3 = false; }
    } turn;
    the_handshake_gives_the_keys();
    handshakes_with_many_numbers();
    keys_are_given_only_once();
    a_first_frame_that_comes_again_keeps_our_number();
    a_wrong_password_gives_nothing();
    a_network_that_contradicts_itself_is_left();
    damaged_frames_do_no_harm();

    // The RSN extension must be the beacon's, in all its bits, or be in neither
    const Data more = hex("f40120"), other = hex("f40100"), longer = hex("f4022000");
    for (const Data &seen : { Data(), more, other, longer }) {
        for (const Data &told : { Data(), more, other, longer }) {
            Client client;
            client.begin(seen);
            client.point.more = told;
            CHECK(client.point.takeSecond(client.take(client.point.first())));
            const Data answer = client.take(client.point.third());
            CHECK(seen == told ? client.point.takeLast(answer, true) && client.keys.hasOwn
                               : answer.empty() && client.result == kIOReturnNotPermitted && !client.keys.hasOwn && client.keys.groupLength == 0);
            client.point.group = Data(16, 0x42);
            CHECK(seen != told || (client.point.takeLast(client.take(client.point.newGroup()), false) && client.keys.groupLength == 16)); // has no elements
        }
    }
    Client client;
    const Data large(258);
    CHECK(client.handshake.begin({ client.point.key.data(), kUs.data(), kThem.data(), lent(kOurs), lent(kTheirs), Handshake::Way::sae, lent(large) }) == kIOReturnBadArgument);
}

TEST(the_management_key_is_given_only_once)
{
    Client client;
    client.point.management = noise(16);
    CHECK(client.point.takeSecond(client.take(client.point.first())));
    Data bad = client.point.management;
    client.point.management.pop_back(); // an element of another length, and other places: no such key, and the rest counts
    CHECK(client.point.takeLast(client.take(client.point.third()), true) && client.keys.hasOwn && !client.keys.hasManagement);
    client.point.management = bad;
    for (const uint16_t index : { 0, 1, 3, 6, 255, 0x104 }) {
        client.point.managementIndex = index;
        CHECK(client.point.takeLast(client.take(client.point.newGroup()), false) && !client.keys.hasManagement);
    }
    client.point.managementIndex = 4;
    const auto given = [&](const Data &frame, bool pairwise) {
        CHECK(client.point.takeLast(client.take(frame), pairwise));
        return client.keys.hasManagement && client.keys.managementIndex == client.point.managementIndex && is(client.keys.management, client.point.management)
            && is(client.keys.managementCounter, hex("b1b2b3b4b5b6"));
    };
    CHECK(given(client.point.third(), true) && !given(client.point.third(), true) && !given(client.point.newGroup(), false));
    client.point.managementIndex = 5;
    CHECK(given(client.point.newGroup(), false) && client.keys.groupLength == 0 && !given(client.point.newGroup(), false));
    client.point.management = Data(16, 0x42);
    CHECK(given(client.point.newGroup(), false) && !given(client.point.third(), true));
    client.point.management = Data(16); // a new connection has none yet, not even this one
    client.begin();
    CHECK(client.point.takeSecond(client.take(client.point.first())) && given(client.point.third(), true));
}

TEST(an_element_that_is_too_long_is_refused)
{
    Board board;
    Handshake handshake(board);
    const Data key(32), large(300);
    CHECK(handshake.begin({ key.data(), kUs.data(), kThem.data(), { large.data(), 97 }, lent(kTheirs) }) == kIOReturnBadArgument);
    CHECK(handshake.begin({ key.data(), kUs.data(), kThem.data(), lent(kOurs), { large.data(), 258 } }) == kIOReturnBadArgument);
    OK(handshake.begin({ key.data(), kUs.data(), kThem.data(), { large.data(), 96 }, { large.data(), 257 } }));
    CHECK(!handshake.setOurElements({ large.data(), 97 }) && handshake.setOurElements({ large.data(), 96 }));
}

TEST(packets_wait_for_the_firmware)
{
    Rig rig;
    OK(rig.load(noise(4096)));
    Sdpcm &sdpcm = rig.chip.sdpcm;
    unsigned arrived = 0;
    rig.board.chip.onPacket = [&](const Data &) { arrived++; };
    Data packet = kThem + kUs + Data{ 8, 0 } + noise(1500);
    OK(sdpcm.sendPacket(packet.data(), packet.size(), 0));
    unsigned sent = 1, refused = 0;
    for (unsigned i = 0; i < 1000; i++) {
        const bool room = sdpcm.room();
        const IOReturn result = sdpcm.sendPacket(packet.data(), packet.size(), 0);
        CHECK(result == (room ? kIOReturnSuccess : kIOReturnNoResources));
        sent += result == kIOReturnSuccess;
        refused += result != kIOReturnSuccess;
        if (result != kIOReturnSuccess) {
            Frame frame;
            bool got;
            OK(sdpcm.receive(frame, got));
        }
    }
    CHECK(sent > 500 && refused > 100 && arrived == sent);
    CHECK(sdpcm.mostRoom == 2); // this chip lets two more come each time
    CHECK(sdpcm.sendPacket(packet.data(), 13, 0) == kIOReturnBadArgument);
    packet.resize(2048 - 16 + 1);
    CHECK(sdpcm.sendPacket(packet.data(), packet.size(), 0) == kIOReturnBadArgument);
}

#pragma mark - The firmware's way to Apple's driver

/// What IOImageLoader::uncompress() does: zlib's inflate with the gzip wrapper.
TEST(stored_gzip_is_what_zlib_reads)
{
    for (const size_t length : { size_t(0), size_t(1), size_t(65534), size_t(65535), size_t(65536), size_t(131070), size_t(609309) }) {
        const Data in = noise(length);
        Data out(gzip::storedSize(length));
        const size_t used = gzip::store(in.data(), length, uint32_t(crc32(0, in.data(), uInt(length))), out.data());
        CHECK(used == out.size());
        Data back(length + 1);
        z_stream stream = {};
        stream.next_in = out.data();
        stream.avail_in = uInt(used);
        stream.next_out = back.data();
        stream.avail_out = uInt(back.size());
        CHECK(inflateInit2(&stream, 31) == Z_OK);
        CHECK(inflate(&stream, Z_BLOCK) == Z_STREAM_END || (inflate(&stream, Z_FINISH) == Z_STREAM_END));
        CHECK(stream.avail_in == 0 && stream.total_out == length && std::equal(in.begin(), in.end(), back.begin()));
        inflateEnd(&stream);
        out[used - 5] ^= 1; // the length in the trailer: zlib must refuse
        z_stream bad = {};
        bad.next_in = out.data();
        bad.avail_in = uInt(used);
        bad.next_out = back.data();
        bad.avail_out = uInt(back.size());
        inflateInit2(&bad, 31);
        int result = Z_OK;
        while (result == Z_OK) {
            result = inflate(&bad, Z_FINISH);
        }
        CHECK(result != Z_STREAM_END);
        inflateEnd(&bad);
    }
}

#pragma mark - The bus's supplicant, for Apple's core

namespace {

Data eventFrame(uint32_t type, uint32_t status, uint16_t flags, const Data &address, const Data &details = {})
{
    Data f(4 + 14 + 10 + 48);
    f[0] = 0x20, f[16] = 0x88, f[17] = 0x6c;
    f[31] = uint8_t(flags), f[35] = uint8_t(type), f[39] = uint8_t(status);
    std::copy(address.begin(), address.end(), f.begin() + 28 + 24);
    return f + details;
}

/// The supplicant with what it learns before a join: our address, the key, and a network called "Secret" at `address`.
struct Told {
    Told()
    {
        supplicant.addressTaken(kUs.data());
        command(263, bytes("sup_wpa") + Data{ 0, 1, 0, 0, 0 });
        Data key = Data{ 32, 0, 0, 0 } + point.key;
        key.resize(264);
        CHECK(command(268, key));
        see(kThem);
    }
    bool command(uint32_t number, const Data &data)
    {
        Data c(16);
        store32(&c[0], number);
        store32(&c[4], uint32_t(data.size()));
        store32(&c[8], 2);
        c = c + data;
        return supplicant.noteCommand(c.data(), c.size());
    }
    void see(const Data &address)
    {
        Data result(12), bss(128);
        store32(&bss[4], uint32_t(128 + kTheirs.size()));
        std::copy(address.begin(), address.end(), &bss[8]);
        bss[18] = 6;
        std::copy_n("Secret", 6, &bss[19]);
        bss[116] = 128;
        bss[120] = uint8_t(kTheirs.size());
        hear(eventFrame(bcdc::kEscanResult, bcdc::kStatusPartial, 0, Data(6), result + bss + kTheirs));
    }
    /// The chip then says that it associated with what it was given.
    void hear(const Data &event)
    {
        supplicant.noteEvent(event.data(), event.size());
        if (supplicant.questionWaiting()) {
            uint8_t out[1024];
            const size_t length = supplicant.question(out, sizeof(out), 5);
            CHECK(length == 16 + 512 && load32(out) == 262 && load32(out + 4) == 512 && load32(out + 8) == 5u << 16);
            CHECK(memcmp(out + 16, "assoc_req_ies", 14) == 0 && !supplicant.questionWaiting());
            supplicant.questionAnswered(lent(point.expected), 0);
        }
    }
    /// What goes out for a frame of the access point's; without the Ethernet header.
    Data take(const Data &frame, const Data &from = kThem)
    {
        const Data whole = kUs + from + Data{ 0x88, 0x8e } + frame;
        uint8_t answer[256];
        size_t length = 0;
        CHECK(supplicant.takeFrame(whole.data(), whole.size(), answer, sizeof(answer), length));
        return length == 0 ? Data() : Data(answer + 14, answer + length);
    }
    /// The next key's 164 bytes, or nothing.
    Data key()
    {
        uint8_t out[256];
        const size_t length = supplicant.keyCommand(out, sizeof(out), 5);
        CHECK(length == 0 || (length == 16 + 9 + 164 && load32(out) == 263 && memcmp(out + 16, "wsec_key", 9) == 0));
        return length == 0 ? Data() : Data(out + 25, out + length);
    }
    bool keyed()
    {
        uint8_t out[128];
        return supplicant.keyedEvent(out, sizeof(out)) != 0;
    }
    Data element(const char *name)
    {
        Data join(16 + 36);
        store32(&join[0], bcdc::kSetSsid);
        join[16] = uint8_t(strlen(name));
        std::copy_n(name, strlen(name), &join[20]);
        uint8_t out[64];
        const size_t length = supplicant.joinCommand(0, lent(join), out, sizeof(out), 5);
        CHECK(length >= 22 && memcmp(out + 16, "wpaie", 6) == 0);
        return Data(out + 22, out + length);
    }

    Board board;
    AccessPoint point;
    Supplicant supplicant{ board };
};

} // namespace

TEST(apples_core_gets_an_older_networks_keys_and_hears_of_them_once)
{
    Told told;
    AccessPoint &point = told.point;
    point.group = noise(32); // TKIP for all
    Data ours = kOurs;
    CHECK(told.element("Other") == ours);
    ours[7] = 2;
    CHECK(told.element("Secret") == ours); // what the network has for all, our element says too
    point.expected = ours;
    told.hear(eventFrame(bcdc::kLink, 0, bcdc::kLinkUp, kThem));
    CHECK(point.takeSecond(told.take(point.first())));
    CHECK(point.takeLast(told.take(point.third()), true));
    Data wanted(164);
    wanted[4] = 16;
    std::copy(point.own.begin(), point.own.end(), &wanted[8]);
    wanted[112] = 4;
    wanted[132] = 1;
    std::copy(kThem.begin(), kThem.end(), &wanted[156]);
    CHECK(told.key() == wanted);
    wanted = Data(164);
    wanted[0] = 1;
    wanted[4] = 32;
    Data group = point.group;
    std::swap_ranges(group.begin() + 16, group.begin() + 24, group.begin() + 24);
    std::copy(group.begin(), group.end(), &wanted[8]);
    wanted[112] = 2;
    wanted[116] = 2;
    wanted[132] = 1;
    const Data counter = hex("a3a4a5a60000"), low = hex("a1a2");
    std::copy(counter.begin(), counter.begin() + 4, &wanted[140]);
    std::copy(low.begin(), low.end(), &wanted[144]);
    CHECK(told.key() == wanted && told.key().empty());
    CHECK(told.keyed() && !told.keyed());
    // A new key for all goes to the chip, and is not the core's business
    for (const size_t length : { 32, 16 }) { // and with the new key's own number: with a wrong one the chip takes all that comes to all for old frames
        point.group = noise(length);
        point.groupIndex = length == 32 ? 2 : 1;
        point.sent = length == 32 ? hex("010203040506") : hex("f1e2d3c4b5a6");
        CHECK(point.takeLast(told.take(point.newGroup()), false));
        wanted = Data(164);
        wanted[0] = point.groupIndex;
        wanted[4] = uint8_t(length);
        group = point.group;
        if (length == 32) {
            std::swap_ranges(group.begin() + 16, group.begin() + 24, group.begin() + 24);
        }
        std::copy(group.begin(), group.end(), &wanted[8]);
        wanted[112] = length == 32 ? 2 : 4;
        wanted[116] = 2;
        wanted[132] = 1;
        std::copy(point.sent.begin() + 2, point.sent.end(), &wanted[140]);
        std::copy(point.sent.begin(), point.sent.begin() + 2, &wanted[144]);
        CHECK(told.key() == wanted);
        CHECK(told.key().empty() && !told.supplicant.eventWaiting());
    }
    // Nor is a whole new handshake while the link stays
    point.number = Data(32, 0x77);
    CHECK(point.takeSecond(told.take(point.first())));
    CHECK(point.takeLast(told.take(point.third()), true));
    const Data own = told.key();
    CHECK(own.size() == 164 && is(&own[8], point.own) && told.key().empty());
    CHECK(told.supplicant.handshakes == 2 && !told.keyed());
}

TEST(the_chip_gets_our_own_key_only_once_whatever_comes_between_the_keys)
{
    for (const bool renewed : { false, true }) {
        Told told;
        AccessPoint &point = told.point;
        told.element("Secret");
        point.expected[7] = 2;
        told.hear(eventFrame(bcdc::kLink, 0, bcdc::kLinkUp, kThem));
        CHECK(point.takeSecond(told.take(point.first())));
        CHECK(point.takeLast(told.take(point.third()), true));
        Data key = told.key();
        CHECK(key.size() == 164 && key[112] == 4 && key[116] == 0); // our own
        if (renewed) {
            point.group = noise(16);
            point.groupIndex = 2;
            CHECK(point.takeLast(told.take(point.newGroup()), false));
        } else {
            CHECK(point.takeLast(told.take(point.third()), true)); // our answer was lost
        }
        key = told.key();
        CHECK(key.size() == 164 && key[0] == point.groupIndex && key[116] == 2 && is(&key[8], point.group));
        CHECK(told.key().empty());
        CHECK(told.keyed() && !told.keyed() && told.supplicant.handshakes == 1);
    }
}

TEST(another_access_point_of_the_network_begins_a_new_handshake)
{
    Told told;
    const Data second = hex("02005e770002");
    told.see(second);
    Data ours = kOurs;
    ours[7] = 2;
    told.point.expected = ours;
    told.element("Secret");
    told.hear(eventFrame(bcdc::kLink, 0, bcdc::kLinkUp, kThem));
    CHECK(told.supplicant.running() && !told.take(told.point.first()).empty());
    told.hear(eventFrame(bcdc::kRoam, 1, 0, second)); // it did not get there
    CHECK(!told.take(told.point.first()).empty());
    told.hear(eventFrame(bcdc::kRoam, 0, 0, second));
    CHECK(told.take(told.point.first()).empty());     // the old one has no say any more
    CHECK(!told.take(told.point.first(), second).empty());
    // After a halt there is no key, and so no handshake, but its place is known still
    told.supplicant.forget();
    told.command(263, bytes("sup_wpa") + Data{ 0, 1, 0, 0, 0 });
    CHECK(told.element("Secret").empty());
    told.hear(eventFrame(bcdc::kLink, 0, bcdc::kLinkUp, kThem));
    CHECK(!told.supplicant.running());
}
