// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Handshake.hpp
//  InfineonCYW43455
//
//  WPA2's handshake, the client's side (IEEE 802.11-2020, 12.7): both prove that they know the network's key without sending it, and agree on
//  the keys for the traffic. The chip's firmware cannot do it. Only for networks with a password: WPA2's way, called PSK (00-0F-AC:2), and
//  WPA3's, called SAE (00-0F-AC:8); and with AES for our own traffic.
//
//  The network's key, 32 bytes, is for WPA2 worked out of the password and the name outside of the kernel, and for WPA3 it is what SAE.cpp
//  agreed on. The password itself never comes here.
//

#ifndef Handshake_hpp
#define Handshake_hpp

#include "Platform.hpp"

namespace cyw {

/// What the chip has to be given after a frame was answered.
struct NewKeys {
    ~NewKeys();

    bool hasOwn = false;
    uint8_t own[16]; // for what goes between the access point and us

    uint8_t groupLength = 0; // 0: none. 16 is AES, 32 the older TKIP
    uint8_t group[32];       // for what goes from the access point to all
    uint8_t groupIndex = 0;
    uint8_t groupCounter[6]; // the number of the last frame sent with it, lowest byte first

    bool hasManagement = false;
    uint8_t management[16];       // seals what the access point tells all of its stations to do (802.11w)
    uint8_t managementIndex = 0;  // 4 or 5
    uint8_t managementCounter[6]; // as above

    /// This was the end of a first handshake or of a renewed one: traffic may go.
    bool complete = false;
};

/// Not thread-safe.
class Handshake {
public:
    /// The most that our elements may have, and with them an answer: 4 bytes in front, 95 of the frame, the elements.
    static constexpr size_t kMostElements = 96, kMostAnswer = 99 + kMostElements;

    enum class Way : uint8_t { psk, sae, sha256 }; ///< the first for a login's key too; the last for a login with SHA-256

    explicit Handshake(Platform &platform) : _platform(platform) {}
    ~Handshake() { forget(); }

    struct Parties {
        const uint8_t *key;         // the network's, 32 bytes
        const uint8_t *us;          // addresses, 6 bytes each
        const uint8_t *accessPoint;
        Bytes ourElement;   // the security element that we joined with, whole, and what else the second message needs
        Bytes theirElement; // the one that the access point sends around, whole
        Way way = Way::psk;
        Bytes theirMore = {}; // the other one that it sends around, the RSN extension, whole; empty if it has none. For SAE
        /// Another key of the network's in a link that had a handshake: a login's. The access point then gives the key for all again. The chip has it, and once
        /// more would let old frames in again.
        bool sameLink = false;
    };
    /// For a new connection. Everything is copied.
    IOReturn begin(const Parties &parties);
    /// Other elements of ours, before the first frame is taken. False if they are too long: then nothing has changed.
    bool setOurElements(Bytes elements);
    /// Clears all keys.
    void forget();

    /// Takes what the access point sent as Ethernet kind 0x888e, without that header. If `length` is not 0 afterwards, `answer` must be sent,
    /// and only then `keys` be used. Frames that do not count are kIOReturnSuccess without an answer.
    /// kIOReturnNotPermitted: the access point contradicts what it sends around. No answer goes out and no key is set, so nothing passes; the access point ends the link
    /// when its repeats are over.
    IOReturn take(Bytes frame, uint8_t answer[kMostAnswer], size_t &length, NewKeys &keys);
    /// Whether a frame, as take() gets it, looks like the first of a handshake. Anybody can send one.
    static bool isFirst(Bytes frame);
    /// What take() made of its last frame, for the log: words only, nothing from the frame.
    const char *remark() const { return _remark; }

private:
    struct Traffic { // what both sides work out
        uint8_t check[16], wrap[16], own[16];
    };

    void forgetOwn();
    void deriveTraffic(const uint8_t theirs[32]);
    uint32_t method() const { return _way == Way::sae ? 0 : _way == Way::sha256 ? 3 : 2; } // as the frames name the seal and the key wrap: 0 is "what the way says"
    void seal(const Bytes *parts, size_t count, const uint8_t check[16], uint8_t out[16]) const;
    void writeAnswer(uint8_t *answer, size_t &length, uint32_t kind, const uint8_t counter[8], const uint8_t *number, Bytes data, const uint8_t check[16]);
    IOReturn takeFirst(const uint8_t *body, uint8_t *answer, size_t &length);
    IOReturn takeSealed(Bytes frame, uint32_t kind, uint8_t *answer, size_t &length, NewKeys &keys);
    IOReturn readKeys(Bytes data, bool first, NewKeys &keys);

    IOReturn pass(const char *why) { _remark = why; return kIOReturnSuccess; }

    Platform &_platform;
    const char *_remark = "";
    bool _begun = false;
    uint8_t _key[32], _us[6], _accessPoint[6];
    Way _way = Way::psk;
    uint8_t _ourElement[kMostElements], _theirElement[257], _theirMore[257];
    size_t _ourLength = 0, _theirLength = 0, _theirMoreLength = 0;

    uint8_t _ours[32], _theirs[32]; // the random numbers of the handshake that runs
    bool _hasFirst = false;
    Traffic _next;    // of that handshake
    Traffic _current; // in use
    bool _hasCurrent = false, _installed = false; // the second: `_next` is `_current`, and the chip has it

    uint8_t _counter[8];
    bool _hasCounter = false;
    uint8_t _group[32];
    uint8_t _groupLength = 0, _groupIndex = 0;
    uint8_t _management[16];
    uint8_t _managementIndex = 0; // 0: none yet
};

} // namespace cyw

#endif /* Handshake_hpp */
