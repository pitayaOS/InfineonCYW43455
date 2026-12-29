// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SAE.hpp
//  InfineonCYW43455
//
//  WPA3's password exchange (IEEE 802.11-2020, 12.4: Simultaneous Authentication of Equals), with the curve P-256, group 19, which every WPA3
//  access point has. Both sides send a "commit" and a "confirm"; then they share a key for the 4-way handshake that nobody can work out
//  from what was on the air, not even with the password. The chip's firmware leaves it to the host and carries the frames.
//
//  Both sides do the same, so the tests' access point is this class too; that it is right is shown by the standard's own examples.
//

#ifndef SAE_hpp
#define SAE_hpp

#include "Curve.hpp"

namespace cyw {

/// The password's point by hash-to-element, the newer way (12.4.4.2.3): the same for all of a network's stations. `identifier` may be empty.
curve::Point passwordPoint(Bytes name, Bytes password, Bytes identifier);
/// The element for two stations from that point; false for the point at infinity, which does not happen.
bool passwordElement(const curve::Point &point, const uint8_t a[6], const uint8_t b[6], curve::Point &out);
/// The element by hunting and pecking, the older way (12.4.4.2.2). In the same time for every password. False once in 2^40.
bool huntElement(Bytes password, const uint8_t a[6], const uint8_t b[6], curve::Point &out);

/// Not thread-safe.
class SAE {
public:
    static constexpr size_t kMostToken = 256;
    /// Of a frame's body, from the number of the method on: 6 bytes, the group, scalar, element, and the token with its header.
    static constexpr size_t kMostFrame = 6 + 2 + 32 + 64 + 3 + kMostToken;

    explicit SAE(Platform &platform) : _platform(platform) {}
    ~SAE() { forget(); }

    struct Parties {
        Bytes password;
        Bytes name; // of the network
        const uint8_t *us, *them; // addresses, 6 bytes each
        bool byHash; // hash-to-element; both sides must do the same, and the access point says in its beacon whether it can
    };
    /// For a new exchange. Keeps the element, not the password.
    IOReturn begin(const Parties &parties);
    void forget();

    /// Our commit, to be sent first. 0 if there is no exchange or no room.
    size_t commit(uint8_t *out, size_t room);
    /// Our last frame for another time, if it or its answer was lost; a confirm gets a higher number, or the other side would not look at it.
    size_t again(uint8_t *out, size_t room);

    /// Takes the body of an authentication frame from the other side. If `length` is not 0 afterwards, `answer` must be sent.
    /// kIOReturnSuccess: go on, or done(). kIOReturnNotPermitted: the exchange is over without a key; the other side has another password, or
    /// refuses. Frames that make no sense change nothing. But nothing in these frames shows who sent them, before the confirm's seal: a stranger
    /// with the other side's address can send a refusal, or a commit before the other side does, and then no key comes out. The caller needs a
    /// time limit, and another begin().
    IOReturn take(Bytes body, uint8_t answer[kMostFrame], size_t &length);
    /// What take() made of its last frame, for the log: words only.
    const char *remark() const { return _remark; }
    /// The status in the other side's last frame.
    uint16_t status() const { return _status; }

    /// Both sides have shown that they know the password.
    bool done() const { return _step == Step::done; }
    const uint8_t *key() const { return done() ? _key : nullptr; }      // for the 4-way handshake, 32 bytes
    const uint8_t *keyName() const { return done() ? _name : nullptr; } // the PMKID, 16 bytes

private:
    enum class Step : uint8_t { none, committed, confirmed, done };

    IOReturn start(const Parties &parties);
    IOReturn takeFrame(Bytes body, uint8_t *answer, size_t &length);
    IOReturn takeCommit(Bytes body, uint8_t *answer, size_t &length);
    IOReturn takeConfirm(Bytes body, uint8_t *answer, size_t &length);
    IOReturn takeToken(Bytes body, uint8_t *answer, size_t &length);
    void confirm(uint8_t *answer, size_t &length);
    void seal(const uint8_t number[2], bool ours, uint8_t out[32]) const;
    IOReturn pass(const char *why) { _remark = why; return kIOReturnSuccess; }
    IOReturn end(const char *why);

    Platform &_platform;
    const char *_remark = "";
    Step _step = Step::none;
    bool _byHash = false;
    uint16_t _status = 0;
    uint16_t _sent = 0, _heard = 0; // the confirms' numbers
    curve::Point _element;
    curve::Scalar _secret;
    uint8_t _ours[96], _theirs[96]; // scalar and element, as in the frames
    uint8_t _check[32], _key[32], _name[16];
    uint8_t _token[kMostToken];
    size_t _tokenLength = 0;
    unsigned _tokens = 0, _repeats = 0;
};

} // namespace cyw

#endif /* SAE_hpp */
