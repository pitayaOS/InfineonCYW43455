// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelAuthenticator.hpp
//  InfineonCYW43455
//
//  The model's access point's side of the handshake (IEEE 802.11-2020, 12.7.6), PSK or SAE with CCMP, for the model's protected networks in
//  QEMU: the bus is the client (Handshake.cpp) and this its counterpart. EAPOL frames without their Ethernet header, as Handshake takes
//  them. Plain C++; its crypto is Crypto.cpp's, and Tests/Joining.cpp checks the client against an access point with Apple's.
//

#ifndef ModelAuthenticator_hpp
#define ModelAuthenticator_hpp

#include <stddef.h>
#include <stdint.h>

class ModelAuthenticator {
public:
    static constexpr size_t kMostFrame = 99 + 112, kMostElements = 96;

    /// A new handshake. `element` is the RSN element that the access point sends around, whole. The frames' numbers go on from the one before, as they do for as
    /// long as an association lasts; a new object is a new association.
    void begin(const uint8_t key[32], const uint8_t accessPoint[6], const uint8_t client[6], const uint8_t *element, size_t elementLength,
        const uint8_t ourNumber[32], const uint8_t group[16]);
    /// After begin(): the group key's place, 1 or 2, and the number of the last frame that was sent with it. Without this they are 1 and 0.
    void withGroup(const uint8_t group[16], uint8_t place, uint64_t number);
    /// The third frame then also has the key for management frames; its place is 4 or 5.
    void guarded(const uint8_t management[16], uint8_t place, uint8_t number);
    /// WPA3's way of sealing. `element` may have the RSN extension behind the RSN element.
    void asSAE() { _newer = true; _method = 0; } // what the way says
    /// The same with SHA-256 for a password or a login, which names its method.
    void asSHA256() { _newer = true; _method = 3; }
    /// The elements that the client's association had: the second frame must repeat them, bit for bit.
    void associated(const uint8_t *elements, size_t length);
    /// It did not. hostapd then ends the link at once, for reason 2, as real access points do.
    bool contradicted() const { return _contradicted; }
    /// The first frame (no check, our number). Returns its length.
    size_t first(uint8_t *out, size_t room);
    /// A frame from the client: the second gives the third in `out` (its length is returned), the fourth ends the handshake. 0 for
    /// frames that do not fit: a wrong check, an unknown counter, the wrong kind.
    size_t take(const uint8_t *frame, size_t length, uint8_t *out, size_t room);

    /// After the handshake: the frame that gives the client the keys of withGroup() and guarded(). Its answer goes to take() too.
    size_t renew(uint8_t *out, size_t room);
    /// The client has answered it.
    bool renewed() const { return _renewed; }

    bool done() const { return _done; }
    const uint8_t *temporalKey() const { return _traffic + 32; }
    unsigned refused = 0; // frames that did not fit

private:
    void seal(const uint8_t key[16], const uint8_t *frame, size_t length, uint8_t out[16]) const;
    size_t write(uint8_t *out, size_t room, uint16_t kind, const uint8_t *data, size_t dataLength);
    size_t writeKeys(uint8_t *out, size_t room, uint16_t kind, const uint8_t *element, size_t elementLength);

    uint8_t _key[32] = {}, _accessPoint[6] = {}, _client[6] = {}, _ours[32] = {}, _group[16] = {};
    uint8_t _element[64] = {};
    size_t _elementLength = 0;
    uint8_t _traffic[48] = {}; // KCK, KEK, TK
    bool _newer = false; // with SHA-256 and AES-CMAC
    uint16_t _method = 2;
    bool _guarded = false;
    uint8_t _management[16] = {}, _managementPlace = 4, _managementNumber = 0;
    uint8_t _groupPlace = 1;
    uint64_t _groupNumber = 0;
    uint64_t _counter = 0;
    bool _derived = false, _done = false, _contradicted = false, _renewed = false;
    uint8_t _clients[kMostElements] = {};
    size_t _clientsLength = 0; // 0: not known, and nothing is compared
};

#endif /* ModelAuthenticator_hpp */
