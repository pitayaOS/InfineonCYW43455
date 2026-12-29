// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelNetwork.hpp
//  InfineonCYW43455
//
//  What stands behind the model's access point: a small router at 192.168.77.1 that gives the client 192.168.77.10/24 by DHCP and answers
//  ARP and pings for itself. Ethernet frames in, Ethernet frames out; made up, for QEMU and the tests. Plain C++.
//

#ifndef ModelNetwork_hpp
#define ModelNetwork_hpp

#include <stddef.h>
#include <stdint.h>

class ModelNetwork {
public:
    static constexpr uint8_t kRouter[4] = { 192, 168, 77, 1 };
    static constexpr uint8_t kClient[4] = { 192, 168, 77, 10 };

    /// The access point's address, which the router uses as its own.
    void setAddress(const uint8_t address[6]);
    /// A frame from the client. Returns true if it was for the router (and an answer may wait).
    bool take(const uint8_t *frame, size_t length);
    /// The next frame to the client, into `out`; its length, 0 if none waits.
    size_t next(uint8_t *out, size_t room);
    unsigned pending() const { return _count; }
    /// A frame of the access point's own, such as EAPOL, to the client. False if there is no room.
    bool queue(const uint8_t *frame, size_t length);
    /// What the router has done, for the tests and logs.
    unsigned offers = 0, acknowledgements = 0, arpReplies = 0, pingReplies = 0;

private:
    bool takeArp(const uint8_t *frame, size_t length);
    bool takeIPv4(const uint8_t *frame, size_t length);
    bool takeDhcp(const uint8_t *frame, const uint8_t *bootp, size_t length);
    uint8_t *newFrame(size_t length);

    uint8_t _address[6] = {};
    static constexpr unsigned kFrames = 8;
    static constexpr size_t kRoom = 600;
    struct Frame {
        uint32_t length;
        uint8_t bytes[kRoom];
    };
    Frame _frames[kFrames];
    unsigned _first = 0, _count = 0;
};

#endif /* ModelNetwork_hpp */
