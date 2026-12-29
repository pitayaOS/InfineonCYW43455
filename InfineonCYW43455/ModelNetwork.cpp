// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelNetwork.cpp
//  InfineonCYW43455
//
//  RFC 826 (ARP), RFC 791 and 1071 (IPv4 and its checksum), RFC 792 (echo), RFC 2131 and 2132 (DHCP and its options).
//

#include "ModelNetwork.hpp"

#include <string.h>

namespace {

constexpr uint16_t kArp = 0x0806, kIPv4 = 0x0800;
constexpr uint8_t kUdp = 17, kIcmp = 1;
constexpr uint8_t kDiscover = 1, kOffer = 2, kRequest = 3, kAck = 5;
const uint8_t kBroadcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
const uint8_t kMask[4] = { 255, 255, 255, 0 };

uint16_t big16(const uint8_t *at)
{
    return uint16_t(at[0] << 8 | at[1]);
}

void putBig16(uint8_t *at, uint16_t value)
{
    at[0] = uint8_t(value >> 8);
    at[1] = uint8_t(value);
}

uint16_t checksum(const uint8_t *bytes, size_t length)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < length; i += 2) {
        sum += uint32_t(bytes[i] << 8 | bytes[i + 1]);
    }
    if (length & 1) {
        sum += uint32_t(bytes[length - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return uint16_t(~sum);
}

/// An IPv4 header of 20 bytes at `ip`, its checksum filled in.
void writeIPv4(uint8_t *ip, uint16_t totalLength, uint8_t protocol, const uint8_t from[4], const uint8_t to[4])
{
    memset(ip, 0, 20);
    ip[0] = 0x45;
    putBig16(ip + 2, totalLength);
    ip[8] = 64;
    ip[9] = protocol;
    memcpy(ip + 12, from, 4);
    memcpy(ip + 16, to, 4);
    putBig16(ip + 10, checksum(ip, 20));
}

} // namespace

constexpr uint8_t ModelNetwork::kRouter[4];
constexpr uint8_t ModelNetwork::kClient[4];

void ModelNetwork::setAddress(const uint8_t address[6])
{
    memcpy(_address, address, 6);
    _first = _count = 0;
}

uint8_t *ModelNetwork::newFrame(size_t length)
{
    if (_count == kFrames || length > kRoom) {
        return nullptr;
    }
    Frame &frame = _frames[(_first + _count++) % kFrames];
    frame.length = uint32_t(length);
    memset(frame.bytes, 0, length);
    return frame.bytes;
}

bool ModelNetwork::queue(const uint8_t *frame, size_t length)
{
    uint8_t *copy = newFrame(length);
    if (copy == nullptr) {
        return false;
    }
    memcpy(copy, frame, length);
    return true;
}

size_t ModelNetwork::next(uint8_t *out, size_t room)
{
    if (_count == 0 || _frames[_first].length > room) {
        return 0;
    }
    const Frame &frame = _frames[_first];
    memcpy(out, frame.bytes, frame.length);
    _first = (_first + 1) % kFrames;
    _count--;
    return frame.length;
}

bool ModelNetwork::take(const uint8_t *frame, size_t length)
{
    if (length < 14) {
        return false;
    }
    const uint16_t type = big16(frame + 12);
    return type == kArp ? takeArp(frame, length) : type == kIPv4 ? takeIPv4(frame, length) : false;
}

bool ModelNetwork::takeArp(const uint8_t *frame, size_t length)
{
    const uint8_t *arp = frame + 14;
    // Ethernet and IPv4, a request, for the router's address
    if (length < 14 + 28 || big16(arp) != 1 || big16(arp + 2) != kIPv4 || arp[4] != 6 || arp[5] != 4 || big16(arp + 6) != 1
        || memcmp(arp + 24, kRouter, 4) != 0) {
        return false;
    }
    uint8_t *reply = newFrame(14 + 28);
    if (reply == nullptr) {
        return true;
    }
    memcpy(reply, frame + 6, 6);
    memcpy(reply + 6, _address, 6);
    putBig16(reply + 12, kArp);
    uint8_t *answer = reply + 14;
    memcpy(answer, arp, 6); // the same kinds of address
    putBig16(answer + 6, 2);
    memcpy(answer + 8, _address, 6);
    memcpy(answer + 14, kRouter, 4);
    memcpy(answer + 18, arp + 8, 10); // the asker's addresses
    arpReplies++;
    return true;
}

bool ModelNetwork::takeIPv4(const uint8_t *frame, size_t length)
{
    const uint8_t *ip = frame + 14;
    if (length < 14 + 20 || (ip[0] >> 4) != 4) {
        return false;
    }
    const size_t headerLength = size_t(ip[0] & 15) * 4;
    const size_t total = big16(ip + 2);
    if (headerLength < 20 || total < headerLength || 14 + total > length) {
        return false;
    }
    const uint8_t *payload = ip + headerLength;
    const size_t payloadLength = total - headerLength;
    if (ip[9] == kUdp && payloadLength >= 8 && big16(payload) == 68 && big16(payload + 2) == 67) {
        return takeDhcp(frame, payload + 8, payloadLength - 8);
    }
    if (ip[9] == kIcmp && payloadLength >= 8 && payload[0] == 8 && memcmp(ip + 16, kRouter, 4) == 0) {
        uint8_t *reply = newFrame(14 + 20 + payloadLength);
        if (reply == nullptr) {
            return true;
        }
        memcpy(reply, frame + 6, 6);
        memcpy(reply + 6, _address, 6);
        putBig16(reply + 12, kIPv4);
        writeIPv4(reply + 14, uint16_t(20 + payloadLength), kIcmp, kRouter, ip + 12);
        uint8_t *echo = reply + 14 + 20;
        memcpy(echo, payload, payloadLength);
        echo[0] = 0; // a reply
        echo[2] = echo[3] = 0;
        putBig16(echo + 2, checksum(echo, payloadLength));
        pingReplies++;
        return true;
    }
    return false;
}

/// BOOTP's 236 bytes, the magic cookie, then the options; an offer for a discover, an acknowledgement for a request.
bool ModelNetwork::takeDhcp(const uint8_t *frame, const uint8_t *bootp, size_t length)
{
    if (length < 240 || bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6 || bootp[236] != 99 || bootp[237] != 130 || bootp[238] != 83
        || bootp[239] != 99) {
        return false;
    }
    uint8_t kind = 0;
    for (size_t at = 240; at < length && bootp[at] != 255;) {
        if (bootp[at] == 0) {
            at++;
            continue;
        }
        if (at + 1 >= length || at + 2 + bootp[at + 1] > length) {
            break;
        }
        if (bootp[at] == 53 && bootp[at + 1] == 1) {
            kind = bootp[at + 2];
        }
        at += 2 + bootp[at + 1];
    }
    if (kind != kDiscover && kind != kRequest) {
        return false;
    }
    const uint8_t options[] = {
        53, 1, kind == kDiscover ? kOffer : kAck,
        54, 4, kRouter[0], kRouter[1], kRouter[2], kRouter[3],
        51, 4, 0x00, 0x01, 0x51, 0x80, // a day
        1, 4, kMask[0], kMask[1], kMask[2], kMask[3],
        3, 4, kRouter[0], kRouter[1], kRouter[2], kRouter[3],
        6, 4, kRouter[0], kRouter[1], kRouter[2], kRouter[3],
        255,
    };
    const size_t bootpLength = 240 + sizeof(options);
    uint8_t *reply = newFrame(14 + 20 + 8 + bootpLength);
    if (reply == nullptr) {
        return true;
    }
    memcpy(reply, kBroadcast, 6); // to all: the client has no address yet
    memcpy(reply + 6, _address, 6);
    putBig16(reply + 12, kIPv4);
    const uint8_t everyone[4] = { 255, 255, 255, 255 };
    writeIPv4(reply + 14, uint16_t(20 + 8 + bootpLength), kUdp, kRouter, everyone);
    uint8_t *udp = reply + 14 + 20;
    putBig16(udp, 67);
    putBig16(udp + 2, 68);
    putBig16(udp + 4, uint16_t(8 + bootpLength)); // no checksum: allowed over IPv4
    uint8_t *answer = udp + 8;
    answer[0] = 2;
    answer[1] = 1;
    answer[2] = 6;
    memcpy(answer + 4, bootp + 4, 4);   // the transaction
    memcpy(answer + 10, bootp + 10, 2); // the flags
    memcpy(answer + 16, kClient, 4);    // the address given
    memcpy(answer + 20, kRouter, 4);
    memcpy(answer + 28, bootp + 28, 16); // the client's hardware address
    answer[236] = 99, answer[237] = 130, answer[238] = 83, answer[239] = 99;
    memcpy(answer + 240, options, sizeof(options));
    (kind == kDiscover ? offers : acknowledgements)++;
    (void)frame;
    return true;
}
