// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelNetwork.cpp
//  Tests
//
//  The model's router: DHCP, ARP and ping as a client sees them.
//

#include "ModelNetwork.hpp"
#include "Test.hpp"

#include <cstring>
#include <vector>

namespace {

const uint8_t kRouterMac[6] = { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01 }, kClientMac[6] = { 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f };

uint16_t sum16(const uint8_t *bytes, size_t length)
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
    return uint16_t(sum);
}

std::vector<uint8_t> ethernet(const uint8_t to[6], uint16_t type, const std::vector<uint8_t> &payload)
{
    std::vector<uint8_t> frame(to, to + 6);
    frame.insert(frame.end(), kClientMac, kClientMac + 6);
    frame.push_back(uint8_t(type >> 8));
    frame.push_back(uint8_t(type));
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

std::vector<uint8_t> ipv4(uint8_t protocol, const uint8_t from[4], const uint8_t to[4], const std::vector<uint8_t> &payload)
{
    std::vector<uint8_t> ip(20, 0);
    ip[0] = 0x45;
    const size_t total = 20 + payload.size();
    ip[2] = uint8_t(total >> 8), ip[3] = uint8_t(total);
    ip[8] = 64, ip[9] = protocol;
    memcpy(&ip[12], from, 4);
    memcpy(&ip[16], to, 4);
    ip.insert(ip.end(), payload.begin(), payload.end());
    return ip;
}

std::vector<uint8_t> dhcp(uint8_t kind)
{
    std::vector<uint8_t> bootp(240, 0);
    bootp[0] = 1, bootp[1] = 1, bootp[2] = 6;
    bootp[4] = 0x12, bootp[5] = 0x34, bootp[6] = 0x56, bootp[7] = 0x78;
    memcpy(&bootp[28], kClientMac, 6);
    bootp[236] = 99, bootp[237] = 130, bootp[238] = 83, bootp[239] = 99;
    const uint8_t options[] = { 0, 53, 1, kind, 55, 3, 1, 3, 6, 255 }; // a pad first
    bootp.insert(bootp.end(), options, options + sizeof(options));
    std::vector<uint8_t> udp = { 0, 68, 0, 67, uint8_t((8 + bootp.size()) >> 8), uint8_t(8 + bootp.size()), 0, 0 };
    udp.insert(udp.end(), bootp.begin(), bootp.end());
    const uint8_t none[4] = {}, everyone[4] = { 255, 255, 255, 255 };
    const uint8_t broadcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    return ethernet(broadcast, 0x0800, ipv4(17, none, everyone, udp));
}

uint8_t optionOf(const uint8_t *bootp, size_t length, uint8_t code, const uint8_t **value)
{
    for (size_t at = 240; at + 1 < length && bootp[at] != 255; at += 2 + bootp[at + 1]) {
        if (bootp[at] == code) {
            *value = bootp + at + 2;
            return bootp[at + 1];
        }
    }
    return 0;
}

} // namespace

TEST(the_model_routers_dhcp_gives_the_client_its_address)
{
    ModelNetwork network;
    network.setAddress(kRouterMac);
    for (uint8_t kind : { uint8_t(1), uint8_t(3) }) {
        const auto frame = dhcp(kind);
        CHECK(network.take(frame.data(), frame.size()));
        uint8_t reply[1024];
        const size_t length = network.next(reply, sizeof(reply));
        CHECK(length > 14 + 20 + 8 + 240);
        CHECK(memcmp(reply + 6, kRouterMac, 6) == 0 && reply[12] == 0x08 && reply[13] == 0x00);
        const uint8_t *ip = reply + 14;
        CHECK(sum16(ip, 20) == 0xffff);                                             // the header's checksum holds
        CHECK(ip[9] == 17 && memcmp(ip + 12, ModelNetwork::kRouter, 4) == 0);
        CHECK(size_t((ip[2] << 8) | ip[3]) == length - 14);
        const uint8_t *udp = ip + 20, *bootp = udp + 8;
        CHECK(udp[1] == 67 && udp[3] == 68 && size_t((udp[4] << 8) | udp[5]) == length - 14 - 20);
        CHECK(bootp[0] == 2 && memcmp(bootp + 4, "\x12\x34\x56\x78", 4) == 0 && memcmp(bootp + 16, ModelNetwork::kClient, 4) == 0);
        CHECK(memcmp(bootp + 28, kClientMac, 6) == 0);
        const uint8_t *value = nullptr;
        CHECK(optionOf(bootp, length - 14 - 28, 53, &value) == 1 && *value == (kind == 1 ? 2 : 5));
        CHECK(optionOf(bootp, length - 14 - 28, 1, &value) == 4 && memcmp(value, "\xff\xff\xff\x00", 4) == 0);
        CHECK(optionOf(bootp, length - 14 - 28, 3, &value) == 4 && memcmp(value, ModelNetwork::kRouter, 4) == 0);
        CHECK(optionOf(bootp, length - 14 - 28, 54, &value) == 4);
    }
    CHECK(network.offers == 1 && network.acknowledgements == 1 && network.pending() == 0);
}

TEST(the_model_router_answers_arp_and_pings_for_itself_only)
{
    ModelNetwork network;
    network.setAddress(kRouterMac);
    const uint8_t broadcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    std::vector<uint8_t> arp = { 0, 1, 8, 0, 6, 4, 0, 1 };
    arp.insert(arp.end(), kClientMac, kClientMac + 6);
    arp.insert(arp.end(), ModelNetwork::kClient, ModelNetwork::kClient + 4);
    arp.insert(arp.end(), 6, 0);
    arp.insert(arp.end(), ModelNetwork::kRouter, ModelNetwork::kRouter + 4);
    auto frame = ethernet(broadcast, 0x0806, arp);
    CHECK(network.take(frame.data(), frame.size()));
    uint8_t reply[1024];
    size_t length = network.next(reply, sizeof(reply));
    CHECK(length == 42 && memcmp(reply, kClientMac, 6) == 0 && reply[21] == 2);
    CHECK(memcmp(reply + 22, kRouterMac, 6) == 0 && memcmp(reply + 28, ModelNetwork::kRouter, 4) == 0);
    CHECK(memcmp(reply + 32, kClientMac, 6) == 0 && memcmp(reply + 38, ModelNetwork::kClient, 4) == 0);

    arp[27] = 99; // someone else's address
    frame = ethernet(broadcast, 0x0806, arp);
    CHECK(!network.take(frame.data(), frame.size()) && network.pending() == 0);

    std::vector<uint8_t> echo = { 8, 0, 0, 0, 0, 7, 0, 1, 'p', 'i', 'n', 'g', '!' }; // odd, to test the checksum's last byte
    const uint16_t sum = uint16_t(~sum16(echo.data(), echo.size()));
    echo[2] = uint8_t(sum >> 8), echo[3] = uint8_t(sum);
    frame = ethernet(kRouterMac, 0x0800, ipv4(1, ModelNetwork::kClient, ModelNetwork::kRouter, echo));
    CHECK(network.take(frame.data(), frame.size()));
    length = network.next(reply, sizeof(reply));
    CHECK(length == frame.size() && reply[14 + 20] == 0 && sum16(reply + 14 + 20, echo.size()) == 0xffff);
    CHECK(memcmp(reply + 14 + 20 + 4, echo.data() + 4, echo.size() - 4) == 0 && memcmp(reply + 14 + 16, ModelNetwork::kClient, 4) == 0);
    CHECK(network.arpReplies == 1 && network.pingReplies == 1);

    const uint8_t elsewhere[4] = { 192, 168, 77, 99 };
    frame = ethernet(kRouterMac, 0x0800, ipv4(1, ModelNetwork::kClient, elsewhere, echo));
    CHECK(!network.take(frame.data(), frame.size()));
    const uint8_t runt[10] = {};
    CHECK(!network.take(runt, sizeof(runt)));
}
