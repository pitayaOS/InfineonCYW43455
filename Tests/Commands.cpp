// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Commands.cpp
//  Tests
//
//  The bus's command path without the kernel: Apple's commands made into BCDC, the model of the firmware, the stand-in answers.
//

#include "Commands.hpp"
#include "Test.hpp"

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

/// A command as AppleBCMWLANCommand::prepare() writes it: the answer's room in the low 16 bits of the length, the command's data in the high.
std::vector<uint8_t> appleCommand(uint32_t command, bool set, const std::string &name, const std::vector<uint8_t> &value, uint16_t answerRoom,
    uint16_t id = 7)
{
    std::vector<uint8_t> data(name.begin(), name.end());
    if (!name.empty()) {
        data.push_back(0);
    }
    data.insert(data.end(), value.begin(), value.end());
    bcdc::Header header = { command, uint32_t(answerRoom) | uint32_t(data.size()) << 16, uint32_t(id) << 16 | (set ? bcdc::kFlagSet : 0), 0 };
    std::vector<uint8_t> bytes(sizeof(header));
    memcpy(bytes.data(), &header, sizeof(header));
    bytes.insert(bytes.end(), data.begin(), data.end());
    return bytes;
}

bcdc::Header headerOf(const uint8_t *bytes)
{
    bcdc::Header header;
    memcpy(&header, bytes, sizeof(header));
    return header;
}

ChipModel model()
{
    ChipModel chip;
    const uint8_t address[6] = { 2, 0, 0x5e, 0x10, 0x9f, 0xfe };
    chip.configure(address, "wl0: version 7.45.265 (28bca26 CY) FWID 01-b677b91b");
    return chip;
}

/// One command through the bus's path: made into BCDC, answered by the stand-ins or the model, cut to the core's room.
std::vector<uint8_t> run(ChipModel &chip, commands::StandIns &standIns, const std::vector<uint8_t> &command, bool *stoodIn = nullptr)
{
    uint8_t bcdc[16 + 2048], answer[16 + 2048];
    const size_t length = commands::fromApple(command.data(), command.size(), bcdc, sizeof(bcdc));
    CHECK(length != 0);
    size_t answered = standIns.answer(bcdc, length, answer, sizeof(answer));
    if (stoodIn != nullptr) {
        *stoodIn = answered != 0;
    }
    if (answered == 0) {
        answered = chip.answer(bcdc, length, answer, sizeof(answer));
    }
    answered = commands::toApple(answer, answered, commands::answerRoom(command.data(), command.size()));
    return std::vector<uint8_t>(answer, answer + answered);
}

} // namespace

TEST(apples_two_lengths_become_one_and_the_answer_fits_the_room)
{
    // bw_cap's get as the core sends it: 8 bytes of its own after the name, room for 4 after the name
    const auto command = appleCommand(bcdc::kGetVar, false, "bw_cap", { 1, 0, 0, 0, 0, 0, 0, 0 }, 7 + 4);
    uint8_t out[64];
    const size_t length = commands::fromApple(command.data(), command.size(), out, sizeof(out));
    CHECK(length == 16 + 15);
    CHECK(headerOf(out).length == 15);
    CHECK(memcmp(out + 16, "bw_cap", 7) == 0 && out[16 + 7] == 1);
    CHECK(commands::answerRoom(command.data(), command.size()) == 11);

    ChipModel chip = model();
    commands::StandIns standIns;
    const auto answer = run(chip, standIns, command);
    CHECK(answer.size() == 16 + 11);
    CHECK(headerOf(answer.data()).length == 11 && headerOf(answer.data()).status == 0);
}

TEST(a_short_room_is_padded_for_the_firmware)
{
    // ver: the name only, room for 256 more
    const auto command = appleCommand(bcdc::kGetVar, false, "ver", {}, 4 + 256);
    uint8_t out[16 + 300];
    memset(out, 0xaa, sizeof(out));
    CHECK(commands::fromApple(command.data(), command.size(), out, sizeof(out)) == 16 + 260);
    CHECK(out[16 + 4] == 0 && out[16 + 259] == 0);
}

TEST(malformed_commands_are_not_sent)
{
    auto command = appleCommand(bcdc::kSetVar, true, "mpc", { 1, 0, 0, 0 }, 0);
    uint8_t out[64];
    CHECK(commands::fromApple(command.data(), 10, out, sizeof(out)) == 0);              // shorter than a header
    CHECK(commands::fromApple(command.data(), command.size() - 1, out, sizeof(out)) == 0); // less data than it says
    const auto big = appleCommand(bcdc::kGetVar, false, "cap", {}, 2000);
    CHECK(commands::fromApple(big.data(), big.size(), out, sizeof(out)) == 0);             // more than the room
}

TEST(the_model_answers_as_the_firmware_did)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    auto answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "ver", {}, 260, 41));
    CHECK(headerOf(answer.data()).status == 0);
    CHECK(headerOf(answer.data()).flags >> 16 == 41); // the core finds its command by this
    CHECK(std::string(reinterpret_cast<const char *>(answer.data()) + 16).find("7.45.265") != std::string::npos);

    answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "cur_etheraddr", {}, 14 + 6));
    CHECK(answer[16] == 2 && answer[21] == 0xfe);

    answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "dngl:capext", {}, 1036)); // refused on a Pi 5
    CHECK(headerOf(answer.data()).status == bcdc::kUnsupported && (headerOf(answer.data()).flags & bcdc::kFlagError) != 0);

    answer = run(chip, standIns, appleCommand(bcdc::kGetVersion, false, "", {}, 4));
    uint32_t version = 0;
    memcpy(&version, answer.data() + 16, 4);
    CHECK(version == 2);
    CHECK(ChipModel::refused("event_msgs_ext") && !ChipModel::refused("event_msgs"));

    answer = run(chip, standIns, appleCommand(bcdc::kGetCountry, false, "", {}, 4)); // an empty country keeps the core asking for channels
    CHECK(memcmp(answer.data() + 16, "US", 3) == 0);
    answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "country", {}, 8 + 12));
    CHECK(memcmp(answer.data() + 16, "US", 3) == 0 && memcmp(answer.data() + 16 + 8, "US", 3) == 0);
}

TEST(answers_say_their_own_length)
{
    // Straight from the model and the stand-ins, before the bus cuts the answer to the core's room
    ChipModel chip = model();
    commands::StandIns standIns;
    uint8_t bcdc[64], answer[64];
    for (const char *name : { "mpc", "sup_wpa" }) {
        const auto command = appleCommand(bcdc::kGetVar, false, name, { 1, 2, 3, 4, 5, 6, 7, 8 }, 0);
        const size_t length = commands::fromApple(command.data(), command.size(), bcdc, sizeof(bcdc));
        size_t answered = standIns.answer(bcdc, length, answer, sizeof(answer));
        if (answered == 0) {
            answered = chip.answer(bcdc, length, answer, sizeof(answer));
        }
        CHECK(answered == length && headerOf(answer).length == answered - 16);
        // and when the answer has less room than the command's buffer, the length is what fits
        answered = standIns.answer(bcdc, length, answer, 16 + 4);
        if (answered == 0) {
            answered = chip.answer(bcdc, length, answer, 16 + 4);
        }
        CHECK(answered == 16 + 4 && headerOf(answer).length == 4);
    }
}

TEST(only_iovars_are_stood_in)
{
    // An ioctl whose buffer happens to begin with a stood-in name goes to the chip
    commands::StandIns standIns;
    uint8_t bcdc[64], answer[64];
    const auto command = appleCommand(bcdc::kGetRevInfo, false, "sup_wpa", {}, 40);
    const size_t length = commands::fromApple(command.data(), command.size(), bcdc, sizeof(bcdc));
    CHECK(length != 0 && standIns.answer(bcdc, length, answer, sizeof(answer)) == 0);
}

TEST(stand_ins_answer_what_the_firmware_refuses)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    bool stoodIn = false;
    auto answer = run(chip, standIns, appleCommand(bcdc::kSetVar, true, "sup_wpa", { 1, 0, 0, 0 }, 0), &stoodIn);
    CHECK(stoodIn && headerOf(answer.data()).status == 0);
    answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "sup_wpa", {}, 8 + 4), &stoodIn);
    uint32_t value = 0;
    memcpy(&value, answer.data() + 16, 4);
    CHECK(stoodIn && value == 1);
    answer = run(chip, standIns, appleCommand(bcdc::kSetVar, true, "ccode_pr_2g", { 0, 0, 0, 0 }, 0), &stoodIn);
    CHECK(stoodIn && headerOf(answer.data()).status == 0);
    answer = run(chip, standIns, appleCommand(bcdc::kSetVar, true, "txcapload", std::vector<uint8_t>(28, 1), 0), &stoodIn);
    CHECK(stoodIn && headerOf(answer.data()).status == 0);
    answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "txcapload_status", {}, 17 + 4), &stoodIn);
    memcpy(&value, answer.data() + 16, 4);
    CHECK(stoodIn && value == 0); // loaded well
    // The rest still go to the chip, refusals included
    answer = run(chip, standIns, appleCommand(bcdc::kSetVar, true, "lq_wa_params", { 1, 2, 3 }, 0), &stoodIn);
    CHECK(!stoodIn && headerOf(answer.data()).status == bcdc::kUnsupported);
    answer = run(chip, standIns, appleCommand(bcdc::kSetVar, true, "mpc", { 0, 0, 0, 0 }, 0), &stoodIn);
    CHECK(!stoodIn && headerOf(answer.data()).status == 0);
}

TEST(a_second_interface_and_monitor_mode_are_refused_without_the_chip)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    bool stoodIn = false;
    const auto refused = [&](const std::vector<uint8_t> &command) {
        const auto answer = run(chip, standIns, command, &stoodIn);
        const bcdc::Header header = headerOf(answer.data());
        return stoodIn && header.status == bcdc::kUnsupported && (header.flags & bcdc::kFlagError) != 0 && header.flags >> 16 == 7;
    };
    CHECK(refused(appleCommand(bcdc::kGetVar, false, "interface_create", std::vector<uint8_t>(28, 1), 17 + 28))); // as the core asks for it
    CHECK(refused(appleCommand(bcdc::kSetVar, true, "interface_create", std::vector<uint8_t>(28, 1), 0)));
    CHECK(refused(appleCommand(bcdc::kSetVar, true, "bsscfg:ssid", std::vector<uint8_t>(40, 1), 0))); // and as it does at a firmware like this one
    CHECK(refused(appleCommand(108, true, "", { 1, 0, 0, 0 }, 0)) && refused(appleCommand(108, true, "", { 2, 0, 0, 0 }, 0)));
    CHECK(!refused(appleCommand(108, true, "", { 0, 0, 0, 0 }, 0)) && !stoodIn); // off, and the question whether it is on, still go to the chip
    CHECK(!refused(appleCommand(107, false, "", {}, 4)) && !stoodIn);
    CHECK(!refused(appleCommand(bcdc::kSetVar, true, "interface_remove", {}, 0)) && !stoodIn);
}

namespace {

uint32_t big32(const uint8_t *at)
{
    return uint32_t(at[0]) << 24 | uint32_t(at[1]) << 16 | uint32_t(at[2]) << 8 | at[3];
}

std::vector<uint8_t> escan(uint16_t action, uint16_t scan)
{
    std::vector<uint8_t> parameters(8 + 64, 0); // version, action, the scan's number, then wl_scan_params (not read by the model)
    parameters[0] = 1;
    memcpy(parameters.data() + 4, &action, 2);
    memcpy(parameters.data() + 6, &scan, 2);
    return appleCommand(bcdc::kSetVar, true, "escan", parameters, 0);
}

} // namespace

TEST(the_model_has_the_chips_channels)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    const auto answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "chanspecs", std::vector<uint8_t>(8, 0), 10 + 1530));
    uint32_t count = 0, first = 0, last = 0;
    memcpy(&count, answer.data() + 16, 4);
    memcpy(&first, answer.data() + 20, 4);
    memcpy(&last, answer.data() + 16 + 4 * count, 4);
    CHECK(count == 84 && first == 0x1001 && last == 0xe39b);
    CHECK(headerOf(run(chip, standIns, appleCommand(bcdc::kGetVar, false, "chanspecs", {}, 10 + 20)).data()).status == bcdc::kBufferTooShort);
}

TEST(a_scan_finds_the_models_networks_then_ends)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    CHECK(headerOf(run(chip, standIns, escan(1, 0x1234)).data()).status == 0);
    CHECK(chip.pendingEvents() == ChipModel::kAlwaysThere + 1);
    uint8_t frame[1024];
    for (unsigned i = 0; i <= ChipModel::kAlwaysThere; i++) {
        const size_t length = chip.nextEvent(frame, sizeof(frame));
        CHECK(length >= bcdc::kEventStart + bcdc::kEventMessage + 12);
        CHECK(frame[0] >> 4 == 2 && frame[3] == 0);                               // BDC 2, no padding
        CHECK(frame[4 + 12] == 0x88 && frame[4 + 13] == 0x6c);                    // Broadcom's Ethernet type
        CHECK(memcmp(frame + 4 + 14 + 5, "\x00\x10\x18", 3) == 0 && frame[4 + 14 + 9] == 1);
        const uint8_t *message = frame + bcdc::kEventStart;
        CHECK(big32(message + 4) == bcdc::kEscanResult);
        const uint32_t dataLength = big32(message + 20);
        CHECK(bcdc::kEventStart + bcdc::kEventMessage + dataLength == length);
        const uint8_t *result = message + bcdc::kEventMessage;
        uint32_t resultLength = 0;
        uint16_t scan = 0, networks = 0;
        memcpy(&resultLength, result, 4);
        memcpy(&scan, result + 8, 2);
        memcpy(&networks, result + 10, 2);
        CHECK(resultLength == dataLength && scan == 0x1234);
        if (i < ChipModel::kAlwaysThere) {
            const ChipModel::Network &network = ChipModel::kNetworks[i];
            CHECK(big32(message + 8) == bcdc::kStatusPartial && networks == 1);
            const uint8_t *bss = result + 12;
            uint32_t version = 0, bssLength = 0, ieLength = 0;
            uint16_t chanspec = 0, ieOffset = 0;
            memcpy(&version, bss, 4);
            memcpy(&bssLength, bss + 4, 4);
            memcpy(&chanspec, bss + 72, 2);
            memcpy(&ieOffset, bss + 116, 2);
            memcpy(&ieLength, bss + 120, 4);
            CHECK(version == 109 && 12 + bssLength == resultLength && ieOffset + ieLength == bssLength);
            CHECK(memcmp(bss + 8, network.bssid, 6) == 0 && chanspec == network.chanspec);
            CHECK(bss[18] == strlen(network.name) && memcmp(bss + 19, network.name, bss[18]) == 0);
            const uint8_t *ie = bss + ieOffset;
            CHECK(ie[0] == 0 && ie[1] == bss[18] && memcmp(ie + 2, network.name, ie[1]) == 0); // the name is the first element
            bool rsn = false;
            for (const uint8_t *at = ie; at < ie + ieLength; at += 2 + at[1]) {
                rsn = rsn || at[0] == 48;
            }
            CHECK(rsn == (network.security != ChipModel::Network::Security::none));
        } else {
            CHECK(big32(message + 8) == bcdc::kStatusSuccess && networks == 0);
        }
    }
    CHECK(chip.pendingEvents() == 0 && chip.nextEvent(frame, sizeof(frame)) == 0);
}

TEST(an_aborted_scan_says_so_and_events_wait_for_room)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    run(chip, standIns, escan(3, 9));
    uint8_t frame[1024];
    CHECK(chip.pendingEvents() == 1);
    CHECK(chip.nextEvent(frame, 20) == 0 && chip.pendingEvents() == 1); // too little room: the event waits
    CHECK(chip.nextEvent(frame, sizeof(frame)) != 0 && big32(frame + bcdc::kEventStart + 8) == bcdc::kStatusAborted);
    for (int i = 0; i < 10; i++) {
        run(chip, standIns, escan(1, uint16_t(i))); // more than the firmware keeps: the rest are lost, as with a host that does not read
    }
    CHECK(chip.pendingEvents() == 12);
}

namespace {

std::vector<uint8_t> ssid(const std::string &name)
{
    std::vector<uint8_t> value(4 + 32, 0);
    const uint32_t length = uint32_t(name.size());
    memcpy(value.data(), &length, 4);
    memcpy(value.data() + 4, name.data(), name.size());
    return value;
}

/// For the protected network, whose access point asks for it: the security element of the association.
void giveElement(ChipModel &chip, commands::StandIns &standIns)
{
    run(chip, standIns, appleCommand(bcdc::kSetVar, true, "wpa_auth", { 0x80, 0, 0, 0 }, 0));
    run(chip, standIns, appleCommand(bcdc::kSetVar, true, "wpaie",
        { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 }, 0));
}

struct Seen {
    uint32_t type, status;
    uint16_t flags;
    uint8_t address[6];
};

std::vector<Seen> events(ChipModel &chip)
{
    std::vector<Seen> seen;
    uint8_t frame[1024];
    while (size_t length = chip.nextEvent(frame, sizeof(frame))) {
        const uint8_t *message = frame + bcdc::kEventStart;
        Seen one = { big32(message + 4), big32(message + 8), uint16_t(message[2] << 8 | message[3]), {} };
        memcpy(one.address, message + 24, 6);
        seen.push_back(one);
        CHECK(length == bcdc::kEventStart + bcdc::kEventMessage + big32(message + 20));
    }
    return seen;
}

} // namespace

TEST(joining_an_open_network_is_authentication_association_link_and_the_name)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    CHECK(headerOf(run(chip, standIns, appleCommand(bcdc::kGetBssid, false, "", {}, 6)).data()).status == bcdc::kNotAssociated);
    CHECK(headerOf(run(chip, standIns, appleCommand(bcdc::kSetSsid, true, "", ssid("cyw43455-model-open"), 0)).data()).status == 0);
    const auto seen = events(chip);
    const ChipModel::Network &network = ChipModel::kNetworks[0];
    CHECK(seen.size() == 4);
    const uint32_t order[] = { bcdc::kAuth, bcdc::kAssoc, bcdc::kLink, bcdc::kSetSsidEvent };
    for (size_t i = 0; i < seen.size() && i < 4; i++) {
        CHECK(seen[i].type == order[i] && seen[i].status == bcdc::kStatusSuccess && memcmp(seen[i].address, network.bssid, 6) == 0);
    }
    CHECK(seen.size() == 4 && seen[2].flags == bcdc::kLinkUp);
    CHECK(chip.joined() != nullptr && strcmp(chip.joined(), network.name) == 0);

    auto answer = run(chip, standIns, appleCommand(bcdc::kGetBssid, false, "", {}, 6));
    CHECK(headerOf(answer.data()).status == 0 && memcmp(answer.data() + 16, network.bssid, 6) == 0);
    answer = run(chip, standIns, appleCommand(bcdc::kGetSsid, false, "", {}, 36));
    CHECK(answer[16] == strlen(network.name) && memcmp(answer.data() + 20, network.name, strlen(network.name)) == 0);
    answer = run(chip, standIns, appleCommand(bcdc::kGetBssInfo, false, "", {}, 2000));
    uint16_t chanspec = 0;
    memcpy(&chanspec, answer.data() + 16 + 4 + 72, 2);
    CHECK(headerOf(answer.data()).status == 0 && memcmp(answer.data() + 16 + 4 + 8, network.bssid, 6) == 0 && chanspec == network.chanspec);
    answer = run(chip, standIns, appleCommand(bcdc::kGetRssi, false, "", {}, 4));
    int32_t rssi = 0;
    memcpy(&rssi, answer.data() + 16, 4);
    CHECK(rssi == network.rssi);
    answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "chanspec", {}, 9 + 4));
    uint32_t current = 0;
    memcpy(&current, answer.data() + 16, 4);
    CHECK(current == network.chanspec);
}

TEST(leaving_takes_the_link_down_and_unknown_names_are_not_found)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    run(chip, standIns, appleCommand(bcdc::kSetVar, true, "join", ssid("cyw43455-model-wpa2"), 0));
    auto refused = events(chip); // without a security element
    CHECK(refused.size() == 1 && refused[0].type == bcdc::kSetSsidEvent && refused[0].status == bcdc::kStatusFail && chip.joined() == nullptr);
    giveElement(chip, standIns);
    run(chip, standIns, appleCommand(bcdc::kSetVar, true, "join", ssid("cyw43455-model-wpa2"), 0));
    CHECK(events(chip).size() == 4 && chip.joined() != nullptr);
    run(chip, standIns, appleCommand(bcdc::kDisassociate, true, "", {}, 0));
    auto seen = events(chip);
    CHECK(seen.size() == 2 && seen[0].type == bcdc::kLink && seen[0].flags == 0 && seen[1].type == bcdc::kDisassoc);
    CHECK(chip.joined() == nullptr);
    auto answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "chanspec", {}, 13)); // not joined: where the radio rests
    uint32_t resting = 0;
    memcpy(&resting, answer.data() + 16, 4);
    CHECK(headerOf(answer.data()).status == 0 && resting == 0x1001);

    run(chip, standIns, appleCommand(bcdc::kSetSsid, true, "", ssid("no-such-network"), 0));
    seen = events(chip);
    CHECK(seen.size() == 1 && seen[0].type == bcdc::kSetSsidEvent && seen[0].status == bcdc::kStatusNoNetworks && chip.joined() == nullptr);
    std::vector<uint8_t> tooLong(8, 0xff); // a name length past 32
    run(chip, standIns, appleCommand(bcdc::kSetSsid, true, "", tooLong, 0));
    seen = events(chip);
    CHECK(seen.size() == 1 && seen[0].status == bcdc::kStatusFail);
}

TEST(a_link_coming_up_waits_for_the_joins_end)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    run(chip, standIns, appleCommand(bcdc::kSetSsid, true, "", ssid("cyw43455-model-open"), 0));
    commands::EventOrder order;
    order.joins();
    std::vector<uint32_t> delivered;
    uint8_t frame[1024];
    while (size_t length = chip.nextEvent(frame, sizeof(frame))) {
        const uint8_t *frames[2];
        size_t lengths[2];
        const size_t count = order.put(frame, length, frames, lengths);
        for (size_t i = 0; i < count; i++) {
            uint32_t type = 0, status = 0;
            uint16_t flags = 0;
            CHECK(commands::readEvent(frames[i], lengths[i], type, status, flags));
            delivered.push_back(type);
        }
    }
    const std::vector<uint32_t> expected = { bcdc::kAuth, bcdc::kAssoc, bcdc::kSetSsidEvent, bcdc::kLink };
    CHECK(delivered == expected && !order.holding());

    // A link that goes down drops one held; other frames pass as they are
    giveElement(chip, standIns);
    run(chip, standIns, appleCommand(bcdc::kSetSsid, true, "", ssid("cyw43455-model-wpa2"), 0)); // leaves the open one first: link down
    order.joins();
    delivered.clear();
    std::vector<uint16_t> linkFlags;
    while (size_t length = chip.nextEvent(frame, sizeof(frame))) {
        const uint8_t *frames[2];
        size_t lengths[2];
        for (size_t i = 0, count = order.put(frame, length, frames, lengths); i < count; i++) {
            uint32_t type = 0, status = 0;
            uint16_t flags = 0;
            commands::readEvent(frames[i], lengths[i], type, status, flags);
            delivered.push_back(type);
            if (type == bcdc::kLink) {
                linkFlags.push_back(flags);
            }
        }
    }
    CHECK(delivered.size() == 6 && delivered[0] == bcdc::kLink && delivered[4] == bcdc::kSetSsidEvent && delivered[5] == bcdc::kLink);
    CHECK(linkFlags.size() == 2 && linkFlags[0] == 0 && linkFlags[1] == bcdc::kLinkUp);
    // A link held when another goes down is dropped: the join's end then comes alone
    {
        ChipModel again = model();
        commands::StandIns none;
        commands::EventOrder fresh;
        fresh.joins();
        run(again, none, appleCommand(bcdc::kSetSsid, true, "", ssid("cyw43455-model-open"), 0));
        uint8_t events[4][1024];
        size_t eventLengths[4];
        for (unsigned i = 0; i < 4; i++) {
            eventLengths[i] = again.nextEvent(events[i], sizeof(events[i]));
        }
        const uint8_t *out[2];
        size_t outLengths[2];
        CHECK(fresh.put(events[2], eventLengths[2], out, outLengths) == 0 && fresh.holding()); // the link up, held
        run(again, none, appleCommand(bcdc::kDisassociate, true, "", {}, 0));
        uint8_t down[1024];
        const size_t downLength = again.nextEvent(down, sizeof(down)); // the link down
        CHECK(fresh.put(down, downLength, out, outLengths) == 1 && !fresh.holding());
        CHECK(fresh.put(events[3], eventLengths[3], out, outLengths) == 1); // SET_SSID alone
    }
    // A link that comes up without a join of ours has no end to wait for: after a join, after a refused one, and before any
    for (int way = 0; way < 3; way++) {
        ChipModel again = model();
        commands::StandIns none;
        run(again, none, appleCommand(bcdc::kSetSsid, true, "", ssid("cyw43455-model-open"), 0));
        uint8_t up[1024], end[1024];
        again.nextEvent(up, sizeof(up)), again.nextEvent(up, sizeof(up));
        const size_t upLength = again.nextEvent(up, sizeof(up)), endLength = again.nextEvent(end, sizeof(end));
        commands::EventOrder fresh;
        const uint8_t *out[2];
        size_t outLengths[2];
        if (way == 0) {
            fresh.joins();
            CHECK(fresh.put(up, upLength, out, outLengths) == 0 && fresh.put(end, endLength, out, outLengths) == 2);
        } else if (way == 1) {
            fresh.joins();
            fresh.refused();
        }
        CHECK(fresh.put(up, upLength, out, outLengths) == 1 && !fresh.holding());
    }
    const uint8_t notAnEvent[64] = {};
    const uint8_t *frames[2];
    size_t lengths[2];
    CHECK(order.put(notAnEvent, sizeof(notAnEvent), frames, lengths) == 1 && frames[0] == notAnEvent);
}

TEST(the_model_gives_each_channels_flags)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    const auto flagsOf = [&](uint32_t chanspec) {
        std::vector<uint8_t> value(4);
        memcpy(value.data(), &chanspec, 4);
        const auto answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "per_chan_info", value, 14 + 4));
        uint32_t flags = 0;
        memcpy(&flags, answer.data() + 16, 4);
        return flags;
    };
    CHECK(flagsOf(0x1006) == 0x3);           // 2.4 GHz, channel 6
    CHECK(flagsOf(0xd024) == 0x7);           // 5 GHz, channel 36
    CHECK(flagsOf(0xd064) == (0x7 | 0x8 | 0x20)); // channel 100: radar, passive
    CHECK(flagsOf(0xe02a) == 0x7);           // 80 MHz around channel 42
    CHECK(flagsOf(0x100e) == 0 && flagsOf(0xd022) == 0); // channels 14 and 34 are not this chip's
}

TEST(a_reset_model_has_no_network_and_nothing_waiting)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    giveElement(chip, standIns);
    run(chip, standIns, appleCommand(bcdc::kSetSsid, true, "", ssid("cyw43455-model-wpa2"), 0));
    CHECK(chip.joined() != nullptr && chip.pendingEvents() == 4 && chip.network().pending() == 1);
    chip.reset();
    CHECK(chip.joined() == nullptr && chip.pendingEvents() == 0 && chip.network().pending() == 0);
    const auto answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "cur_etheraddr", {}, 14 + 6)); // the address stays
    CHECK(answer[16] == 2 && answer[21] == 0xfe);
}

TEST(errors_that_would_reset_the_chip_become_unsupported)
{
    using commands::statusForApple;
    CHECK(statusForApple(bcdc::kGetBssInfo, "", bcdc::kNotAssociated) == bcdc::kUnsupported);
    CHECK(statusForApple(bcdc::kGetVar, "wpaie", bcdc::kNotAccessPoint) == bcdc::kUnsupported);
    CHECK(statusForApple(bcdc::kSetVar, "roam_off", bcdc::kBadArgument) == bcdc::kUnsupported);
    // The sets without which its start-up ends are never refused; a get of the same name is
    for (const char *each : { "mpc", "autocountry_default", "scan_force_active", "scan_unassoc_time", "passive_on_restricted" }) {
        CHECK(statusForApple(bcdc::kSetVar, each, bcdc::kUnsupported) == 0 && statusForApple(bcdc::kGetVar, each, -2) == bcdc::kUnsupported);
    }
    CHECK(statusForApple(bcdc::kSetRadio, "", -2) == 0 && statusForApple(bcdc::kSetRegulatory, "", bcdc::kUnsupported) == 0);
    // What the core lists stays, and so does success
    CHECK(statusForApple(bcdc::kGetBssid, "", bcdc::kNotAssociated) == bcdc::kNotAssociated);
    CHECK(statusForApple(bcdc::kSetVar, "escan", -16) == -16 && statusForApple(bcdc::kSetVar, "escan", -2) == bcdc::kUnsupported);
    CHECK(statusForApple(bcdc::kGetVar, "escan", -16) == bcdc::kUnsupported);
    // The core's trial question at its start: any other answer than a good one, and it never asks for the transmit rate
    CHECK(statusForApple(bcdc::kGetVar, "sta_info", bcdc::kBadAddress) == 0 && statusForApple(bcdc::kGetVar, "sta_info", -2) == bcdc::kUnsupported);
    CHECK(statusForApple(bcdc::kSetVar, "sta_info", bcdc::kBadAddress) == bcdc::kUnsupported);
    CHECK(statusForApple(bcdc::kGetVar, "wme_counters", bcdc::kBadAddress) == bcdc::kUnsupported);
    CHECK(statusForApple(bcdc::kGetBssInfo, "", 0) == 0);
}

TEST(the_chips_counters_become_the_cores_statistics)
{
    // The counters of firmware 7.45.265: version 10, 848 bytes. Their places were confirmed on a Pi 5 by watching which ones rise with traffic
    std::vector<uint8_t> counters(848, 0);
    const auto put = [&](size_t at, uint32_t value) { memcpy(&counters[at], &value, 4); };
    put(0, 0x0350000a);
    put(4, 321);
    put(8, 60457);
    put(64, 698);
    put(68, 133800);
    put(344, 890);
    uint8_t out[commands::kStatistics];
    CHECK(commands::statisticsForApple(counters.data(), counters.size(), out) == commands::kStatistics);
    // Walked as the core does (parseIFStatsContainer): a kind, a length, data, aligned to 4
    unsigned kinds = 0;
    size_t at = 0;
    while (at < sizeof(out)) {
        uint16_t kind = 0, length = 0;
        memcpy(&kind, out + at, 2);
        memcpy(&length, out + at + 2, 2);
        const uint8_t *data = out + at + 4;
        CHECK(at + 4 + length <= sizeof(out));
        uint64_t frames = 0, bytes = 0;
        uint32_t beacons = 0;
        if (kind == 2) {
            CHECK(kinds == 0 && length == 1 && data[0] == 0); // the interface first: without it the core takes no other
        } else if (kind == 0x502) {
            CHECK(length == 184);
            memcpy(&frames, data + 8, 8);
            memcpy(&bytes, data + 16, 8);
            CHECK(frames == 321 && bytes == 60457);
            memcpy(&frames, data + 96, 8);
            memcpy(&bytes, data + 104, 8);
            CHECK(frames == 698 && bytes == 133800);
        } else {
            CHECK(kind == 0x503 && length == 12 && data[0] == 1 && data[1] == 0);
            memcpy(&beacons, data + 4, 4);
            CHECK(beacons == 890);
        }
        kinds++;
        at += 4 + cyw::roundUp(length, 4);
    }
    CHECK(kinds == 3 && at == sizeof(out));
    counters[0] = 30; // another version has other places
    CHECK(commands::statisticsForApple(counters.data(), counters.size(), out) == 0);
    counters[0] = 10;
    CHECK(commands::statisticsForApple(counters.data(), 400, out) == 0); // cut short
}

TEST(commands_are_fitted_only_where_it_is_known)
{
    const auto fitted = [](uint32_t number, std::vector<uint8_t> data, bool joined = false) {
        std::vector<uint8_t> command(16);
        const bcdc::Header header = { number, uint32_t(data.size()), bcdc::kFlagSet, 0 };
        memcpy(command.data(), &header, 16);
        command.insert(command.end(), data.begin(), data.end());
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[command.size()]);
        std::copy(command.begin(), command.end(), exact.get());
        commands::fit(exact.get(), command.size(), joined);
        return std::vector<uint8_t>(exact.get() + 16, exact.get() + command.size());
    };
    CHECK((fitted(bcdc::kSetVar, { 'm', 'f', 'p', 0, 1, 0, 0, 0 }) == std::vector<uint8_t>{ 'm', 'f', 'p', 0, 0, 0, 0, 0 }));
    CHECK((fitted(bcdc::kSetVar, { 'm', 'p', 'c', 0, 1, 0, 0, 0 }) == std::vector<uint8_t>{ 'm', 'p', 'c', 0, 1, 0, 0, 0 }));
    // 80 MHz: channels 36, 40, 44 and 48 around 42
    for (const uint16_t side : { 0, 1, 2, 3 }) {
        std::vector<uint8_t> join(50);
        join[44] = 1, join[48] = 42, join[49] = uint8_t(0xe0 | side);
        const std::vector<uint8_t> out = fitted(bcdc::kSetSsid, join);
        CHECK(out[48] == 36 + 4 * side && out[49] == 0xd0);
    }
    // A scan's channel that is a chanspec already stays, whatever its width
    std::vector<uint8_t> wide = { 'e', 's', 'c', 'a', 'n', 0, 1, 0, 0, 0 };
    wide.resize(6 + 72 + 2);
    wide[6 + 68] = 1, wide[6 + 72] = 42, wide[6 + 73] = 0xe0;
    CHECK(fitted(bcdc::kSetVar, wide) == wide);
    // The stay where the chip asks, 20 ms from the core: on 5 GHz as long as where it only listens
    for (const uint8_t channel : { 1, 14, 36, 165 }) {
        for (const uint32_t asks : { 20u, 109u, 110u, 300u, ~0u }) {
            for (const uint32_t listens : { 110u, 1000u, 1001u, ~0u }) {
                std::vector<uint8_t> scan(wide);
                scan[6 + 68] = 2, scan[6 + 72] = 1, scan[6 + 73] = 0;
                scan.push_back(channel), scan.push_back(0);
                cyw::store32(&scan[6 + 56], asks), cyw::store32(&scan[6 + 60], listens);
                const std::vector<uint8_t> out = fitted(bcdc::kSetVar, scan);
                CHECK(cyw::load32(&out[6 + 56]) == (channel > 14 && listens <= 1000 && asks < listens ? listens : asks) && cyw::load32(&out[6 + 60]) == listens);
                // With a network joined the core's own time stays, but not in a search for a name: one in its place, or in the list behind the channels
                CHECK(cyw::load32(&fitted(bcdc::kSetVar, scan, true)[6 + 56]) == asks);
                std::vector<uint8_t> named(scan), listed(scan);
                named[6 + 8] = 1, named[6 + 12] = 'x', listed[6 + 70] = 1;
                CHECK(fitted(bcdc::kSetVar, named, true) == fitted(bcdc::kSetVar, named) && cyw::load32(&fitted(bcdc::kSetVar, named)[6 + 56]) == cyw::load32(&out[6 + 56]));
                CHECK(fitted(bcdc::kSetVar, listed, true) == fitted(bcdc::kSetVar, listed));
            }
        }
    }
    // An address that is announced but not there
    for (size_t length = 48; length < 56; length++) {
        std::vector<uint8_t> join(length);
        join[42] = 1;
        CHECK(fitted(bcdc::kSetSsid, join) == join);
    }
    // The join that the core sent in QEMU, byte by byte, after its name
    std::vector<uint8_t> asked(36), wanted(36);
    for (const uint8_t byte : { 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0x24, 0xd0, 2, 0, 0x5e, 0, 0, 2 }) {
        asked.push_back(byte);
    }
    for (const uint8_t byte : { 2, 0, 0x5e, 0, 0, 2, 0, 0, 1, 0, 0, 0, 0x24, 0xd0, 0, 0, 0, 0, 0, 0 }) {
        wanted.push_back(byte);
    }
    CHECK(fitted(bcdc::kSetSsid, asked) == wanted);
    asked[44] = 1; // both numbers: not a form that is known
    CHECK(fitted(bcdc::kSetSsid, asked) == asked);
    // Lengths that lie change nothing and read nothing beyond the end
    for (size_t length = 0; length < 120; length++) {
        std::vector<uint8_t> join(length, 0xee);
        CHECK(fitted(bcdc::kSetSsid, join) == join);
        std::vector<uint8_t> scan = { 'e', 's', 'c', 'a', 'n', 0, 1, 0, 0, 0 };
        scan.resize(10 + length, 0xee);
        CHECK(fitted(bcdc::kSetVar, scan) == scan);
        CHECK(fitted(bcdc::kSetVar, join) == join);
    }
}

/// Byte by byte what brcmfmac sent to this chip for a join (recorded on a Pi 5; the address is made up).
TEST(a_join_becomes_the_one_that_linux_sends)
{
    const auto made = [](uint32_t number, uint32_t flags, const std::vector<uint8_t> &data, size_t room) {
        const bcdc::Header header = { number, uint32_t(data.size()), flags, 0 };
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[room]);
        memset(exact.get(), 0xaa, room);
        memcpy(exact.get(), &header, 16);
        std::copy(data.begin(), data.end(), exact.get() + 16);
        const size_t length = commands::joinAsLinux(exact.get(), 16 + data.size(), room);
        CHECK(length <= room && (length == 16 + data.size() || headerOf(exact.get()).length == length - 16));
        return std::vector<uint8_t>(exact.get(), exact.get() + length);
    };
    std::vector<uint8_t> asked = { 7, 0, 0, 0, 'p', 'i', '-', 't', 'e', 's', 't' };
    asked.resize(36);
    std::vector<uint8_t> linux(asked);
    for (const uint8_t byte : { 2, 7, 0x5e, 1, 2, 3, 0, 0, 1, 0, 0, 0, 0x2c, 0xd0, 0, 0, 0, 0, 0, 0 }) {
        asked.push_back(byte); // with the room where the core's list of addresses was
    }
    for (const int byte : { 0xff, 0, 0, 0, 0x10, 0, 0, 0, 0x40, 1, 0, 0, 0x90, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 2, 7, 0x5e, 1, 2, 3, 0, 0, 1, 0, 0, 0, 0x2c, 0xd0 }) {
        linux.push_back(uint8_t(byte));
    }
    linux.insert(linux.begin(), { 'j', 'o', 'i', 'n', 0 });
    const std::vector<uint8_t> out = made(bcdc::kSetSsid, bcdc::kFlagSet | 0x70000, asked, 200);
    CHECK(headerOf(out.data()).command == bcdc::kSetVar && headerOf(out.data()).flags == (bcdc::kFlagSet | 0x70000));
    CHECK(linux.size() == 5 + 70 && std::vector<uint8_t>(out.begin() + 16, out.end()) == linux);
    CHECK(made(bcdc::kSetSsid, bcdc::kFlagSet, asked, 16 + 75).size() == 16 + 75);
    const auto same = [&](uint32_t number, uint32_t flags, const std::vector<uint8_t> &data, size_t room) {
        const std::vector<uint8_t> after = made(number, flags, data, room);
        return headerOf(after.data()).command == number && std::vector<uint8_t>(after.begin() + 16, after.end()) == data;
    };
    CHECK(same(bcdc::kSetSsid, bcdc::kFlagSet, asked, 16 + 74) && same(bcdc::kSetSsid, 0, asked, 200) && same(bcdc::kSetVar, bcdc::kFlagSet, asked, 200));
    // Only a name: any access point, and the firmware's own times
    for (const size_t length : { 4, 11, 36, 41 }) {
        const std::vector<uint8_t> any = made(bcdc::kSetSsid, bcdc::kFlagSet, std::vector<uint8_t>(asked.begin(), asked.begin() + long(length)), 200);
        CHECK(any.size() == 16 + 5 + 68);
        for (size_t i = 0; i < 68; i++) {
            const uint8_t expected = i < 36 ? (i < length ? asked[i] : 0) : i == 36 || (i >= 40 && i < 62) ? 0xff : 0;
            CHECK(any[16 + 5 + i] == expected);
        }
    }
    // A number of channels that lies
    for (const size_t count : { 5, 6, 0xffff }) {
        std::vector<uint8_t> join(asked);
        join[44] = uint8_t(count), join[45] = uint8_t(count >> 8);
        CHECK(same(bcdc::kSetSsid, bcdc::kFlagSet, join, 4000));
    }
    for (size_t length = 0; length < 60; length++) {
        std::vector<uint8_t> join(length, 0xee);
        made(bcdc::kSetSsid, bcdc::kFlagSet, join, 200);
    }
}

TEST(the_model_answers_sets_as_the_real_chip_did)
{
    // What the real chip answered to each of these settings, sent from Linux with the bytes that Apple's core sends
    for (const char *refused : { "autocountry_default", "autocountry", "bus:h2dindx_w_d2hdma", "bus:fl_prio_map", "lq_wa_params", "event_log_set_init",
             "event_log_set_shrink", "ecounters", "wsec_info", "icmp", "disassoc_dly" }) {
        CHECK(ChipModel::setAnswer(refused) == bcdc::kUnsupported);
    }
    for (const char *taken : { "mpc", "scan_force_active", "event_msgs", "event_msgs_ext", "hs20_ie", "wpaie", "mfp", "scan_unassoc_time" }) {
        CHECK(ChipModel::setAnswer(taken) == 0);
    }
    CHECK(ChipModel::setAnswer("lpc") == -5 && ChipModel::setAnswer("pkt_filter_delete") == -2);
    CHECK(ChipModel::refused("event_msgs_ext")); // a get still is
    // None of them may reach the core as anything but "unsupported" or done: other errors reset the chip
    for (const int32_t status : { -1, -2, -5, -23 }) {
        CHECK(commands::statusForApple(bcdc::kSetVar, "join_pref", status) == bcdc::kUnsupported);
    }
}

TEST(the_word_sae_goes_in_front_of_the_chips_abilities)
{
    const auto offered = [](const std::string &text, size_t given, size_t room) {
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[16 + room]);
        memset(exact.get(), 0, 16 + room);
        const bcdc::Header header = { bcdc::kGetVar, uint32_t(given), 0, 0 };
        memcpy(exact.get(), &header, 16);
        memcpy(exact.get() + 16, text.data(), text.size());
        const size_t length = commands::offerSAE(exact.get(), 16 + given, 16 + room);
        bcdc::Header after;
        memcpy(&after, exact.get(), 16);
        CHECK(after.length == length - 16);
        return std::pair<std::string, size_t>(std::string(reinterpret_cast<const char *>(exact.get()) + 16, strnlen(reinterpret_cast<const char *>(exact.get()) + 16, room)), length - 16);
    };
    const std::string plain = "ap sta mfp sae_ext fbt ";
    CHECK(offered(plain, 100, 100) == std::make_pair("sae " + plain, size_t(100)));
    CHECK(offered(plain, plain.size() + 1, 100) == std::make_pair("sae " + plain, plain.size() + 5)); // it grows
    CHECK(offered(plain, plain.size() + 1, plain.size() + 4) == std::make_pair(plain, plain.size() + 1)); // no room for it
    CHECK(offered("ap sta fbt ", 100, 100).first == "ap sta fbt "); // a chip that leaves it to nobody
    CHECK(offered("ap xsae_ext fbt ", 100, 100).first == "ap xsae_ext fbt ");
    CHECK(offered("sae_ext ", 9, 13).first == "sae sae_ext ");
    uint8_t none[16] = {};
    CHECK(commands::offerSAE(none, 16, 16) == 16);
}

TEST(the_word_cdef_is_added_where_the_chip_has_both_bands)
{
    const auto offered = [](const std::string &text, size_t room, bool both) {
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[16 + room]);
        memset(exact.get(), 0, 16 + room);
        const bcdc::Header header = { bcdc::kGetVar, uint32_t(text.size() + 1), 0, 0 };
        memcpy(exact.get(), &header, 16);
        memcpy(exact.get() + 16, text.data(), text.size());
        size_t length = 16 + text.size() + 1;
        length = both ? commands::offerSAE(exact.get(), length, 16 + room) : length;
        length = commands::offerCountry(exact.get(), length, 16 + room);
        const std::string now(reinterpret_cast<const char *>(exact.get()) + 16, strnlen(reinterpret_cast<const char *>(exact.get()) + 16, room));
        CHECK(headerOf(exact.get()).length == length - 16 && length - 16 == now.size() + 1);
        return now;
    };
    const std::string chip = "ap sta dualband sae_ext fbt ";
    CHECK(offered(chip, 100, false) == "cdef " + chip);
    CHECK(offered(chip, 100, true) == "cdef sae " + chip);
    CHECK(offered(chip, chip.size() + 6, false) == "cdef " + chip && offered(chip, chip.size() + 5, false) == chip); // the last one does not fit
    CHECK(offered(chip, chip.size() + 9, true) == "sae " + chip);
    CHECK(offered("ap sta sae_ext fbt ", 100, false) == "ap sta sae_ext fbt "); // the core asks for both words before it names a country
    CHECK(offered("ap xdualband ", 100, false) == "ap xdualband ");
}

namespace {

std::vector<uint32_t> channelsOf(ChipModel &chip, commands::StandIns &standIns)
{
    const auto answer = run(chip, standIns, appleCommand(bcdc::kGetVar, false, "chanspecs", {}, 10 + 1530));
    std::vector<uint32_t> all(cyw::load32(&answer[16]));
    memcpy(all.data(), &answer[20], 4 * all.size());
    return all;
}

} // namespace

/// Command 261 as AppleBCMWLANCore::populateCountryList reads it: how many at 12, and from 16 on each in four bytes, which it compares as text.
TEST(the_model_lists_the_countries_it_knows)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    const auto answer = run(chip, standIns, appleCommand(261, false, "", { 0x10, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 0x410));
    CHECK(headerOf(answer.data()).status == 0 && answer.size() >= 16 + 0x410);
    std::vector<std::string> names;
    for (uint32_t i = 0; i < cyw::load32(&answer[16 + 12]) && i < 256; i++) {
        names.push_back(std::string(reinterpret_cast<const char *>(&answer[16 + 16 + 4 * i]), 4));
    }
    CHECK(names == (std::vector<std::string>{ std::string("US\0", 4), std::string("DE\0", 4) }));
    CHECK(headerOf(run(chip, standIns, appleCommand(261, false, "", {}, 20)).data()).status == bcdc::kBufferTooShort);
}

TEST(a_country_is_taken_in_small_letters_too_and_nonsense_is_not)
{
    for (const auto &[written, wanted] : std::vector<std::pair<std::string, std::string>> { { "US", "US" }, { "de", "DE" }, { "dE", "DE" }, { "Jp", "JP" } }) {
        char to[3] = { '?', '?', '?' };
        CHECK(commands::takeCountry(to, written.c_str()) && to[2] == 0 && wanted == to);
        CHECK(commands::namesCountry(reinterpret_cast<const uint8_t *>(to)));
    }
    for (const char *none : { "", "d", "deu", "macos", "d1", "1", "00", "xx", "XZ", "zz", "ZZ", "\xc3\xa4", " de", "d " }) {
        char to[3] = { '?', '?', '?' };
        CHECK(!commands::takeCountry(to, none) && to[0] == '?' && to[2] == '?'); // the chip keeps its own
    }
}

TEST(the_model_has_other_channels_in_another_country)
{
    ChipModel chip = model();
    commands::StandIns standIns;
    const auto has = [&](uint32_t chanspec) { const auto all = channelsOf(chip, standIns); return std::count(all.begin(), all.end(), chanspec) == 1; };
    const auto searched = [&](uint16_t chanspec) {
        std::vector<uint8_t> parameters(8 + 64 + 2, 0);
        parameters[0] = 1, parameters[4] = 1, parameters[8 + 60] = 1; // start; one channel
        memcpy(&parameters[8 + 64], &chanspec, 2);
        return headerOf(run(chip, standIns, appleCommand(bcdc::kSetVar, true, "escan", parameters, 0)).data()).status == 0;
    };
    const auto known = [&](uint8_t channel) { return run(chip, standIns, appleCommand(bcdc::kGetVar, false, "per_chan_info", { channel, 0x10, 0, 0 }, 14 + 4))[16] != 0; };
    const auto enter = [&](char first, char second) {
        while (chip.pendingEvents() != 0) {
            uint8_t frame[512];
            chip.nextEvent(frame, sizeof(frame));
        }
        const uint8_t a = uint8_t(first), b = uint8_t(second);
        run(chip, standIns, appleCommand(bcdc::kSetVar, true, "country", { a, b, 0, 0, 0, 0, 0, 0, a, b, 0, 0 }, 0));
    };
    CHECK(has(0x100b) && !has(0x100c) && !has(0x100d) && !searched(0x100d) && !known(13)); // what the real one said in the USA
    CHECK(has(0xd090) && has(0xd0a5) && has(0xd98e) && has(0xe08a) && has(0xe09b));
    enter('U', 'S');
    CHECK(chip.pendingEvents() == 0); // nothing has changed
    enter('D', 'E');
    CHECK(chip.pendingEvents() == 1);
    uint8_t frame[512];
    const size_t length = chip.nextEvent(frame, sizeof(frame));
    uint32_t type = 0, status = 1;
    uint16_t flags = 0;
    CHECK(length > bcdc::kEventStart + bcdc::kEventMessage + 2 && commands::readEvent(frame, length, type, status, flags) && type == 47 && status == 0); // the core wants three bytes or more
    CHECK(memcmp(frame + bcdc::kEventStart + bcdc::kEventMessage, "DE", 3) == 0);
    // Channels 1 to 13, 36 to 64 and 100 to 140; nothing that reaches beyond
    CHECK(has(0x100c) && has(0x100d) && searched(0x100d) && known(13) && !has(0x100e));
    CHECK(has(0xd08c) && !has(0xd090) && !has(0xd095) && !searched(0xd095) && has(0xd986) && !has(0xd98e) && !has(0xd886 + 0x11) && has(0xe07a) && !has(0xe08a) && !has(0xe09b));
    chip.reset();
    CHECK(!has(0x100d) && has(0xd090));
}

TEST(the_core_may_say_with_what_security_to_roam)
{
    commands::StandIns standIns;
    const auto answered = [&](bool set, const std::vector<uint8_t> &value) {
        const auto command = appleCommand(set ? bcdc::kSetVar : bcdc::kGetVar, set, "wsec_info", value, uint32_t(10 + value.size()));
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[command.size()]);
        std::copy(command.begin(), command.end(), exact.get());
        uint8_t out[64];
        const size_t length = standIns.answer(exact.get(), command.size(), out, sizeof(out));
        bcdc::Header header = {};
        memcpy(&header, out, length < sizeof(header) ? 0 : sizeof(header));
        CHECK(length == 0 || (length == 16 && header.length == 0 && header.status == 0 && (header.flags & bcdc::kFlagError) == 0));
        return length != 0;
    };
    CHECK(answered(true, { 1, 0, 0, 1, 7, 1, 4, 0, 0, 0, 7, 0 }));
    for (const uint8_t other : { 6, 8, 10, 12, 14 }) { // 192-bit mode, the password again, SAE-PK, transition disabled, operating channel validation
        CHECK(!answered(true, { 1, 0, 0, 1, other, 1, 4, 0, 0, 0, 7, 0 }));
    }
    CHECK(!answered(true, { 1, 0, 0, 2, 7, 1, 4, 0, 0, 0, 7, 0 }) && !answered(false, { 1, 0, 0, 1, 7, 1, 4, 0, 0, 0, 7, 0 }));
    CHECK(!answered(true, { 1, 0, 0, 1, 7, 1, 4 }) && !answered(true, {}));
}

TEST(a_roam_names_one_access_point_or_any)
{
    const auto fitted = [](std::vector<uint8_t> value, uint32_t flags = bcdc::kFlagSet) {
        std::vector<uint8_t> command(16);
        const bcdc::Header header = { bcdc::kReassociate, uint32_t(value.size()), flags, 0 };
        memcpy(command.data(), &header, 16);
        command.insert(command.end(), value.begin(), value.end());
        commands::fit(command.data(), command.size());
        return std::vector<uint8_t>(command.begin() + 16, command.end());
    };
    const auto list = [](uint16_t points) {
        std::vector<uint8_t> value(68);
        value[6] = uint8_t(points), value[7] = uint8_t(points >> 8), value[8] = 2, value[12] = 0x24, value[13] = 0xd0, value[14] = 0x06, value[15] = 0x10;
        for (unsigned i = 0; i < 42; i++) {
            value[26 + i] = uint8_t(i + 1);
        }
        return value;
    };
    const std::vector<uint8_t> one = fitted(list(1)), two = fitted(list(2));
    CHECK((std::vector<uint8_t>(one.begin(), one.begin() + 8) == std::vector<uint8_t>{ 1, 2, 3, 4, 5, 6, 0, 0 }));
    CHECK((std::vector<uint8_t>(two.begin(), two.begin() + 8) == std::vector<uint8_t>{ 255, 255, 255, 255, 255, 255, 0, 0 }));
    CHECK(two[8] == 2 && two[12] == 0x24 && two[14] == 0x06 && std::all_of(two.begin() + 26, two.begin() + 38, [](uint8_t b) { return b == 0; }));
    // Without a list, and what is no list, it stays as it is
    for (const uint16_t points : { 0, 8, 0xffff }) {
        CHECK(fitted(list(points)) == list(points));
    }
    CHECK(fitted(list(2), 0) == list(2) && fitted({ 1, 2, 3 }) == std::vector<uint8_t>({ 1, 2, 3 }));
}

TEST(an_event_has_the_makers_sign)
{
    std::vector<uint8_t> event(4 + 24 + 48);
    const uint8_t head[] = { 0x88, 0x6c, 0x80, 0x01, 0, 0, 0, 0x00, 0x10, 0x18, 0, 1 };
    memcpy(&event[16], head, sizeof(head));
    CHECK(commands::soundEvent(event.data(), event.size()) && !commands::soundEvent(event.data(), event.size() - 1));
    for (const size_t at : { 23, 24, 25, 26, 27 }) { // the maker's number, and "an event"
        std::vector<uint8_t> other = event;
        other[at] ^= 2;
        CHECK(!commands::soundEvent(other.data(), other.size()));
    }
}
