// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDIOPort.cpp
//  Tests
//
//  The whole way of Apple's commands to the real chip, without the kernel: Exchange, the port, SDIO's registers (Board), and behind them the
//  model of the firmware.
//

#include "ChipModel.hpp"
#include "Exchange.hpp"
#include "SDIOPort.hpp"
#include "Test.hpp"

#include <algorithm>
#include <set>
#include <cstring>

using cyw::load32;
using cyw::store32;

namespace {

std::vector<std::string> heard; // variables, by name

const uint8_t kUs[6] = { 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f };

/// A packet as macOS gives it: under our address. The driver sends no other.
Data fromUs(Data packet)
{
    memcpy(&packet[6], kUs, sizeof(kUs));
    return packet;
}

struct Machine final : cyw::Exchange::Owner {
    Board board;
    std::unique_ptr<cyw::FrameBuffers> buffers = std::make_unique<cyw::FrameBuffers>();
    cyw::SDIOPort port{ board };
    cyw::Exchange exchange{ board, *this };
    std::unique_ptr<ChipModel> model = std::make_unique<ChipModel>();
    Data code = noise(200000), settings = bytes("boardtype=0x123\nmacaddr=02:00:00:00:00:01\n");
    cyw::FirmwareFiles files;

    std::vector<int32_t> answers;
    std::vector<uint32_t> events, statuses;
    std::vector<Data> packets, bodies;
    unsigned statistics = 0;
    uint8_t eventChannel = 1; // 2: this firmware sends them among the data
    bool lost = false;

    explicit Machine(Fault fault = Fault::none) : board(fault)
    {
        logged.clear();
        port.setBuffers(buffers.get());
        board.lend(buffers.get(), sizeof(cyw::FrameBuffers));
        port.setDirect(getenv("TEST_DIRECT") != nullptr);
        if (getenv("TEST_BUNDLES") != nullptr) { // and asleep during each transfer
            exchange.bundles = cyw::Exchange::kUsualBundles;
            port.setMaySleep(true);
            port.takeWay(13);
            board.directTakes = 20;
        }
        files = { { code.data(), code.size() }, { settings.data(), settings.size() }, kUs };
        model->configure(kUs, "wl0: version test");
        board.chip.onPacket = [this](const Data &packet) { model->sendFrame(packet.data(), packet.size()); };
    }

    IOReturn start()
    {
        const IOReturn result = port.start(files);
        if (result == kIOReturnSuccess) {
            board.chip.onCommand = [this](const Data &command) {
                Data answer(16 + 4096);
                answer.resize(model->answer(command.data(), command.size(), answer.data(), answer.size()));
                return answer;
            };
            exchange.setPort(&port);
        }
        return result;
    }

    void answered(void *, cyw::Bytes answer) override
    {
        bcdc::Header header = {};
        header.status = 1;
        memcpy(&header, answer.data, answer.length != 0 ? sizeof(header) : 0);
        answers.push_back(header.status);
        last.assign(answer.data, answer.data + answer.length);
    }
    void happened(cyw::Bytes frame) override
    {
        uint32_t type = 0, status = 0;
        uint16_t flags = 0;
        CHECK(commands::readEvent(frame.data, frame.length, type, status, flags));
        events.push_back(type);
        statuses.push_back(status);
        bodies.emplace_back(frame.data, frame.data + frame.length);
    }
    void received(cyw::Bytes frame) override { packets.emplace_back(frame.data, frame.data + frame.length); }
    void counted(cyw::Bytes) override { statistics++; }
    void noted(uint32_t, bool, const char *, int32_t, bool) override {}
    Data last;

    void step(unsigned milliseconds = 1)
    {
        for (unsigned i = 0; i < milliseconds; i++) {
            Data frame(2048);
            while (const size_t length = model->nextEvent(frame.data(), frame.size())) {
                board.chip.queue(eventChannel, Data(frame.begin(), frame.begin() + length));
            }
            while (const size_t length = model->nextFrame(frame.data(), frame.size())) {
                board.chip.bring(Data(frame.begin(), frame.begin() + length));
            }
            lost = exchange.step() != kIOReturnSuccess || lost;
            board.delay(1000);
        }
    }

    int32_t ask(uint32_t number, bool set, const std::string &name, const Data &value, uint16_t room = 4)
    {
        Data data(name.begin(), name.end());
        if (!name.empty()) {
            data.push_back(0);
        }
        data.insert(data.end(), value.begin(), value.end());
        const bcdc::Header header = { number, uint32_t(data.size()) << 16 | room, uint32_t(++_id) << 16 | (set ? bcdc::kFlagSet : 0), 0 };
        Data bytes(16);
        memcpy(bytes.data(), &header, 16);
        bytes.insert(bytes.end(), data.begin(), data.end());
        const size_t before = answers.size();
        CHECK(exchange.command(this, { bytes.data(), bytes.size() }));
        for (unsigned i = 0; answers.size() == before; i++) {
            CHECK(i < 10000);
            step();
        }
        return answers.back();
    }

private:
    uint16_t _id = 0;
};

Data ssid(const char *name)
{
    Data value(36);
    value[0] = uint8_t(strlen(name));
    memcpy(&value[4], name, strlen(name));
    return value;
}

} // namespace

TEST(apples_commands_reach_a_chip_over_sdio_and_a_protected_network_is_joined)
{
    Machine machine;
    OK(machine.start());
    CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    CHECK(std::string(machine.last.begin() + 16, machine.last.end()).find("wl0: version test") == 0);
    CHECK(machine.ask(bcdc::kGetVar, false, "roam_cache", {}, 100) == bcdc::kUnsupported);
    CHECK(machine.ask(bcdc::kGetVar, false, "sta_info", Data(6), 280) == 0); // before the join, without an address: zeros, not the question
    CHECK(machine.last.size() > 16 + 200 && std::all_of(machine.last.begin() + 16, machine.last.end(), [](uint8_t b) { return b == 0; }));
    CHECK(machine.ask(bcdc::kGetVar, false, "chanspecs", {}, 1540) == 0); // an answer and a command of more than one block
    CHECK(machine.last[16] == 84);
    CHECK(machine.ask(bcdc::kGetVar, false, "cap", {}, 2032) == 0);       // the largest that the bus allows

    CHECK(machine.ask(bcdc::kSetVar, true, "cur_etheraddr", Data(kUs, kUs + 6)) == 0);
    CHECK(machine.ask(bcdc::kSetVar, true, "sup_wpa", { 1, 0, 0, 0 }) == 0);
    CHECK(machine.ask(bcdc::kSetVar, true, "wpa_auth", { 0x80, 0, 0, 0 }) == 0);
    Data key = { 32, 0, 0, 0 };
    key.insert(key.end(), ChipModel::kProtectedKey, ChipModel::kProtectedKey + 32);
    key.resize(4 + 260);
    CHECK(machine.ask(bcdc::kSetWsecPmk, true, "", key) == 0);
    Data scan(8 + 64);
    scan[4] = 1;
    CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan) == 0);
    machine.step(20);
    CHECK(machine.events == std::vector<uint32_t>(ChipModel::kAlwaysThere + 1, bcdc::kEscanResult));
    machine.events.clear();
    CHECK(machine.ask(bcdc::kSetSsid, true, "", ssid(ChipModel::kNetworks[1].name)) == 0);
    machine.step(200);
    CHECK((machine.events == std::vector<uint32_t>{ bcdc::kAuth, bcdc::kAssoc, bcdc::kSetSsidEvent, bcdc::kLink, bcdc::kPskSup }));
    CHECK(machine.model->keyed() && machine.model->keysInstalled() && machine.packets.empty());
    const uint8_t *bssid = ChipModel::kNetworks[1].bssid;
    CHECK(machine.ask(bcdc::kGetVar, false, "sta_info", Data(bssid, bssid + 6), 280) == 0);
    CHECK(machine.last[16] == 4 && cyw::load32(&machine.last[16 + 68]) == 433300); // where the core reads the rate, in kbit/s
    // No key stays in the buffer that frames go out of
    const uint8_t *sent = machine.buffers->send, *end = sent + sizeof(machine.buffers->send);
    CHECK(std::search(sent, end, ChipModel::kProtectedKey, ChipModel::kProtectedKey + 32) == end);

    // An ARP question to the router, and its answer
    Data arp(60);
    memset(arp.data(), 0xff, 6);
    memcpy(&arp[6], kUs, 6);
    const uint8_t request[] = { 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1 };
    memcpy(&arp[12], request, sizeof(request));
    memcpy(&arp[22], kUs, 6);
    memcpy(&arp[28], ModelNetwork::kClient, 4);
    memcpy(&arp[38], ModelNetwork::kRouter, 4);
    for (unsigned i = 0; i < 30; i++) { // more than the firmware takes at once
        IOReturn result;
        while ((result = machine.exchange.transmit({ arp.data(), arp.size() })) == kIOReturnNoResources) {
            machine.step();
        }
        OK(result);
    }
    machine.step(50);
    CHECK(machine.packets.size() == 30 && machine.packets[0][13] == 0x06 && machine.packets[0][21] == 2);
    machine.step(3000);
    CHECK(machine.statistics >= 1 && !machine.lost);
}

TEST(a_chip_that_halts_or_stays_silent_is_given_up_and_can_start_again)
{
    for (const Fault fault : { Fault::silent, Fault::halts }) {
        Machine machine;
        OK(machine.start());
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        machine.board.chip.breakWith(fault);
        const size_t before = machine.answers.size();
        const Data question = [] { Data q(16 + 260); store32(&q[0], bcdc::kGetVar); store32(&q[4], 260); store32(&q[8], 99 << 16); memcpy(&q[16], "ver", 4); return q; }();
        CHECK(!machine.exchange.working() && machine.exchange.command(&machine, { question.data(), question.size() }) && machine.exchange.working());
        machine.step(4000);
        CHECK(machine.lost == (fault == Fault::halts) && machine.exchange.working() == !machine.lost);
        machine.step(3000);
        CHECK(machine.lost && machine.answers.size() == before && !machine.exchange.working() && machine.exchange.pause() == 0); // it stays with the core, which starts the chip again
        machine.exchange.drop();
        machine.port.stop();
        machine.board.chip = Chip(0x15264345, Fault::none); // without power it forgets everything, which the board does not do by itself
        OK(machine.start());
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    }
}

TEST(a_firmware_that_does_not_start_leaves_the_chip_off)
{
    for (const Fault fault : { Fault::noCard, Fault::badMemory, Fault::firmwareDead, Fault::otherProtocol }) {
        Machine machine(fault);
        CHECK(machine.start() != kIOReturnSuccess);
        const uint8_t packet[60] = {};
        CHECK(machine.exchange.transmit({ packet, sizeof(packet) }) == kIOReturnNotReady);
        CHECK(!machine.board.chipOn());
    }
}

TEST(a_broken_frame_costs_only_itself)
{
    Machine machine;
    OK(machine.start());
    machine.board.chip.breakWith(Fault::brokenFrame);
    CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    CHECK(!machine.lost && wasLogged("no frame: "));
}

TEST(commands_wait_for_the_firmware_and_leave_nothing_in_the_buffer)
{
    Machine machine;
    OK(machine.start());
    Data command(16 + 100, 0x77);
    store32(&command[0], bcdc::kGetVersion);
    store32(&command[4], 100);
    store32(&command[8], 0);
    store32(&command[12], 0);
    unsigned sent = 0;
    IOReturn result;
    while ((result = machine.port.command({ command.data(), command.size() })) == kIOReturnSuccess) {
        CHECK(++sent < 20);
        const uint8_t *buffer = machine.buffers->send, *end = buffer + sizeof(machine.buffers->send);
        CHECK(std::search_n(buffer, end, 8, 0x77) == end); // the firmware's own bytes may still be there
    }
    CHECK(sent > 0 && result == kIOReturnNoResources); // the firmware says how many it takes
    CHECK(machine.port.command({ command.data(), 15 }) == kIOReturnBadArgument);
}

TEST(frames_with_nothing_in_them_are_passed_over)
{
    Machine machine;
    OK(machine.start());
    for (const uint8_t channel : { 0, 1, 2 }) {
        machine.board.chip.queue(channel, {});
    }
    machine.board.chip.queue(2, { 0x20, 0, 0, 0xff }); // its header says more than there is
    machine.board.chip.queue(0, Data(16, 1));
    cyw::ChipPort::Item item;
    for (unsigned i = 0; i < 100 && item.kind == cyw::ChipPort::Item::none; i++) {
        OK(machine.port.next(item));
        machine.board.delay(1000);
    }
    CHECK(item.kind == cyw::ChipPort::Item::answer && item.bytes.length == 16);
}

TEST(a_refusal_that_would_end_the_cores_start_becomes_a_success)
{
    Machine machine;
    OK(machine.start());
    CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0); // becomes `country`
    CHECK((machine.last[8] & bcdc::kFlagError) == 0 && machine.model->refusals() == 0);
    machine.model->refuseSets("roam_off,#20");
    CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0); // a chip that does not know the country
    CHECK((machine.last[8] & bcdc::kFlagError) == 0 && std::string(machine.model->lastRefusedSet()) == "country");
    CHECK(machine.ask(bcdc::kSetVar, true, "mpc", { 1, 0, 0, 0 }) == 0 && machine.ask(bcdc::kSetRadio, true, "", { 0, 0, 0, 0 }) == 0);
    CHECK(std::string(machine.model->lastRefusedSet()) == "#38");
    CHECK(machine.ask(bcdc::kSetVar, true, "roam_off", { 1, 0, 0, 0 }) == 0 && machine.ask(20, true, "", { 1, 0, 0, 0 }) == 0);
    CHECK(machine.model->refusals() == 3);
    CHECK(machine.ask(bcdc::kSetVar, true, "roam_of", { 1, 0, 0, 0 }) == bcdc::kUnsupported && machine.ask(2, true, "", { 0, 0, 0, 0 }) == 0);
    CHECK((machine.last[8] & bcdc::kFlagError) == 0);
}

/// The regulations' file goes in pieces, as Apple's core cuts it: the piece's flags, kind 2, its length and no checksum, then its bytes, and 1 to 8 zeros up to a multiple of 8.
/// 0x1000: the header's version, 2: the first piece, 4: the last one.
TEST(the_regulations_reach_the_chip_whole_and_in_order)
{
    Machine machine;
    OK(machine.start());
    const Data file = noise(2676); // as long as the real one
    const auto send = [&](uint16_t flags, size_t from, size_t length, size_t zeros) {
        Data value = { uint8_t(flags), uint8_t(flags >> 8), 2, 0, uint8_t(length), uint8_t(length >> 8), 0, 0, 0, 0, 0, 0 };
        value.insert(value.end(), file.begin() + from, file.begin() + from + length);
        value.resize(value.size() + zeros);
        return machine.ask(bcdc::kSetVar, true, "clmload", value);
    };
    const ChipModel::Regulations &got = machine.model->regulations();
    CHECK(send(0x1004, 1408, 1268, 8) != 0 && got.pieces == 0); // the end without a beginning
    CHECK(send(0x1002, 0, 1408, 4) == 0 && got.pieces == 1 && got.first == 0x1002 && !got.whole);
    CHECK(send(0x1004, 1408, 1268, 8) == 0 && got.pieces == 2 && got.first == 0x1002 && got.last == 0x1004 && got.whole);
    CHECK(Data(got.bytes, got.bytes + got.length) == file);

    CHECK(send(0x1002, 0, 1000, 4) == 0 && send(0x1000, 1000, 1000, 4) == 0 && send(0x1004, 2000, 676, 0) == 0); // anew, in three
    CHECK(got.pieces == 3 && got.whole && Data(got.bytes, got.bytes + got.length) == file);
    CHECK(send(0x1006, 0, 700, 4) == 0 && got.pieces == 1 && got.whole); // and one that is both
    CHECK(Data(got.bytes, got.bytes + got.length) == Data(file.begin(), file.begin() + 700));
    CHECK(send(0x1000, 700, 100, 4) != 0 && got.length == 700); // nothing comes after the end
    const auto wrong = [&](uint8_t kind, uint8_t length) {
        Data value = { 0x06, 0x10, kind, 0, length, 0, 0, 0, 0, 0, 0, 0 };
        value.resize(12 + 100, 0x55);
        return machine.ask(bcdc::kSetVar, true, "clmload", value);
    };
    CHECK(wrong(3, 100) != 0 && wrong(2, 101) != 0 && wrong(2, 0) != 0 && got.length == 700); // of another kind, longer than what came, empty
    const Data longer = noise(6000);
    for (size_t at = 0; at < longer.size(); at += 1000) { // longer than the model keeps
        Data value = { uint8_t(at == 0 ? 2 : at == 5000 ? 4 : 0), 0x10, 2, 0, 0xe8, 3, 0, 0, 0, 0, 0, 0 };
        value.insert(value.end(), longer.begin() + long(at), longer.begin() + long(at) + 1000);
        CHECK(machine.ask(bcdc::kSetVar, true, "clmload", value) == 0);
    }
    CHECK(got.whole && got.length == longer.size() && std::equal(got.bytes, got.bytes + sizeof(got.bytes), longer.begin()));
    machine.model->reset();
    CHECK(got.length == 0 && !got.whole);
}

TEST(only_the_clearing_of_a_key_may_fail_unheard)
{
    Machine machine;
    OK(machine.start());
    machine.model->refuseSets("-");
    Data key(164);
    CHECK(machine.ask(bcdc::kSetKey, true, "", key) == 0);
    CHECK(machine.ask(bcdc::kSetKey, true, "", Data(4)) == bcdc::kUnsupported); // the zeros after it are the command's before
    key[4] = 16;
    CHECK(machine.ask(bcdc::kSetKey, true, "", key) == bcdc::kUnsupported);
}

TEST(a_scan_of_bare_channel_numbers_reaches_the_firmware_as_chanspecs)
{
    Machine machine;
    OK(machine.start());
    const auto scan = [&](const std::vector<uint16_t> &channels, uint8_t version = 1) {
        Data value(1232); // as the core sends it: this size whatever is in it, with the number of names in the count's upper half
        value[0] = version, value[4] = 1, value[6] = 1;
        value[8 + 60] = uint8_t(channels.size()), value[8 + 62] = 2;
        for (size_t i = 0; i < channels.size(); i++) {
            value[72 + 2 * i] = uint8_t(channels[i]), value[73 + 2 * i] = uint8_t(channels[i] >> 8);
        }
        machine.events.clear();
        const int32_t status = machine.ask(bcdc::kSetVar, true, "escan", value);
        machine.step(20);
        return std::pair<int32_t, size_t>(status, machine.events.size());
    };
    CHECK(scan({ 36, 1, 6, 11, 149, 165 }) == std::make_pair(0, size_t(3))); // both networks, and the end
    CHECK(scan({ 6 }) == std::make_pair(0, size_t(2)));
    CHECK(scan({ 1, 14 }).first == bcdc::kUnsupported); // 14 is not one of the chip's
    CHECK(scan({ 0xd024, 0x1001 }) == std::make_pair(0, size_t(2)));         // chanspecs stay as they are
    CHECK(scan({}) == std::make_pair(0, size_t(ChipModel::kAlwaysThere + 1)));
    CHECK(scan({ 6 }, 2).first == bcdc::kUnsupported); // another layout is not touched
}

TEST(a_join_names_its_access_point_as_brcmfmac_does)
{
    const ChipModel::Network &open = ChipModel::kNetworks[0];
    struct Point {
        uint16_t chanspec;
        Data address;
    };
    // The core's way: points, no number of channels, their channels, their addresses. Or the older one
    const auto join = [&](const std::vector<Point> &points, uint16_t chanspec = 0, Data direct = Data(6)) {
        Machine machine;
        OK(machine.start());
        const auto put = [](Data &to, uint32_t what, size_t bytes) {
            for (size_t i = 0; i < bytes; i++) {
                to.push_back(uint8_t(what >> 8 * i));
            }
        };
        Data value = ssid(open.name);
        value.insert(value.end(), direct.begin(), direct.end());
        put(value, uint32_t(points.size()), 2);
        put(value, points.empty() ? 1 : 0, 4);
        if (points.empty()) {
            put(value, chanspec, 2);
        }
        for (const Point &each : points) {
            put(value, each.chanspec, 2);
        }
        for (const Point &each : points) {
            value.insert(value.end(), each.address.begin(), each.address.end());
        }
        CHECK(machine.ask(bcdc::kSetSsid, true, "", value) == 0);
        machine.step(100);
        return machine.model->joined() != nullptr;
    };
    const Data right(open.bssid, open.bssid + 6), wrong = { 2, 0, 0, 0, 0, 9 };
    CHECK(join({ { 0x1006, right } }) && !join({ { 0x1006, wrong } }) && !join({ { 0x1001, right } }));
    CHECK(join({ { 0x1006, right }, { 0x100b, wrong } }) && !join({ { 0x100b, wrong }, { 0x1006, right } })); // of several the first; the next is for the next try
    CHECK(join({}, 0x1006, right) && join({}, 0x1006)); // the older way: as it is, but for no address: then it is any
    CHECK(!join({ { 0x1804, right } }) && join({ { 0x1904, right } })); // 40 MHz around channel 4: 2 below, 6 above
}

TEST(the_second_join_pref_is_refused_and_the_core_hears_unsupported)
{
    Machine machine;
    OK(machine.start());
    CHECK(machine.ask(bcdc::kSetVar, true, "join_pref", { 4, 2, 0x32, 1, 1, 2, 0, 0 }) == 0);
    CHECK(machine.ask(bcdc::kSetVar, true, "join_pref", { 0, 8, 1, 1 }) == bcdc::kUnsupported);
    CHECK(machine.ask(bcdc::kSetRegulatory, true, "", Data(4)) == 0); // refused, but the core's start-up must not end
}

/// As Apple's core does it: the default country, `autocountry` (refused), then command 47, and scans with the flag 4. If the chip gets these
/// unchanged, it only listens: hidden networks are not found at all, others only if a beacon happens to come in the 20 ms on their channel.
TEST(searches_ask_for_networks_and_do_not_only_listen)
{
    const auto scan = [](const std::string &name, bool inList = false) {
        Data value(8 + 64 + (inList ? 36 : 0));
        value[0] = 1, value[4] = 1, value[8 + 43] = 4;
        uint8_t *at = &value[inList ? 72 : 8];
        at[0] = uint8_t(name.size());
        std::copy(name.begin(), name.end(), at + 4);
        value[70] = inList ? 1 : 0;
        return value;
    };
    for (const bool tests : { false, true }) {
        Machine machine;
        machine.exchange.searchTests = tests;
        OK(machine.start());
        machine.model->show(ChipModel::kHiddenWPA3);
        const unsigned &listened = machine.model->listened;
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan("")) == 0 && listened == 0); // none is set, but the chip has its own (seen on a Pi 5)
        memset(machine.model->ownCountry, 0, 4);
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan("")) == 0 && listened == 1); // no country at all
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry", { 1, 0, 0, 0 }) == bcdc::kUnsupported);
        CHECK(machine.ask(bcdc::kSetRegulatory, true, "", { 1, 0, 0, 0 }) == 0);
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan(ChipModel::kNetworks[ChipModel::kHiddenWPA3].name)) == 0 && listened == 1);
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan("name", true)) == 0 && listened == 1);
    }
}

/// The next time the firmware stops, the log has its reason; its own log, where a network's name may be, only if that was asked for.
TEST(a_firmware_that_stops_later_says_why)
{
    for (const bool all : { false, true }) {
        Machine machine;
        machine.port.tellsAll = all;
        OK(machine.start());
        machine.step(20);
        CHECK(!machine.lost && !wasLogged("why it stopped"));
        machine.board.chip.halt();
        machine.step(20);
        CHECK(machine.lost && wasLogged("has stopped (mailbox 0x00040010)") && wasLogged("does not say why it stopped") && wasLogged("does not work any more"));
        CHECK(std::any_of(logged.begin(), logged.end(), [](const std::string &line) { return line.find("56789abcdef") != std::string::npos; }) == all);
    }
}

/// The core stays 20 ms on a channel where it asks. On a Pi 5 the chip's questions on 5 GHz left in that time too, but a beacon comes only every 102 ms: so it
/// stays there as long as where it only listens. And command 26 does not find a hidden network.
TEST(a_search_stays_for_a_beacon_on_5_ghz_and_a_join_goes_out_as_from_linux)
{
    const auto scan = [](const std::vector<uint16_t> &channels, const std::string &name, uint32_t asks = 20, uint32_t listens = 110) {
        Data value(8 + 64 + 2 * channels.size());
        value[0] = 1, value[4] = 1, value[8 + 43] = 4, value[8] = uint8_t(name.size());
        std::copy(name.begin(), name.end(), &value[12]);
        store32(&value[8 + 44], ~0u), store32(&value[8 + 48], asks), store32(&value[8 + 52], listens), store32(&value[8 + 56], 45);
        value[8 + 60] = uint8_t(channels.size());
        for (size_t i = 0; i < channels.size(); i++) {
            memcpy(&value[72 + 2 * i], &channels[i], 2);
        }
        return value;
    };
    const auto &hidden = ChipModel::kNetworks[ChipModel::kHiddenWPA2], &hidden5 = ChipModel::kNetworks[ChipModel::kHiddenWPA3];
    const auto start = [&](Machine &machine, bool tests) {
        machine.exchange.searchTests = tests;
        OK(machine.start());
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        machine.model->show(ChipModel::kHiddenWPA3);
        machine.model->show(ChipModel::kHiddenWPA2);
    };
    const auto hears = [&](Machine &machine, const Data &what) { // the hidden network's name comes back in a result
        const size_t before = machine.bodies.size();
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", what) == 0);
        machine.step(50);
        for (size_t i = before; i < machine.bodies.size(); i++) {
            const std::string body(machine.bodies[i].begin(), machine.bodies[i].end());
            if (body.find(hidden5.name) != std::string::npos) {
                return true;
            }
        }
        return false;
    };
    {
        Machine machine;
        start(machine, false);
        CHECK(hears(machine, scan({ 36 }, hidden5.name)) && machine.model->stayed == 110 && hears(machine, scan({ 10, 11, 36 }, hidden5.name)) && machine.model->stayed == 110);
        CHECK(!hears(machine, scan({ 10, 11 }, hidden5.name)) && machine.model->stayed == 20);
        CHECK(hears(machine, scan({ 36 }, hidden5.name, 200)) && machine.model->stayed == 200);
        CHECK(hears(machine, scan({ 36 }, hidden5.name, ~0u)) && machine.model->stayed == ~0u); // the firmware's
        CHECK(hears(machine, scan({ 36 }, hidden5.name, 20, ~0u)) && machine.model->stayed == 20); // nothing to go by
        CHECK(!hears(machine, scan({ 36 }, "cywtest-1")) && hears(machine, scan({ 36 }, hidden5.name))); // without cywtest=searches it is a name like any other
        for (const auto &line : logged) {
            CHECK(line.find("frames for all") == std::string::npos);
        }
    }
    // With cywtest=searches a scan for the name cywtest-N, N from 0 to 7, chooses how long later searches stay on a channel (N & 3) and how a join is sent (N & 4)
    for (const char test : { '0', '1', '2', '3', '4', '5', '6', '7', '8' }) {
        Machine machine;
        logged.clear();
        start(machine, true);
        const int number = test == '8' ? 0 : test - '0';
        const uint32_t stays[] = { 110, 20, ~0u, 320 };
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan({ 6 }, std::string("cywtest-") + test)) == 0);
        machine.step(50);
        CHECK(wasLogged("searches from here on as in test") == (number != 0) && wasLogged("channel 36 as the chip sees it: 7, status 0") == (number != 0));
        CHECK(hears(machine, scan({ 36, 40, 52 }, hidden5.name)) && machine.model->stayed == stays[number & 3]);
        CHECK(wasLogged("search, 3 from 36, test " + std::to_string(number) + ": 4 frames for all sent, 0 thrown away"));
        // An open network that is hidden there is none of: the way of the join shows in whether the chip finds the name at all
        machine.events.clear();
        Data join = ssid(hidden.name);
        join.resize(48), join[44] = 1, join.push_back(6), join.push_back(0x10);
        CHECK(machine.ask(bcdc::kSetSsid, true, "", join) == 0 && machine.last.size() >= 16 && load32(&machine.last[0]) == bcdc::kSetSsid); // the core's own number
        machine.step(100);
        const uint32_t status = machine.statuses.empty() ? ~0u : machine.statuses.back();
        CHECK(machine.events == std::vector<uint32_t>{ bcdc::kSetSsidEvent } && status == ((number & 4) != 0 ? bcdc::kStatusNoNetworks : bcdc::kStatusFail));
        CHECK(wasLogged("join, test " + std::to_string(number)));
        CHECK(std::count_if(logged.begin(), logged.end(), [](const std::string &line) { return line.find("frames for all") != std::string::npos; }) == 3); // one for each
        machine.step(600);
        CHECK(wasLogged("radio: a join ended")); // the bus's other questions have their turn
        // Changed again while it runs, and what goes out in between is not the next search's
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan({ 6 }, number == 2 ? "cywtest-1" : "cywtest-2")) == 0);
        machine.step(50);
        CHECK(hears(machine, scan({ 36, 40, 52 }, hidden5.name)) && machine.model->stayed == stays[number == 2 ? 1 : 2]);
    }
}

/// With cywtest=searches a scan for cywtest-c to -h changes how the chip shares 2.4 GHz with its Bluetooth half while macOS runs.
TEST(what_differs_from_linux_on_2_4_ghz_can_be_changed_for_a_test)
{
    const auto scan = [](const std::string &name) {
        Data value(8 + 64 + 2);
        value[0] = 1, value[4] = 1, value[8] = uint8_t(name.size());
        std::copy(name.begin(), name.end(), &value[12]);
        store32(&value[8 + 44], ~0u), store32(&value[8 + 48], 20), store32(&value[8 + 52], 110), store32(&value[8 + 56], 45);
        value[8 + 60] = 1, value[72] = 6, value[73] = 0x10;
        return value;
    };
    const auto lines = [](const std::string &what) {
        return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; });
    };
    for (const bool tests : { false, true }) {
        logged.clear();
        Machine machine;
        machine.exchange.searchTests = tests;
        machine.board.lendsBluetooth = tests; // without the tests nobody may touch it
        OK(machine.start());
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        CHECK(machine.ask(bcdc::kSetVar, true, "intol40", { 1, 0, 0, 0 }) == 0); // as the core does
        const auto search = [&](const char *name) {
            CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan(name)) == 0);
            machine.step(60);
        };
        const int once = tests ? 1 : 0;
        CHECK(machine.model->heed == 1 && machine.model->narrow == 1);
        search("cywtest-b"), search("cywtest-i"), search("cywtest-"), search("cywtest-cc");
        CHECK(machine.model->heed == 1 && machine.model->narrow == 1 && lines("heed") == 0 && lines("test i: ") == 0);
        search("cywtest-c");
        CHECK(machine.model->heed == (tests ? 0 : 1) && lines("how much it heeds Bluetooth as the chip sees it: 0, status 0") == once);
        CHECK(lines("test c: the chip answers with status 0") == once);
        CHECK(machine.exchange.counters().sharing == (tests ? 0 : cyw::Exchange::kNotAsked)); // the counter is what the chip said last, whoever asked
        CHECK(lines("channel 6 as the chip sees it: 3, status 0") == once);
        search("cywtest-c");
        CHECK(lines("test c: the chip pays no heed to Bluetooth") == once); // not again
        search("cywtest-d");
        CHECK(machine.model->heed == 1 && lines("how much it heeds Bluetooth as the chip sees it: 1, status 0") == once);
        CHECK(machine.board.lines.count(29) == 0);
        search("cywtest-e");
        if (tests) {
            const auto &power = machine.board.lines.at(29);
            CHECK(power.function == "gpio" && power.pull == "none" && power.high && lines("test e: the line is set: 00000000") == 1);
            CHECK(machine.model->heed == 1 && machine.model->narrow == 1); // nothing else changes with it
            CHECK(lines("how much it heeds Bluetooth as the chip sees it: 1, status 0") == 2);
        }
        search("cywtest-f");
        if (tests) {
            const auto &power = machine.board.lines.at(29);
            CHECK(power.function == "before" && !power.high && lines("test f: the line is set: 00000000") == 1);
        }
        CHECK(machine.board.lines.count(29) == size_t(once));
        search("cywtest-g");
        CHECK(machine.model->narrow == (tests ? 0 : 1) && lines("whether it refuses 40 MHz as the chip sees it: 0, status 0") == once);
        CHECK(lines("test g: the chip answers with status 0") == once && machine.model->heed == 1);
        search("cywtest-h");
        CHECK(machine.model->narrow == 1 && lines("whether it refuses 40 MHz as the chip sees it: 1, status 0") == once);
        CHECK((lines("; glitches 1, 10, 3") > 5) == tests && lines("; glitches ") == lines("; glitches 1, 10, 3"));
    }
}

namespace { Data forged(uint32_t type, uint32_t status, uint16_t flags, const Data &data, bool oui = true); } // an event, below

/// The log says what the chip tells of its radio.
TEST(the_chips_state_can_be_compared_with_linux)
{
    const auto scan = [](const std::string &name, uint8_t channel) {
        Data value(8 + 64 + 2);
        value[0] = 1, value[4] = 1, value[8] = uint8_t(name.size());
        std::copy(name.begin(), name.end(), &value[12]);
        store32(&value[8 + 44], ~0u), store32(&value[8 + 48], 20), store32(&value[8 + 52], 110), store32(&value[8 + 56], 45);
        value[8 + 60] = 1, value[72] = channel, value[73] = channel > 14 ? 0xd0 : 0x10;
        return value;
    };
    const auto lines = [](const std::string &what) {
        return unsigned(std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; }));
    };
    const auto first = [](const std::string &what) {
        return std::find_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; }) - logged.begin();
    };
    std::set<std::string> names;
    for (unsigned i = 0; i < commands::kStateQuestions; i++) {
        const auto question = commands::stateQuestion(i);
        CHECK(names.insert(question.name).second && strlen(question.name) < 64 && (question.command == bcdc::kGetVar) == (strncmp(question.name, "command ", 8) != 0));
        CHECK(i >= commands::kStateSending || question.command == bcdc::kGetVar);
    }
    for (const bool tests : { false, true }) {
        logged.clear();
        Machine machine;
        machine.exchange.searchTests = tests;
        OK(machine.start());
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        bool asLinux = false; // brcmfmac hands the firmware as much room as the tool there asks for
        const auto search = [&](const char *name, uint8_t channel) {
            CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan(name, channel)) == 0);
            for (unsigned i = 0; i < 120; i++) { // the model's searches take no time: what they found comes later
                OK(machine.exchange.step());
                machine.board.delay(1000);
                asLinux = asLinux || machine.model->lastRoom == 64;
            }
            machine.step(400);
        };
        machine.model->timesBusy = true;
        const unsigned all = tests ? commands::kStateQuestions : 0, some = tests ? commands::kStateSending : 0;
        CHECK(lines("state ") == 0);
        search("any", 44); // the list at rest comes before the first search, then what changes while it runs; the list after it waits for one on 2.4 GHz
        CHECK(lines("state rest ") == all && lines("state after ") == 0 && lines("state on 44 ") == some);
        search("any", 6);
        CHECK(lines("state rest ") == all && lines("state after ") == all && lines("state on 6 ") == some);
        search("any", 11);
        CHECK(lines("state ") == 2 * all + 3 * some);
        if (tests) {
            CHECK(first("state rest   command 180, phys") < first("state on 44 ") && first("state on 6 ") < first("state after "));
            CHECK(lines("state rest   btc_mode                     01") == 1 && lines("state on 6   btc_mode                     01") == 1);
            CHECK(lines("state rest   country                      5553") == 1 && asLinux);
            CHECK(lines("state rest   busy:6                       0610030000010000") == 1 && lines("state after  busy:11                      0b10030000010000") == 1);
            // What the receiver takes in: asked in searches on 2.4 GHz only, and told once for each
            CHECK(lines("search, 1 from 6: what the receiver takes in, asked ") == 1 && lines("search, 1 from 11: what the receiver takes in, asked ") == 1);
            const auto asked = [&](const std::string &where) { return atoi(logged[size_t(first(where + ": what the receiver takes in, asked "))].substr(where.size() + 36).c_str()); };
            CHECK(asked("search, 1 from 6") > 8 && std::abs(asked("search, 1 from 11") - asked("search, 1 from 6")) < 4); // each search counts for itself
            CHECK(lines("what the receiver takes in") == 2 && lines(" times nothing, else -77 to -62 dBm, most often -77 (") == 2);
            CHECK(std::count(logged.begin(), logged.end(), "state rest   btc_mode                     01") == 1); // without the zeros behind it
            // What changes is told
            machine.model->heed = 0;
            search("other", 6);
            CHECK(lines("state on 6   btc_mode                     0") == 2); // 01 before, 0 now
            // All of it again on wish, once for all parts of a search
            search("cywtest-s", 6), search("cywtest-s", 6);
            CHECK(lines("state rest ") == 2 * all && lines("state after ") == 2 * all);
            for (unsigned i = 0; i < 100; i++) {
                machine.board.delay(100000);
            }
            search("cywtest-s", 44);
            CHECK(lines("state rest ") == 3 * all && lines("state after ") == 2 * all);
            // And with a chip that starts again
            machine.exchange.drop();
            search("any", 6);
            CHECK(lines("state rest ") == 4 * all);
            // From a join on nothing is asked any more
            Data join = ssid("nobody");
            join.resize(48), join[44] = 1, join.push_back(6), join.push_back(0x10);
            const unsigned before = lines("state ");
            CHECK(machine.ask(bcdc::kSetSsid, true, "", join) == 0);
            machine.step(400);
            search("other", 6);
            CHECK(lines("state ") == before);
            Machine early; // just after its start the chip is not up, and questions about its radio can stop it: the list waits for the next search
            logged.clear();
            early.exchange.searchTests = true;
            OK(early.start());
            const auto look = [&](unsigned times, const char *name = "any") {
                CHECK(early.ask(bcdc::kSetVar, true, "escan", scan(name, 6)) == 0);
                for (unsigned i = 0; i < times; i++) {
                    OK(early.exchange.step());
                    early.board.delay(1000);
                }
                early.step(400);
            };
            early.model->notUp = true;
            look(120);
            CHECK(lines("state ") == 6 + 1 && lines("the chip is not up: its state is asked for before the next search") == 1 && lines("; glitches ") == 1); // the search went on
            look(120);
            CHECK(lines("state rest ") == 2 * 6 && lines("the chip is not up") == 2);
            early.model->notUp = false;
            look(120), look(1);
            CHECK(lines("state rest ") == 2 * 6 + all && lines("state after ") == all && lines("the chip is not up") == 2);
            early.model->notUp = true; // by name too, as when Wi-Fi has just come on: the questions could stop the firmware then
            look(120, "cywtest-s");
            CHECK(lines("the chip's state is asked for by name, with no network joined") == 1 && lines("the chip is not up") == 3);
            CHECK(lines("state rest ") == 3 * 6 + all && lines("state after ") == all && lines("; glitches ") == 5);
            early.model->notUp = false;
            look(120), look(1);
            CHECK(lines("state rest ") == 3 * 6 + 2 * all && lines("state after ") == 2 * all && lines("the chip is not up") == 3);
            Machine linked; // nor when the chip says that it is in one, whoever asked for that
            logged.clear();
            linked.exchange.searchTests = true;
            OK(linked.start());
            linked.board.chip.queue(1, forged(bcdc::kLink, 0, bcdc::kLinkUp, {}));
            linked.step(20);
            CHECK(linked.ask(bcdc::kSetVar, true, "escan", scan("any", 6)) == 0);
            linked.step(100);
            CHECK(lines("state rest ") == 0 && wasLogged("the chip's state is not asked for: a network is joined"));
            Machine joined; // nor when one is joined already
            logged.clear();
            joined.exchange.searchTests = true;
            OK(joined.start());
            CHECK(joined.ask(bcdc::kSetSsid, true, "", ssid(ChipModel::kNetworks[0].name)) == 0);
            joined.step(200);
            CHECK(std::find(joined.events.begin(), joined.events.end(), bcdc::kLink) != joined.events.end());
            const auto seek = [&](const char *name, uint8_t channel) {
                CHECK(joined.ask(bcdc::kSetVar, true, "escan", scan(name, channel)) == 0);
                for (unsigned i = 0; i < 120; i++) {
                    OK(joined.exchange.step());
                    joined.board.delay(1000);
                }
                joined.step(400);
            };
            seek("any", 6);
            CHECK(lines("state rest ") == all && lines("state ") == all); // only before the join
            // But by name it is: a search for cywtest-s does not leave the network. Once, and then nothing by itself again
            seek("cywtest-s", 44), seek("any", 6);
            CHECK(wasLogged("the chip's state is asked for by name, with a network joined"));
            CHECK(lines("state rest ") == 2 * all && lines("state after ") == all && lines("state on 44 ") == some && lines("state on 6 ") == some);
            const unsigned listed = lines("state ");
            seek("any", 6), seek("any", 11), seek("any", 44);
            CHECK(lines("state ") == listed);
            // Nor after the next join
            CHECK(joined.ask(bcdc::kSetSsid, true, "", ssid(ChipModel::kNetworks[0].name)) == 0);
            joined.step(200);
            seek("any", 6);
            CHECK(lines("state ") == listed);
        }
    }
}

/// A board whose lines cannot be set, as in QEMU: the test says so, and everything goes on.
TEST(a_line_that_cannot_be_set_in_a_test_harms_nothing)
{
    Machine machine;
    machine.exchange.searchTests = machine.board.lendsBluetooth = true;
    OK(machine.start());
    machine.board.breakLines();
    Data value(8 + 64 + 2);
    value[0] = 1, value[4] = 1, value[8] = 9;
    memcpy(&value[12], "cywtest-e", 9);
    store32(&value[8 + 48], 20), store32(&value[8 + 52], 110), store32(&value[8 + 56], 45);
    value[8 + 60] = 1, value[72] = 6, value[73] = 0x10;
    CHECK(machine.ask(bcdc::kSetVar, true, "escan", value) == 0);
    machine.step(60);
    CHECK(wasLogged("test e: the line is set: ") && !wasLogged("test e: the line is set: 00000000"));
    CHECK(machine.board.lines.count(29) == 0);
    CHECK(machine.ask(bcdc::kGetVar, false, "btc_mode", Data(4, 0)) == 0);
}

/// To find the setting that does harm without a new driver for each: a search for cywtest-x and its name keeps it from the chip, cywtest-y ends that.
TEST(a_named_setting_can_be_kept_from_the_chip)
{
    for (const bool tests : { true, false }) {
        logged.clear();
        Machine machine;
        machine.exchange.searchTests = tests;
        OK(machine.start());
        const auto search = [&](const std::string &name) {
            Data value(8 + 64);
            value[0] = 2, value[4] = 1, value[8] = uint8_t(name.size());
            memcpy(&value[12], name.data(), name.size());
            CHECK(machine.ask(bcdc::kSetVar, true, "escan", value) == 0);
            machine.step(60);
        };
        const auto lines = [](const std::string &what) {
            return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; });
        };
        const auto sets = [&](uint8_t narrow) { return machine.ask(bcdc::kSetVar, true, "intol40", { narrow, 0, 0, 0 }); };
        CHECK(sets(1) == 0 && machine.model->narrow == 1);
        search("cywtest-xintol40");
        CHECK(sets(0) == 0 && machine.model->narrow == (tests ? 1 : 0)); // the core hears "done"
        CHECK(machine.exchange.counters().heldBack == (tests ? 1u : 0u));
        search("cywtest-xwsec"), search("cywtest-xjoin"), search("cywtest-x34");
        CHECK((lines("2 settings are kept from the chip") == 1) == tests && lines("the last one: wsec") == 0 && lines("the last one: join") == 0);
        search("cywtest-y");
        CHECK(sets(1) == 0 && sets(0) == 0 && machine.model->narrow == 0);
        CHECK(machine.exchange.counters().heldBack == (tests ? 1u : 0u));
    }
}

/// To see whether something is kept by the chip's firmware or by us: a search for cywtest-n gives the chip up, and the core starts it again.
TEST(the_chip_gets_its_firmware_anew_on_wish)
{
    Machine machine;
    machine.board.patience = 300000000; // it waits for the minute to pass, twice
    OK(machine.start());
    Data value(8 + 64 + 2);
    value[0] = 1, value[4] = 1, value[8] = 9;
    memcpy(&value[12], "cywtest-n", 9);
    store32(&value[8 + 48], 20), store32(&value[8 + 52], 110), store32(&value[8 + 56], 45);
    value[8 + 60] = 1, value[72] = 6, value[73] = 0x10;
    CHECK(machine.ask(bcdc::kSetVar, true, "escan", value) == 0); // without the boot argument a name like any other
    machine.step(60);
    CHECK(!machine.lost);
    Data search(16);
    const char name[] = "escan";
    search.insert(search.end(), name, name + sizeof(name));
    search.insert(search.end(), value.begin(), value.end());
    store32(&search[0], bcdc::kSetVar), store32(&search[4], uint32_t(search.size() - 16) << 16 | 4), store32(&search[8], 99 << 16 | bcdc::kFlagSet);
    machine.exchange.searchTests = true;
    for (unsigned times = 1; times <= 2; times++) {
        const size_t before = machine.answers.size();
        CHECK(machine.exchange.command(&machine, { search.data(), search.size() }));
        machine.step(60);
        CHECK(machine.lost && machine.answers.size() == before && !machine.exchange.working()); // the command stays with the core
        CHECK(std::count(logged.begin(), logged.end(), "test n: the chip is given up, so that it gets its firmware anew") == long(times));
        machine.exchange.drop();
        machine.port.stop();
        machine.board.chip = Chip(0x15264345, Fault::none);
        OK(machine.start());
        machine.lost = false;
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", value) == 0); // the same search, asked for again after the start: not without end
        machine.step(60);
        CHECK(!machine.lost);
        for (unsigned i = 0; i < 700; i++) {
            machine.board.delay(100000);
        }
    }
}

/// The core only gives the chip's own country back. A chip that has none, or none of the world's, gets the one that cywcountry names, or none.
TEST(a_country_is_set_only_if_somebody_names_one)
{
    const struct {
        const char *own, *given, *set;
    } cases[] = { { "US", "", "US" }, { "US", "DE", "DE" }, { "", "", "" }, { "", "DE", "DE" }, { "ALL", "", "" }, { "ALL", "DE", "DE" }, { "XZ", "", "" },
        { "XZ", "US", "US" }, { "ZZ", "", "" }, { "ZA", "", "ZA" }, { "#a", "", "" }, { "U", "", "" } };
    for (const auto &each : cases) {
        logged.clear();
        Machine machine;
        OK(machine.start());
        memset(machine.model->ownCountry, 0, 4);
        memcpy(machine.model->ownCountry, each.own, strlen(each.own));
        memcpy(machine.exchange.country, each.given, strlen(each.given));
        CHECK(machine.ask(bcdc::kGetCountry, false, "", Data(4, 0)) == 0);
        const Data letters(machine.last.begin() + 16, machine.last.begin() + 20); // the core sends them on as they are
        CHECK(memcmp(letters.data(), machine.model->ownCountry, 4) == 0);
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", letters) == 0); // in any case: a refusal would end the core's start
        CHECK(machine.ask(bcdc::kGetCountry, false, "", Data(4, 0)) == 0);
        const std::string now(reinterpret_cast<const char *>(&machine.last[16]), strnlen(reinterpret_cast<const char *>(&machine.last[16]), 4));
        CHECK(now == (*each.set != 0 ? each.set : each.own));
        CHECK(machine.model->asks(0) == (*each.set != 0));
        CHECK(wasLogged(*each.set == 0 ? "names a country: none is set" : std::string("the country is set to ") + each.set + (*each.given != 0 ? ", as cywcountry says" : ", the chip's own")));
        CHECK(wasLogged("the chip's own country is"));
    }
}

/// cywcountry=macos from end to end: what the core reads, what it orders by that, and what it hears.
TEST(macOS_names_a_country_and_its_channels_are_there)
{
    for (const bool follows : { false, true }) {
        logged.clear();
        Machine machine;
        OK(machine.start());
        machine.exchange.macCountry = follows;
        const auto has = [&](uint32_t chanspec) {
            CHECK(machine.ask(bcdc::kGetVar, false, "chanspecs", {}, 1540) == 0);
            for (size_t at = 20; at + 4 <= machine.last.size(); at += 4) {
                if (cyw::load32(&machine.last[at]) == chanspec) {
                    return true;
                }
            }
            return false;
        };
        CHECK(machine.ask(bcdc::kGetVar, false, "cap", {}, 1028) == 0);
        const std::string can = " " + std::string(reinterpret_cast<const char *>(&machine.last[16]));
        CHECK((can.find(" cdef ") != std::string::npos) == follows && can.find(" dualband ") != std::string::npos && can.find(" fbt ") != std::string::npos);
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        CHECK(!has(0x100d));
        if (!follows) {
            continue; // the core orders nothing then
        }
        CHECK(machine.ask(bcdc::kSetVar, true, "passive_on_restricted", { 0, 0, 0, 0 }) == 0 && machine.ask(bcdc::kSetVar, true, "country_default", { 1, 0, 0, 0 }) == 0);
        machine.events.clear();
        CHECK(machine.ask(84, true, "", { 'D', 'E', 0, 0 }) == 0);
        machine.step(100);
        CHECK(machine.events == std::vector<uint32_t>{ 47 });
        CHECK(has(0x100d) && !has(0xd095));
        CHECK(wasLogged("the country is set to DE, as macOS says"));
    }
}

#pragma mark - Events that are not the firmware's

namespace {
/// An Ethernet frame of a station of the network, with BDC's header in front as the firmware puts it: a forged event.
Data forged(uint32_t type, uint32_t status, uint16_t flags, const Data &data, bool oui)
{
    Data f(4 + 24 + 48);
    f[0] = 2 << 4;
    memcpy(&f[4], kUs, 6);
    const uint8_t station[6] = { 2, 0, 0, 0, 7, 7 };
    memcpy(&f[10], station, 6);
    f[16] = 0x88, f[17] = 0x6c;
    if (oui) {
        f[18] = 0x80, f[19] = 1, f[24] = 0x10, f[25] = 0x18, f[27] = 1;
    }
    uint8_t *m = &f[28];
    m[1] = 2, m[3] = uint8_t(flags), m[7] = uint8_t(type), m[11] = uint8_t(status), m[23] = uint8_t(data.size());
    memcpy(m + 24, ChipModel::kNetworks[1].bssid, 6);
    f.insert(f.end(), data.begin(), data.end());
    return f;
}

void join(Machine &machine)
{
    OK(machine.start());
    CHECK(machine.ask(bcdc::kSetVar, true, "cur_etheraddr", Data(kUs, kUs + 6)) == 0);
    CHECK(machine.ask(bcdc::kSetVar, true, "sup_wpa", { 1, 0, 0, 0 }) == 0);
    CHECK(machine.ask(bcdc::kSetVar, true, "wpa_auth", { 0x80, 0, 0, 0 }) == 0);
    Data key = { 32, 0, 0, 0 };
    key.insert(key.end(), ChipModel::kProtectedKey, ChipModel::kProtectedKey + 32);
    key.resize(4 + 260);
    CHECK(machine.ask(bcdc::kSetWsecPmk, true, "", key) == 0);
    Data scan(8 + 64);
    scan[4] = 1;
    CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan) == 0);
    machine.step(20);
    CHECK(machine.ask(bcdc::kSetSsid, true, "", ssid(ChipModel::kNetworks[1].name)) == 0);
    machine.step(200);
    CHECK(machine.model->keysInstalled());
    machine.events.clear();
}
} // namespace

TEST(a_link_down_from_the_network_does_not_reach_the_core)
{
    Machine machine;
    join(machine);
    machine.board.chip.queue(2, forged(bcdc::kLink, 0, 0, {}));
    machine.step(20);
    CHECK(machine.events.empty());
}

TEST(an_event_without_broadcoms_header_does_not_reach_the_core)
{
    Machine machine;
    join(machine);
    machine.board.chip.queue(2, forged(bcdc::kDeauth, 0, 0, {}, false));
    machine.step(20);
    CHECK(machine.events.empty());
}

TEST(a_scan_result_with_a_huge_length_does_not_reach_the_core)
{
    Machine machine;
    join(machine);
    Data r(12 + 128);
    r[12 + 6] = 1; // wl_bss_info's length: 65536
    machine.board.chip.queue(2, forged(bcdc::kEscanResult, bcdc::kStatusPartial, 0, r));
    machine.step(20);
    CHECK(machine.events.empty());
}

TEST(a_firmware_that_sends_events_among_the_data_is_heard)
{
    Machine machine;
    machine.eventChannel = 2;
    join(machine); // all of its events, from the first scan on
    machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {})); // the first one on the channel for events
    machine.step(20);
    CHECK(machine.events.size() == 1);
    machine.board.chip.queue(2, forged(bcdc::kLink, 0, 0, {}));
    machine.step(20);
    CHECK(machine.events.size() == 1 && wasLogged("an event on channel 2 is not believed"));
    machine.port.eventsAnywhere = true;
    machine.board.chip.queue(2, forged(bcdc::kLink, 0, 0, {}));
    machine.step(20);
    CHECK(machine.events.size() == 2);
}

TEST(an_event_that_is_not_whole_is_dropped_on_any_channel)
{
    Machine machine;
    join(machine);
    Data whole(12 + 128);
    whole[12 + 4] = 128;
    machine.board.chip.queue(1, forged(bcdc::kEscanResult, bcdc::kStatusPartial, 0, whole));
    machine.step(20);
    CHECK(machine.events.size() == 1);
    Data bad = whole;
    bad[12 + 4] = 129; // more than there is
    Data cut = forged(bcdc::kLink, 0, 0, Data(8));
    cut.pop_back();
    for (const Data &each : { forged(bcdc::kEscanResult, bcdc::kStatusPartial, 0, bad), forged(bcdc::kEscanResult, bcdc::kStatusPartial, 0, Data(12 + 127)), cut,
             forged(bcdc::kLink, 0, 0, {}, false) }) {
        machine.board.chip.queue(1, each);
        machine.step(20);
        CHECK(machine.events.size() == 1 && !machine.lost);
    }
}

#pragma mark - A connection that lasts

TEST(a_read_that_fails_on_the_wire_costs_one_frame)
{
    for (const unsigned bad : { 1u, 3u }) {
        Machine machine;
        machine.exchange.bundles = 0;
        join(machine);
        for (unsigned i = 0; i < bad + 1; i++) {
            machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {}));
        }
        machine.board.badReads = bad;
        machine.step(20);
        CHECK(!machine.lost && machine.events.size() == 1 && wasLogged("a read from the chip failed"));
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0); // and all goes on
    }
    Machine machine; // but a chip that nobody can read any more is gone
    join(machine);
    for (unsigned i = 0; i < 20; i++) {
        machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {}));
    }
    machine.board.badReads = 1000;
    machine.step(20);
    CHECK(machine.lost && wasLogged("the chip does not work any more"));
}

/// The chip gives each answer once. A question may be asked again; an order may not, as it may have been followed.
TEST(an_answer_that_is_lost_on_the_wire_is_asked_for_again)
{
    for (const unsigned bad : { 1u, 2u }) {
        Machine machine;
        machine.exchange.bundles = 0;
        join(machine);
        machine.step(300);
        const auto before = machine.exchange.counters();
        machine.board.badAnswers = bad;
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0 && machine.board.badAnswers == 0);
        CHECK(std::string(machine.last.begin() + 16, machine.last.end()).find("wl0: version test") == 0);
        CHECK(machine.exchange.counters().askedAgain == before.askedAgain + bad);
        machine.board.badAnswers = bad; // one of the bus's own: no command of the core's is waiting
        machine.step(6000);
        CHECK(!machine.lost && machine.board.badAnswers == 0 && machine.exchange.counters().askedAgain == before.askedAgain + 2 * bad);
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    }
    Machine order;
    order.exchange.bundles = 0;
    join(order);
    order.step(300);
    unsigned given = 0;
    const auto usual = order.board.chip.onCommand;
    order.board.chip.onCommand = [&](const Data &command) {
        given += load32(command.data()) == bcdc::kSetVar && memcmp(&command[16], "roam_off", 9) == 0;
        return usual(command);
    };
    Data command(16 + 13);
    store32(&command[0], bcdc::kSetVar), store32(&command[4], 13 << 16 | 13), store32(&command[8], 77 << 16 | bcdc::kFlagSet), memcpy(&command[16], "roam_off", 9);
    CHECK(order.exchange.command(&order, { command.data(), command.size() }));
    order.board.badAnswers = 1;
    order.step(6000);
    CHECK(given == 1 && order.lost);
    Machine event; // an event is no answer: nothing is asked twice
    event.exchange.bundles = 0;
    join(event);
    event.step(300);
    event.board.chip.queue(1, forged(bcdc::kLink, 0, 0, Data(200)));
    event.board.badReads = 1, event.board.readsBefore = 1; // its head came whole
    const auto before = event.exchange.counters().askedAgain;
    CHECK(event.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    event.step(1000);
    CHECK(!event.lost && event.board.badReads == 0 && event.exchange.counters().askedAgain == before);
    cyw::ChipPort::Item item;
    for (const bool head : { false, true }) { // of a frame whose head was not understood nobody knows what it was
        event.board.chip.queue(1, forged(bcdc::kLink, 0, 0, Data(200)));
        event.board.badReads = 1, event.board.readsBefore = head ? 0 : 1;
        (void)event.port.lostAnswer();
        OK(event.port.next(item));
        CHECK(event.board.badReads == 0 && event.port.lostAnswer() == head && !event.port.lostAnswer());
    }
}

/// What the wire disturbs seldom is one access only.
TEST(a_second_error_while_a_frame_is_dropped_costs_no_more)
{
    struct Place { uint8_t function; uint32_t at; bool write, reaches; };
    for (const Place &spot : { Place{ 0, 0x06, true, false }, Place{ 0, 0x06, true, true }, Place{ 1, 0x1000d, true, false }, Place{ 1, 0x1000d, true, true }, Place{ 1, 0x1001c, false, false },
             Place{ 1, 0x1001b, false, true } }) {
        for (const unsigned times : { 1u, 2u, 100000u }) {
            Machine machine;
            machine.exchange.bundles = 0;
            join(machine);
            machine.step(300);
            for (unsigned i = 0; i < (times > 2 ? 20 : 2); i++) {
                machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, Data(300))); // more than the read that fails
            }
            machine.board.badReads = times > 2 ? 1000 : 1;
            machine.board.badByte = { times, spot.function, spot.at, spot.write, spot.reaches };
            machine.step(200);
            if (times > 2) {
                CHECK(machine.lost);
                continue;
            }
            CHECK(!machine.lost && machine.events.size() == 1);
            machine.board.badByte = {};
            CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        }
    }
}

TEST(a_second_error_while_a_frame_to_the_chip_breaks_off_costs_no_more)
{
    for (const uint32_t at : { 0x06u, 0x1000du }) {
        for (const bool reaches : { false, true }) {
            Machine machine;
            join(machine);
            machine.step(300);
            unsigned arrived = 0;
            const Data packet = fromUs(Data(200, 0x55));
            machine.board.chip.onPacket = [&](const Data &p) { arrived += p == packet; };
            machine.board.badWrites = 1;
            machine.board.badByte = { 1, uint8_t(at == 0x06 ? 0 : 1), at, true, reaches };
            OK(machine.exchange.transmit({ packet.data(), packet.size() }));
            CHECK(arrived == 1 && machine.board.badWrites == 0 && !machine.lost);
            machine.board.badByte = {};
            CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        }
    }
}

/// The head of a frame says how many more the firmware takes. It came whole, even if the rest did not.
TEST(the_room_in_a_good_head_counts_even_if_the_rest_is_lost)
{
    Machine machine;
    machine.exchange.bundles = 0;
    join(machine);
    machine.step(300);
    machine.board.chip.onPacket = nullptr;
    machine.board.chip.quiet = true;
    const Data packet = fromUs(Data(200, 0x55));
    for (unsigned i = 0; machine.port.room(); i++) {
        CHECK(i < 100);
        OK(machine.port.transmit({ packet.data(), packet.size() }, 0));
    }
    machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, Data(300)));
    machine.board.badReads = 1, machine.board.readsBefore = 1;
    cyw::ChipPort::Item item;
    OK(machine.port.next(item));
    CHECK(item.kind == cyw::ChipPort::Item::none && machine.board.badReads == 0 && machine.port.room());
}

TEST(an_error_on_the_wire_right_after_the_firmwares_start_costs_neither_dma_nor_the_double_rate)
{
    for (const unsigned bad : { 1u, 2u, 3u }) { // a frame in the way; the answer to a command before; the answer itself
        Machine machine;
        machine.port.setDirect(true);
        (bad == 1 ? machine.board.badReads : machine.board.badAnswers) = bad == 1 ? 1 : bad - 1;
        OK(machine.start());
        CHECK(machine.board.badReads == 0 && machine.board.badAnswers == 0 && !wasLogged("once more without both"));
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    }
}

/// The chip shows once that it has mail. If the wire disturbs the look into it, the look is owed.
TEST(the_firmwares_last_mail_is_read_even_if_the_first_look_fails)
{
    for (const bool thanks : { false, true }) { // the mail itself, or the word that it was taken
        Machine machine;
        join(machine);
        machine.step(300);
        machine.board.chip.halt();
        if (thanks) {
            machine.board.badTake = true, machine.board.takeAfter = 1;
        } else {
            machine.board.badLooks = 1, machine.board.lookAfter = 1;
        }
        machine.step(20);
        CHECK(machine.lost && machine.board.badLooks == 0 && wasLogged("the firmware has stopped"));
    }
}

TEST(a_look_that_fails_on_the_wire_costs_nothing)
{
    for (const unsigned after : { 0u, 1u }) { // the status itself, and what the chip has in its mailbox
        for (const unsigned bad : { 1u, 3u }) {
            Machine machine;
            join(machine);
            machine.step(300);
            machine.board.lookAfter = after;
            machine.board.badLooks = bad;
            machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {}));
            machine.step(30);
            CHECK(!machine.lost && machine.board.badLooks == 0 && machine.events.size() == 1);
            CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        }
    }
    Machine machine;
    join(machine);
    machine.board.badTake = true; // the chip was told that we know of its frames, and does not say so again
    machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {}));
    machine.step(30);
    CHECK(!machine.lost && !machine.board.badTake && machine.events.size() == 1);
    for (int i = 0; i < 20; i++) { // now and then, for as long as it runs
        machine.board.badLooks = 1;
        machine.step(30);
        CHECK(!machine.lost && machine.board.badLooks == 0);
    }
    machine.board.badLooks = 1000;
    machine.step(20);
    CHECK(machine.lost && machine.board.badLooks > 900);
}

/// The board's memory and the processor's caches are two things here, so a flush that is missing shows.
TEST(whole_frames_go_by_dma_and_arrive_as_they_were)
{
    Machine machine;
    machine.exchange.bundles = 0;
    join(machine);
    machine.port.setDirect(false);
    std::vector<Data> arrived;
    machine.board.chip.onPacket = [&](const Data &p) { arrived.push_back(p); };
    unsigned before = machine.board.directs;
    const uint64_t others = before - machine.port.way(true).transfers; // the firmware is read back by DMA too
    for (const bool direct : { false, true, false, true }) { // at any time
        machine.port.setDirect(direct);
        for (const size_t length : { 60u, 400u, 499u, 512u, 513u, 1000u, 1024u, 1514u }) {
            Data packet = fromUs(noise(length));
            packet[20] = uint8_t(length), packet[21] = uint8_t(direct);
            arrived.clear();
            OK(machine.exchange.transmit({ packet.data(), packet.size() }));
            CHECK(arrived.size() == 1 && arrived[0] == packet);
            machine.packets.clear();
            machine.board.chip.bring(packet);
            machine.step(5);
            CHECK(machine.packets.size() == 1 && machine.packets[0] == packet);
        }
        const unsigned now = machine.board.directs;
        CHECK(direct ? now - before == 9 : now == before);
        before = now;
    }
    CHECK(machine.port.way(true).transfers + others == machine.board.directs && !machine.lost);
}

TEST(a_transfer_by_dma_that_fails_on_the_wire_is_made_good)
{
    Machine machine;
    machine.exchange.bundles = 0;
    join(machine);
    machine.port.setDirect(true);
    std::vector<Data> arrived;
    machine.board.chip.onPacket = [&](const Data &p) { arrived.push_back(p); };
    for (int round = 0; round < 3; round++) {
        const Data packet = fromUs(noise(1400 + 7 * round)), other = fromUs(noise(1300));
        arrived.clear();
        machine.board.badDirects = 1;
        OK(machine.exchange.transmit({ packet.data(), packet.size() }));
        CHECK(machine.board.badDirects == 0 && arrived.size() == 1 && arrived[0] == packet);
        machine.packets.clear();
        machine.board.badDirects = 1;
        machine.board.chip.bring(other); // lost, as any that the air loses
        machine.board.chip.bring(packet);
        machine.step(20);
        CHECK(!machine.lost && machine.board.badDirects == 0 && machine.packets.size() == 1 && machine.packets[0] == packet);
    }
    CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0); // the count of frames is still right
}

TEST(frames_in_a_bundle_arrive_as_they_were)
{
    for (const bool direct : { false, true }) {
        Machine machine;
        machine.exchange.bundles = 0;
        join(machine);
        machine.port.setDirect(direct);
        const cyw::Sdpcm &sdpcm = machine.port.sdpcm();
        for (const uint32_t most : { 0u, 8u, 2u, 0u, 5u }) { // at any time
            machine.exchange.bundles = most;
            machine.step(5);
            const uint32_t bundles = sdpcm.bundles, bundled = sdpcm.bundled;
            const size_t events = machine.events.size();
            std::vector<Data> sent;
            for (const size_t length : { 60u, 14u, 30u, 31u, 47u, 48u, 49u, 400u, 480u, 495u, 512u, 513u, 1000u, 1024u, 1514u, 61u, 1514u, 1514u, 1514u, 1514u, 1514u, 1514u, 1514u, 1514u, 1514u }) {
                sent.push_back(noise(length));
                sent.back()[12] = 0x08, sent.back()[13] = 0; // not an event
                machine.board.chip.bring(sent.back());
                if (length == 400) {
                    machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {})); // an event among them
                }
            }
            machine.packets.clear();
            machine.step(40);
            CHECK(!machine.lost && machine.packets == sent && machine.events.size() == events + 1 && sdpcm.brokenBundles == 0);
            CHECK(most == 0 ? sdpcm.bundles == bundles : sdpcm.bundled - bundled >= 24 && sdpcm.bundles - bundles >= 24 / most && sdpcm.bundles - bundles <= 26 / most + 3);
        }
        CHECK(sdpcm.mostBundled == 8);
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    }
}

TEST(a_spoiled_bundle_costs_only_itself)
{
    using Spoil = Chip::Spoil;
    for (const bool direct : { false, true }) {
        for (const Spoil spoil : { Spoil::oddLengths, Spoil::noLengths, Spoil::tooMany, Spoil::shortPart, Spoil::tooLarge, Spoil::wrongWhole, Spoil::wrongPart, Spoil::commandInside, Spoil::unannounced }) {
            logged.clear();
            Machine machine;
            machine.exchange.bundles = 8;
            join(machine);
            machine.port.setDirect(direct);
            machine.step(5);
            Data packet = fromUs(noise(1400));
            packet[12] = 0x08, packet[13] = 0;
            machine.packets.clear();
            machine.board.chip.spoil = spoil;
            for (int i = 0; i < 24; i++) {
                machine.board.chip.bring(packet);
            }
            machine.step(60);
            const cyw::Sdpcm &sdpcm = machine.port.sdpcm();
            CHECK(!machine.lost && machine.board.chip.spoil == Spoil::no && sdpcm.brokenBundles <= 2);
            CHECK(wasLogged(spoil == Spoil::unannounced ? "that was not announced" : "a bundle that makes no sense")); // no single frame is as long
            CHECK(machine.packets.size() == 16); // the first bundle is gone, the others are whole
            for (const Data &each : machine.packets) {
                CHECK(each == packet);
            }
            CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        }
    }
}

TEST(a_bundle_that_fails_on_the_wire_costs_only_itself)
{
    for (const bool direct : { false, true }) {
        Machine machine;
        machine.exchange.bundles = 8;
        join(machine);
        machine.port.setDirect(direct);
        machine.step(5);
        Data packet = fromUs(noise(1400));
        packet[12] = 0x08, packet[13] = 0;
        machine.packets.clear();
        (direct ? machine.board.badDirects : machine.board.badReads) = 1;
        for (int i = 0; i < 24; i++) {
            machine.board.chip.bring(packet);
        }
        machine.step(60);
        CHECK(!machine.lost && machine.packets.size() >= 16 && machine.packets.size() < 24);
        for (const Data &each : machine.packets) {
            CHECK(each == packet);
        }
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
    }
}

TEST(the_way_can_change_while_it_runs)
{
    for (const bool may : { true, false }) { // without an interrupt it never sleeps
        Machine machine;
        machine.exchange.bundles = 0;
        machine.board.directTakes = 30;
        machine.port.setMaySleep(may);
        machine.port.takeWay(0);
        join(machine);
        CHECK(machine.board.slept == 0);
        const Data packet = fromUs(noise(1500));
        for (const int way : { 0, 1, 5, 7, 9, 0, 13, 1 }) {
            machine.port.takeWay(way);
            machine.exchange.bundles = (way & 4) != 0 ? 8 : 0;
            machine.step(5);
            const uint64_t direct = machine.port.way(true).transfers, byHand = machine.port.way(false).transfers;
            const unsigned slept = machine.board.slept, bundles = machine.port.sdpcm().bundles;
            for (int i = 0; i < 16; i++) {
                machine.board.chip.bring(packet);
            }
            machine.packets.clear();
            machine.step(20);
            CHECK(machine.packets.size() == 16 && !machine.lost);
            CHECK((machine.port.way(true).transfers != direct) == ((way & 1) != 0) && (machine.port.way(false).transfers != byHand) == ((way & 1) == 0));
            CHECK((machine.port.sdpcm().bundles != bundles) == ((way & 4) != 0));
            CHECK((machine.board.slept != slept) == (may && (way == 7 || way == 9 || way == 13)));
            CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        }
        CHECK(machine.port.missedEnds() == 0);
    }
}

/// The handler runs for the end of a transfer, for the card, or for both; and for the card after the bus has read it empty.
TEST(the_handler_tells_an_end_from_a_call)
{
    struct Host final : cyw::Platform {
        uint32_t status = 0, signals = 0;
        uint32_t read(uint32_t offset) override { return offset == 0x30 ? status : offset == 0x38 ? signals : 0; }
        void write(uint32_t offset, uint32_t value) override { (offset == 0x38 ? signals : status) = value; }
        IOReturn drive(uint32_t, bool) override { return kIOReturnError; }
        IOReturn setPin(uint32_t, const char *, const char *) override { return kIOReturnError; }
        uint64_t now() override { return 0; }
        void delay(uint32_t) override {}
        void random(uint8_t *, size_t) override {}
    };
    constexpr uint32_t end = 2, error = 1 << 21, card = 0x100, ends = 0x03ff0002;
    const struct { uint32_t status, signals; bool called; uint32_t left; } cases[] = {
        { card, card, true, 0 }, { 0, card, true, 0 }, { end, card, true, 0 }, { end | card, card, true, 0 }, // nobody sleeps: an old end says nothing
        { end, card | ends, false, card }, { error, card | ends, false, card }, { end | card, card | ends, true, 0 }, { card, card | ends, true, ends },
        { end, ends, false, 0 }, { end | card, ends, false, 0 }, { 0, 0, false, 0 }, { end | card, 0, false, 0 },
    };
    for (const auto &each : cases) {
        Host host;
        host.status = each.status, host.signals = each.signals;
        CHECK(cyw::SDHost::takeInterrupt(host) == each.called && host.signals == each.left && host.status == each.status);
    }
}

TEST(without_word_of_the_ends_it_stops_sleeping)
{
    Machine machine;
    machine.exchange.bundles = 0;
    machine.port.setMaySleep(true);
    machine.port.takeWay(9);
    machine.board.directTakes = 30;
    join(machine);
    machine.board.losesEnds = true;
    const Data packet = fromUs(noise(1500));
    for (int i = 0; i < 80; i++) {
        machine.board.chip.bring(packet);
    }
    machine.packets.clear();
    machine.step(400);
    CHECK(machine.packets.size() == 80 && !machine.lost && wasLogged("the interrupt does not tell of the transfers' ends"));
    const unsigned slept = machine.board.slept;
    machine.board.chip.bring(packet);
    machine.step(10);
    CHECK(machine.packets.size() == 81 && machine.board.slept == slept);
}

TEST(by_hand_and_by_dma_take_turns_for_a_comparison)
{
    Machine machine;
    join(machine);
    machine.port.setDirect(false);
    machine.port.setTurns(true);
    const uint64_t others = machine.board.directs - machine.port.way(true).transfers;
    const Data packet = fromUs(noise(1500));
    for (int i = 0; i < 400; i++) { // 40 seconds
        OK(machine.exchange.transmit({ packet.data(), packet.size() }));
        machine.step(100);
    }
    const uint64_t hand = machine.port.way(false).transfers, direct = machine.port.way(true).transfers;
    CHECK(hand > 150 && direct > 150 && direct + others == machine.board.directs && machine.port.way(false).us != 0 && machine.port.way(true).us != 0);
    const auto said = [](const char *what) {
        return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; });
    };
    CHECK(said("frames go by DMA from now on") >= 2 && said("frames go by hand from now on") >= 1 && said("from now on") <= 5);
}

/// After a cut of its power the chip knows nothing.
TEST(frame_bursts_are_switched_on_with_the_radio_and_read_back)
{
    using Bursts = cyw::Exchange::Bursts;
    CHECK(Machine().exchange.bursts == Bursts::on); // without being asked
    for (const Bursts bursts : { Bursts::untouched, Bursts::on, Bursts::turns }) {
        Machine machine;
        machine.exchange.bursts = bursts;
        OK(machine.start());
        CHECK(machine.ask(bcdc::kSetRadio, true, "", Data(4)) == 0); // some other set
        machine.step(20);
        CHECK(machine.model->burstSets == 0); // not before the radio is on
        CHECK(machine.ask(bcdc::kSetUp, true, "", Data(4)) == 0);
        machine.step(20);
        CHECK(machine.model->burstSets == (bursts == Bursts::untouched ? 0 : 1) && machine.model->bursts == (bursts == Bursts::on ? 1 : 0));
        CHECK(wasLogged("frame bursts are on from now on: the chip says 1") == (bursts == Bursts::on));
        CHECK(wasLogged("frame bursts are off from now on: the chip says 0") == (bursts == Bursts::turns));
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0); // the core's go on
        for (int i = 0; i < 101; i++) {
            machine.step(100);
        }
        CHECK(machine.model->burstSets == (bursts == Bursts::untouched ? 0 : bursts == Bursts::on ? 1 : 2) && machine.model->bursts == (bursts == Bursts::untouched ? 0 : 1));
        CHECK(!machine.lost);
        machine.exchange.drop(); // the chip starts again: nothing before its radio is on
        const unsigned before = machine.model->burstSets;
        machine.exchange.setPort(&machine.port);
        for (int i = 0; i < 101; i++) {
            machine.step(100);
        }
        CHECK(machine.model->burstSets == before);
    }
    Machine machine; // a chip that refuses is asked once, and all else goes on
    machine.exchange.bursts = Bursts::turns;
    machine.model->knowsBursts = false;
    OK(machine.start());
    CHECK(machine.ask(bcdc::kSetUp, true, "", Data(4)) == 0);
    for (int i = 0; i < 101; i++) {
        machine.step(100);
    }
    CHECK(machine.model->burstSets == 1 && wasLogged("frame bursts: the chip refuses command 219") && !wasLogged("from now on") && !machine.lost);
    CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
}

static void restart(Machine &machine)
{
    machine.port.stop();
    machine.board.chip = Chip(0x15264345, Fault::none);
    machine.board.badDoubled = false;
    OK(machine.start());
}

TEST(packets_wait_while_the_chip_asks_for_a_pause_and_commands_do_not)
{
    for (const bool heeds : { false, true }) {
        Machine machine;
        join(machine);
        machine.port.setHeeds(heeds);
        unsigned arrived = 0;
        machine.board.chip.onPacket = [&](const Data &) { arrived++; };
        const Data packet = fromUs(noise(1000));
        const auto send = [&] { return machine.exchange.transmit({ packet.data(), packet.size() }); };
        const auto say = [&](uint8_t pause) { // any frame brings it
            machine.board.chip.pause = pause;
            machine.board.chip.bring(noise(60));
            machine.step(2);
        };
        OK(send());
        say(4);
        CHECK(machine.port.sdpcm().pauses != 0 && machine.port.sdpcm().pausedKinds == 4);
        CHECK(machine.port.room() == !heeds);
        CHECK(send() == (heeds ? kIOReturnNoResources : kIOReturnSuccess) && arrived == (heeds ? 1 : 2));
        CHECK(machine.port.sdpcm().turnedAway == (heeds ? 1 : 0));
        Data keys = fromUs(noise(113));
        keys[12] = 0x88, keys[13] = 0x8e;
        arrived = 0;
        OK(machine.exchange.transmit({ keys.data(), keys.size() })); // a handshake waits for nothing
        CHECK(arrived == 1 && machine.port.sdpcm().turnedAway == (heeds ? 1 : 0) && machine.port.sdpcm().silentPauses == 0);
        say(4);
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0); // and its answer says the same again
        CHECK(send() == (heeds ? kIOReturnNoResources : kIOReturnSuccess));
        say(0);
        CHECK(machine.port.room());
        OK(send()); // at once
        CHECK(machine.port.sdpcm().silentPauses == 0);
        say(1);
        arrived = 0;
        CHECK((send() == kIOReturnSuccess) == !heeds);
        machine.board.delay(21000); // it says nothing more: no wait without an end
        CHECK(machine.port.room());
        OK(send());
        CHECK(arrived == (heeds ? 1 : 2) && machine.port.sdpcm().silentPauses == (heeds ? 1 : 0));
        machine.board.chip.pause = 0;
        restart(machine);
        CHECK(machine.port.room());
    }
    Machine machine;
    join(machine);
    machine.port.setHeedTurns(true);
    for (int i = 0; i < 250; i++) {
        machine.step(100);
    }
    CHECK(wasLogged("a pause is heeded from now on") && wasLogged("a pause is only counted from now on") && !wasLogged("by DMA"));
}

/// The board checks the order of the change to 1.8 V, that both sides have the same voltage and rate, and that nothing goes back while the chip has power.
TEST(the_double_rate_is_used_only_when_asked_for_and_agreed_to)
{
    for (const bool wants : { false, true }) {
        for (const bool agrees : { false, true }) {
            for (const uint8_t modes : { 7, 3 }) {
                Machine machine;
                machine.board.agrees = agrees;
                machine.board.fastModes = modes;
                machine.port.setDoubleRate(wants);
                machine.port.setDirect(true);
                join(machine);
                CHECK(machine.board.low() == (wants && agrees) && machine.port.doubled() == (wants && agrees && modes == 7) && machine.board.hz == 50000000);
                CHECK(machine.board.asked == wants && wasLogged("no start with the double rate") == false && wasLogged("the bus: ") == wants);
                CHECK(wasLogged("the bus: 1.8 V, 50 MHz, data on both edges; the card's fast modes 07") == machine.port.doubled());
                // Asked for, the line says what the lines really do; a card that does not agree stays at 3.3 V
                CHECK(wasLogged("the bus: 3.3 V, 50 MHz, data on one edge") == (wants && !agrees));
                CHECK(wasLogged("the bus: 1.8 V, 50 MHz, data on one edge; the card's fast modes 03") == (wants && agrees && modes == 3));
                std::vector<Data> arrived;
                machine.board.chip.onPacket = [&](const Data &p) { arrived.push_back(p); };
                const Data packet = fromUs(noise(1500));
                OK(machine.exchange.transmit({ packet.data(), packet.size() }));
                CHECK(arrived.size() == 1 && arrived[0] == packet);
                machine.port.stop(); // 3.3 V again, and then a start as the first
                CHECK(!machine.board.low() && !machine.port.doubled() && (machine.board.read(0x3c) >> 16) == 0 && !machine.board.chipOn());
                restart(machine);
                CHECK(machine.board.low() == (wants && agrees));
            }
        }
    }
}

TEST(a_change_of_the_voltage_that_fails_costs_the_double_rate_and_nothing_else)
{
    for (const bool high : { true, false }) {
        Machine machine;
        machine.board.agrees = true;
        (high ? machine.board.staysHigh : machine.board.staysLow) = true;
        machine.port.setDoubleRate(true);
        join(machine);
        CHECK(wasLogged(high ? "the card does not pull its lines low" : "the lines do not come back") && wasLogged("once more without it"));
        CHECK(wasLogged("the bus: 3.3 V, 50 MHz, data on one edge") && !wasLogged("the bus: 1.8 V")); // the start that went back says so
        CHECK(!machine.board.low() && !machine.port.doubled() && machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0);
        machine.port.stop();
        logged.clear();
        restart(machine); // not tried again
        CHECK(!wasLogged("1.8 V: ") && !machine.board.low());
    }
}

/// After a panic nothing of ours has run: the lines are at 1.8 V, and the next kext may not even be asked for the double rate. The chip loses its power before the host goes back.
TEST(a_start_after_a_crash_at_the_low_voltage_takes_the_chips_power_first)
{
    for (const bool wants : { false, true }) {
        Machine machine;
        machine.board.agrees = true;
        machine.port.setDoubleRate(true);
        join(machine);
        CHECK(machine.board.low() && machine.port.doubled() && machine.board.chipOn());
        logged.clear();
        cyw::SDIOPort next{ machine.board };
        next.setBuffers(machine.buffers.get());
        next.setDoubleRate(wants);
        OK(next.start(machine.files));
        CHECK(machine.board.low() == wants && next.doubled() == wants && wasLogged("were found at 1.8 V"));
        next.stop();
        CHECK(!machine.board.low() && !machine.board.chipOn());
        logged.clear();
        OK(next.start(machine.files));
        CHECK(!wasLogged("were found at 1.8 V"));
        next.stop();
    }
}

/// The chip's identity can be read, and only the firmware's way into the chip or back shows that the bus is no good.
TEST(a_firmware_that_does_not_get_over_the_new_ways_goes_over_the_old_ones)
{
    for (const bool turns : { false, true }) {
        for (const bool doubled : { false, true }) {
            Machine machine;
            machine.board.agrees = true;
            (doubled ? machine.board.badBlocks : machine.board.wrongDirects) = true;
            machine.port.setDoubleRate(doubled);
            machine.port.setDirect(!doubled || turns); // the double rate alone, too
            machine.port.setTurns(turns);
            join(machine);
            CHECK(wasLogged("once more without both") && !machine.board.low() && !machine.port.doubled());
            const unsigned directs = machine.board.directs;
            const Data packet = fromUs(noise(1500));
            for (int i = 0; i < 300; i++) { // for longer than a turn
                OK(machine.exchange.transmit({ packet.data(), packet.size() }));
                machine.step(50);
            }
            CHECK(machine.board.directs == directs && !machine.lost);
            logged.clear();
            restart(machine); // at once without both
            CHECK(!wasLogged("once more") && machine.board.directs == directs);
        }
    }
    Machine machine(Fault::firmwareDead); // no fault of theirs: twice, and no more
    machine.port.setDirect(true);
    CHECK(machine.port.start(machine.files) != kIOReturnSuccess && !machine.board.chipOn());
    CHECK(std::count_if(logged.begin(), logged.end(), [](const std::string &line) { return line.find("the firmware does not start") != std::string::npos; }) == 2);
}

TEST(errors_with_the_double_rate_end_it_at_the_next_start)
{
    Machine machine;
    machine.board.agrees = true;
    machine.port.setDoubleRate(true);
    join(machine);
    CHECK(machine.port.doubled() && machine.port.doubledErrors() == 0);
    machine.board.badDoubled = true;
    const Data packet = fromUs(noise(1500));
    for (int i = 0; i < 8; i++) {
        CHECK(machine.exchange.transmit({ packet.data(), packet.size() }) != kIOReturnSuccess);
    }
    CHECK(machine.port.doubledErrors() > 20);
    restart(machine);
    CHECK(!machine.port.doubled() && !machine.board.low() && wasLogged("from now on without it"));
}

/// A frame's memory that DMA must not go to: by hand, as before.
TEST(without_memory_for_dma_all_goes_by_hand)
{
    Machine machine;
    machine.board.lend(nullptr, 0);
    machine.port.setDirect(true);
    join(machine);
    std::vector<Data> arrived;
    machine.board.chip.onPacket = [&](const Data &p) { arrived.push_back(p); };
    const Data packet = fromUs(noise(1500)), small = fromUs(noise(300));
    const uint64_t before = machine.port.way(false).transfers;
    OK(machine.exchange.transmit({ small.data(), small.size() }));
    CHECK(machine.port.way(false).transfers == before && before < 20); // large ones with frames are counted, and no others: the firmware took thousands
    arrived.clear();
    OK(machine.exchange.transmit({ packet.data(), packet.size() }));
    CHECK(machine.port.way(false).transfers == before + 1);
    CHECK(arrived.size() == 1 && arrived[0] == packet && machine.board.directs == 0 && machine.port.way(true).transfers == 0 && machine.port.way(false).transfers != 0);
}

/// Whether the chip's count of a broken frame to it falls to 0 is not known: nothing may hang on it.
TEST(a_count_that_never_falls_does_not_keep_a_frame_back)
{
    Machine machine;
    join(machine);
    machine.board.function1[0x10019] = 0x40;
    for (int i = 0; i < 3; i++) {
        machine.board.badWrites = 1;
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0 && !machine.lost && machine.board.badWrites == 0);
        const Data packet = fromUs(Data(200, 0x55));
        unsigned arrived = 0;
        machine.board.chip.onPacket = [&](const Data &p) { arrived += p == packet; };
        machine.board.badWrites = 1;
        IOReturn result;
        for (int waits = 0; (result = machine.exchange.transmit({ packet.data(), packet.size() })) == kIOReturnNoResources && waits < 5; waits++) {
            CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0); // the firmware takes no more just now, which is no error; its next frame says that it does
        }
        CHECK(result == kIOReturnSuccess && arrived == 1);
    }
}

TEST(a_frame_that_breaks_off_on_the_wire_is_sent_again)
{
    for (const unsigned bad : { 1u, 2u }) {
        Machine machine;
        join(machine);
        machine.board.badWrites = bad;
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0 && !machine.lost);
        machine.board.badWrites = bad;
        const Data packet = fromUs(Data(200, 0x55));
        unsigned arrived = 0;
        machine.board.chip.onPacket = [&](const Data &p) { arrived += p == packet; };
        OK(machine.exchange.transmit({ packet.data(), packet.size() }));
        CHECK(arrived == 1 && machine.board.badWrites == 0);
        CHECK(machine.ask(bcdc::kGetVar, false, "ver", {}, 260) == 0); // the count of frames is still right
    }
    Machine machine;
    join(machine);
    machine.board.badWrites = 1000;
    const Data packet = fromUs(Data(200, 0x55));
    CHECK(machine.exchange.transmit({ packet.data(), packet.size() }) != kIOReturnSuccess && machine.board.badWrites == 997);
}

TEST(a_packet_keeps_its_class_and_a_handshake_has_none)
{
    Machine machine;
    join(machine);
    std::vector<Data> arrived;
    machine.board.chip.onPacket = [&](const Data &p) { arrived.push_back(p); };
    const auto sent = [&](const Data &packet, uint8_t priority) {
        IOReturn result;
        while ((result = machine.exchange.transmit({ packet.data(), packet.size() }, priority)) == kIOReturnNoResources) {
            machine.step();
        }
        OK(result);
        CHECK(arrived.back() == packet); // the packet itself is as before
        return machine.board.chip.priority;
    };
    const Data small = fromUs(noise(200)), large = fromUs(noise(1500));
    const uint64_t before = machine.exchange.counters().framesClassed;
    for (const uint8_t priority : { 0, 1, 5, 6 }) {
        CHECK(sent(small, priority) == priority && sent(large, priority) == priority);
    }
    CHECK(machine.exchange.counters().framesClassed == before + 6);
    CHECK(sent(small, 0xfd) == 5); // three bits, and nothing beside them
    machine.board.badWrites = 1;
    CHECK(sent(small, 6) == 6 && machine.board.badWrites == 0); // also at the second try
    CHECK(sent(small, 0) == 0);
}

/// btc_mode: told when somebody wishes it, once the radio is on, and after each start of the chip anew. Else the chip hears nothing of it.
TEST(how_the_antenna_is_shared_is_told_only_on_a_wish_and_the_chips_own_answer_is_shown)
{
    Machine machine;
    const auto sent = [&] { return std::count_if(heard.begin(), heard.end(), [](const std::string &n) { return n == "btc_mode"; }); };
    const auto listen = [&] {
        const auto usual = machine.board.chip.onCommand;
        machine.board.chip.onCommand = [&, usual](const Data &command) {
            if (load32(command.data()) == bcdc::kSetVar || load32(command.data()) == bcdc::kGetVar) {
                heard.push_back(reinterpret_cast<const char *>(command.data()) + 16);
            }
            return usual(command);
        };
    };
    OK(machine.start());
    listen();
    const uint32_t usual = machine.model->heed;
    CHECK(machine.ask(2, true, "", {}) == 0); // the radio goes on
    machine.step(50);
    CHECK(sent() == 0 && machine.exchange.counters().sharing == cyw::Exchange::kNotAsked);
    for (const int32_t wish : { 0, 1, 0 }) {
        heard.clear();
        machine.exchange.sharing = wish;
        machine.step(50);
        CHECK(sent() == 2 && machine.model->heed == uint32_t(wish) && machine.exchange.counters().sharing == uint64_t(wish)); // told once, asked once
    }
    machine.exchange.drop(); // the chip starts anew, and has forgotten it
    CHECK(machine.exchange.counters().sharing == cyw::Exchange::kNotAsked);
    machine.port.stop();
    machine.board.chip.forget();
    machine.model->reset();
    machine.model->heed = usual;
    OK(machine.start());
    listen();
    heard.clear();
    machine.step(50);
    CHECK(sent() == 0); // not before the radio is on
    CHECK(machine.ask(2, true, "", {}) == 0);
    machine.step(50);
    CHECK(sent() == 2 && machine.model->heed == 0 && machine.exchange.counters().sharing == 0);
    heard.clear();
    machine.exchange.sharing = -1; // no wish any more: nothing is told, and the chip keeps it until it starts anew
    machine.step(50);
    CHECK(sent() == 0);
    machine.model->refuseSets("-"); // a firmware that does not want it
    machine.exchange.sharing = 1;
    machine.step(50);
    CHECK(!machine.lost && machine.exchange.counters().sharing == 0 && wasLogged("the chip refuses btc_mode 1"));
}

TEST(the_joined_networks_noise_is_filled_in)
{
    Machine machine;
    join(machine);
    Data value(1500);
    store32(&value[0], 1500);
    CHECK(machine.ask(bcdc::kGetBssInfo, false, "", value, 1500) == 0);
    const auto noiseIn = [&] { return int(int8_t(machine.last[16 + 4 + 80])); };
    CHECK(noiseIn() == -91 && int16_t(cyw::load16(&machine.last[16 + 4 + 124])) == int16_t(cyw::load16(&machine.last[16 + 4 + 78])) + 91);
    // It is asked anew, without a scan too, but not each time
    machine.step(400); // the join's own question about the radio is over
    machine.board.patience = 200000000;
    machine.model->phyNoise = -80;
    machine.board.delay(61000000);
    CHECK(machine.ask(bcdc::kGetBssInfo, false, "", value, 1500) == 0);
    machine.step(5);
    CHECK(machine.ask(bcdc::kGetBssInfo, false, "", value, 1500) == 0 && noiseIn() == -80);
    machine.model->phyNoise = -70;
    machine.step(5);
    CHECK(machine.ask(bcdc::kGetBssInfo, false, "", value, 1500) == 0 && noiseIn() == -80);
}

TEST(who_sends_many_false_events_does_not_keep_the_bus_busy)
{
    Machine machine;
    join(machine);
    for (int i = 0; i < 20; i++) {
        machine.board.chip.queue(2, forged(bcdc::kLink, 0, 0, {}));
    }
    machine.board.chip.queue(1, forged(bcdc::kLink, 0, 0, {}));
    cyw::ChipPort::Item item;
    OK(machine.port.next(item));
    CHECK(item.kind == cyw::ChipPort::Item::none);
    machine.step(20);
    CHECK(machine.events.size() == 1); // the true one behind them
}

TEST(a_firmware_that_starts_again_shows_anew_where_its_events_come)
{
    Machine machine;
    join(machine);
    machine.exchange.drop();
    machine.exchange.setPort(nullptr);
    machine.port.stop();
    machine.board.chip = Chip(0x15264345, Fault::none); // as above
    machine.board.chip.onPacket = [&](const Data &packet) { machine.model->sendFrame(packet.data(), packet.size()); };
    machine.model = std::make_unique<ChipModel>();
    machine.model->configure(kUs, "wl0: version test");
    machine.eventChannel = 2;
    join(machine);
}

namespace {

/// The kernel's side: the bus looks only when the chip's interrupt came or the time it asked for is over.
struct Kernel {
    Machine machine;
    uint64_t dueAt = 0; // 0: no timer runs
    unsigned interrupts = 0;
    bool late = false; // the interrupt's handler runs only after a look that was due anyway

    explicit Kernel(bool listens = true)
    {
        machine.exchange.listens = listens;
        machine.exchange.bundles = 0; // each frame counts here, and the chip's own calls
        machine.port.setMaySleep(false);
        OK(machine.start());
        arm();
    }

    void arm()
    {
        const uint32_t pause = machine.exchange.pauseUS();
        const uint64_t at = machine.board.now() + pause;
        if (pause != 0 && (dueAt == 0 || at < dueAt)) {
            dueAt = at;
        }
    }

    void run(unsigned milliseconds)
    {
        Board &board = machine.board;
        const uint64_t end = board.now() + 1000 * milliseconds;
        while (board.now() < end) {
            Data frame(2048);
            while (const size_t length = machine.model->nextEvent(frame.data(), frame.size())) {
                board.chip.queue(1, Data(frame.begin(), frame.begin() + length));
            }
            bool interrupted = board.interrupts();
            if (interrupted && late) {
                OK(machine.exchange.step());
                CHECK(!board.interrupts()); // read empty: the line is down when the handler looks
            }
            if (interrupted) {
                interrupts++;
                CHECK(cyw::SDHost::takeInterrupt(board));
                CHECK(!board.interrupts() && !cyw::SDHost::takeInterrupt(board)); // held back until the chip was read
            }
            const bool due = dueAt != 0 && board.now() >= dueAt;
            if (interrupted || due) {
                dueAt = due ? 0 : dueAt;
                OK(machine.exchange.step(interrupted));
                arm();
            }
            board.delay(50);
        }
    }

    uint64_t looks() const { return machine.exchange.counters().steps; }
    void bring() { machine.board.chip.bring(Data(200, 0x5a)); }
    bool said(const char *what) const { return std::any_of(logged.begin(), logged.end(), [what](const std::string &line) { return line.find(what) != std::string::npos; }); }

    /// How long a frame of the chip takes to get through, the longest of `times`, each after a while of nothing.
    uint64_t longest(unsigned times)
    {
        uint64_t most = 0;
        for (unsigned i = 0; i < times; i++) {
            run(250 + i % 7);
            const size_t before = machine.packets.size();
            const uint64_t from = machine.board.now();
            bring();
            while (machine.packets.size() == before) {
                CHECK(machine.board.now() - from < 200000);
                run(1);
            }
            most = std::max(most, machine.board.now() - from);
        }
        return most;
    }
};

} // namespace

TEST(the_chip_calls_and_is_not_asked_all_the_time)
{
    Kernel calls, asks(false);
    for (Kernel *kernel : { &calls, &asks }) {
        kernel->run(500);
        const uint64_t before = kernel->looks();
        kernel->run(2000);
        const uint64_t idle = kernel->looks() - before;
        CHECK(kernel == &calls ? idle >= 15 && idle <= 25 : idle >= 150);
    }
    CHECK(calls.longest(40) <= 2500 && asks.longest(40) >= 5000);
    const auto &counters = calls.machine.exchange.counters();
    CHECK(calls.interrupts >= 40 && counters.calls == calls.interrupts && counters.callsMissed == 0 && counters.callsEmpty == 0);
    CHECK(calls.machine.board.armings <= calls.interrupts + 2); // once for each call, not in each look
    CHECK(asks.machine.board.armings == 0 && asks.interrupts == 0 && asks.machine.exchange.counters().calls == 0 && !calls.said("from now on"));
}

/// While a command is worked on, the bus waits for the chip; the answer comes with a call.
TEST(an_answer_comes_with_a_call)
{
    Kernel kernel;
    kernel.run(300);
    const Data ask = [] {
        const bcdc::Header header = { bcdc::kGetVar, 4u << 16 | 260, 7u << 16, 0 };
        Data bytes(16);
        memcpy(bytes.data(), &header, 16);
        bytes.insert(bytes.end(), { 'v', 'e', 'r', 0 });
        return bytes;
    }();
    unsigned quick = 0;
    const uint64_t before = kernel.looks();
    for (unsigned i = 0; i < 30; i++) {
        CHECK(kernel.machine.exchange.command(nullptr, { ask.data(), ask.size() }));
        kernel.arm(); // as the bus does after the core gave one
        kernel.run(3);
        quick += kernel.machine.answers.size() == i + 1 ? 1 : 0;
        kernel.run(60); // each seventh time this chip gives no room before it was looked at five times more
        CHECK(kernel.machine.answers.size() == i + 1);
    }
    CHECK(quick >= 24 && kernel.looks() - before < 30 * 8);
    CHECK(kernel.machine.exchange.counters().callsMissed <= 5); // those: their frame is made in the look that finds it
}

TEST(an_interrupt_that_never_comes_is_given_up_and_nothing_is_lost)
{
    Kernel kernel;
    kernel.machine.board.lineDead = true;
    CHECK(kernel.longest(19) > 20000 && !kernel.said("does not come"));
    kernel.longest(3);
    CHECK(kernel.said("does not come") && kernel.longest(20) <= 13000);
    CHECK(kernel.machine.packets.size() == 42 && kernel.interrupts == 0);
    // Single ones that come late are no reason: a call between them starts the count again
    Kernel other;
    for (unsigned i = 0; i < 4; i++) {
        other.machine.board.lineDead = true;
        other.longest(15);
        other.machine.board.lineDead = false;
        other.longest(2);
    }
    CHECK(!other.said("does not come") && other.machine.exchange.counters().callsMissed >= 50);
}

TEST(an_interrupt_that_never_ends_is_given_up)
{
    Kernel kernel;
    kernel.run(300);
    kernel.machine.board.lineStuck = true;
    kernel.run(300);
    CHECK(kernel.said("comes for nothing") && kernel.interrupts >= 100 && kernel.interrupts < 110);
    const uint64_t before = kernel.interrupts;
    CHECK(kernel.longest(10) <= 13000 && kernel.interrupts == before && !kernel.machine.board.interrupts());
}

/// The chip's own signals without a frame, as when it asks for a pause, are no calls: there are thousands in an upload, and each frame says the same.
TEST(signals_without_a_frame_do_not_call)
{
    Kernel kernel;
    kernel.run(300);
    const uint64_t before = kernel.interrupts;
    for (unsigned i = 0; i < 300; i++) {
        kernel.machine.board.chip.signalFlow();
        kernel.run(1);
    }
    const auto &counters = kernel.machine.exchange.counters();
    CHECK(kernel.interrupts < before + 30 && counters.callsEmpty == 0 && !kernel.said("from now on"));
}

TEST(a_stopped_chip_does_not_call_and_a_new_start_begins_anew)
{
    Kernel kernel;
    kernel.machine.board.lineDead = true;
    kernel.longest(22);
    CHECK(kernel.said("does not come"));
    kernel.machine.exchange.drop();
    kernel.machine.exchange.setPort(nullptr);
    kernel.machine.port.stop();
    kernel.machine.board.lineDead = false;
    kernel.machine.board.lineStuck = true;
    CHECK(!kernel.machine.board.interrupts());
    kernel.machine.board.lineStuck = false;
    kernel.machine.board.chip = Chip(0x15264345, Fault::none); // as above
    kernel.machine.board.chip.onPacket = [&](const Data &packet) { kernel.machine.model->sendFrame(packet.data(), packet.size()); };
    OK(kernel.machine.start());
    kernel.dueAt = 0;
    kernel.arm();
    CHECK(kernel.longest(10) <= 2500 && kernel.interrupts >= 10);
}

/// A frame that the chip has no room for goes out soon after, although nothing calls then.
TEST(a_bus_that_waits_for_room_does_not_wait_for_a_call)
{
    Kernel kernel;
    kernel.machine.board.chip.queue(1, forged(bcdc::kLink, 0, bcdc::kLinkUp, {}));
    kernel.run(500);
    const Data packet = fromUs(Data(200, 0x33));
    IOReturn result = kIOReturnSuccess;
    for (unsigned i = 0; i < 300 && result == kIOReturnSuccess; i++) {
        result = kernel.machine.exchange.transmit({ packet.data(), packet.size() });
    }
    CHECK(result == kIOReturnNoResources && kernel.machine.exchange.pause() == 1);
}

/// The timer's look reads the chip just before the interrupt's handler runs: the call seems to be for nothing, but the next one must still come.
TEST(a_handler_that_runs_late_does_not_end_the_calls)
{
    Kernel kernel;
    kernel.run(300);
    kernel.late = true;
    kernel.longest(30);
    kernel.late = false;
    CHECK(kernel.interrupts >= 30 && kernel.longest(30) <= 2500 && kernel.interrupts >= 60 && !kernel.said("from now on"));
}

/// The timer finds many frames that nobody announced: the rest does not wait until it is over again.
TEST(what_a_look_leaves_in_the_chip_is_read_at_once)
{
    Kernel kernel;
    kernel.run(300);
    kernel.machine.board.lineDead = true;
    for (unsigned i = 0; i < 100; i++) {
        kernel.bring();
    }
    for (unsigned ms = 0; kernel.machine.packets.empty(); ms++) {
        CHECK(ms < 200);
        kernel.run(1);
    }
    CHECK(kernel.machine.packets.size() < 100);
    kernel.run(20);
    CHECK(kernel.machine.packets.size() == 100);
}

/// Somebody in the network sends frames that look like the firmware's events. What is behind them does not wait for the next call.
TEST(frames_behind_false_events_are_read_at_once)
{
    Kernel kernel;
    kernel.machine.board.chip.queue(1, [] { Data event(4 + 14 + 80); event[4 + 12] = 0x88; event[4 + 13] = 0x6c; return event; }()); // the firmware has its own channel
    kernel.run(300);
    Data forged(4 + 14 + 80);
    forged[0] = 0x20;
    forged[4 + 12] = 0x88;
    forged[4 + 13] = 0x6c;
    for (unsigned i = 0; i < 24; i++) {
        kernel.machine.board.chip.queue(2, forged);
    }
    const unsigned armings = kernel.machine.board.armings;
    kernel.bring();
    kernel.run(8);
    CHECK(kernel.machine.packets.size() == 1);
    CHECK(kernel.machine.board.armings == armings + 1); // only when the chip is read empty
    // 30 looks, and no whole millisecond after each
    for (unsigned i = 0; i < 240; i++) {
        kernel.machine.board.chip.queue(2, forged);
    }
    kernel.bring();
    const uint64_t port = kernel.machine.exchange.counters().portUS, from = kernel.machine.board.now();
    while (kernel.machine.packets.size() < 2) {
        CHECK(kernel.machine.board.now() - from < 200000);
        kernel.run(1);
    }
    CHECK(kernel.machine.board.now() - from - (kernel.machine.exchange.counters().portUS - port) < 15000);
}

/// A look ends with an answer to the core. If the call for what came behind it is lost, that does not wait for the long pause.
TEST(what_came_behind_an_answer_does_not_wait_if_nothing_calls)
{
    Kernel kernel;
    Data held;
    const auto answer = kernel.machine.board.chip.onCommand;
    kernel.machine.board.chip.onCommand = [&](const Data &command) { held = answer(command); return Data(); };
    kernel.run(300);
    const bcdc::Header header = { bcdc::kGetVar, 4u << 16 | 260, 7u << 16, 0 };
    Data ask(16);
    memcpy(ask.data(), &header, 16);
    ask.insert(ask.end(), { 'v', 'e', 'r', 0 });
    CHECK(kernel.machine.exchange.command(nullptr, { ask.data(), ask.size() }));
    kernel.arm();
    for (unsigned ms = 0; held.empty(); ms++) {
        CHECK(ms < 100);
        kernel.run(1);
    }
    kernel.run(2);
    kernel.machine.board.lineDead = true;
    kernel.machine.board.chip.queue(0, held);
    kernel.bring();
    kernel.run(30);
    CHECK(kernel.machine.answers.size() == 1 && kernel.machine.packets.size() == 1);
}

/// So many at once that one look does not get them all: nobody has to call for the rest, and that nobody did says nothing against the interrupt.
TEST(a_burst_is_no_reason_to_distrust_the_interrupt)
{
    for (const bool listens : { true, false }) {
        Kernel kernel(listens);
        kernel.run(300);
        for (unsigned i = 0; i < 2000; i++) {
            kernel.bring();
        }
        // 63 looks of 32 frames: a pause of 1 ms after each took a third of the time in a download (seen on a Pi 5)
        const uint64_t port = kernel.machine.exchange.counters().portUS, from = kernel.machine.board.now();
        while (kernel.machine.packets.size() < 2000) {
            CHECK(kernel.machine.board.now() - from < 1000000);
            kernel.run(1);
        }
        CHECK(kernel.machine.board.now() - from - (kernel.machine.exchange.counters().portUS - port) < 22000);
        kernel.run(300);
        CHECK(kernel.machine.exchange.counters().callsMissed == 0 && !kernel.said("does not come"));
    }
}

/// The chip works on a command for a while. It is looked at now and then, not all the time, and more often than when nothing is to be done.
TEST(a_slow_answer_is_awaited_with_patience)
{
    for (const bool dead : { false, true }) {
        Kernel kernel;
        Data held;
        const auto answer = kernel.machine.board.chip.onCommand;
        kernel.machine.board.chip.onCommand = [&](const Data &command) { held = answer(command); return Data(); };
        kernel.run(300);
        const bcdc::Header header = { bcdc::kGetVar, 4u << 16 | 260, 7u << 16, 0 };
        Data ask(16);
        memcpy(ask.data(), &header, 16);
        ask.insert(ask.end(), { 'v', 'e', 'r', 0 });
        CHECK(kernel.machine.exchange.command(nullptr, { ask.data(), ask.size() }));
        kernel.arm();
        kernel.run(5);
        CHECK(!held.empty());
        const uint64_t before = kernel.looks();
        kernel.run(1000);
        CHECK(kernel.machine.answers.empty() && kernel.looks() - before >= 80 && kernel.looks() - before <= 110);
        kernel.machine.board.lineDead = dead;
        kernel.machine.board.chip.queue(0, held);
        kernel.run(dead ? 12 : 1);
        CHECK(kernel.machine.answers.size() == 1);
    }
}

/// The user finds no networks on 2.4 GHz when the chip cannot send there: the log says so once, and once that it is over. Without searchTests too.
TEST(the_log_says_once_that_2_4_ghz_is_disturbed)
{
    for (const bool tests : { false, true }) {
        Machine machine;
        machine.exchange.searchTests = tests;
        logged.clear();
        OK(machine.start());
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        const auto search = [&](unsigned first, unsigned last) {
            Data value(8 + 64);
            value[0] = 1, value[4] = 1;
            memset(&value[8 + 36], 0xff, 6);
            store32(&value[8 + 44], ~0u), store32(&value[8 + 48], 40), store32(&value[8 + 52], 110), store32(&value[8 + 56], 45);
            for (unsigned channel = first; channel <= last; channel += first > 14 ? 4 : 1) {
                value[8 + 60]++;
                value.insert(value.end(), { uint8_t(channel), uint8_t(channel > 14 ? 0xd0 : 0x10) });
            }
            CHECK(machine.ask(bcdc::kSetVar, true, "escan", value) == 0);
            machine.step(60);
        };
        const auto lines = [](const std::string &text) {
            return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(text) != std::string::npos; });
        };
        const auto said = [&](long bad, long good) { return lines("2.4 GHz is disturbed: ") == bad && lines("2.4 GHz is not disturbed any more: ") == good; };
        machine.model->disturbed = 5; // some are always lost
        search(1, 11);
        CHECK(said(0, 0));
        machine.model->disturbed = 6; // more than half
        search(1, 11);
        CHECK(said(1, 0) && lines("the chip threw away 12 of about 22 questions") == 1);
        search(1, 11), search(36, 48);
        CHECK(said(1, 0)); // once
        machine.model->disturbed = 2;
        search(1, 11);
        CHECK(said(1, 0)); // not good enough
        machine.model->disturbed = 1;
        search(1, 11);
        CHECK(said(1, 1) && lines("the chip threw away 2 of about 22 questions") == 1);
        machine.model->disturbed = 14;
        search(1, 3), search(36, 48), search(4, 6), search(7, 9);
        CHECK(said(1, 1)); // too few channels to judge
        search(10, 11);
        CHECK(said(2, 1) && lines("the chip threw away 22 of about 22 questions") == 1);
        const bcdc::Header header = { bcdc::kSetRegulatory, 4, 9u << 16 | bcdc::kFlagSet, 0 }; // past the driver, which keeps it from the chip
        Data quiet(20), answer(64);
        memcpy(quiet.data(), &header, sizeof(header));
        quiet[16] = 1;
        machine.model->answer(quiet.data(), quiet.size(), answer.data(), answer.size());
        machine.model->disturbed = 0;
        search(1, 11);
        CHECK(said(2, 1)); // the chip only listens: that says nothing
        search(1, 6);
        machine.exchange.drop(); // a chip that starts anew counts from 0, and what was not judged yet is forgotten
        machine.exchange.setPort(nullptr);
        machine.port.stop();
        machine.board.chip = Chip(0x15264345, Fault::none);
        machine.board.chip.onPacket = [&](const Data &packet) { machine.model->sendFrame(packet.data(), packet.size()); };
        machine.model = std::make_unique<ChipModel>();
        machine.model->configure(kUs, "wl0: version test");
        OK(machine.start());
        CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
        search(1, 9);
        CHECK(said(2, 1));
        search(10, 11);
        CHECK(said(2, 2));
        for (unsigned i = 0; i < 12; i++) {
            machine.model->disturbed = i % 2 == 0 ? 0 : 14;
            search(1, 11);
        }
        CHECK(lines("2.4 GHz is ") == 10); // no more than so many lines, whatever comes
    }
}

/// The log says how many access points the chip itself heard, each once, and not which.
TEST(a_search_says_how_many_access_points_the_chip_heard)
{
    Machine machine;
    machine.exchange.searchTests = true;
    OK(machine.start());
    CHECK(machine.ask(bcdc::kSetVar, true, "autocountry_default", { 'U', 'S', 0, 0 }) == 0);
    const auto search = [&](std::initializer_list<uint8_t> channels, const std::vector<Data> &more) {
        Data value(8 + 64);
        value[0] = 1, value[4] = 1;
        memset(&value[8 + 36], 0xff, 6);
        store32(&value[8 + 44], ~0u), store32(&value[8 + 48], 20), store32(&value[8 + 52], 110), store32(&value[8 + 56], 45);
        value[8 + 60] = uint8_t(channels.size());
        for (const uint8_t channel : channels) {
            value.insert(value.end(), { channel, 0 });
        }
        logged.clear();
        machine.bodies.clear();
        CHECK(machine.ask(bcdc::kSetVar, true, "escan", value) == 0);
        for (const Data &body : more) {
            machine.board.chip.queue(1, body);
        }
        machine.step(60);
        std::vector<Data> found;
        for (const Data &body : machine.bodies) {
            uint32_t type = 0, status = 0;
            uint16_t flags = 0;
            if (commands::readEvent(body.data(), body.size(), type, status, flags) && type == bcdc::kEscanResult && status == bcdc::kStatusPartial) {
                found.push_back(body);
            }
        }
        return found;
    };
    const auto said = [](unsigned low, unsigned high) {
        const std::string end = "; " + std::to_string(low) + " access points on 2.4 GHz, " + std::to_string(high) + " on 5 GHz";
        return std::any_of(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(end) != std::string::npos; });
    };
    const auto low = search({ 1, 6, 11 }, {}), high = search({ 36, 40 }, {});
    CHECK(!low.empty() && !high.empty());
    CHECK(said(0, unsigned(high.size())));
    search({ 1, 6, 11, 36, 40 }, {});
    CHECK(said(unsigned(low.size()), unsigned(high.size())));
    search({ 1, 6, 11 }, { low[0], low[0], high[0], high[0] }); // told twice, and one of the other band
    CHECK(said(unsigned(low.size()), 1));
    Data brief = low[0];
    brief[4 + 24 + 48 + 12 + 9] ^= 0x55; // one that was not heard yet
    brief.resize(4 + 24 + 48 + 12 + 72 + 1); // too short to say its channel
    search({ 1, 6, 11 }, { brief });
    CHECK(said(unsigned(low.size()), 0));
    std::vector<Data> many(200, high[0]);
    for (unsigned i = 0; i < many.size(); i++) {
        many[i][4 + 24 + 48 + 12 + 8] = uint8_t(i), many[i][4 + 24 + 48 + 12 + 9] = 0x77;
    }
    search({ 1 }, many); // more than there is room for: no more are counted
    CHECK(said(0, 128)); // the 200 come first and take all 128 places that the driver has
}

namespace {
/// The model's open network on channel 6, and macOS's order to doze. The chip runs already.
void joinLow(Machine &machine)
{
    CHECK(machine.ask(bcdc::kSetVar, true, "sup_wpa", { 1, 0, 0, 0 }) == 0);
    CHECK(machine.ask(bcdc::kSetVar, true, "wpa_auth", { 0, 0, 0, 0 }) == 0);
    Data scan(8 + 64);
    scan[4] = 1;
    CHECK(machine.ask(bcdc::kSetVar, true, "escan", scan) == 0);
    machine.step(20);
    CHECK(machine.ask(bcdc::kSetSsid, true, "", ssid(ChipModel::kNetworks[0].name)) == 0);
    machine.step(1000);
    CHECK(machine.ask(bcdc::kSetPowerSaving, true, "", { 2, 0, 0, 0 }) == 0);
    CHECK(machine.exchange.fresh.gigahertz() == 2 && machine.model->dozes == 2);
}
} // namespace

/// macOS has the chip wait 200 ms for one more frame before it dozes: the order to stay awake must be there before that, also where nothing calls at a transfer's end.
TEST(after_a_transfer_the_order_to_stay_awake_comes_in_time)
{
    Kernel kernel;
    joinLow(kernel.machine);
    kernel.machine.exchange.awake = cyw::Exchange::Awake::pauses;
    kernel.arm();
    kernel.run(300);
    CHECK(kernel.machine.model->dozes == 0);
    for (int transfer = 0; transfer < 12; transfer++) { // each ends at another moment of the timer's 100 ms
        for (int i = 0; i < 1200 + 37 * transfer; i++) {
            kernel.bring();
            kernel.run(1);
        }
        CHECK(kernel.machine.model->dozes == 2);
        const uint64_t ended = kernel.machine.board.now();
        while (kernel.machine.model->dozes != 0 && kernel.machine.board.now() - ended < 1000000) {
            kernel.run(1);
        }
        CHECK(kernel.machine.board.now() - ended < 95000);
        kernel.run(500);
    }
}

/// The order about saving power goes out again and again in Awake::pauses. One lost answer must not cost the chip.
TEST(the_order_to_stay_awake_is_given_again_if_its_answer_is_lost)
{
    Machine machine;
    machine.exchange.bundles = 0;
    OK(machine.start());
    joinLow(machine);
    const auto before = machine.exchange.counters().askedAgain;
    machine.exchange.awake = cyw::Exchange::Awake::always;
    machine.board.badAnswers = 1;
    machine.step(6000);
    CHECK(!machine.lost && machine.board.badAnswers == 0 && machine.model->dozes == 0 && machine.exchange.counters().dozes == 0);
    CHECK(machine.exchange.counters().askedAgain == before + 1 && machine.exchange.counters().dozeOrders == 1);
}
