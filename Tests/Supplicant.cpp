// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Supplicant.cpp
//  Tests
//
//  The bus as the firmware's supplicant, against the model's protected network: the whole join as the bus sees it, without the kernel.
//

#include "../Bluetooth/BluetoothUse.hpp"
#include "Exchange.hpp"
#include "ModelPort.hpp"
#include "Test.hpp"

#include <CommonCrypto/CommonKeyDerivation.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <functional>
#include <vector>

namespace {

const uint8_t kUs[6] = { 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f };

std::vector<uint8_t> setVar(const std::string &name, const std::vector<uint8_t> &value)
{
    std::vector<uint8_t> command(16, 0);
    bcdc::Header header = { bcdc::kSetVar, uint32_t(name.size() + 1 + value.size()), bcdc::kFlagSet, 0 };
    memcpy(command.data(), &header, 16);
    command.insert(command.end(), name.begin(), name.end());
    command.push_back(0);
    command.insert(command.end(), value.begin(), value.end());
    return command;
}

std::vector<uint8_t> setIoctl(uint32_t number, const std::vector<uint8_t> &value)
{
    std::vector<uint8_t> command(16, 0);
    bcdc::Header header = { number, uint32_t(value.size()), bcdc::kFlagSet, 0 };
    memcpy(command.data(), &header, 16);
    command.insert(command.end(), value.begin(), value.end());
    return command;
}

/// The model, but the test says when it takes frames and when it tells of a join's end.
struct Valve final : cyw::ChipPort {
    explicit Valve(ChipModel &chip) : model(chip), firmware(chip) {}
    IOReturn command(cyw::Bytes bcdc) override
    {
        if (stingy != 0 && ++asked % (stingy + 1) != 0) {
            return kIOReturnNoResources;
        }
        const bcdc::Header header = [&] { bcdc::Header h; memcpy(&h, bcdc.data, sizeof(h)); return h; }();
        const bool isVar = header.command == bcdc::kGetVar || header.command == bcdc::kSetVar;
        current = isVar ? reinterpret_cast<const char *>(bcdc.data) + 16 : "#" + std::to_string(header.command);
        sent.push_back({ current, std::vector<uint8_t>(bcdc.data + 16 + (isVar ? current.size() + 1 : 0), bcdc.data + bcdc.length) });
        whole.emplace_back(bcdc.data, bcdc.data + bcdc.length);
        if (!lates.empty() && current == lates) {
            firmware.lateLooks = lateFor;
        }
        const char *name = "wsec_key";
        key = bcdc.length > 16 + 9 && memcmp(bcdc.data + 16, name, 9) == 0;
        question = bcdc.length > 16 + 14 && memcmp(bcdc.data + 16, "assoc_req_ies", 14) == 0;
        if (question && beforeQuestion) {
            beforeQuestion();
        }
        return model.command(bcdc);
    }
    IOReturn transmit(cyw::Bytes frame, uint8_t) override
    {
        if (closed) {
            refused++;
            return kIOReturnNoResources;
        }
        return model.transmit(frame, 0);
    }
    IOReturn next(Item &item) override
    {
        if (!strangers.empty()) {
            saying = std::move(strangers);
            strangers.clear();
            item = { Item::data, { saying.data(), saying.size() } };
            return kIOReturnSuccess;
        }
        if (!held.empty() && late-- == 0) {
            saying = std::move(held);
            held.clear();
            item = { Item::event, { saying.data(), saying.size() } };
            return kIOReturnSuccess;
        }
        if (eventsFirst && firmware.pendingEvents() != 0) {
            saying.resize(1024);
            saying.resize(firmware.nextEvent(saying.data(), saying.size()));
            item = { Item::event, { saying.data(), saying.size() } };
            return kIOReturnSuccess;
        }
        CYW_TRY(model.next(item));
        if (item.kind == Item::answer && ((key && refusesKeys) || (question && refusesQuestion) || (!refuses.empty() && current == refuses))) {
            saying.assign(item.bytes.data, item.bytes.data + item.bytes.length);
            bcdc::Header header;
            memcpy(&header, saying.data(), 16);
            header.flags |= bcdc::kFlagError, header.status = -2;
            memcpy(saying.data(), &header, 16);
            item.bytes = { saying.data(), saying.size() };
        }
        if (item.kind == Item::answer && !cuts.empty() && current == cuts && item.bytes.length > 16 + cutTo) {
            if (item.bytes.data != saying.data()) {
                saying.assign(item.bytes.data, item.bytes.data + item.bytes.length);
            }
            item.bytes = { saying.data(), 16 + cutTo }; // what the chip would have said stands behind the end
        }
        uint32_t type = 1, status = 0;
        uint16_t flags = 0;
        if (late != 0 && item.kind == Item::event && commands::readEvent(item.bytes.data, item.bytes.length, type, status, flags) && type == bcdc::kSetSsidEvent) {
            held.assign(item.bytes.data, item.bytes.data + item.bytes.length);
            return model.next(item);
        }
        if (linkAfterFrame && item.kind == Item::event && commands::readEvent(item.bytes.data, item.bytes.length, type, status, flags) && type == bcdc::kLink
            && (flags & bcdc::kLinkUp) != 0) {
            linkAfterFrame = false;
            held.assign(item.bytes.data, item.bytes.data + item.bytes.length);
            late = 3; // the join's end, the access point's first frame, one look more
            return model.next(item);
        }
        if (roamAfterFrame && item.kind == Item::event && commands::readEvent(item.bytes.data, item.bytes.length, type, status, flags) && type == bcdc::kRoam) {
            held.assign(item.bytes.data, item.bytes.data + item.bytes.length);
            late = 2;
            return model.next(item);
        }
        if (linkBeforeRoam >= 0 && item.kind == Item::event && commands::readEvent(item.bytes.data, item.bytes.length, type, status, flags) && type == bcdc::kRoam && status == 0) {
            held.assign(item.bytes.data, item.bytes.data + item.bytes.length);
            late = unsigned(linkBeforeRoam);
            saying = held;
            const size_t start = 4 + size_t(saying[3]) * 4 + 24;
            saying[start + 3] = uint8_t(bcdc::kLinkUp), saying[start + 7] = uint8_t(bcdc::kLink);
            item.bytes = { saying.data(), saying.size() };
        }
        return kIOReturnSuccess;
    }
    bool listen() override { return model.listen(); }
    cyw::ModelPort model;
    ChipModel &firmware;
    std::vector<std::vector<uint8_t>> whole; // each of `sent` as the chip got it, with its header
    std::string lates;                       // the answer to the command of this name comes late, after so many looks
    unsigned lateFor = 0;
    std::vector<uint8_t> strangers; // a frame that comes next from the air, whatever is in it
    bool eventsFirst = false; // the model alone gives answers before events, whichever came first
    bool closed = false, key = false, refusesKeys = false, linkAfterFrame = false, roamAfterFrame = false;
    int linkBeforeRoam = -1; // as the real chip: a link that is up, and so many looks later the change itself
    bool question = false, refusesQuestion = false;
    std::function<void()> beforeQuestion; // what happens while the chip thinks about it
    std::string refuses, current;         // the name of what the chip refuses, and of what it was asked last; #number for an ioctl
    std::string cuts;                     // the answer to the command of this name ends after so many bytes of its value
    size_t cutTo = 0;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> sent;
    unsigned stingy = 0, asked = 0; // each command is taken only after so many refusals
    unsigned refused = 0, late = 0; // for how many looks the join's end is held back
    std::vector<uint8_t> held, saying;
};

/// The bus's part between the core and the chip (Exchange), with the model as its chip.
struct Bus final : cyw::Exchange::Owner {
    Board board;
    ChipModel chip;
    Valve port{ chip };
    cyw::Exchange exchange{ board, *this };
    const Supplicant &supplicant = exchange.supplicant();
    std::vector<uint32_t> coreEvents, coreStatuses; // what the core heard
    std::vector<int32_t> answers;
    std::vector<std::vector<uint8_t>> packets;
    std::vector<uint8_t> kept;        // the command whose answer is not waited for
    std::vector<std::string> chipSaw; // the iovars that went to the chip
    unsigned statistics = 0, refused = 0;
    bool mayRefuse = false; // without a chip an order comes back empty
    std::function<void(const std::vector<uint8_t> &)> heard;

    Bus()
    {
        const uint8_t address[6] = { 2, 0, 0x5e, 0x10, 0x9f, 0xfe };
        chip.configure(address, "wl0: version test");
        exchange.setPort(&port);
    }

    void answered(void *, cyw::Bytes answer) override
    {
        bcdc::Header header = {};
        if (mayRefuse && answer.length == 0) {
            refused++;
            return;
        }
        CHECK(answer.length >= sizeof(header));
        memcpy(&header, answer.data, sizeof(header));
        answers.push_back(header.status);
    }
    void happened(cyw::Bytes frame) override
    {
        uint32_t type = 0, status = 0;
        uint16_t flags = 0;
        CHECK(commands::readEvent(frame.data, frame.length, type, status, flags));
        if (heard) {
            heard({ frame.data, frame.data + frame.length });
        }
        coreEvents.push_back(type);
        coreStatuses.push_back(status);
    }
    void received(cyw::Bytes frame) override { packets.emplace_back(frame.data, frame.data + frame.length); }
    void counted(cyw::Bytes) override { statistics++; }
    void noted(uint32_t, bool, const char *name, int32_t, bool stoodIn) override
    {
        if (!stoodIn) {
            chipSaw.push_back(name);
        }
    }

    /// Lets the time pass that a chip's answers and events take.
    void step(unsigned milliseconds = 60)
    {
        for (unsigned i = 0; i < milliseconds; i++) {
            OK(exchange.step());
            board.delay(1000);
        }
    }

    /// A command as the core writes it: its data's length in the high 16 bits.
    int32_t command(std::vector<uint8_t> bcdc, bool waits = true)
    {
        const uint32_t both = uint32_t(bcdc.size() - 16) << 16 | 4;
        memcpy(&bcdc[4], &both, 4);
        const size_t before = answers.size();
        if (!waits) {
            kept = std::move(bcdc);
            CHECK(exchange.command(this, { kept.data(), kept.size() }));
            return 0;
        }
        CHECK(exchange.command(this, { bcdc.data(), bcdc.size() }));
        for (unsigned i = 0; answers.size() == before; i++) {
            CHECK(i < 100 + (exchange.searchTests ? commands::kStateQuestions : 0)); // then the chip's state is asked for first, a question in each step
            OK(exchange.step());
            board.delay(1000);
        }
        return answers.back();
    }
};

/// DHCP's first question. The router's answer goes to all.
std::vector<uint8_t> askForAddress()
{
    std::vector<uint8_t> discover(14 + 20 + 8 + 244, 0);
    memset(discover.data(), 0xff, 6);
    memcpy(&discover[6], kUs, 6);
    discover[12] = 0x08;
    uint8_t *ip = &discover[14];
    ip[0] = 0x45, ip[2] = uint8_t((20 + 8 + 244) >> 8), ip[3] = uint8_t(20 + 8 + 244), ip[9] = 17;
    memset(ip + 16, 0xff, 4);
    uint8_t *udp = ip + 20;
    udp[1] = 68, udp[3] = 67;
    uint8_t *bootp = udp + 8;
    bootp[0] = 1, bootp[1] = 1, bootp[2] = 6;
    bootp[236] = 99, bootp[237] = 130, bootp[238] = 83, bootp[239] = 99;
    bootp[240] = 53, bootp[241] = 1, bootp[242] = 1, bootp[243] = 255;
    return discover;
}

/// Whether the router's answer to all gets here: only if the chip has the access point's present key for all, with the right number.
bool hearsAll(Bus &bus)
{
    bus.packets.clear();
    const std::vector<uint8_t> question = askForAddress();
    CHECK(bus.chip.sendFrame(question.data(), question.size()));
    bus.step(20);
    return bus.packets.size() == 1 && bus.packets[0][0] == 0xff;
}

} // namespace

TEST(the_model_networks_key_is_its_passphrases)
{
    uint8_t key[32];
    const char *name = ChipModel::kNetworks[1].name;
    CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, ChipModel::kProtectedPassphrase, strlen(ChipModel::kProtectedPassphrase),
              reinterpret_cast<const uint8_t *>(name), strlen(name), kCCPRFHmacAlgSHA1, 4096, key, sizeof(key))
        == 0);
    CHECK(memcmp(key, ChipModel::kProtectedKey, 32) == 0);
}

TEST(the_bus_joins_the_protected_network_as_the_firmwares_supplicant_would)
{
    Bus bus;
    CHECK(bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6))) == 0);
    CHECK(bus.command(setVar("sup_wpa", { 1, 0, 0, 0 })) == 0);
    CHECK(bus.command(setVar("wpa_auth", { 0x80, 0, 0, 0 })) == 0);
    std::vector<uint8_t> pmk = { 32, 0, 0, 0 };
    pmk.insert(pmk.end(), ChipModel::kProtectedKey, ChipModel::kProtectedKey + 32);
    pmk.resize(4 + 64, 0);
    CHECK(bus.command(setIoctl(bcdc::kSetWsecPmk, pmk)) == 0);
    std::vector<uint8_t> scan(8 + 64, 0);
    scan[4] = 1;
    CHECK(bus.command(setVar("escan", scan)) == 0);
    bus.step();
    std::vector<uint8_t> ssid(4 + 32, 0);
    const char *name = ChipModel::kNetworks[1].name;
    ssid[0] = uint8_t(strlen(name));
    memcpy(&ssid[4], name, strlen(name));
    CHECK(bus.command(setIoctl(bcdc::kSetSsid, ssid)) == 0);
    bus.step();
    CHECK(bus.supplicant.handshakes == 1 && bus.supplicant.refused == 0);
    CHECK(bus.chip.keyed() && bus.chip.keysInstalled());
    // The core heard the join in its order, then "keyed"
    const std::vector<uint32_t> tail(bus.coreEvents.end() - 5, bus.coreEvents.end());
    const std::vector<uint32_t> expected = { bcdc::kAuth, bcdc::kAssoc, bcdc::kSetSsidEvent, bcdc::kLink, bcdc::kPskSup };
    CHECK(tail == expected && bus.coreStatuses.back() == bcdc::kSupKeyed);

    // Now the router answers
    const std::vector<uint8_t> discover = askForAddress();
    CHECK(bus.chip.sendFrame(discover.data(), discover.size()) && bus.chip.network().offers == 1);
}

namespace {

/// Up to the join, with the key given as `pmk`, the supplicant wanted or not.
void joinProtected(Bus &bus, const std::vector<uint8_t> &pmk, bool wanted)
{
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { uint8_t(wanted ? 1 : 0), 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { 0x80, 0, 0, 0 }));
    const size_t before = bus.chipSaw.size();
    CHECK(bus.command(setIoctl(bcdc::kSetWsecPmk, pmk)) == 0 && bus.chipSaw.size() == before); // the bus answers it, the chip never sees it
    std::vector<uint8_t> scan(8 + 64, 0);
    scan[4] = 1;
    bus.command(setVar("escan", scan));
    bus.step();
    std::vector<uint8_t> ssid(4 + 32, 0);
    const char *name = ChipModel::kNetworks[1].name;
    ssid[0] = uint8_t(strlen(name));
    memcpy(&ssid[4], name, strlen(name));
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
}

std::vector<uint8_t> rightKey(uint16_t flags)
{
    std::vector<uint8_t> pmk = { 32, 0, uint8_t(flags), uint8_t(flags >> 8) };
    pmk.insert(pmk.end(), ChipModel::kProtectedKey, ChipModel::kProtectedKey + 32);
    pmk.resize(4 + 64, 0);
    return pmk;
}

} // namespace

namespace {

/// macOS joins a network that wants a login: no key yet. `way` as the core sets it, whatever the access point's method is.
void joinLogin(Bus &bus, unsigned network)
{
    bus.chip.show(network);
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { 0x40, 0, 0, 0 }));
    bus.command(setVar("mfp", { 1, 0, 0, 0 })); // macOS sends it before every join; the bus makes it 0 on its way
    std::vector<uint8_t> scan(8 + 64, 0);
    scan[4] = 1;
    bus.command(setVar("escan", scan));
    bus.step();
    std::vector<uint8_t> ssid(4 + 32, 0);
    const char *name = ChipModel::kNetworks[network].name;
    ssid[0] = uint8_t(strlen(name));
    memcpy(&ssid[4], name, strlen(name));
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step();
}

std::vector<uint8_t> loginKey(uint8_t what)
{
    std::vector<uint8_t> key(32);
    for (size_t i = 0; i < key.size(); i++) {
        key[i] = uint8_t(what + 7 * i);
    }
    return key;
}

void giveKey(Bus &bus, const std::vector<uint8_t> &key, uint8_t length = 32)
{
    std::vector<uint8_t> pmk = { length, 0, 0, 0 };
    pmk.insert(pmk.end(), key.begin(), key.end());
    pmk.resize(4 + 64, 0x11);
    CHECK(bus.command(setIoctl(bcdc::kSetWsecPmk, pmk)) == 0);
}

size_t heardKeyed(const Bus &bus) { return size_t(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kPskSup))); }

} // namespace

TEST(a_login_goes_through_macos_and_its_key_ends_in_a_handshake)
{
    for (const unsigned network : { ChipModel::kLogin, ChipModel::kLoginSHA256 }) {
        for (const int order : { 0, 1, 2 }) { // the access point's first frame before the key; long before it; after it
            logged.clear();
            Bus bus;
            joinLogin(bus, network);
            CHECK(bus.chip.joined() != nullptr && bus.coreEvents.back() == bcdc::kLink && heardKeyed(bus) == 0);
            CHECK(!wasLogged("the core gave no key"));
            CHECK(bus.packets.size() == 1 && bus.packets[0][12] == 0x88 && bus.packets[0][13] == 0x8e && bus.packets[0][15] == 0); // the login's question reaches macOS
            std::vector<uint8_t> answer(14 + 4 + 9, 0);
            memcpy(&answer[0], ChipModel::kNetworks[network].bssid, 6);
            memcpy(&answer[6], kUs, 6);
            answer[12] = 0x88, answer[13] = 0x8e, answer[14] = 1, answer[17] = 9, answer[18] = 2, answer[21] = 9, answer[22] = 1;
            OK(bus.exchange.transmit({ answer.data(), answer.size() }));
            CHECK(bus.chip.loginFrames == 1);

            const std::vector<uint8_t> key = loginKey(uint8_t(network));
            if (order == 2) {
                giveKey(bus, key);
                bus.step();
            }
            bus.chip.loggedIn(key.data());
            bus.step(order == 1 ? 800 : 3);
            if (order != 2) {
                CHECK(bus.supplicant.handshakes == 0 && !bus.chip.keyed());
                giveKey(bus, key);
            }
            bus.step();
            CHECK(bus.supplicant.handshakes == 1 && bus.supplicant.refused == 0 && bus.chip.keyed() && bus.chip.keysInstalled());
            CHECK(heardKeyed(bus) == 1 && bus.coreEvents.back() == bcdc::kPskSup && bus.coreStatuses.back() == bcdc::kSupKeyed);
            for (const std::vector<uint8_t> &each : bus.packets) {
                CHECK(!(each[12] == 0x88 && each[13] == 0x8e && each[15] == 3)); // key frames are not for macOS
            }
        }
    }
}

TEST(the_key_of_the_login_before_is_never_used)
{
    for (const unsigned network : { ChipModel::kLogin, ChipModel::kLoginSHA256 }) {
        Bus bus;
        joinLogin(bus, network);
        const std::vector<uint8_t> first = loginKey(1), second = loginKey(99);
        bus.chip.loggedIn(first.data());
        giveKey(bus, first);
        bus.step();
        CHECK(bus.supplicant.handshakes == 1);
        bus.command(setIoctl(bcdc::kDisassociate, std::vector<uint8_t>(12, 0)));
        bus.step();
        joinLogin(bus, network);
        CHECK(bus.chip.joined() != nullptr);
        bus.chip.loggedIn(second.data());
        bus.step(300);
        CHECK(bus.supplicant.handshakes == 1 && bus.supplicant.refused == 0 && !bus.chip.keyed()); // waits
        giveKey(bus, second);
        bus.step();
        CHECK(bus.supplicant.handshakes == 2 && bus.chip.keysInstalled() && heardKeyed(bus) == 2);
        // The access point wants a new login in the same link. macOS hears of no second "keyed"
        const std::vector<uint8_t> third = loginKey(42);
        bus.chip.loggedIn(third.data());
        giveKey(bus, third);
        bus.step();
        CHECK(bus.supplicant.handshakes == 3 && bus.chip.keysInstalled() && heardKeyed(bus) == 2);
        // The same key once more changes nothing: a handshake begun anew would no longer know the link's keys
        const auto begun = [] { return std::count_if(logged.begin(), logged.end(), [](const std::string &line) { return line.find("handshake: begins") != std::string::npos; }); };
        const auto before = begun();
        giveKey(bus, third);
        bus.step();
        CHECK(before != 0 && begun() == before);
        CHECK(bus.supplicant.handshakes == 3 && bus.chip.keysInstalled());
        CHECK(bus.chip.keysAgain == 0 && hearsAll(bus)); // with each login in the same link the access point gives the key for all again, which the chip has
    }
}

/// Within a link the access point begins its handshake as soon as the login has ended, and the new key comes some ms later: from macOS, by way of the core.
TEST(a_new_logins_first_frame_is_answered_with_its_own_key)
{
    for (const unsigned network : { ChipModel::kLogin, ChipModel::kLoginSHA256 }) {
        Bus bus;
        joinLogin(bus, network);
        std::vector<uint8_t> key = loginKey(1);
        bus.chip.loggedIn(key.data());
        giveKey(bus, key);
        bus.step();
        unsigned handshakes = 1;
        CHECK(bus.supplicant.handshakes == handshakes);
        for (const unsigned gap : { 1, 3, 20 }) {
            key = loginKey(uint8_t(50 + gap));
            bus.chip.loggedIn(key.data());
            bus.step(gap);
            giveKey(bus, key);
            bus.step();
            CHECK(bus.supplicant.handshakes == ++handshakes && bus.chip.keyed() && bus.chip.keysInstalled());
        }
        // The access point may also want new traffic keys from the same login: that needs no word from macOS
        bus.chip.loggedIn(key.data());
        bus.step(20);
        CHECK(bus.supplicant.handshakes == ++handshakes && bus.chip.keyed() && bus.chip.keysInstalled() && bus.chip.strays() == 0);
        // Its first frame is done with. A key that comes later waits for a new one, and answers nothing old
        key = loginKey(200);
        giveKey(bus, key);
        bus.step(20);
        CHECK(bus.chip.strays() == 0 && bus.supplicant.handshakes == handshakes);
        bus.chip.loggedIn(key.data());
        bus.step();
        CHECK(bus.supplicant.handshakes == ++handshakes && bus.chip.keyed() && bus.chip.keysInstalled());
        CHECK(heardKeyed(bus) == 1 && bus.supplicant.refused == 0 && bus.chip.keysAgain == 0 && hearsAll(bus));
    }
}

/// Anybody can send an unsealed first frame.
TEST(a_first_frame_that_is_too_long_is_not_kept)
{
    Bus bus;
    joinLogin(bus, ChipModel::kLogin);
    std::vector<uint8_t> key = loginKey(1);
    bus.chip.loggedIn(key.data());
    giveKey(bus, key);
    bus.step();
    CHECK(bus.supplicant.handshakes == 1);
    std::vector<uint8_t> frame(14 + 99 + 1200, 0xaa);
    memcpy(&frame[6], ChipModel::kNetworks[ChipModel::kLogin].bssid, 6);
    const uint8_t head[] = { 0x88, 0x8e, 2, 3, 0, 95, 2, 0, 0x8a };
    memcpy(&frame[12], head, sizeof(head));
    std::fill(frame.begin() + 21, frame.begin() + 14 + 99, 0);
    const size_t packets = bus.packets.size();
    bus.port.strangers = frame;
    bus.step(3);
    CHECK(bus.port.strangers.empty() && bus.packets.size() == packets); // it was taken for a frame of the handshake
    key = loginKey(90);
    bus.chip.loggedIn(key.data());
    bus.step(3);
    giveKey(bus, key);
    bus.step();
    CHECK(bus.supplicant.handshakes == 2 && bus.supplicant.refused == 0 && hearsAll(bus)); // the stranger got an answer, as anybody does: a first frame has no seal
}

/// It belongs to the access point that sent it.
TEST(a_kept_first_frame_does_not_outlive_a_roam)
{
    Bus bus;
    joinLogin(bus, ChipModel::kLogin);
    std::vector<uint8_t> key = loginKey(1);
    bus.chip.loggedIn(key.data());
    giveKey(bus, key);
    bus.step();
    key = loginKey(60);
    bus.chip.loggedIn(key.data()); // but its key never comes
    bus.step(20);
    bus.chip.roam(true);
    bus.step(200);
    key = loginKey(120);
    bus.chip.loggedIn(key.data());
    bus.step(20);
    giveKey(bus, key);
    bus.step(100);
    CHECK(bus.supplicant.handshakes == 2 && bus.chip.keysInstalled() && hearsAll(bus));
}

/// Every access point wants a login of its own. The key of the one before must not begin a handshake with the next.
TEST(roaming_with_a_login_waits_for_the_next_login)
{
    for (const bool early : { false, true }) { // the access point's first frame comes before the key, or after it
        Bus bus;
        joinLogin(bus, ChipModel::kLogin);
        uint8_t what = 1;
        std::vector<uint8_t> key = loginKey(what);
        bus.chip.loggedIn(key.data());
        giveKey(bus, key);
        bus.step();
        unsigned handshakes = 1;
        CHECK(bus.supplicant.handshakes == handshakes);
        for (const bool toSecond : { true, false, true }) {
            const size_t packets = bus.packets.size();
            bus.chip.roam(toSecond);
            bus.step(200);
            CHECK(bus.packets.size() == packets + 1 && bus.packets.back()[15] == 0); // it asks who is there
            CHECK(!bus.supplicant.running() && bus.supplicant.handshakes == handshakes);
            key = loginKey(what += 50);
            if (early) {
                bus.chip.loggedIn(key.data());
                bus.step(20);
                CHECK(!bus.supplicant.running());
            }
            giveKey(bus, key);
            if (!early) {
                bus.step(20);
                bus.chip.loggedIn(key.data());
            }
            bus.step(100);
            CHECK(bus.supplicant.handshakes == ++handshakes && bus.supplicant.refused == 0 && bus.chip.keysInstalled() && heardKeyed(bus) == handshakes);
        }
    }
}

TEST(a_login_with_a_wrong_key_or_none_lets_nobody_in)
{
    Bus bus;
    joinLogin(bus, ChipModel::kLogin);
    const std::vector<uint8_t> right = loginKey(5), wrong = loginKey(6);
    bus.chip.loggedIn(right.data());
    giveKey(bus, wrong);
    bus.step(200);
    CHECK(bus.supplicant.handshakes == 0 && !bus.chip.keyed() && heardKeyed(bus) == 0);

    Bus longer; // a login gives 64 bytes: the first half is the key
    joinLogin(longer, ChipModel::kLogin);
    longer.chip.loggedIn(right.data());
    giveKey(longer, right, 64);
    longer.step();
    CHECK(longer.supplicant.handshakes == 1 && longer.chip.keysInstalled());
}

TEST(after_a_login_the_other_kinds_of_network_are_as_before)
{
    for (const unsigned network : { ChipModel::kLogin, ChipModel::kLoginSHA256 }) {
        Bus bus;
        joinLogin(bus, network);
        const std::vector<uint8_t> key = loginKey(3);
        bus.chip.loggedIn(key.data());
        giveKey(bus, key);
        bus.step();
        CHECK(bus.supplicant.handshakes == 1);
        bus.command(setIoctl(bcdc::kDisassociate, std::vector<uint8_t>(12, 0)));
        bus.step();
        joinProtected(bus, rightKey(0), true);
        bus.step(200);
        CHECK(bus.supplicant.handshakes == 2 && bus.chip.keysInstalled() && heardKeyed(bus) == 2);
    }
}

TEST(no_handshake_when_the_core_wants_none_or_gives_a_passphrase)
{
    Bus off;
    joinProtected(off, rightKey(0), false);
    off.step();
    CHECK(off.supplicant.handshakes == 0 && !off.chip.keyed());
    Bus phrase;
    joinProtected(phrase, rightKey(1), true); // flags 1: the bytes are a passphrase, not the key
    phrase.step();
    CHECK(phrase.supplicant.handshakes == 0 && !phrase.chip.keyed());
}

TEST(nothing_passes_before_the_keys_and_other_senders_do_not_count)
{
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    // Before the handshake: the router hears nothing
    std::vector<uint8_t> arp(42, 0);
    memset(arp.data(), 0xff, 6);
    memcpy(&arp[6], kUs, 6);
    arp[12] = 0x08, arp[13] = 0x06;
    const uint8_t request[] = { 0, 1, 8, 0, 6, 4, 0, 1 };
    memcpy(&arp[14], request, sizeof(request));
    memcpy(&arp[14 + 24], ModelNetwork::kRouter, 4);
    CHECK(!bus.chip.sendFrame(arp.data(), arp.size()));
    // The access point's first frame, but from somewhere else: taken (key frames never reach macOS), without an answer
    Supplicant alone{ bus.board };
    std::vector<uint8_t> eapol(14 + 99, 0);
    eapol[11] = 9, eapol[12] = 0x88, eapol[13] = 0x8e, eapol[14] = 2, eapol[15] = 3;
    uint8_t answer[256];
    size_t answered = 1;
    CHECK(alone.takeFrame(eapol.data(), eapol.size(), answer, sizeof(answer), answered) && answered == 0);
    eapol[15] = 0; // 802.1X's own (a company's network) is macOS's
    CHECK(!alone.takeFrame(eapol.data(), eapol.size(), answer, sizeof(answer), answered));
    bus.step();
    CHECK(bus.packets.empty() && bus.supplicant.handshakes == 1);
    // A link that goes down stops it
    CHECK(bus.supplicant.running());
    bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
    bus.step();
    CHECK(!bus.supplicant.running());
}

TEST(no_handshake_without_the_key_or_with_the_wrong_one)
{
    Bus bus;
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { 0x80, 0, 0, 0 }));
    std::vector<uint8_t> pmk(4 + 64, 0x11);
    pmk[0] = 32, pmk[1] = 0, pmk[2] = 0, pmk[3] = 0; // a wrong key
    bus.command(setIoctl(bcdc::kSetWsecPmk, pmk));
    std::vector<uint8_t> scan(8 + 64, 0);
    scan[4] = 1;
    bus.command(setVar("escan", scan));
    bus.step();
    std::vector<uint8_t> ssid(4 + 32, 0);
    const char *name = ChipModel::kNetworks[1].name;
    ssid[0] = uint8_t(strlen(name));
    memcpy(&ssid[4], name, strlen(name));
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step();
    CHECK(bus.supplicant.handshakes == 0 && !bus.chip.keyed() && !bus.chip.keysInstalled());
    CHECK(bus.coreEvents.back() == bcdc::kLink); // never "keyed": the core gives up, as with a wrong password
    // A passphrase in place of the key is not taken
    Bus other;
    std::vector<uint8_t> phrase(4 + 64, 'x');
    phrase[0] = 8, phrase[1] = 0, phrase[2] = 1, phrase[3] = 0;
    CHECK(other.command(setIoctl(bcdc::kSetWsecPmk, phrase)) == 0);
}

TEST(the_handshakes_answer_waits_for_a_full_chip_and_goes_first)
{
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.port.closed = true;
    bus.step();
    CHECK(bus.port.refused > 0 && !bus.chip.keyed());
    bus.port.closed = false;
    uint8_t packet[60] = {};
    memcpy(packet + 6, kUs, sizeof(kUs));
    CHECK(bus.exchange.transmit({ packet, sizeof(packet) }) == kIOReturnNoResources); // nothing overtakes it
    bus.step();
    CHECK(bus.chip.keysInstalled() && bus.supplicant.handshakes == 1);
    OK(bus.exchange.transmit({ packet, sizeof(packet) }));
}

TEST(the_core_hears_of_the_keys_after_the_link_even_if_the_joins_end_is_late)
{
    Bus bus;
    bus.port.late = 40;
    joinProtected(bus, rightKey(0), true);
    bus.step(200);
    const std::vector<uint32_t> tail(bus.coreEvents.end() - 3, bus.coreEvents.end());
    CHECK((tail == std::vector<uint32_t>{ bcdc::kSetSsidEvent, bcdc::kLink, bcdc::kPskSup }) && bus.chip.keysInstalled());
}

TEST(the_log_has_each_step_of_the_handshake_and_nothing_secret)
{
    logged.clear();
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.step();
    std::vector<std::string> steps;
    for (const std::string &line : logged) {
        if (line.rfind("handshake: ", 0) == 0) {
            steps.push_back(line.substr(11, line.find(" (") - 11));
        }
    }
    CHECK((steps == std::vector<std::string>{ "begins; the access point's element has this many bytes",
        "elements of the association 30140100000fac040100000fac040100000fac020c00, asked for 30140100000fac040100000fac040100000fac020000", "1 of 4, answered with 2",
        "3 of 4, answered with 4: the keys go to the chip", "the chip answers to the pairwise key", "the chip answers to the group's key" }));
    // Not a name, and no three bytes of a key or an address as hexadecimal digits
    CHECK(!wasLogged(ChipModel::kNetworks[1].name));
    const auto absent = [](const uint8_t *secret, size_t length) {
        for (size_t i = 0; i + 3 <= length; i++) {
            char plain[8], colons[12];
            snprintf(plain, sizeof(plain), "%02x%02x%02x", secret[i], secret[i + 1], secret[i + 2]);
            snprintf(colons, sizeof(colons), "%02x:%02x:%02x", secret[i], secret[i + 1], secret[i + 2]);
            CHECK(!wasLogged(plain) && !wasLogged(colons));
        }
    };
    absent(ChipModel::kProtectedKey, 32);
    absent(kUs, 6);
    absent(ChipModel::kNetworks[1].bssid, 6);
}

TEST(the_log_says_where_a_handshake_stopped)
{
    logged.clear();
    Bus wrong;
    std::vector<uint8_t> pmk = rightKey(0);
    pmk[4] ^= 1;
    joinProtected(wrong, pmk, true);
    wrong.step();
    CHECK(wasLogged("1 of 4, answered with 2") && !wasLogged("3 of 4")); // the access point does not go on: reason 15 or 2 follows
    logged.clear();
    Bus none;
    joinProtected(none, rightKey(1), true);
    none.step();
    CHECK(wasLogged("the core gave no key of 32 bytes") && !wasLogged("1 of 4"));
    // Somebody who sends frame after frame does not fill the log
    logged.clear();
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.step();
    Supplicant &supplicant = const_cast<Supplicant &>(bus.supplicant);
    std::vector<uint8_t> frame(14 + 99, 0);
    memcpy(&frame[6], ChipModel::kNetworks[1].bssid, 6);
    frame[12] = 0x88, frame[13] = 0x8e, frame[14] = 2, frame[15] = 3;
    uint8_t answer[256];
    size_t answered;
    for (unsigned i = 0; i < 1000; i++) {
        supplicant.takeFrame(frame.data(), frame.size(), answer, sizeof(answer), answered);
    }
    CHECK(std::count_if(logged.begin(), logged.end(), [](const std::string &each) { return each.find("handshake: ") == 0; }) <= 25 && wasLogged("not a WPA2 key frame"));
}

TEST(a_first_frame_before_the_links_event_is_kept)
{
    logged.clear();
    Bus bus;
    bus.port.linkAfterFrame = true;
    joinProtected(bus, rightKey(0), true);
    bus.step(200);
    CHECK(wasLogged("before the link: kept"));
    CHECK(bus.supplicant.handshakes == 1 && bus.chip.keysInstalled() && bus.coreEvents.back() == bcdc::kPskSup);
}

TEST(a_frame_from_before_a_join_is_not_for_it_and_a_wrong_seal_is_named)
{
    logged.clear();
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.step();
    Supplicant &supplicant = const_cast<Supplicant &>(bus.supplicant);
    std::vector<uint8_t> frame(14 + 99, 0);
    memcpy(&frame[6], ChipModel::kNetworks[1].bssid, 6);
    frame[12] = 0x88, frame[13] = 0x8e, frame[14] = 2, frame[15] = 3, frame[17] = 95, frame[18] = 2;
    frame[19] = 0x13, frame[20] = 0x82; // a new group key, sealed; the seal is zeros
    memset(&frame[14 + 9], 0xff, 8);
    uint8_t answer[256];
    size_t answered;
    supplicant.takeFrame(frame.data(), frame.size(), answer, sizeof(answer), answered);
    CHECK(answered == 0 && wasLogged("the seal is wrong"));
    // Without a link, then a join: what came before is gone
    bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
    bus.step();
    frame[19] = 0, frame[20] = 0x8a; // a first frame
    const auto linked = [&] {
        std::vector<uint8_t> up(4 + 24 + bcdc::kEventMessage);
        up[0] = 2 << 4, up[4 + 12] = 0x88, up[4 + 13] = 0x6c;
        up[4 + 24 + 3] = bcdc::kLinkUp, up[4 + 24 + 7] = uint8_t(bcdc::kLink);
        memcpy(&up[4 + 24 + 24], ChipModel::kNetworks[1].bssid, 6);
        supplicant.noteEvent(up.data(), up.size());
        uint8_t question[1024];
        supplicant.question(question, sizeof(question), 1);
        supplicant.questionAnswered({}, -2);
        return supplicant.takeEarly(answer, sizeof(answer), answered) && answered != 0;
    };
    supplicant.takeFrame(frame.data(), frame.size(), answer, sizeof(answer), answered);
    CHECK(linked());
    bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
    bus.step();
    supplicant.forget();
    joinProtected(bus, rightKey(0), true); // makes the element command
    std::vector<uint8_t> room(256);
    const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, std::vector<uint8_t>(36));
    const std::vector<uint8_t> down = [&] {
        std::vector<uint8_t> event(4 + 24 + bcdc::kEventMessage);
        event[0] = 2 << 4, event[4 + 12] = 0x88, event[4 + 13] = 0x6c, event[4 + 24 + 7] = uint8_t(bcdc::kLink);
        return event;
    }();
    supplicant.noteEvent(down.data(), down.size());
    supplicant.takeFrame(frame.data(), frame.size(), answer, sizeof(answer), answered);
    supplicant.joinCommand(0, { join.data(), join.size() }, room.data(), room.size(), 1);
    CHECK(!linked());
}

TEST(a_key_that_the_chip_refuses_never_reaches_the_core_as_keyed)
{
    logged.clear();
    Bus bus;
    bus.port.refusesKeys = true;
    joinProtected(bus, rightKey(0), true);
    bus.step(200);
    CHECK(wasLogged("the chip answers to the pairwise key (-2)") && wasLogged("the chip answers to the group's key (-2)"));
    CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kPskSup)) == 0);
}

TEST(a_crowded_neighbourhood_does_not_push_our_network_out)
{
    const auto event = [](uint32_t type, uint32_t status, uint16_t flags, const uint8_t address[6], const std::vector<uint8_t> &data) {
        std::vector<uint8_t> frame(4 + 24 + bcdc::kEventMessage);
        frame[0] = 2 << 4, frame[4 + 12] = 0x88, frame[4 + 13] = 0x6c;
        uint8_t *message = &frame[4 + 24];
        message[3] = uint8_t(flags), message[7] = uint8_t(type), message[11] = uint8_t(status);
        memcpy(message + 24, address, 6);
        frame.insert(frame.end(), data.begin(), data.end());
        return frame;
    };
    const auto heard = [&](Supplicant &supplicant, uint8_t number) {
        const uint8_t address[6] = { 2, 0, 0, 0, 1, number };
        const uint8_t element[22] = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
        std::vector<uint8_t> data(12 + 128 + sizeof(element));
        uint8_t *bss = &data[12];
        bss[0] = 109, bss[4] = uint8_t(128 + sizeof(element));
        memcpy(bss + 8, address, 6);
        bss[116] = 128, bss[120] = sizeof(element);
        memcpy(bss + 128, element, sizeof(element));
        const std::vector<uint8_t> frame = event(bcdc::kEscanResult, bcdc::kStatusPartial, 0, address, data);
        supplicant.noteEvent(frame.data(), frame.size());
    };
    const auto starts = [&](Supplicant &supplicant, uint8_t number) {
        const uint8_t address[6] = { 2, 0, 0, 0, 1, number };
        const std::vector<uint8_t> up = event(bcdc::kLink, 0, bcdc::kLinkUp, address, {});
        supplicant.noteEvent(up.data(), up.size());
        return supplicant.running();
    };
    Board board;
    Supplicant supplicant{ board };
    const std::vector<uint8_t> wants = setVar("sup_wpa", { 1, 0, 0, 0 }), key = setIoctl(bcdc::kSetWsecPmk, rightKey(0));
    supplicant.noteCommand(wants.data(), wants.size());
    supplicant.noteCommand(key.data(), key.size());
    heard(supplicant, 1);
    for (uint8_t i = 2; i <= 64; i++) {
        heard(supplicant, i);
    }
    CHECK(starts(supplicant, 1) && starts(supplicant, 64)); // all have a place
    heard(supplicant, 1);                                   // again: now 2 is the oldest
    heard(supplicant, 65);
    CHECK(starts(supplicant, 1) && starts(supplicant, 65) && starts(supplicant, 3) && !starts(supplicant, 2));
    CHECK(wasLogged("this access point was not in a scan: the chip is asked"));
}

TEST(the_log_says_when_an_access_point_ended_a_handshake_and_why)
{
    const auto left = [](uint32_t type, uint8_t reason) { // an event from the network's access point
        std::vector<uint8_t> event(4 + 24 + bcdc::kEventMessage);
        event[0] = 2 << 4, event[4 + 12] = 0x88, event[4 + 13] = 0x6c;
        event[4 + 24 + 7] = uint8_t(type), event[4 + 24 + 15] = reason;
        memcpy(&event[4 + 24 + 24], ChipModel::kNetworks[1].bssid, 6);
        return event;
    };
    logged.clear();
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.step();
    CHECK(bus.supplicant.handshakes == 1);
    Supplicant &supplicant = const_cast<Supplicant &>(bus.supplicant);
    const std::vector<uint8_t> gone = left(bcdc::kDeauthByThem, 2);
    supplicant.noteEvent(gone.data(), gone.size());
    CHECK(!wasLogged("ended without keys")); // it had them

    std::vector<uint8_t> up = left(bcdc::kLink, 0);
    up[4 + 24 + 3] = bcdc::kLinkUp;
    for (const uint32_t type : { bcdc::kDeauth, bcdc::kDeauthByThem, bcdc::kDisassoc, bcdc::kDisassocByThem }) {
        logged.clear();
        supplicant.noteEvent(up.data(), up.size());
        bus.board.delay(4003000);
        const std::vector<uint8_t> ended = left(type, 2);
        supplicant.noteEvent(ended.data(), ended.size());
        CHECK(wasLogged("ended without keys, for this reason (2), 4003 ms after the link"));
    }
}

TEST(what_ends_a_join_is_an_error_and_no_number_of_harmless_lines_hides_it)
{
    logged.clear();
    errors.clear();
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.step();
    CHECK(bus.supplicant.handshakes == 1 && errors.empty() && wasLogged("handshake: "));
    Supplicant &supplicant = const_cast<Supplicant &>(bus.supplicant);
    const auto tell = [&](uint32_t type, uint8_t reason, uint8_t flags) { // as in the test before this one
        std::vector<uint8_t> event(4 + 24 + bcdc::kEventMessage);
        event[0] = 2 << 4, event[4 + 12] = 0x88, event[4 + 13] = 0x6c;
        event[4 + 24 + 3] = flags, event[4 + 24 + 7] = uint8_t(type), event[4 + 24 + 15] = reason;
        memcpy(&event[4 + 24 + 24], ChipModel::kNetworks[1].bssid, 6);
        supplicant.noteEvent(event.data(), event.size());
    };
    tell(bcdc::kLink, 0, bcdc::kLinkUp);
    std::vector<uint8_t> frame(60), answer(256);
    memcpy(&frame[6], ChipModel::kNetworks[1].bssid, 6);
    frame[12] = 0x88;
    frame[13] = 0x8e;
    frame[15] = 3;
    logged.clear();
    size_t length = 0;
    for (int i = 0; i < 60; i++) {
        supplicant.takeFrame(frame.data(), frame.size(), answer.data(), answer.size(), length);
    }
    CHECK(logged.size() > 10 && logged.size() < 30 && errors.empty());
    tell(bcdc::kDeauthByThem, 2, 0);
    CHECK(wasWrong("ended without keys, for this reason (2)"));
}

TEST(the_second_message_repeats_what_the_chip_associated_with)
{
    using Altered = ChipModel::Altered;
    for (const Altered how : { Altered::capabilities, Altered::withPMKID, Altered::withMore, Altered::no }) {
        logged.clear();
        Bus bus;
        bus.chip.altered = how;
        joinProtected(bus, rightKey(0), true);
        bus.step(200);
        CHECK(bus.supplicant.handshakes == 1 && bus.chip.keysInstalled() && bus.coreEvents.back() == bcdc::kPskSup);
        CHECK(wasLogged("elements of the association") == (how != Altered::no) && !wasLogged("ended without keys"));
        CHECK(wasLogged("fac0200000100(1 PMKID), asked for") == (how == Altered::withPMKID) && !wasLogged("a5a5"));
        CHECK(wasLogged("fac020000f40120, asked for") == (how == Altered::withMore));
    }
}

TEST(an_access_point_ends_a_handshake_whose_elements_are_not_the_associations)
{
    // As on a Pi 5: the firmware changed the element, and the second message had what we asked for. Here the chip does not tell
    logged.clear();
    Bus bus;
    bus.port.refusesQuestion = true;
    joinProtected(bus, rightKey(0), true);
    bus.step(200);
    CHECK(bus.supplicant.handshakes == 0 && !bus.chip.keyed() && bus.chip.joined() == nullptr);
    CHECK(wasLogged("the chip does not say what it associated with (-2)") && wasLogged("ended without keys, for this reason (2)"));
    CHECK(wasLogged("elements of the association unknown, asked for 3014"));
    CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kDeauthByThem)) == 1);
    // If it had sent what we asked for, that is enough
    Bus same;
    same.port.refusesQuestion = true;
    same.chip.altered = ChipModel::Altered::no;
    joinProtected(same, rightKey(0), true);
    same.step(200);
    CHECK(same.supplicant.handshakes == 1 && same.chip.keysInstalled());
}

TEST(an_answer_about_a_link_that_is_gone_does_not_count)
{
    Bus bus;
    joinProtected(bus, rightKey(0), true);
    bus.step();
    Supplicant &supplicant = const_cast<Supplicant &>(bus.supplicant);
    const auto link = [&](bool up) {
        std::vector<uint8_t> event(4 + 24 + bcdc::kEventMessage);
        event[0] = 2 << 4, event[4 + 12] = 0x88, event[4 + 13] = 0x6c;
        event[4 + 24 + 3] = up ? uint8_t(bcdc::kLinkUp) : 0, event[4 + 24 + 7] = uint8_t(bcdc::kLink);
        memcpy(&event[4 + 24 + 24], ChipModel::kNetworks[1].bssid, 6);
        supplicant.noteEvent(event.data(), event.size());
    };
    std::vector<uint8_t> first(14 + 99, 0), again;
    memcpy(&first[6], ChipModel::kNetworks[1].bssid, 6);
    first[12] = 0x88, first[13] = 0x8e, first[14] = 2, first[15] = 3, first[17] = 95, first[18] = 2, first[20] = 0x8a;
    first[14 + 16] = 1; // its counter
    again = first;
    again[14 + 16] = 2;
    uint8_t question[1024], answer[256];
    size_t length = 1;
    link(true);
    CHECK(supplicant.questionWaiting() && supplicant.question(question, 500, 1) == 0 && supplicant.question(question, sizeof(question), 1) != 0);
    link(false);
    CHECK(!supplicant.questionWaiting());
    link(true); // the next link; the chip answers about the first
    supplicant.questionAnswered({}, 0);
    CHECK(supplicant.questionWaiting());
    CHECK(supplicant.takeFrame(first.data(), first.size(), answer, sizeof(answer), length) && length == 0);
    CHECK(!supplicant.takeEarly(answer, sizeof(answer), length) && length == 0);
    CHECK(supplicant.question(question, sizeof(question), 1) != 0 && supplicant.question(question, sizeof(question), 1) == 0);
    std::vector<uint8_t> stranger = again;
    stranger[11] ^= 1, stranger[14 + 16] = 9;
    supplicant.takeFrame(again.data(), again.size(), answer, sizeof(answer), length); // repeated: the newer one is answered
    supplicant.takeFrame(stranger.data(), stranger.size(), answer, sizeof(answer), length); // and not somebody else's
    // What the buffer had before stands behind the list, and an element longer than the rest is none
    const std::vector<uint8_t> list = { 0, 1, 'x', 48, 2, 1, 0, 0, 0, 48, 2, 9, 9 }, cut = { 0, 1, 'x', 48, 9, 1 };
    supplicant.questionAnswered({ list.data(), list.size() }, 0);
    CHECK(supplicant.takeEarly(answer, sizeof(answer), length) && length == 14 + 99 + 4);
    CHECK(answer[14 + 16] == 2 && answer[14 + 98] == 4 && answer[14 + 99] == 48 && answer[14 + 101] == 1);
    const std::vector<uint8_t> none = { 0, 1, 'x', 0, 0, 48, 2, 9, 9 }; // an association without a security element
    for (const std::vector<uint8_t> &wrong : { cut, none }) {
        logged.clear();
        link(true);
        supplicant.question(question, sizeof(question), 1);
        supplicant.questionAnswered({ wrong.data(), wrong.size() }, 0);
        CHECK(wasLogged("the chip does not say what it associated with (0)"));
    }
    // The elements stand in the log once for each link, also if the handshake then fails
    for (int i = 0; i < 2; i++) {
        logged.clear();
        link(true);
        supplicant.question(question, sizeof(question), 1);
        supplicant.questionAnswered({ list.data(), list.size() }, 0);
        std::vector<uint8_t> gone(4 + 24 + bcdc::kEventMessage);
        gone[0] = 2 << 4, gone[4 + 12] = 0x88, gone[4 + 13] = 0x6c, gone[4 + 24 + 7] = uint8_t(bcdc::kDeauthByThem), gone[4 + 24 + 15] = 2;
        supplicant.noteEvent(gone.data(), gone.size());
        CHECK(wasLogged("ended without keys, for this reason (2)"));
        CHECK(std::count_if(logged.begin(), logged.end(), [](const std::string &line) { return line.find("elements of the") != std::string::npos; }) == 1);
    }
    link(true);
    link(false);
    CHECK(!supplicant.questionWaiting()); // nobody is asked about it any more
    std::vector<uint8_t> large = { 48, 90 }, more = { 244, 10 };
    large.resize(92), more.resize(12);
    large.insert(large.end(), more.begin(), more.end());
    logged.clear();
    link(true);
    supplicant.question(question, sizeof(question), 1);
    supplicant.questionAnswered({ large.data(), large.size() }, 0);
    CHECK(wasLogged("the chip does not say what it associated with (0)"));
}

TEST(a_first_frame_waits_until_the_chip_has_answered)
{
    Bus bus;
    bus.port.eventsFirst = true;
    unsigned questions = 0;
    joinProtected(bus, rightKey(0), true);
    // The core's commands stand in line, but the access point does not wait for them
    std::vector<uint8_t> get = setVar("ver", {});
    get[8] = 0; // not a set
    const uint32_t both = uint32_t(get.size() - 16) << 16 | 160;
    memcpy(&get[4], &both, 4);
    const size_t before = bus.answers.size();
    for (int i = 0; i < 100; i++) {
        CHECK(bus.exchange.command(&bus, { get.data(), get.size() }));
    }
    size_t answered = 0;
    bus.port.beforeQuestion = [&] {
        questions++;
        answered = bus.answers.size() - before;
        CHECK(!bus.chip.keyed() && bus.supplicant.running());
    };
    bus.step(400);
    CHECK(questions == 1 && answered < 100 && bus.answers.size() - before == 100 && bus.supplicant.handshakes == 1);
}

#pragma mark - WPA3

namespace {

constexpr uint32_t kWPA3 = 0x40000;

std::vector<uint8_t> password(const std::string &text)
{
    std::vector<uint8_t> pmk = { uint8_t(text.size()), 0, 1, 0 };
    pmk.insert(pmk.end(), text.begin(), text.end());
    pmk.resize(4 + 64, 0);
    return pmk;
}

/// As the core joins a network whose password it gives.
void joinWPA3(Bus &bus, const std::string &text = ChipModel::kProtectedPassphrase, const std::string &refuses = "")
{
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    std::vector<uint8_t> scan(8 + 64, 0);
    scan[4] = 1;
    bus.command(setVar("escan", scan));
    bus.step();
    const uint32_t way = kWPA3;
    std::vector<uint8_t> value(4);
    memcpy(value.data(), &way, 4);
    CHECK(bus.command(setIoctl(165, value)) == 0 && bus.supplicant.sae());
    if (!text.empty()) {
        const size_t before = bus.chipSaw.size();
        CHECK(bus.command(setIoctl(bcdc::kSetWsecPmk, password(text))) == 0 && bus.chipSaw.size() == before); // the chip never sees it
    }
    std::vector<uint8_t> ssid(4 + 32, 0);
    const char *name = ChipModel::kNetworks[2].name;
    ssid[0] = uint8_t(strlen(name));
    memcpy(&ssid[4], name, strlen(name));
    bus.port.refuses = refuses;
    bus.port.sent.clear();
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(200);
}

bool joinedWPA3(const Bus &bus)
{
    return bus.chip.joined() == ChipModel::kNetworks[2].name && bus.chip.keyed() && bus.chip.keysInstalled() && bus.chip.managementInstalled()
        && bus.coreEvents.back() == bcdc::kPskSup && bus.coreStatuses.back() == bcdc::kSupKeyed;
}

/// An event as the chip sends it.
std::vector<uint8_t> eventFrame(uint32_t type, uint32_t status, const uint8_t from[6], const std::vector<uint8_t> &data)
{
    std::vector<uint8_t> event(4 + 24 + bcdc::kEventMessage);
    event[0] = 2 << 4, event[4 + 12] = 0x88, event[4 + 13] = 0x6c;
    event[4 + 24 + 7] = uint8_t(type), event[4 + 24 + 11] = uint8_t(status);
    event[4 + 24 + 22] = uint8_t(data.size() >> 8), event[4 + 24 + 23] = uint8_t(data.size());
    memcpy(&event[4 + 24 + 24], from, 6);
    event.insert(event.end(), data.begin(), data.end());
    return event;
}

std::vector<std::string> namesOf(const Valve &port)
{
    std::vector<std::string> names;
    for (const auto &each : port.sent) {
        names.push_back(each.first);
    }
    return names;
}

const std::vector<uint8_t> &lastOf(const Valve &port, const std::string &name)
{
    for (auto each = port.sent.rbegin(); each != port.sent.rend(); ++each) {
        if (each->first == name) {
            return each->second;
        }
    }
    throw std::string(name + " was never sent");
}

/// The last join as command 26 would have it: without the 20 bytes about the search, which only the iovar has.
std::vector<uint8_t> joinOf(const Valve &port)
{
    std::vector<uint8_t> join = lastOf(port, "join");
    CHECK(join.size() >= 68);
    join.erase(join.begin() + 36, join.begin() + 56);
    return join;
}

} // namespace

TEST(a_wpa3_network_is_joined)
{
    for (int turn = 0; turn < 8; turn++) { // with and without a token, the firmware's elements in all their forms
        logged.clear();
        Bus bus;
        bus.chip.wantsToken = turn % 2 != 0;
        bus.chip.altered = ChipModel::Altered(turn / 2);
        std::vector<uint8_t> cores = { 1, 3, 20, 0 }; // what the core wants to hear of stays
        cores.resize(4 + 20, 0x81);
        CHECK(bus.command(setVar("event_msgs_ext", cores)) == 0);
        joinWPA3(bus);
        CHECK(joinedWPA3(bus) && bus.chip.exchanges == 1 && bus.supplicant.exchanges == 1 && bus.supplicant.handshakes == 1 && bus.supplicant.refused == 0);
        const std::vector<uint32_t> tail(bus.coreEvents.end() - 5, bus.coreEvents.end());
        CHECK((tail == std::vector<uint32_t>{ bcdc::kAuth, bcdc::kAssoc, bcdc::kSetSsidEvent, bcdc::kLink, bcdc::kPskSup }));
        for (const uint32_t each : bus.coreEvents) {
            CHECK(!Supplicant::isOurs(each));
        }
        std::vector<std::string> expected = { "wpaie", "event_msgs_ext", "extsae_pwe", "extsae_pwe", "mfp", "auth", "join", "mgmt_frame", "mgmt_frame", "auth_status", "assoc_req_ies",
            "wsec_key", "wsec_key", "wsec_key" };
        if (bus.chip.wantsToken) {
            expected.insert(expected.begin() + 7, "mgmt_frame"); // twice the first
        }
        std::vector<std::string> names = namesOf(bus.port);
        names.erase(std::remove(names.begin(), names.end(), "counters"), names.end());
        CHECK(names == expected);
        std::vector<uint8_t> mask = lastOf(bus.port, "event_msgs_ext");
        CHECK(mask.size() == 28 && mask[0] == 1 && mask[1] == 3 && mask[2] == 24 && mask[4] == 0x81 && mask[23] == 0x81 && mask[26] == 0 && mask[27] == 0x78);
        CHECK((lastOf(bus.port, "extsae_pwe") == std::vector<uint8_t>{ 2, 0, 0, 0 }) && (lastOf(bus.port, "mfp") == std::vector<uint8_t>{ 2, 0, 0, 0 }));
        CHECK(!wasLogged(ChipModel::kProtectedPassphrase) && !wasLogged(ChipModel::kNetworks[2].name));
    }
}

TEST(another_password_gets_no_link_in_wpa3)
{
    logged.clear();
    Bus bus;
    joinWPA3(bus, "another password");
    CHECK(bus.chip.joined() == nullptr && bus.chip.exchanges == 0 && bus.supplicant.exchanges == 0 && bus.supplicant.handshakes == 0);
    CHECK(bus.coreEvents.back() == bcdc::kSetSsidEvent && bus.coreStatuses.back() == bcdc::kStatusFail);
    const std::vector<uint8_t> &result = lastOf(bus.port, "auth_status");
    CHECK(result[0] == 3 && std::all_of(result.begin() + 44, result.end(), [](uint8_t each) { return each == 0; }));
    CHECK(wasLogged("refuses our confirm: another password (15)"));
    joinWPA3(bus); // and then the right one
    CHECK(joinedWPA3(bus) && bus.chip.exchanges == 1);
    bus.chip.losesFrames = 100; // an exchange that fails says nothing of the key from before
    joinWPA3(bus);
    CHECK(lastOf(bus.port, "auth_status")[0] == 3 && std::count(lastOf(bus.port, "auth_status").begin() + 44, lastOf(bus.port, "auth_status").end(), 0) == 16);

    logged.clear();
    Bus none;
    joinWPA3(none, "");
    CHECK(none.chip.joined() == nullptr && wasLogged("the core gave no password") && lastOf(none.port, "wpaie").empty());
}

TEST(a_key_is_taken_again_only_with_its_password)
{
    Bus bus;
    joinWPA3(bus);
    CHECK(joinedWPA3(bus));
    // The handshake began: the access point had our confirm, and word of its loss comes too late
    const std::vector<uint8_t> number(lastOf(bus.port, "mgmt_frame").begin() + 28, lastOf(bus.port, "mgmt_frame").begin() + 32), late = eventFrame(189, 1, ChipModel::kNetworks[2].bssid, number);
    const_cast<Supplicant &>(bus.supplicant).noteEvent(late.data(), late.size());
    CHECK(!bus.supplicant.exchangeWaiting());
    bus.chip.remembers = true; // the access point and the firmware still know it: no new exchange
    joinWPA3(bus);
    CHECK(joinedWPA3(bus) && bus.chip.exchanges == 1 && bus.supplicant.exchanges == 1 && bus.supplicant.handshakes == 2);
    joinWPA3(bus, "another password");
    CHECK(bus.supplicant.handshakes == 2 && !bus.chip.keyed() && wasLogged("no key was agreed on with this access point"));
    bus.chip.remembers = false;
    joinWPA3(bus);
    CHECK(joinedWPA3(bus) && bus.chip.exchanges == 2 && bus.supplicant.exchanges == 2);
    bus.chip.remembers = true;
    const_cast<Supplicant &>(bus.supplicant).forget(); // the chip halted
    joinWPA3(bus);
    CHECK(bus.supplicant.handshakes == 3 && !bus.chip.keyed());
}

TEST(a_chip_that_refuses_a_part_of_wpa3_is_named)
{
    const std::pair<const char *, const char *> parts[] = { { "event_msgs_ext", "does not give its events" }, { "extsae_pwe", "does not take the way to the password's element (-2)" },
        { "mfp", "does not protect management frames (-2)" }, { "auth", "does not take SAE as the way to authenticate (-2)" }, { "mgmt_frame", "does not send our frame (-2)" },
        { "auth_status", "does not take the exchange's end (-2)" } };
    for (const auto &[name, line] : parts) {
        logged.clear();
        Bus bus;
        joinWPA3(bus, ChipModel::kProtectedPassphrase, name);
        CHECK(wasLogged(line));
        if (std::string(name) == "mgmt_frame") { // without it there is no exchange: the firmware is told
            CHECK(lastOf(bus.port, "auth_status")[0] == 3 && !bus.supplicant.exchangeWaiting());
        }
    }
}

namespace {

/// One network of a scan, called "Name".
std::vector<uint8_t> scanned(const uint8_t bssid[6], const std::vector<uint8_t> &elements)
{
    std::vector<uint8_t> result(12 + 128);
    result[12 + 4] = uint8_t(128 + elements.size()), memcpy(&result[12 + 8], bssid, 6), result[12 + 18] = 4, memcpy(&result[12 + 19], "Name", 4);
    result[12 + 116] = 128, result[12 + 120] = uint8_t(elements.size());
    result.insert(result.end(), elements.begin(), elements.end());
    return result;
}

/// The supplicant alone, and what it wants to send.
struct Alone {
    explicit Alone(const std::string &text = "password")
    {
        const std::vector<uint8_t> key = password(text), on = setVar("sup_wpa", { 1, 0, 0, 0 }), way = setVar("wpa_auth", { 0, 0, 4, 0 }), pmk = setIoctl(bcdc::kSetWsecPmk, key);
        for (const std::vector<uint8_t> &each : { on, way, pmk }) {
            supplicant.noteCommand(each.data(), each.size());
        }
        supplicant.addressTaken(kUs);
        CHECK(supplicant.sae());
    }
    void event(uint32_t type, uint32_t status, const std::vector<uint8_t> &data, const uint8_t *from = kThem)
    {
        const std::vector<uint8_t> frame = eventFrame(type, status, from, data);
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[frame.size()]);
        std::copy(frame.begin(), frame.end(), exact.get());
        supplicant.noteEvent(exact.get(), frame.size());
    }
    void request(uint8_t flags = 1, const uint8_t *who = kThem)
    {
        std::vector<uint8_t> data(60);
        data[0] = flags;
        memcpy(&data[2], who, 6);
        data[8] = 4;
        memcpy(&data[12], "Name", 4);
        event(187, 0, data);
    }
    /// The next command, its name and value; the chip takes it.
    std::pair<std::string, std::vector<uint8_t>> next(int32_t status = 0)
    {
        uint8_t out[1024];
        const size_t length = supplicant.exchangeCommand(out, sizeof(out), 1);
        if (length == 0) {
            return {};
        }
        CHECK(!supplicant.exchangeWaiting()); // one at a time
        const uint8_t channel[12] = { 36 };
        supplicant.exchangeAnswered({ channel, sizeof(channel) }, status);
        const std::string name = out[0] == 29 ? "" : reinterpret_cast<const char *>(out + 16);
        return { name.empty() ? "#29" : name, std::vector<uint8_t>(out + 16 + (name.empty() ? 0 : name.size() + 1), out + length) };
    }
    void sent(uint32_t number, bool arrived) { event(189, arrived ? 0 : 1, { uint8_t(number), 0, 0, 0 }); }
    void frame(const std::vector<uint8_t> &body, const uint8_t *from = kThem)
    {
        std::vector<uint8_t> data(40);
        data.insert(data.end(), body.begin(), body.end());
        event(188, 0, data, from);
    }

    static constexpr uint8_t kThem[6] = { 2, 0, 0x5e, 0, 0, 9 };
    Board board;
    Supplicant supplicant{ board };
};

} // namespace

TEST(a_frame_that_does_not_arrive_goes_out_again)
{
    Alone us;
    us.request();
    CHECK(us.next().first == "#29");
    const auto [name, first] = us.next();
    CHECK(name == "mgmt_frame" && us.next().first.empty());
    CHECK(first.size() == 32 + 104 && cyw::load32(&first[4]) == 4000 && cyw::load16(&first[8]) == 104 && cyw::load16(&first[10]) == 0xb0 && first[12] == 36);
    CHECK(memcmp(&first[14], us.kThem, 6) == 0 && memcmp(&first[20], us.kThem, 6) == 0 && cyw::load32(&first[28]) == 1);
    us.sent(7, false); // about another one
    us.sent(1, true);
    us.event(189, 1, { 1, 0, 0 });
    CHECK(us.next().first.empty());
    for (uint8_t i = 1; i <= 3; i++) {
        us.sent(i, false);
        const auto again = us.next();
        CHECK(again.first == "mgmt_frame" && cyw::load32(&again.second[28]) == i + 1u && std::equal(first.begin() + 32, first.end(), again.second.begin() + 32));
    }
    us.sent(4, false);
    us.sent(4, false); // the end is said once
    const auto end = us.next();
    CHECK(end.first == "auth_status" && end.second[0] == 3 && memcmp(&end.second[2], us.kThem, 6) == 0 && end.second[8] == 4 && memcmp(&end.second[12], "Name", 4) == 0);
    CHECK(us.next().first.empty());
}

TEST(the_exchange_is_with_one_access_point_and_can_be_ended)
{
    const uint8_t other[6] = { 2, 0, 0x5e, 0, 0, 8 };
    Alone us;
    cyw::SAE them(us.board);
    const std::string text = "password";
    OK(them.begin({ { reinterpret_cast<const uint8_t *>(text.data()), text.size() }, { reinterpret_cast<const uint8_t *>("Name"), 4 }, us.kThem, kUs, false }));
    uint8_t out[cyw::SAE::kMostFrame];
    const size_t length = them.commit(out, sizeof(out));
    const std::vector<uint8_t> commit(out, out + length);
    us.request();
    us.next();
    const std::vector<uint8_t> ours = us.next().second;
    us.frame(commit, other);
    CHECK(!us.supplicant.exchangeWaiting());
    for (size_t size = 0; size < 40; size++) { // without all of its headers
        us.event(188, 0, std::vector<uint8_t>(size));
    }
    CHECK(!us.supplicant.exchangeWaiting());
    size_t answered = 0;
    OK(them.take({ &ours[32], ours.size() - 32 }, out, answered));
    const std::vector<uint8_t> confirm(out, out + answered);
    us.frame(commit);
    us.frame(confirm); // both before ours is out: ours goes first, then the end
    const auto ourConfirm = us.next(), end = us.next();
    CHECK(ourConfirm.first == "mgmt_frame" && cyw::load16(&ourConfirm.second[8]) == 40 && end.first == "auth_status" && end.second[0] == 4);
    OK(them.take({ &ourConfirm.second[32], 40 }, out, answered));
    CHECK(them.done() && memcmp(&end.second[44], them.keyName(), 16) == 0 && us.supplicant.exchanges == 1);
    us.sent(2, false); // the confirm did not arrive after all: it goes out again, and the end stays what it was
    const auto last = us.next(-2);
    CHECK(last.first == "mgmt_frame" && last.second[32 + 6] == 0xff && us.next().first.empty() && us.supplicant.exchanges == 1);

    // And their confirm once more: they wait for ours. It is the same exchange
    OK(us.supplicant.exchangeWaiting() ? kIOReturnError : kIOReturnSuccess);
    const size_t more = them.again(out, sizeof(out));
    us.frame(std::vector<uint8_t>(out, out + more));
    CHECK(!us.supplicant.exchangeWaiting() && us.supplicant.exchanges == 1);

    // The key is for this access point only, whatever the other one's name is
    logged.clear();
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(other, { 48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6 }));
    std::vector<uint8_t> up = eventFrame(bcdc::kLink, 0, other, {});
    up[4 + 24 + 3] = bcdc::kLinkUp;
    us.supplicant.noteEvent(up.data(), up.size());
    CHECK(wasLogged("no key was agreed on with this access point") && !us.supplicant.running());

    us.request();
    us.request(2); // ended by the firmware
    CHECK(!us.supplicant.exchangeWaiting());
    us.frame(commit);
    CHECK(!us.supplicant.exchangeWaiting() && us.supplicant.exchanges == 1);
    us.event(187, 0, std::vector<uint8_t>(59, 1)); // too short
    std::vector<uint8_t> lying = eventFrame(187, 0, us.kThem, { 1, 0, 2, 0 }); // says that it has more than it has
    lying[4 + 24 + 23] = 60;
    const std::unique_ptr<uint8_t[]> exact(new uint8_t[lying.size()]);
    std::copy(lying.begin(), lying.end(), exact.get());
    us.supplicant.noteEvent(exact.get(), lying.size());
    us.event(187, 0, { 1, 0, 2, 0, 0x5e, 0, 0, 9, 32, 0, 0, 0, 'N' }); // ends too early
    CHECK(!us.supplicant.exchangeWaiting());
}

TEST(hash_to_element_where_the_access_point_can_do_it)
{
  for (const uint8_t can : { 0x20, 0x21, 0x00, 0x10 }) { // RSNX: its bit, with the length of 2 bytes before it, and other bits
    for (const uint8_t rate : { 0xfb, 0x7b, 0x8b }) { // 123, with the bit for "basic" or without it; an ordinary one
        for (const uint8_t element : { 1, 50 }) {
            const bool hash = rate != 0x8b || (can & 0x20) != 0;
            Alone us;
            std::vector<uint8_t> elements = { 0, 4, 'N', 'a', 'm', 'e', element, 2, 0x8c, rate, 48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8,
                0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6, 244, 1, can };
            us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(us.kThem, elements));
            const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' });
            uint8_t out[1024];
            CHECK(us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1) == 16u + 6 + (hash ? 31 : 28));
            CHECK(us.supplicant.joinCommand(3, { join.data(), join.size() }, out, sizeof(out), 1) == 16 + 11 + 4 && out[16 + 11] == (hash ? 2 : 0));
            CHECK(us.supplicant.joinCommand(5, { join.data(), join.size() }, out, sizeof(out), 1) == 16 + 5 + 4 && out[16 + 5] == 3);
            CHECK(us.supplicant.joinCommand(6, { join.data(), join.size() }, out, sizeof(out), 1) == 0);
            us.request();
            us.next();
            CHECK(us.next().second[32 + 4] == (hash ? 126 : 0));
        }
    }
  }
}

TEST(the_cores_choice_of_events_stays_with_ours_added)
{
    Alone us;
    const auto tell = [&](const std::vector<uint8_t> &command) {
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[command.size()]);
        std::copy(command.begin(), command.end(), exact.get());
        us.supplicant.noteCommand(exact.get(), command.size());
    };
    const auto mask = [&] {
        const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' });
        uint8_t out[256];
        CHECK(us.supplicant.joinCommand(1, { join.data(), join.size() }, out, sizeof(out), 1) == 16 + 15 + 28);
        CHECK(memcmp(out + 16, "event_msgs_ext", 15) == 0 && out[31] == 1 && out[32] == 3 && out[33] == 24);
        CHECK(out[35 + 23] == 0x78); // 187 to 190
        return std::vector<uint8_t>(out + 35, out + 35 + 23);
    };
    std::vector<uint8_t> wanted(23);
    CHECK(mask() == wanted);
    tell(setVar("event_msgs", std::vector<uint8_t>(16, 0x0f)));
    std::fill_n(wanted.begin(), 16, 0x0f);
    CHECK(mask() == wanted);
    tell(setVar("event_msgs_ext", { 1, 1, 18, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02 })); // these too
    wanted[0] = 0x3f, wanted[17] = 0x02;
    CHECK(mask() == wanted);
    tell(setVar("event_msgs_ext", { 1, 2, 1, 0, 0x03, 0xff })); // these no more; the last byte is not of the mask
    wanted[0] = 0x3c;
    CHECK(mask() == wanted);
    tell(setVar("event_msgs", { 1, 2 })); // the first ones only
    wanted[0] = 1, wanted[1] = 2;
    CHECK(mask() == wanted);
    tell(setVar("event_msgs_ext", { 1, 3, 200, 0, 7 })); // says more than it has; these and no others
    wanted.assign(23, 0), wanted[0] = 7;
    CHECK(mask() == wanted);
    tell(setVar("event_msgs_ext", { 1, 3, 1 })); // too short
    tell(setVar("event_msgs_ext", { 1, 0, 1, 0, 9 })); // nothing to do
    CHECK(mask() == wanted);
    us.supplicant.forget(); // the chip halted, and begins with none
    tell(setVar("sup_wpa", { 1, 0, 0, 0 }));
    tell(setVar("wpa_auth", { 0, 0, 4, 0 }));
    tell(setIoctl(bcdc::kSetWsecPmk, password("password")));
    CHECK(mask() == std::vector<uint8_t>(23));
}

TEST(frames_without_an_answer_go_out_again_and_at_last_it_ends)
{
    Alone us;
    us.request();
    us.next();
    const std::vector<uint8_t> first = us.next().second;
    const auto wait = [&](uint32_t ms) {
        us.board.delay(ms * 1000);
        us.supplicant.look();
        return us.supplicant.exchangeWaiting();
    };
    CHECK(!wait(690));
    unsigned frames = 1, other = 0;
    std::pair<std::string, std::vector<uint8_t>> next;
    for (unsigned i = 0; i < 200; i++) {
        if (wait(50)) {
            next = us.next();
            if (next.first == "auth_status") {
                break;
            }
            CHECK(next.first == "mgmt_frame");
            frames++;
            other += !std::equal(first.begin() + 32, first.end(), next.second.begin() + 32);
        }
    }
    CHECK(frames == 8 && other == 4 && next.first == "auth_status" && next.second[0] == 3); // four times, and four times with new numbers
    CHECK(!wait(5000));
}

TEST(a_wpa3_join_outlives_lost_frames)
{
    for (const bool said : { true, false }) { // the firmware notices, or our clock does
        for (unsigned lost = 1; lost <= 3; lost++) {
            Bus bus;
            bus.chip.losesFrames = lost;
            bus.chip.saysLost = said;
            joinWPA3(bus);
            bus.step(3000);
            CHECK(joinedWPA3(bus) && bus.chip.exchanges == 1 && bus.supplicant.exchanges == 1);
        }
    }
    // Something that is no refusal, from somebody with the access point's address, before its answer
    Alone us;
    us.request();
    us.next();
    us.next();
    std::vector<uint8_t> bad(104, 0xff);
    const uint8_t head[] = { 3, 0, 1, 0, 0, 0, 19, 0 };
    memcpy(bad.data(), head, sizeof(head));
    us.frame(bad);
    CHECK(!us.supplicant.exchangeWaiting());
}

TEST(a_wpa2_network_after_a_wpa3_network_needs_no_protected_frames)
{
    Bus bus;
    joinWPA3(bus);
    CHECK(joinedWPA3(bus));
    bus.port.sent.clear();
    bus.command(setVar("wpa_auth", { 0x80, 0, 0, 0 }));
    joinProtected(bus, rightKey(0), true);
    bus.step(200);
    CHECK(bus.chip.joined() == ChipModel::kNetworks[1].name && bus.chip.keyed() && bus.chip.keysInstalled() && lastOf(bus.port, "mfp") == std::vector<uint8_t>(4));
    bus.port.sent.clear();
    joinProtected(bus, rightKey(0), true); // it is said once
    const std::vector<std::string> names = namesOf(bus.port);
    CHECK(std::find(names.begin(), names.end(), "mfp") == names.end());
}

/// macOS sends `mfp` before every join, and the chip gets 0. So what the login needs has to follow each time, whatever the chip was told for the join before.
TEST(a_login_that_needs_protected_frames_says_so_at_every_join)
{
    Bus bus;
    joinWPA3(bus);
    CHECK(joinedWPA3(bus));
    unsigned handshakes = 1;
    for (int turn = 0; turn < 3; turn++) {
        bus.command(setIoctl(bcdc::kDisassociate, std::vector<uint8_t>(12, 0)));
        bus.step();
        bus.port.sent.clear();
        joinLogin(bus, ChipModel::kLoginSHA256);
        CHECK(bus.chip.joined() == ChipModel::kNetworks[ChipModel::kLoginSHA256].name);
        const std::vector<std::string> names = namesOf(bus.port);
        CHECK(std::count(names.begin(), names.end(), "mfp") == 2 && (lastOf(bus.port, "mfp") == std::vector<uint8_t>{ 2, 0, 0, 0 })); // the core's, then ours
        const std::vector<uint8_t> key = loginKey(uint8_t(turn));
        bus.chip.loggedIn(key.data());
        giveKey(bus, key);
        bus.step();
        CHECK(bus.supplicant.handshakes == ++handshakes && bus.chip.keysInstalled() && bus.chip.managementInstalled());
    }
    bus.port.sent.clear();
    joinLogin(bus, ChipModel::kLogin); // one that does not need it
    CHECK(bus.chip.joined() == ChipModel::kNetworks[ChipModel::kLogin].name && lastOf(bus.port, "mfp") == std::vector<uint8_t>(4));
}

#pragma mark - What happens in the air

namespace {

/// An ARP request, as a ping makes one: 192.168.77.201 and on are orders to the model.
void order(Bus &bus, uint8_t what)
{
    std::vector<uint8_t> arp(42, 0);
    memset(arp.data(), 0xff, 6);
    memcpy(&arp[6], kUs, 6);
    const uint8_t request[] = { 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1 };
    memcpy(&arp[12], request, sizeof(request));
    memcpy(&arp[14 + 24], ModelNetwork::kRouter, 3);
    arp[14 + 27] = what;
    bus.chip.sendFrame(arp.data(), arp.size());
}

/// The names in the results of a scan, for all networks or for one name; "" for one that hides.
std::vector<std::string> scanFor(Bus &bus, const std::string &name = "", bool inList = false)
{
    std::vector<uint8_t> scan(8 + 60 + 4 + (inList ? 36 : 0), 0);
    scan[0] = 1, scan[4] = 1;
    memset(&scan[8 + 44], 0xff, 16); // the firmware's own times
    if (!name.empty()) {
        uint8_t *at = &scan[inList ? 72 : 8];
        at[0] = uint8_t(name.size());
        memcpy(at + 4, name.data(), name.size());
        scan[70] = inList ? 1 : 0;
    }
    std::vector<std::string> names;
    bus.heard = [&](const std::vector<uint8_t> &frame) {
        const uint8_t *message = &frame[4 + 24];
        if (cyw::loadBig32(message + 4) == bcdc::kEscanResult && cyw::loadBig32(message + 8) == bcdc::kStatusPartial) {
            const uint8_t *bss = message + 48 + 12;
            names.emplace_back(reinterpret_cast<const char *>(bss + 19), bss[18]);
        }
    };
    CHECK(bus.command(setVar("country", { 'U', 'S', 0, 0, 0, 0, 0, 0, 'U', 'S', 0, 0 })) == 0); // without it the chip only listens
    CHECK(bus.command(setVar("escan", scan)) == 0);
    bus.step();
    bus.heard = nullptr;
    return names;
}

void joinNumber(Bus &bus, unsigned network)
{
    const std::string name = ChipModel::kNetworks[network].name;
    const bool sae = ChipModel::kNetworks[network].security == ChipModel::Network::Security::wpa3;
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { uint8_t(sae ? 0 : 0x80), 0, uint8_t(sae ? 4 : 0), 0 }));
    std::vector<uint8_t> key = rightKey(0);
    if (network == ChipModel::kHiddenWPA2) {
        std::copy_n(ChipModel::kHiddenKey, 32, key.begin() + 4);
    }
    bus.command(setIoctl(bcdc::kSetWsecPmk, sae ? password(ChipModel::kProtectedPassphrase) : key));
    std::vector<uint8_t> ssid(4 + 32, 0);
    ssid[0] = uint8_t(name.size());
    memcpy(&ssid[4], name.data(), name.size());
    bus.port.sent.clear();
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(200);
}

bool works(const Bus &bus, unsigned network)
{
    return bus.chip.joinedNumber() == network && bus.chip.keyed() && bus.chip.keysInstalled()
        && bus.chip.managementInstalled() == (ChipModel::kNetworks[network].security == ChipModel::Network::Security::wpa3);
}

} // namespace

/// The access point gives everybody a new key for all from time to time, many of them every hour. A chip with a wrong number for it takes all that is sent to all for old
/// frames: ARP and DHCP fail, and the link looks as good as before.
TEST(what_goes_to_all_arrives_after_each_renewal_of_its_key)
{
    for (const unsigned network : { 1u, 2u, ChipModel::kLogin, ChipModel::kLoginSHA256 }) {
        Bus bus;
        scanFor(bus);
        if (network < 3) {
            joinNumber(bus, network);
        } else {
            const std::vector<uint8_t> key = loginKey(1);
            joinLogin(bus, network);
            bus.chip.loggedIn(key.data());
            giveKey(bus, key);
            bus.step();
        }
        const bool guarded = network == 2 || network == ChipModel::kLoginSHA256;
        CHECK(bus.supplicant.handshakes == 1 && hearsAll(bus));
        for (int turn = 0; turn < 3; turn++) {
            bus.port.sent.clear();
            order(bus, 221);
            bus.step(20);
            std::vector<std::string> names = namesOf(bus.port);
            CHECK(std::count(names.begin(), names.end(), "wsec_key") == (guarded ? 2 : 1)); // our own key stays
            CHECK(bus.chip.keysInstalled() && hearsAll(bus) && hearsAll(bus));
        }
        CHECK(bus.chip.keysAgain == 0 && bus.chip.broadcastsLost == 0 && bus.chip.strays() == 0);
        CHECK(bus.supplicant.handshakes == 1 && bus.supplicant.refused == 0 && heardKeyed(bus) == 1); // not the core's business
        // The next join of the same access point gets the key that it has by now
        if (network < 3) {
            joinNumber(bus, network);
            CHECK(works(bus, network) && hearsAll(bus) && bus.chip.keysAgain == 0);
        }
    }
}

/// The model itself: the same key once more, with the highest number.
TEST(the_model_loses_what_goes_to_all_after_a_wrong_number)
{
    Bus bus;
    scanFor(bus);
    joinNumber(bus, 1);
    CHECK(works(bus, 1) && hearsAll(bus));
    std::vector<uint8_t> key = lastOf(bus.port, "wsec_key");
    CHECK(key.size() == 164 && key[0] == 1);
    memset(&key[140], 0xff, 6);
    const std::vector<uint8_t> command = setVar("wsec_key", key);
    std::vector<uint8_t> answer(command.size() + 16);
    CHECK(bus.chip.answer(command.data(), command.size(), answer.data(), answer.size()) != 0 && cyw::load32(&answer[12]) == 0);
    CHECK(!hearsAll(bus) && bus.chip.broadcastsLost == 1 && bus.chip.keysAgain == 1);
}

TEST(the_hidden_networks_key_is_its_passphrases)
{
    uint8_t key[32];
    const char *name = ChipModel::kNetworks[ChipModel::kHiddenWPA2].name, *text = ChipModel::kProtectedPassphrase;
    CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, text, strlen(text), reinterpret_cast<const uint8_t *>(name), strlen(name), kCCPRFHmacAlgSHA1, 4096, key, 32) == 0);
    CHECK(memcmp(key, ChipModel::kHiddenKey, 32) == 0);
}

TEST(roaming_there_and_back_brings_new_keys_each_time)
{
    for (unsigned way = 0; way < 8; way++) {
        const unsigned first = (way & 1) == 0 ? 1 : 2, second = first == 1 ? ChipModel::kSecondWPA2 : ChipModel::kSecondWPA3;
        const bool inScan = (way & 2) != 0; // or else only the firmware's own scan has found it
        logged.clear();
        Bus bus;
        if (inScan) {
            bus.chip.show(second);
        }
        scanFor(bus);
        joinNumber(bus, first);
        CHECK(works(bus, first));
        bus.port.roamAfterFrame = (way & 4) != 0; // the new access point's first frame is faster than the event
        unsigned handshakes = 1;
        for (const uint8_t where : { 202, 203, 202 }) {
            bus.coreEvents.clear();
            bus.port.sent.clear();
            order(bus, where);
            CHECK(where != 202 || first == 1 || bus.chip.joinedNumber() == first); // with WPA3 the old link holds until the exchange is done
            bus.step(300);
            CHECK(works(bus, where == 202 ? second : first) && bus.supplicant.handshakes == ++handshakes);
            CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kRoam) == 1 && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kLink) == 0);
            CHECK(bus.coreEvents.back() == bcdc::kPskSup && bus.coreStatuses.back() == bcdc::kSupKeyed);
            CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kPskSup) == 1);
            const bool asked = std::any_of(bus.port.sent.begin(), bus.port.sent.end(), [](const auto &each) { return each.first == "#136"; });
            CHECK(asked == (!inScan && handshakes == 2)); // once is enough
        }
        CHECK(bus.supplicant.exchanges == (first == 1 ? 0u : 4u) && bus.supplicant.refused == 0);
    }
}

/// A goodbye is the access point's deauthentication or disassociation. In the tests from here on the chip then associates once more, on macOS's order, often with the very
/// access point that is leaving, which begins no handshake: the half change. AtGoodbye in Exchange.hpp lists what the bus can do about it.
/// As on a Pi 5 after a goodbye: the chip has changed by itself, the link is up, and nobody begins a handshake
TEST(after_a_change_without_a_handshake_the_next_join_works)
{
    for (const unsigned network : { 1u, 2u }) {
        for (const bool leaves : { false, true }) { // macOS leaves first, or joins at once
            logged.clear();
            Bus bus;
            scanFor(bus);
            joinNumber(bus, network);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 1);
            bus.coreEvents.clear();
            order(bus, 214);
            bus.step(400);
            CHECK(bus.supplicant.handshakes == 1 && !bus.chip.keysInstalled());
            CHECK(bus.coreEvents == std::vector<uint32_t>({ bcdc::kDeauthByThem, bcdc::kLink, bcdc::kRoam })); // and none that says there were keys
            if (leaves) {
                bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
                bus.step();
            }
            joinNumber(bus, network);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 2 && bus.supplicant.refused == 0);
        }
    }
}

/// AtGoodbye::always: the link is ended at the goodbye, so the chip does not change by itself; and a link that is up is left alone
TEST(a_goodbye_ends_the_link_before_the_chip_changes_by_itself)
{
    for (const unsigned network : { 1u, 2u }) {
        for (const bool busy : { false, true }) { // a command of the core's is on its way just then
            logged.clear();
            Bus bus;
            bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::always;
            scanFor(bus);
            joinNumber(bus, network);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 1);
            bus.coreEvents.clear();
            order(bus, 214);
            if (busy) {
                bus.command(setIoctl(bcdc::kSetUp, { 0, 0, 0, 0 }));
            }
            bus.step(600);
            CHECK(bus.chip.joined() == nullptr && bus.supplicant.handshakes == 1);
            CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kRoam)) == 0 && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kLink)) == 1);
            CHECK(bus.coreEvents.front() == bcdc::kDeauthByThem && wasLogged("goodbye: the link is ended from here"));
            joinNumber(bus, network);
            bus.step(600);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 2 && bus.supplicant.refused == 0); // not ended again
            bus.chip.sendAway(7); // the link is down by itself: nothing is left to end
            bus.step(100);
            joinNumber(bus, network);
            bus.step(600);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 3);
        }
    }
}

/// The lock before the leave. 214: the chip changes 0.4 s after the goodbye unless it is told to leave; 216: also then, unless it is locked (as a real one may have been); 217: in spite of both
TEST(a_locked_goodbye_leaves_no_link_and_begins_no_handshake)
{
    for (const unsigned network : { 1u, 2u }) {
        for (const unsigned way : { 214u, 216u, 217u }) {
            for (const bool busy : { false, true }) {
                logged.clear();
                Bus bus;
                bus.board.patience = 300000000;
                bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::locked;
                scanFor(bus);
                joinNumber(bus, network);
                CHECK(works(bus, network) && bus.supplicant.handshakes == 1);
                bus.coreEvents.clear();
                order(bus, way);
                if (busy) {
                    bus.command(setIoctl(bcdc::kSetUp, { 0, 0, 0, 0 }));
                }
                bus.step(800);
                CHECK(bus.chip.joined() == nullptr && bus.supplicant.handshakes == 1);
                CHECK(bus.coreEvents.front() == bcdc::kDeauthByThem && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kRoam)) == 0);
                CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kLink)) == 1); // down, once
                bus.board.delay(3000000);
                bus.step(20);
                CHECK(wasLogged("goodbye, us after it") && wasLogged(way == 217 ? "links hidden 1" : "links hidden 0"));
                bus.command(setIoctl(bcdc::kSetVar, { 'r', 'o', 'a', 'm', '_', 'o', 'f', 'f', 0, 0, 0, 0, 0 })); // as macOS does at a finished join
                joinNumber(bus, network);
                bus.step(600);
                CHECK(works(bus, network) && bus.supplicant.handshakes == 2 && bus.supplicant.refused == 0);
            }
        }
    }
}

/// The goodbye comes right after the link, before the handshake: nothing is left of that join, and the next one works. The log says whether a search was under way.
TEST(a_goodbye_within_a_join_with_the_lock_leaves_nothing)
{
    for (const unsigned network : { 1u, 2u }) {
        logged.clear();
        Bus bus;
        bus.board.patience = 300000000;
        bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::locked;
        scanFor(bus);
        joinNumber(bus, network);
        order(bus, 218);
        bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
        joinNumber(bus, network);
        bus.step(800);
        CHECK(bus.chip.joined() == nullptr);
        bus.board.delay(3000000);
        bus.step(20);
        CHECK(wasLogged("goodbye, us after it (0: never): search 0, lock "));
        const unsigned before = bus.supplicant.handshakes;
        joinNumber(bus, network);
        bus.step(600);
        CHECK(works(bus, network) && bus.supplicant.handshakes == before + 1);
    }
}

/// With the lock on, an ordinary change to the network's other access point is as before, there and back, also after a goodbye and a new join
TEST(the_lock_leaves_ordinary_changes_alone)
{
    for (const unsigned first : { 1u, 2u }) {
        logged.clear();
        const unsigned second = first == 1 ? ChipModel::kSecondWPA2 : ChipModel::kSecondWPA3;
        Bus bus;
        bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::locked;
        bus.port.linkBeforeRoam = 3;
        bus.chip.show(second);
        scanFor(bus);
        joinNumber(bus, first);
        CHECK(works(bus, first));
        for (const bool after : { false, true }) {
            if (after) {
                order(bus, 216);
                bus.step(800);
                CHECK(bus.chip.joined() == nullptr);
                joinNumber(bus, first);
                bus.step(600);
                CHECK(works(bus, first));
            }
            const unsigned before = bus.supplicant.handshakes;
            order(bus, 202);
            bus.step(400);
            CHECK(works(bus, second) && bus.supplicant.handshakes == before + 1);
            order(bus, 203);
            bus.step(400);
            CHECK(works(bus, first) && bus.supplicant.handshakes == before + 2 && bus.supplicant.refused == 0);
        }
    }
}

/// With a search under way at the goodbye the chip does not look for another access point by itself: the log has to say it, for this one and not for the next
TEST(the_log_says_whether_a_search_was_under_way_at_the_goodbye)
{
    logged.clear();
    Bus bus;
    bus.board.patience = 300000000;
    bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::locked;
    scanFor(bus);
    joinNumber(bus, 1);
    CHECK(works(bus, 1));
    order(bus, 214); // its goodbye is read before the search's end
    std::vector<uint8_t> scan(72, 0);
    scan[0] = 1, scan[4] = 1;
    bus.command(setVar("escan", scan), false);
    bus.step(800);
    bus.board.delay(3000000);
    bus.step(20);
    CHECK(wasLogged("goodbye, us after it") && !wasLogged("(0: never): search 0,"));
    joinNumber(bus, 1);
    bus.step(600);
    order(bus, 214);
    bus.step(800);
    bus.board.delay(3000000);
    bus.step(20);
    CHECK(wasLogged("(0: never): search 0,"));
}

/// The lock that stands: set at once in a living link and at each join, whatever macOS says; at a goodbye the chip does not even begin. Taken back at once as well.
TEST(a_standing_lock_is_there_before_the_goodbye_and_goes_when_told_to)
{
    for (const unsigned network : { 1u, 2u }) {
        logged.clear();
        Bus bus;
        const std::vector<uint8_t> free = setIoctl(bcdc::kSetVar, { 'r', 'o', 'a', 'm', '_', 'o', 'f', 'f', 0, 0, 0, 0, 0 });
        bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::locked;
        scanFor(bus);
        joinNumber(bus, network);
        bus.command(free);
        CHECK(works(bus, network) && bus.chip.roamOff() == 0);
        bus.exchange.setAtGoodbye(cyw::Exchange::AtGoodbye::standing);
        bus.step(20);
        CHECK(bus.chip.roamOff() == 1 && works(bus, network));
        bus.coreEvents.clear();
        order(bus, 216);
        bus.step(600);
        CHECK(bus.chip.joined() == nullptr && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kRoam)) == 0);
        joinNumber(bus, network);
        bus.command(free); // macOS's word at a finished join
        bus.step(600);
        CHECK(works(bus, network) && bus.chip.roamOff() == 1 && bus.supplicant.handshakes == 2);
        bus.exchange.setAtGoodbye(cyw::Exchange::AtGoodbye::nothing);
        bus.step(20);
        CHECK(bus.chip.roamOff() == 0 && works(bus, network));
        bus.command(free);
        CHECK(bus.chip.roamOff() == 0);
    }
}

std::vector<uint8_t> lookOrder() // as macOS sends it at a goodbye: any access point, one channel
{
    std::vector<uint8_t> data(68, 0);
    memset(data.data(), 0xff, 6);
    data[8] = 1, data[12] = 0x24, data[13] = 0xd0;
    return setIoctl(bcdc::kReassociate, data);
}

/// The cause of the half change: macOS's order after the goodbye. Let through, the chip comes back to the access point that is leaving; no lock prevents it
TEST(an_order_after_a_goodbye_brings_the_half_change_whatever_the_lock_says)
{
    for (const auto way : { cyw::Exchange::AtGoodbye::nothing, cyw::Exchange::AtGoodbye::always, cyw::Exchange::AtGoodbye::locked, cyw::Exchange::AtGoodbye::standing }) {
        logged.clear();
        Bus bus;
        bus.board.patience = 300000000;
        bus.exchange.atGoodbye = way;
        scanFor(bus);
        joinNumber(bus, 1);
        order(bus, 219);
        bus.step(20);
        CHECK(bus.command(lookOrder()) == 0 && bus.chip.reassociations == 1);
        bus.step(800);
        bus.board.delay(3000000);
        bus.step(20);
        CHECK(!wasLogged("up 0, event 19") && wasLogged("kept 0") && !wasLogged("order 53 0,"));
    }
}

/// Kept from the chip: no link of its own, no second handshake, and macOS's next join works. `held` leaves the end of the link to macOS.
TEST(an_order_after_a_goodbye_is_kept_from_the_chip)
{
    for (const auto way : { cyw::Exchange::AtGoodbye::withheld, cyw::Exchange::AtGoodbye::held }) {
        for (const unsigned network : { 1u, 2u }) {
            logged.clear();
            Bus bus;
            bus.board.patience = 300000000;
            bus.exchange.atGoodbye = way;
            scanFor(bus);
            joinNumber(bus, network);
            CHECK(works(bus, network));
            CHECK(bus.command(lookOrder()) == 0 && bus.chip.reassociations == 1); // some seconds after a join, without a goodbye: it goes through
            bus.step(20);
            bus.coreEvents.clear();
            order(bus, 219);
            bus.step(20);
            CHECK((bus.chip.joined() == nullptr) == (way == cyw::Exchange::AtGoodbye::withheld));
            CHECK(bus.command(lookOrder()) != 0 && bus.command(lookOrder()) != 0 && bus.chip.reassociations == 1);
            bus.step(800);
            CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kRoam)) == 0 && bus.supplicant.handshakes == 1);
            bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
            bus.step(20);
            CHECK(bus.chip.joined() == nullptr && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kLink)) == 1); // down, once
            joinNumber(bus, network);
            CHECK(bus.command(lookOrder()) == 0 && bus.chip.reassociations == 2); // right after macOS's own join it is no longer the goodbye's
            bus.step(600);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 2 && bus.supplicant.refused == 0);
            bus.board.delay(3000000);
            bus.step(20);
            CHECK(wasLogged("up 0, event 19 0 (0)") && wasLogged("links hidden 0") && wasLogged("kept 2"));
        }
    }
}

/// An order that comes long after a goodbye is none of its
TEST(an_order_long_after_a_goodbye_goes_through)
{
    Bus bus;
    bus.board.patience = 300000000;
    bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::held;
    scanFor(bus);
    joinNumber(bus, 1);
    order(bus, 219);
    bus.step(20);
    bus.board.delay(3000000);
    bus.step(20);
    CHECK(bus.command(lookOrder()) == 0 && bus.chip.reassociations == 1);
}

/// cywtest-u: the chip changes to the network's other access point on 36 by an order of ours, once, after the search is over; -t finds nobody on 6
TEST(a_test_sends_the_chip_to_another_access_point)
{
    {
        logged.clear();
        const unsigned first = 1, second = ChipModel::kSecondWPA2; // on 36 and 11
        Bus bus;
        bus.board.patience = 300000000;
        bus.port.linkBeforeRoam = 3;
        bus.exchange.searchTests = true;
        bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::withheld; // keeps only what follows a goodbye
        bus.chip.show(second);
        scanFor(bus);
        joinNumber(bus, first);
        order(bus, 202);
        bus.step(400);
        CHECK(works(bus, second));
        const unsigned orders = bus.chip.reassociations;
        bus.coreEvents.clear();
        scanFor(bus, "cywtest-t"), scanFor(bus, "cywtest-t");
        CHECK(bus.chip.reassociations == orders); // not beside the search
        bus.board.delay(3000000);
        bus.step(100);
        CHECK(bus.chip.reassociations == orders + 1 && wasLogged("test t: the chip is sent to look for another access point on channel 6; status 0"));
        CHECK(works(bus, second) && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kRoam)) == 1);
        bus.board.delay(20000000);
        const unsigned handshakes = bus.supplicant.handshakes;
        scanFor(bus, "cywtest-u");
        bus.board.delay(3000000);
        bus.step(400);
        CHECK(bus.chip.reassociations == orders + 2 && works(bus, first) && bus.supplicant.handshakes == handshakes + 1);
    }
}

/// What the chip says about sharing the antenna and about bundles, by itself while there is a link: when it changes, and before macOS leaves
TEST(the_log_says_when_the_sharing_changes_and_what_it_was_at_the_end)
{
    for (const bool tests : { true, false }) {
        logged.clear();
        const auto lines = [](const std::string &what) {
            return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; });
        };
        Bus bus;
        bus.board.patience = 300000000;
        bus.exchange.searchTests = tests;
        const auto wait = [&](unsigned seconds) {
            for (unsigned i = 0; i < 2 * seconds; i++) {
                bus.board.delay(500000);
                bus.step(20);
            }
        };
        wait(6);
        CHECK(lines("sharing") == 0); // no link
        scanFor(bus);
        joinNumber(bus, 1);
        wait(10);
        CHECK(lines("sharing: btc_dos_status 1, ampdu_rxaggr 255, kinds of traffic ff, btc_params 27 15, ") == (tests ? 1 : 0) && lines("sharing") == (tests ? 1 : 0)); // once for the link
        CHECK(lines("btc_params 27 15, 0 ms") == 0);
        bus.chip.bluetoothTask = 9; // an inquiry of Bluetooth's runs, and is over
        wait(6);
        CHECK(lines("btc_params 27 9, ") == (tests ? 1 : 0));
        bus.chip.bluetoothTask = 0x15;
        wait(6);
        CHECK(lines("btc_params 27 15, ") == (tests ? 2 : 0));
        bus.chip.dosStatus = 3;
        wait(6);
        CHECK(lines("sharing: btc_dos_status 3, ampdu_rxaggr 255") == (tests ? 1 : 0));
        bus.chip.rxAggregation = 1;
        CHECK(bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 })) == 0); // the order is answered, and the look came before it
        bus.step(50);
        CHECK(lines("sharing, before leaving: btc_dos_status 3, ampdu_rxaggr 1, kinds") == (tests ? 1 : 0));
        wait(10);
        CHECK(lines("sharing") == (tests ? 5 : 0) && !works(bus, 1));
    }
}

/// Each link has its own: what the chip says once though nothing changed since the link before, and a last look when macOS leaves this one too
TEST(the_sharing_is_said_once_for_each_link_and_before_each_leaving)
{
    logged.clear();
    const auto lines = [](const std::string &what) {
        return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; });
    };
    Bus bus;
    bus.board.patience = 300000000;
    bus.exchange.searchTests = true;
    const auto wait = [&](unsigned seconds) {
        for (unsigned i = 0; i < 2 * seconds; i++) {
            bus.board.delay(500000);
            bus.step(20);
        }
    };
    const auto leave = [&] {
        CHECK(bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 })) == 0);
        bus.step(50);
    };
    scanFor(bus);
    joinNumber(bus, 1);
    wait(10);
    leave();
    CHECK(lines("sharing: btc_dos_status 1, ampdu_rxaggr 255, kinds") == 1 && lines("sharing, before leaving: btc_dos_status 1, ampdu_rxaggr 255, kinds") == 1 && lines("sharing") == 2);
    wait(4);
    joinNumber(bus, 1);
    wait(10); // five looks, and the chip says what it said at the end of the link before
    CHECK(works(bus, 1) && lines("sharing: btc_dos_status 1, ampdu_rxaggr 255, kinds") == 2 && lines("sharing") == 3); // once, and not as a link's end
    bus.chip.rxAggregation = 1;
    leave();
    CHECK(lines("sharing, before leaving: btc_dos_status 1, ampdu_rxaggr 1, kinds") == 1 && lines("sharing") == 4 && !works(bus, 1));
}

/// macOS joins again while the times still run: that link is its own, and stays
TEST(a_join_right_after_a_locked_goodbye_stays)
{
    for (const unsigned network : { 1u, 2u }) {
        logged.clear();
        Bus bus;
        bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::locked;
        scanFor(bus);
        joinNumber(bus, network);
        CHECK(works(bus, network));
        order(bus, 214);
        bus.step(60);
        CHECK(bus.chip.joined() == nullptr);
        joinNumber(bus, network);
        bus.step(600);
        CHECK(works(bus, network) && bus.supplicant.handshakes == 2);
    }
}

/// With the leave alone the stubborn chip comes back, as the real one showed: the model can tell the two apart
TEST(the_leave_alone_does_not_hold_a_stubborn_chip)
{
    Bus bus;
    bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::always;
    scanFor(bus);
    joinNumber(bus, 1);
    bus.coreEvents.clear();
    order(bus, 216);
    bus.step(600);
    CHECK(bus.chip.joined() != nullptr && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), uint32_t(bcdc::kRoam)) == 1);
}

/// The narrower remedy: a change with a handshake stays, also right after a goodbye; one without is ended after a second, and nothing else is
TEST(only_a_change_without_a_handshake_is_ended)
{
    for (const unsigned network : { 1u, 2u }) {
        const unsigned second = network == 1 ? ChipModel::kSecondWPA2 : ChipModel::kSecondWPA3;
        logged.clear();
        Bus bus;
        bus.board.patience = 300000000;
        bus.exchange.atGoodbye = cyw::Exchange::AtGoodbye::silent;
        bus.port.linkBeforeRoam = 3;
        bus.chip.show(second);
        scanFor(bus);
        joinNumber(bus, network);
        CHECK(works(bus, network));
        order(bus, 215); // it leaves, and the chip goes to the other one
        bus.step(400);
        bus.board.delay(1500000);
        bus.step(100);
        CHECK(works(bus, second) && bus.supplicant.handshakes == 2 && !wasLogged("goodbye: the link is ended"));
        order(bus, 214);
        bus.step(400);
        CHECK(bus.chip.joined() != nullptr && !wasLogged("goodbye: the link is ended")); // not yet: a handshake may still come
        bus.board.delay(1000000);
        bus.step(100);
        CHECK(bus.chip.joined() == nullptr && wasLogged("goodbye: the link is ended from here, as no handshake follows"));
        CHECK(bus.coreEvents.back() == bcdc::kDisassoc || bus.coreEvents.back() == bcdc::kLink);
        joinNumber(bus, network);
        bus.board.delay(1500000);
        bus.step(100);
        CHECK(works(bus, network) && bus.supplicant.handshakes == 3);
    }
}

/// As on a Pi 5: of its own change the chip says first that the link is up, then that it has roamed. In between the handshake may have begun, or be over.
TEST(a_change_told_twice_is_one_handshake)
{
    for (const unsigned first : { 1u, 2u }) {
        for (const int looks : { 0, 1, 2, 3, 4, 5, 6, 8, 12, 20, 60 }) {
            Bus bus;
            const unsigned second = first == 1 ? ChipModel::kSecondWPA2 : ChipModel::kSecondWPA3;
            bus.chip.show(second);
            scanFor(bus);
            joinNumber(bus, first);
            CHECK(works(bus, first));
            bus.port.linkBeforeRoam = looks;
            for (unsigned times = 2; times < 5; times++) { // there, back, there
                bus.coreEvents.clear();
                order(bus, times == 3 ? 203 : 202);
                bus.step(400);
                CHECK(works(bus, times == 3 ? first : second) && bus.supplicant.handshakes == times && bus.supplicant.refused == 0);
                CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kPskSup) == 1);
                CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kRoam) == 1 && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kLink) == 1);
            }
        }
    }
}

TEST(a_chip_that_does_not_know_where_it_roamed_to_starts_nothing)
{
    for (const unsigned first : { 1u, 2u }) {
        logged.clear();
        Bus bus;
        scanFor(bus);
        joinNumber(bus, first);
        bus.coreEvents.clear();
        bus.port.refuses = "#136";
        order(bus, 202);
        bus.step(300);
        CHECK(wasLogged("does not say what this access point has") && !bus.supplicant.running() && !bus.supplicant.questionWaiting());
        CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kPskSup) == 0 && bus.supplicant.handshakes == 1);
        bus.port.refuses.clear();
        bus.chip.sendAway(15); // as an access point does that gets no answer
        bus.step();
        joinNumber(bus, first);
        CHECK(works(bus, first) && bus.supplicant.handshakes == 2);
    }
}

/// Anybody can send a key frame. A stranger's must not take the place of the handshake that runs.
TEST(a_strangers_key_frame_during_a_handshake_starts_nothing)
{
    Bus bus;
    scanFor(bus);
    joinNumber(bus, 1);
    Supplicant &supplicant = const_cast<Supplicant &>(bus.supplicant);
    std::vector<uint8_t> frame(14 + 99, 0);
    frame[11] = 9, frame[12] = 0x88, frame[13] = 0x8e, frame[14] = 2, frame[15] = 3, frame[17] = 95, frame[18] = 2, frame[20] = 0x8a;
    uint8_t answer[256];
    size_t answered = 1;
    CHECK(supplicant.takeFrame(frame.data(), frame.size(), answer, sizeof(answer), answered) && answered == 0);
    CHECK(!supplicant.takeEarly(answer, sizeof(answer), answered) && answered == 0);
    CHECK(supplicant.running() && supplicant.refused == 0 && works(bus, 1));
}

/// The core sets sup_wpa to 1 for each join, also of an open network, and gives no key there.
TEST(an_open_network_is_joined_after_a_protected_one_without_its_key)
{
    for (const unsigned before : { 1u, 2u }) {
        for (const bool byName : { false, true }) {
            Bus bus;
            scanFor(bus);
            joinNumber(bus, before);
            CHECK(works(bus, before) && !lastOf(bus.port, "wpaie").empty());
            bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
            bus.step();
            bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
            bus.command(byName ? setVar("wpa_auth", { 0, 0, 0, 0 }) : setIoctl(165, { 0, 0, 0, 0 }));
            logged.clear();
            std::vector<uint8_t> ssid(4 + 32, 0);
            const char *name = ChipModel::kNetworks[0].name;
            ssid[0] = uint8_t(strlen(name));
            memcpy(&ssid[4], name, strlen(name));
            bus.command(setIoctl(bcdc::kSetSsid, ssid));
            bus.step(300);
            CHECK(lastOf(bus.port, "wpaie").empty() && bus.chip.joined() != nullptr && std::string(bus.chip.joined()) == name);
            CHECK(!bus.supplicant.running() && !wasLogged("cannot begin") && !wasLogged("the core gave no key"));
            joinNumber(bus, before); // and back
            CHECK(works(bus, before));
        }
    }
}

TEST(an_exchange_ends_when_the_core_gives_the_join_up)
{
    Bus bus;
    scanFor(bus);
    bus.chip.losesFrames = 100;
    bus.chip.saysLost = false;
    joinNumber(bus, 2);
    CHECK(!lastOf(bus.port, "mgmt_frame").empty());
    bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
    const size_t before = bus.chipSaw.size();
    bus.step(5000);
    CHECK(bus.chipSaw.size() == before);
    bus.chip.losesFrames = 0;
    joinNumber(bus, 2);
    CHECK(works(bus, 2));
}

/// Seen in QEMU: Wi-Fi was switched off within a join with WPA3. The chip's request for the password exchange was on its way already, and came after the end.
TEST(a_request_that_comes_after_the_joins_end_begins_no_exchange)
{
    for (const bool beforeTheAnswer : { false, true }) { // read behind the answer to the end, or before it as on the real chip
        logged.clear();
        Bus bus;
        scanFor(bus);
        bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
        bus.command(setVar("wpa_auth", { 0, 0, 4, 0 }));
        bus.command(setIoctl(bcdc::kSetWsecPmk, password(ChipModel::kProtectedPassphrase)));
        const std::string name = ChipModel::kNetworks[2].name;
        std::vector<uint8_t> ssid(4 + 32, 0);
        ssid[0] = uint8_t(name.size());
        memcpy(&ssid[4], name.data(), name.size());
        bus.port.sent.clear();
        bus.command(setIoctl(bcdc::kSetSsid, ssid)); // answered, and the request is not read yet
        bus.port.eventsFirst = beforeTheAnswer;
        bus.command(setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }));
        bus.port.eventsFirst = false;
        bus.step(5000);
        const std::vector<std::string> sent = namesOf(bus.port);
        CHECK(wasLogged("macOS has given up") && std::count(sent.begin(), sent.end(), "mgmt_frame") == 0 && std::count(sent.begin(), sent.end(), "auth_status") == 0);
        CHECK(bus.chip.lateFrames == 0 && !bus.chip.fails && !wasLogged("does not work any more"));
        joinNumber(bus, 2);
        CHECK(works(bus, 2));
    }
}

/// Whatever macOS orders after an end, a join, a new association or a roam: the chip's next request is a wanted one.
TEST(after_the_joins_end_each_new_order_lets_a_request_begin)
{
    const std::vector<uint8_t> end = setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 });
    for (const std::vector<uint8_t> &order : { setIoctl(bcdc::kSetSsid, std::vector<uint8_t>(36)), setIoctl(bcdc::kReassociate, std::vector<uint8_t>(6)), setVar("join", std::vector<uint8_t>(70)),
             setVar("reassoc", std::vector<uint8_t>(6)) }) {
        Alone us;
        us.supplicant.noteCommand(end.data(), end.size());
        us.request();
        CHECK(us.next().first.empty());
        us.supplicant.noteCommand(order.data(), order.size());
        CHECK(us.next().first.empty()); // the old request is not kept
        us.request();
        CHECK(us.next().first == "#29" && us.next().first == "mgmt_frame");
    }
}

TEST(an_exchange_for_roaming_that_fails_leaves_the_link_alone)
{
    Bus bus;
    bus.chip.show(ChipModel::kSecondWPA3);
    scanFor(bus);
    joinNumber(bus, 2);
    CHECK(works(bus, 2));
    bus.coreEvents.clear();
    bus.chip.losesFrames = 100;
    order(bus, 202);
    bus.step(2000);
    CHECK(works(bus, 2) && lastOf(bus.port, "auth_status")[0] == 3 && std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kLink) == 0);
    bus.chip.losesFrames = 0;
    order(bus, 202);
    bus.step(300);
    CHECK(works(bus, ChipModel::kSecondWPA3));
}

TEST(an_access_point_that_goes_and_comes_back_is_joined_again)
{
    for (const unsigned network : { 1u, 2u }) {
        for (const bool remembers : { false, true }) {
            Bus bus;
            bus.chip.remembers = remembers;
            scanFor(bus);
            joinNumber(bus, network);
            CHECK(works(bus, network));
            const std::string name = ChipModel::kNetworks[network].name;
            order(bus, 201);
            bus.step();
            CHECK(bus.chip.joined() == nullptr && bus.coreEvents.back() == bcdc::kLink && !bus.supplicant.running());
            for (int i = 0; i < 3; i++) {
                const std::vector<std::string> names = scanFor(bus);
                CHECK(std::find(names.begin(), names.end(), name) == names.end());
            }
            joinNumber(bus, network); // too early
            CHECK(bus.chip.joined() == nullptr && bus.coreStatuses.back() == bcdc::kStatusNoNetworks);
            const std::vector<std::string> names = scanFor(bus);
            CHECK(std::find(names.begin(), names.end(), name) != names.end());
            joinNumber(bus, network);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 2);
            order(bus, 205); // sent away, and in again at once
            bus.step();
            CHECK(bus.chip.joined() == nullptr);
            joinNumber(bus, network);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 3);
            CHECK(bus.supplicant.exchanges == (network == 1 ? 0u : remembers ? 1u : 3u));
        }
    }
}

TEST(hidden_networks_are_found_by_name_and_joined)
{
    for (const unsigned network : { ChipModel::kHiddenWPA2, ChipModel::kHiddenWPA3 }) {
        for (const bool inList : { false, true }) {
            Bus bus;
            const std::string name = ChipModel::kNetworks[network].name;
            CHECK(scanFor(bus).size() == ChipModel::kAlwaysThere);
            bus.chip.show(network);
            std::vector<std::string> names = scanFor(bus);
            CHECK(names.size() == ChipModel::kAlwaysThere + 1 && std::count(names.begin(), names.end(), "") == 1);
            names = scanFor(bus, name, inList);
            CHECK(std::count(names.begin(), names.end(), name) == 1);
            scanFor(bus); // and hidden once more
            joinNumber(bus, network);
            CHECK(works(bus, network) && bus.supplicant.handshakes == 1);
        }
    }
}

/// A beacon without the name must not make the bus forget the name that the same access point has said.
TEST(a_hidden_networks_name_is_kept)
{
    Alone us;
    const std::vector<uint8_t> security = { 1, 1, 0xfb, 48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6 };
    const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' });
    const auto byHash = [&] {
        uint8_t out[256];
        us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
        us.supplicant.joinCommand(3, { join.data(), join.size() }, out, sizeof(out), 1);
        return out[16 + 11] == 2;
    };
    std::vector<uint8_t> result = scanned(us.kThem, security);
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, result);
    CHECK(byHash());
    std::vector<uint8_t> nameless = result;
    nameless[12 + 18] = 0;
    memset(&nameless[12 + 19], 0, 4);
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, nameless);
    CHECK(byHash());
    nameless[12 + 18] = 4; // the other way to hide: as long as the name, all zeros
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, nameless);
    CHECK(byHash());
    result[12 + 19] = 'G'; // but a new name counts
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, result);
    CHECK(!byHash());
}

/// The chip's lengths are not to be believed: Alone::event gives each frame a buffer of exactly its length, which the sanitizer watches.
TEST(a_scan_result_cut_short_anywhere_is_not_read_past_its_end)
{
    const std::vector<uint8_t> security = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0 };
    Alone us;
    const std::vector<uint8_t> whole = scanned(us.kThem, security);
    for (size_t length = 0; length < whole.size(); length++) {
        us.event(bcdc::kEscanResult, bcdc::kStatusPartial, { whole.begin(), whole.begin() + long(length) });
        logged.clear();
        us.event(bcdc::kLink, 0, {});
        CHECK(!us.supplicant.running());
    }
}

/// A network that says no name must not get that of the network whose place it takes.
TEST(a_nameless_network_does_not_inherit_a_name)
{
    const std::vector<uint8_t> plain = { 1, 1, 0x82, 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0 };
    std::vector<uint8_t> onlyByHash = plain;
    onlyByHash[2] = 0xfb;
    Alone us;
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(us.kThem, plain));
    for (uint8_t i = 0; i < 64; i++) { // as many as have a place
        const uint8_t address[6] = { 2, 0, 0, 0, 7, i };
        std::vector<uint8_t> nameless = scanned(address, onlyByHash);
        nameless[12 + 18] = 0;
        us.event(bcdc::kEscanResult, bcdc::kStatusPartial, nameless);
    }
    const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' });
    uint8_t out[256];
    us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
    us.supplicant.joinCommand(3, { join.data(), join.size() }, out, sizeof(out), 1);
    CHECK(out[16 + 11] == 0);
}

#pragma mark - A core that asks for WPA3 everywhere

namespace {

/// wsec_info of type 264 as the core sends it: the lengths and places of WPA2's key and of the password, and both.
std::vector<uint8_t> bothKeys(const uint8_t key[32], const std::string &text)
{
    std::vector<uint8_t> value = { 1, 0, 0, 1, 8, 1, 0x58, 0, 0, 1, 0x58, 0 };
    value.resize(8 + 0x58, 0);
    value[8 + 28] = 32, value[8 + 30] = 36, value[8 + 32] = uint8_t(text.size()), value[8 + 34] = 68;
    memcpy(&value[8 + 36], key, 32);
    memcpy(&value[8 + 68], text.data(), text.size());
    return value;
}

std::vector<uint8_t> allowed(uint8_t what)
{
    return { 1, 0, 0, 1, 7, 1, 4, 0, what, 0, 0, 0 };
}

/// As macOS 26.5 joins once `cap` has the word sae, in its order (QEMU): WPA3 for every network.
void joinAsMacOS(Bus &bus, unsigned network, uint8_t may, const std::string &text = ChipModel::kProtectedPassphrase)
{
    const std::string name = ChipModel::kNetworks[network].name;
    uint8_t key[32];
    CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, text.data(), text.size(), reinterpret_cast<const uint8_t *>(name.data()), name.size(), kCCPRFHmacAlgSHA1, 4096, key, 32) == 0);
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setIoctl(165, { 0, 0, 4, 0 }));
    bus.command(setIoctl(bcdc::kSetWsecPmk, password(text)));
    bus.command(setVar("wsec_info", bothKeys(key, text)));
    bus.command(setVar("mfp", { 0, 0, 0, 0 }));
    CHECK(bus.command(setVar("wsec_info", allowed(may))) == 0);
    std::vector<uint8_t> ssid(4 + 32, 0);
    ssid[0] = uint8_t(name.size());
    memcpy(&ssid[4], name.data(), name.size());
    bus.port.sent.clear();
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(300);
}

constexpr uint8_t kOnlyWPA2 = 1, kOnlyWPA3 = 4, kBoth = 5;

} // namespace

TEST(a_wpa2_network_is_joined_with_wpa2_whatever_the_core_asks_and_whatever_came_before)
{
    for (const uint8_t may : { kOnlyWPA2, kBoth, uint8_t(9), uint8_t(0x31) }) {
        Bus bus;
        bus.chip.show(ChipModel::kHiddenWPA2);
        scanFor(bus);
        scanFor(bus, ChipModel::kNetworks[ChipModel::kHiddenWPA2].name);
        unsigned handshakes = 0;
        for (const unsigned network : { 1u, 2u, 1u, 1u, ChipModel::kHiddenWPA2, 2u, 2u, 1u }) {
            joinAsMacOS(bus, network, network == 2 ? kOnlyWPA3 : may);
            CHECK(works(bus, network) && bus.supplicant.handshakes == ++handshakes && bus.supplicant.sae() == (network == 2));
            if (network != 2) {
                CHECK(lastOf(bus.port, "wpa_auth") == (std::vector<uint8_t>{ 0x80, 0, 0, 0 }) && lastOf(bus.port, "wpaie").size() == 22);
            }
        }
    }
}

TEST(a_wpa2_network_joined_that_way_roams_comes_back_and_minds_the_password)
{
    Bus bus;
    scanFor(bus);
    joinAsMacOS(bus, 1, kOnlyWPA2, "another-password");
    CHECK(!bus.chip.keyed() && bus.supplicant.handshakes == 0 && bus.supplicant.exchanges == 0);
    joinAsMacOS(bus, 1, kOnlyWPA2);
    CHECK(works(bus, 1));
    order(bus, 202);
    bus.step(300);
    CHECK(works(bus, ChipModel::kSecondWPA2));
    order(bus, 203);
    bus.step(300);
    CHECK(works(bus, 1));
    order(bus, 205);
    bus.step();
    joinAsMacOS(bus, 1, kOnlyWPA2);
    CHECK(works(bus, 1));
    order(bus, 201);
    for (int i = 0; i < 4; i++) {
        scanFor(bus);
    }
    joinAsMacOS(bus, 1, kOnlyWPA2);
    CHECK(works(bus, 1) && bus.supplicant.handshakes == 5);
}

/// A false access point with the name of a WPA3 network, and WPA2: whoever answers it gives away what a password can be guessed from.
TEST(a_network_that_must_be_wpa3_is_never_joined_with_wpa2)
{
    for (const uint8_t may : { kOnlyWPA3, uint8_t(0x34), uint8_t(0) }) {
        Bus bus;
        scanFor(bus);
        joinAsMacOS(bus, 1, may); // this one offers only WPA2
        CHECK(bus.supplicant.sae() && bus.chip.joined() == nullptr && bus.supplicant.handshakes == 0);
        CHECK(std::none_of(bus.port.sent.begin(), bus.port.sent.end(), [](const auto &each) { return each.first == "wpa_auth"; }));
    }
}

TEST(wpa3_goes_first_where_the_network_offers_both)
{
    const uint8_t elements[][26] = {
        { 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0 }, // both
        { 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 6, 0x80, 0 }, // WPA2 and its variant
        { 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x50, 0xf2, 8, 0x80, 0 }, // somebody's own number 8
        { 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 9, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 6, 0x80, 0 }, // says it has more than it has
        { 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 9, 9, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0 }, // and in the first list
    };
    const bool sae[] = { true, false, false, false, true };
    const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' }), way = setIoctl(165, { 0, 0, 4, 0 });
    const uint8_t key[32] = { 1 };
    const auto decides = [&](Alone &us, uint8_t may) {
        const std::vector<uint8_t> keys = setVar("wsec_info", bothKeys(key, "password")), list = setVar("wsec_info", allowed(may));
        for (const std::vector<uint8_t> &each : { way, keys, list }) {
            CHECK(!us.supplicant.noteCommand(each.data(), each.size()));
        }
        uint8_t out[256];
        us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
        return us.supplicant.sae();
    };
    for (size_t i = 0; i < 5; i++) {
        Alone us;
        us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(us.kThem, { elements[i], elements[i] + 26 }));
        CHECK(decides(us, kBoth) == sae[i]);
    }
    // Two access points of that name, one with WPA3; and one that nobody has seen: what the core allows decides
    Alone two;
    const uint8_t other[6] = { 2, 0, 0, 0, 3, 3 };
    two.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(other, { elements[0], elements[0] + 26 }));
    two.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(two.kThem, { elements[1], elements[1] + 26 }));
    CHECK(decides(two, kBoth));
    Alone unseen;
    CHECK(decides(unseen, kBoth) && decides(unseen, kOnlyWPA3) && !decides(unseen, kOnlyWPA2));
}

/// A common setup: an old access point with WPA2 and a new one with WPA3 under one name, or one access point for both.
TEST(under_one_name_the_kind_of_each_access_point_decides_and_a_change_is_noticed)
{
    const auto in = [](const Bus &bus, unsigned network, bool sae) {
        return bus.chip.joinedNumber() == network && bus.supplicant.sae() == sae && bus.chip.keyed() && bus.chip.keysInstalled() && bus.chip.managementInstalled() == sae;
    };
    for (const auto &[network, key] : { std::pair { ChipModel::kTwoWPA2, &ChipModel::kTwoKey }, { ChipModel::kMixed, &ChipModel::kMixedKey } }) {
        uint8_t made[32];
        const char *name = ChipModel::kNetworks[network].name, *text = ChipModel::kProtectedPassphrase;
        CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, text, strlen(text), reinterpret_cast<const uint8_t *>(name), strlen(name), kCCPRFHmacAlgSHA1, 4096, made, 32) == 0);
        CHECK(memcmp(made, *key, 32) == 0);
    }
    Bus bus;
    bus.chip.show(ChipModel::kMixed);
    bus.chip.show(ChipModel::kTwoWPA2);
    scanFor(bus);
    joinAsMacOS(bus, ChipModel::kMixed, kBoth);
    CHECK(in(bus, ChipModel::kMixed, true));
    joinAsMacOS(bus, ChipModel::kTwoWPA2, kBoth); // the only one so far
    CHECK(in(bus, ChipModel::kTwoWPA2, false));
    order(bus, 211);
    bus.step();
    scanFor(bus);
    joinAsMacOS(bus, ChipModel::kTwoWPA2, kBoth); // both of that name are there now
    CHECK(in(bus, ChipModel::kTwoWPA3, true));
    joinAsMacOS(bus, ChipModel::kMixed, kBoth);
    CHECK(in(bus, ChipModel::kMixed, true));
    joinAsMacOS(bus, 1, kBoth);
    CHECK(in(bus, 1, false) && bus.supplicant.handshakes == 5);
    // A client that knows only WPA2 gets into the mixed one with that
    bus.command(setIoctl(165, { 0x80, 0, 0, 0 }));
    std::vector<uint8_t> own = rightKey(0), join(4 + 32, 0);
    std::copy_n(ChipModel::kMixedKey, 32, own.begin() + 4);
    bus.command(setIoctl(bcdc::kSetWsecPmk, own));
    const std::string mixed = ChipModel::kNetworks[ChipModel::kMixed].name;
    join[0] = uint8_t(mixed.size());
    memcpy(&join[4], mixed.data(), mixed.size());
    bus.command(setIoctl(bcdc::kSetSsid, join));
    bus.step(300);
    CHECK(in(bus, ChipModel::kMixed, false));

    // The access point changes from WPA2 to WPA3 while we are in it, and back
    Bus changes;
    scanFor(changes);
    joinAsMacOS(changes, 1, kBoth);
    CHECK(scanFor(changes).size() == ChipModel::kAlwaysThere);
    order(changes, 213);
    CHECK(scanFor(changes).size() == ChipModel::kAlwaysThere + 1);
    joinAsMacOS(changes, ChipModel::kTwoWPA2, kBoth);
    CHECK(in(changes, ChipModel::kTwoWPA2, false));
    order(changes, 212);
    changes.step();
    CHECK(changes.chip.joined() == nullptr);
    scanFor(changes);
    joinAsMacOS(changes, ChipModel::kTwoWPA2, kBoth);
    CHECK(in(changes, ChipModel::kTwoChanged, true));
    order(changes, 212);
    changes.step();
    scanFor(changes);
    joinAsMacOS(changes, ChipModel::kTwoWPA2, kBoth);
    CHECK(in(changes, ChipModel::kTwoWPA2, false));
}

namespace {

/// What the bus tells the chip for a join, but for its own questions.
std::vector<std::pair<std::string, std::vector<uint8_t>>> toldFor(const Bus &bus)
{
    std::vector<std::pair<std::string, std::vector<uint8_t>>> told;
    for (const auto &each : bus.port.sent) {
        if (each.first == "join") {
            break;
        }
        if (each.first != "counters") {
            told.push_back(each);
        }
    }
    return told;
}

std::vector<uint8_t> elementWith(uint8_t method, uint8_t guard)
{
    std::vector<uint8_t> element = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, method, guard, 0 };
    if (guard != 0) {
        element[1] = 26;
        element.insert(element.end(), { 0, 0, 0x00, 0x0f, 0xac, 6 }); // no PMKID; AES-CMAC for management frames
    }
    return element;
}

/// The first number is 1 where the access point has to know them, 2 where it must have them.
std::vector<uint8_t> four(uint8_t first, uint8_t second = 0) { return { first, second, 0, 0 }; }

void showGuarded(Bus &bus)
{
    for (const unsigned each : { ChipModel::kGuards, ChipModel::kMustGuard, ChipModel::kPSKSHA256 }) {
        bus.chip.show(each);
    }
    scanFor(bus);
}

/// As a core joins that sets wpa_auth to what the network has.
void joinWithKey(Bus &bus, unsigned network, uint32_t way, const uint8_t key[32])
{
    const std::string name = ChipModel::kNetworks[network].name;
    std::vector<uint8_t> pmk = { 32, 0, 0, 0 }, ssid(4 + 32, 0), value(4);
    pmk.insert(pmk.end(), key, key + 32);
    pmk.resize(4 + 64, 0);
    memcpy(value.data(), &way, 4);
    ssid[0] = uint8_t(name.size());
    memcpy(&ssid[4], name.data(), name.size());
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", value));
    bus.command(setVar("mfp", { 0, 0, 0, 0 }));
    bus.command(setIoctl(bcdc::kSetWsecPmk, pmk));
    bus.port.sent.clear();
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(300);
}

/// `guarded`: with protected management frames.
bool isIn(const Bus &bus, unsigned network, bool guarded)
{
    return bus.chip.joinedNumber() == network && bus.chip.keyed() && bus.chip.keysInstalled() && bus.chip.managementInstalled() == guarded && bus.chip.keysAgain == 0
        && bus.supplicant.refused == 0 && bus.coreEvents.back() == bcdc::kPskSup && bus.coreStatuses.back() == bcdc::kSupKeyed;
}

} // namespace

/// Most of the networks there are. Each byte that the chip gets for them before `join` stands here: the element of 22 bytes with capabilities 0, for a core that has set
/// WPA3 also wpa_auth, and no word about management frames. That holds with and without the switch, and also for an access point that offers their protection.
TEST(wpa2_without_required_protection_is_joined_as_ever)
{
    using Told = std::vector<std::pair<std::string, std::vector<uint8_t>>>;
    const std::vector<uint8_t> element = { 0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00 };
    for (const auto &[network, on] : { std::pair { 1u, false }, { 1u, true }, { ChipModel::kGuards, false }, { ChipModel::kMixed, false } }) {
        Bus bus;
        bus.exchange.guardWhereOffered(on);
        bus.chip.show(ChipModel::kMixed);
        showGuarded(bus);
        if (network != ChipModel::kMixed) { // there macOS takes WPA3
            joinAsMacOS(bus, network, kOnlyWPA2);
            CHECK(isIn(bus, network, false));
            CHECK((toldFor(bus) == Told{ { "wpaie", element }, { "wpa_auth", { 0x80, 0, 0, 0 } } }));
            std::vector<std::string> names = namesOf(bus.port);
            names.erase(std::remove(names.begin(), names.end(), "counters"), names.end());
            CHECK((names == std::vector<std::string>{ "wpaie", "wpa_auth", "join", "assoc_req_ies", "wsec_key", "wsec_key" }));
        }
        // A core that sets WPA2 itself
        uint8_t key[32];
        const std::string name = ChipModel::kNetworks[network].name, text = ChipModel::kProtectedPassphrase;
        CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, text.data(), text.size(), reinterpret_cast<const uint8_t *>(name.data()), name.size(), kCCPRFHmacAlgSHA1, 4096, key, 32) == 0);
        joinWithKey(bus, network, 0x80, key);
        CHECK(isIn(bus, network, false) && (toldFor(bus) == Told{ { "wpaie", element } }));
    }
}

TEST(wpa2_that_requires_protection_or_the_newer_method_is_joined)
{
    using Told = std::vector<std::pair<std::string, std::vector<uint8_t>>>;
    for (const bool on : { false, true }) {
        for (const auto &[network, method, way] : { std::tuple { ChipModel::kMustGuard, uint8_t(2), four(0x80) }, { ChipModel::kPSKSHA256, uint8_t(6), four(0, 0x80) } }) {
            const Told told = { { "wpaie", elementWith(method, 0xc0) }, { "mfp", four(2) }, { "wpa_auth", way } };
            for (int altered = 0; altered < 4; altered++) { // the second message repeats what the firmware made of the element
                Bus bus;
                bus.exchange.guardWhereOffered(on);
                bus.chip.altered = ChipModel::Altered(altered);
                showGuarded(bus);
                joinAsMacOS(bus, network, kOnlyWPA2);
                CHECK(isIn(bus, network, true) && !bus.supplicant.sae() && bus.supplicant.handshakes == 1);
                CHECK(toldFor(bus) == told);
                CHECK(hearsAll(bus));
                // Its keys for all are renewed: each new one is given once
                for (int turn = 0; turn < 2; turn++) {
                    bus.port.sent.clear();
                    order(bus, 221);
                    bus.step(20);
                    const std::vector<std::string> names = namesOf(bus.port);
                    CHECK(std::count(names.begin(), names.end(), "wsec_key") == 2 && lastOf(bus.port, "wsec_key")[0] == (turn == 0 ? 5 : 4));
                    CHECK(hearsAll(bus) && isIn(bus, network, true));
                }
                joinAsMacOS(bus, network, kOnlyWPA2);
                CHECK(isIn(bus, network, true) && bus.supplicant.handshakes == 2);
            }
            // A core that sets WPA2 itself, by the older or the newer method: the chip hears of ours only if it is another
            uint8_t key[32];
            const std::string name = ChipModel::kNetworks[network].name, text = ChipModel::kProtectedPassphrase;
            CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, text.data(), text.size(), reinterpret_cast<const uint8_t *>(name.data()), name.size(), kCCPRFHmacAlgSHA1, 4096, key, 32) == 0);
            for (const uint32_t cores : { 0x80u, 0x8000u }) {
                Bus bus;
                bus.exchange.guardWhereOffered(on);
                showGuarded(bus);
                joinWithKey(bus, network, cores, key);
                Told expected = told;
                if (cores == (method == 6 ? 0x8000u : 0x80u)) {
                    expected.pop_back();
                }
                CHECK(isIn(bus, network, true) && toldFor(bus) == expected);
            }
        }
    }
}

/// With the switch also where it is only offered; there the older method is taken, as ever.
TEST(offered_protection_is_taken_with_the_switch)
{
    Bus bus;
    bus.exchange.guardWhereOffered(true);
    bus.chip.show(ChipModel::kMixed);
    showGuarded(bus);
    joinAsMacOS(bus, ChipModel::kGuards, kOnlyWPA2);
    CHECK(isIn(bus, ChipModel::kGuards, true) && lastOf(bus.port, "wpaie") == elementWith(2, 0x80) && lastOf(bus.port, "mfp") == four(1));
    CHECK(hearsAll(bus));
    // To an access point of the same name that does not know them, and back
    unsigned handshakes = 1;
    for (const uint8_t where : { 202, 203, 202, 203 }) {
        order(bus, where);
        bus.step(300);
        CHECK(isIn(bus, where == 202 ? ChipModel::kGuardsNot : ChipModel::kGuards, where == 203) && bus.supplicant.handshakes == ++handshakes && hearsAll(bus));
    }
    // One with WPA2 and WPA3, by a core that wants WPA2
    joinWithKey(bus, ChipModel::kMixed, 0x80, ChipModel::kMixedKey);
    CHECK(isIn(bus, ChipModel::kMixed, true) && lastOf(bus.port, "wpaie") == elementWith(2, 0x80));
}

/// The chip hears of protected management frames once where they are used, and once more at the first join after that.
TEST(each_join_says_once_what_it_needs_of_protected_frames)
{
    Bus bus;
    bus.exchange.guardWhereOffered(true);
    showGuarded(bus);
    const std::tuple<unsigned, int, bool> joins[] = { { 1, -1, false }, { ChipModel::kGuards, 1, true }, { ChipModel::kGuards, 1, true }, { ChipModel::kMustGuard, 2, true }, { 2, 2, true },
        { 1, 0, false }, { 1, -1, false }, { ChipModel::kPSKSHA256, 2, true }, { 1, 0, false }, { 2, 2, true }, { ChipModel::kGuards, 1, true }, { 1, 0, false } };
    for (const auto &[network, level, guarded] : joins) {
        joinAsMacOS(bus, network, network == 2 ? kOnlyWPA3 : kOnlyWPA2); // it sends its own 0 before
        CHECK(isIn(bus, network, guarded));
        const std::vector<std::string> names = namesOf(bus.port);
        CHECK(std::count(names.begin(), names.end(), "mfp") == (level < 0 ? 0 : 1));
        CHECK(level < 0 || lastOf(bus.port, "mfp") == four(uint8_t(level)));
    }
}

TEST(the_newer_method_does_not_get_us_into_a_network_that_must_be_wpa3)
{
    for (const unsigned network : { ChipModel::kPSKSHA256, ChipModel::kMustGuard }) {
        Bus bus;
        showGuarded(bus);
        joinAsMacOS(bus, network, kOnlyWPA3);
        CHECK(bus.supplicant.sae() && bus.chip.joined() == nullptr && bus.supplicant.handshakes == 0);
        for (const char *none : { "wpa_auth", "assoc_req_ies" }) {
            CHECK(std::none_of(bus.port.sent.begin(), bus.port.sent.end(), [&](const auto &each) { return each.first == none; }));
        }
    }
}

TEST(a_chip_that_refuses_what_protected_frames_need_is_named)
{
    for (const auto &[what, line] : { std::pair { "mfp", "the chip does not protect management frames (-2)" }, { "wpa_auth", "the chip does not take the newer method for a password (-2)" } }) {
        logged.clear();
        Bus bus;
        showGuarded(bus);
        bus.port.refuses = what;
        joinAsMacOS(bus, ChipModel::kPSKSHA256, kOnlyWPA2);
        CHECK(wasLogged(line) && wasWrong(line));
        CHECK(!wasLogged(ChipModel::kNetworks[ChipModel::kPSKSHA256].name));
    }
}

/// What a join says of us to an access point with this element, and to several of one name. Elements are anybody's: cut short, with wrong counts, or against the standard.
TEST(the_access_points_element_decides_on_method_and_protection)
{
    const uint8_t key[32] = { 1 };
    using Element = std::vector<uint8_t>;
    const auto ourTo = [&](const std::vector<Element> &all, bool on, int chosen = -1) {
        const std::unique_ptr<Alone> us(new Alone);
        us->supplicant.guardsWhereOffered = on;
        uint8_t last = 0;
        for (const Element &each : all) {
            const uint8_t address[6] = { 2, 0, 0, 0, 9, last++ };
            us->event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(address, elementWith(6, 0xc0))); // what the memory has from before
            us->event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(address, each));
        }
        for (const std::vector<uint8_t> &each : { setIoctl(165, { 0x80, 0, 0, 0 }), setVar("wsec_info", bothKeys(key, "password")) }) {
            us->supplicant.noteCommand(each.data(), each.size());
        }
        std::vector<uint8_t> value(48, 0);
        value[0] = 4;
        memcpy(&value[4], "Name", 4);
        const uint8_t one[6] = { 2, 0, 0, 0, 9, uint8_t(chosen) };
        chosen < 0 ? memset(&value[36], 0xff, 6) : memcpy(&value[36], one, 6);
        const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, value);
        std::vector<uint8_t> out(16 + 6 + 28);
        const size_t length = us->supplicant.joinCommand(0, { join.data(), join.size() }, out.data(), out.size(), 1);
        CHECK(length > 16 + 6);
        const Element ours(out.begin() + 22, out.begin() + long(length));
        // The chip's setting says the same as the element
        std::vector<uint8_t> told(16 + 4 + 4);
        const size_t more = us->supplicant.joinCommand(1, { join.data(), join.size() }, told.data(), told.size(), 1);
        CHECK(ours[20] == 0 ? more == 0 || ours[19] == 6 : more == 24 && memcmp(&told[16], "mfp", 4) == 0 && told[20] == (ours[20] == 0xc0 ? 2 : 1));
        return ours;
    };
    const Element plain = elementWith(2, 0), can = elementWith(2, 0x80), must = elementWith(2, 0xc0), newer = elementWith(6, 0), newerMust = elementWith(6, 0xc0);
    const auto with = [](Element element, size_t at, uint8_t value) { element[at] = value; return element; };
    for (const bool on : { false, true }) {
        CHECK(ourTo({ plain }, on) == plain && ourTo({ can }, on) == (on ? can : plain) && ourTo({ must }, on) == must);
        CHECK(ourTo({ newer }, on) == newer && ourTo({ newerMust }, on) == newerMust && ourTo({ elementWith(6, 0x80) }, on) == newerMust);
        CHECK(ourTo({ elementWith(2, 0x40) }, on) == plain);   // it must have what it has not: against the standard, and no reason to do anything new
        CHECK(ourTo({ elementWith(9, 0xc0) }, on) == plain);   // no method of ours
        Element two = { 48, 30, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 6, 0x00, 0x0f, 0xac, 2, 0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6 };
        CHECK(ourTo({ two }, on) == must);                     // the older method where it is offered
        // Another cipher for management frames than the chip gets a key for: left out where that is allowed
        logged.clear();
        CHECK(ourTo({ with(can, 27, 11) }, on) == plain && !wasLogged("with a cipher"));
        CHECK(ourTo({ with(must, 27, 11) }, on) == must && wasLogged("protected with a cipher that this driver does not know (11)"));
        CHECK(ourTo({ with(can, 24, 1) }, on) == plain);       // and somebody's own cipher number 6
        // Without the cipher it is this one. With PMKIDs it stands behind them
        Element none(can.begin(), can.begin() + 22);
        none[1] = 20;
        CHECK(ourTo({ none }, on) == (on ? can : plain));
        Element named = can;
        named[1] += 16, named[22] = 1;
        named.insert(named.begin() + 24, 16, 0xa5);
        CHECK(ourTo({ named }, on) == (on ? can : plain) && ourTo({ with(named, 43, 11) }, on) == plain);
        for (const uint8_t many : { 1, 2, 255 }) { // more PMKIDs than there are
            CHECK(ourTo({ with(with(can, 22, many), 23, many) }, on) == plain && ourTo({ with(with(must, 22, many), 23, many) }, on) == must);
        }
        // Cut short anywhere
        for (size_t length = 2; length < newerMust.size(); length++) {
            Element cut(newerMust.begin(), newerMust.begin() + long(length));
            cut[1] = uint8_t(length - 2);
            CHECK(ourTo({ cut }, on) == (length < 20 ? plain : length == 20 ? newer : newerMust));
            cut = Element(can.begin(), can.begin() + long(length));
            cut[1] = uint8_t(length - 2);
            CHECK(ourTo({ cut }, on) == (on && (length == 21 || length == 22 || length == 24) ? can : plain)); // else the cipher is only half there
        }
        // Several of one name, and none named: as the one that asks least. Named, that one decides
        CHECK(ourTo({ must, plain }, on) == plain && ourTo({ plain, must }, on) == plain && ourTo({ newerMust, must }, on) == must && ourTo({ newerMust, plain, must }, on) == plain);
        CHECK(ourTo({ elementWith(8, 0xc0), plain }, on) == plain && ourTo({ must, elementWith(8, 0xc0) }, on) == must); // WPA3's do not count here
        for (const int chosen : { 0, 1, 2 }) {
            CHECK(ourTo({ plain, must, newerMust }, on, chosen) == (chosen == 0 ? plain : chosen == 1 ? must : newerMust));
        }
    }
}

TEST(wsec_info_is_not_read_past_its_end_and_not_believed)
{
    const uint8_t key[32] = { 1 };
    const std::vector<uint8_t> keys = bothKeys(key, "password"), join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' });
    const auto takesKey = [&](const std::vector<uint8_t> &value, bool said = true) {
        Alone us;
        const auto tell = [&](const std::vector<uint8_t> &command) {
            const std::unique_ptr<uint8_t[]> exact(new uint8_t[command.size()]);
            std::copy(command.begin(), command.end(), exact.get());
            us.supplicant.noteCommand(exact.get(), command.size());
        };
        tell(setVar("wsec_info", value));
        if (said) {
            tell(setVar("wsec_info", allowed(kOnlyWPA2)));
        }
        uint8_t out[256];
        us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
        return !us.supplicant.sae();
    };
    CHECK(takesKey(keys) && !takesKey(keys, false));
    for (size_t length = 0; length < keys.size(); length++) {
        CHECK(!takesKey({ keys.begin(), keys.begin() + long(length) }));
        std::vector<uint8_t> shorter(keys.begin(), keys.begin() + long(length)); // and one whose own length says so too
        if (length >= 8) {
            shorter[6] = uint8_t(length - 8);
            CHECK(takesKey(shorter) == (length >= 8 + 68));
        }
    }
    for (const auto &[at, value] : { std::pair<size_t, uint8_t> { 3, 2 }, { 3, 0 }, { 4, 9 }, { 8 + 28, 31 }, { 8 + 28, 33 }, { 8 + 30, 57 }, { 8 + 30, 31 }, { 8 + 31, 1 } }) {
        std::vector<uint8_t> wrong = keys;
        wrong[at] = value;
        CHECK(!takesKey(wrong));
    }
    for (size_t length = 0; length < 12; length++) { // the list, cut short
        Alone us;
        const std::vector<uint8_t> whole = allowed(kOnlyWPA2), cut = setVar("wsec_info", { whole.begin(), whole.begin() + long(length) });
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[cut.size()]);
        std::copy(cut.begin(), cut.end(), exact.get());
        us.supplicant.noteCommand(exact.get(), cut.size());
        CHECK(us.supplicant.sae());
    }
}

/// What the core allowed for one network says nothing about the next.
TEST(leave_to_use_wpa2_is_for_one_join)
{
    Bus bus;
    scanFor(bus);
    joinAsMacOS(bus, 1, kOnlyWPA2);
    CHECK(works(bus, 1));
    std::vector<uint8_t> ssid(4 + 32, 0);
    const std::string name = ChipModel::kNetworks[1].name;
    ssid[0] = uint8_t(name.size());
    memcpy(&ssid[4], name.data(), name.size());
    bus.command(setIoctl(165, { 0, 0, 4, 0 })); // this time without a word about what is allowed
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(300);
    CHECK(bus.supplicant.sae() && bus.chip.joined() == nullptr);
    // And a core that asks for WPA2 itself needs no correction
    bus.command(setIoctl(165, { 0x80, 0, 0, 0 }));
    bus.command(setVar("wsec_info", allowed(kOnlyWPA2)));
    bus.port.sent.clear();
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(300);
    CHECK(works(bus, 1) && std::none_of(bus.port.sent.begin(), bus.port.sent.end(), [](const auto &each) { return each.first == "wpa_auth"; }));
}

/// An access point's element is anybody's: its counts are not to be believed, and what an older one left in the memory does not count.
TEST(the_counts_in_an_access_points_element_are_not_believed)
{
    const uint8_t key[32] = { 1 };
    const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' });
    const std::vector<uint8_t> both = { 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0 };
    const auto isSAE = [&](const std::vector<uint8_t> &element) {
        const std::unique_ptr<Alone> us(new Alone); // on the heap, with its end watched
        us->event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(us->kThem, both));
        us->event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(us->kThem, element));
        for (const std::vector<uint8_t> &each : { setVar("wsec_info", bothKeys(key, "password")), setVar("wsec_info", allowed(kBoth)) }) {
            us->supplicant.noteCommand(each.data(), each.size());
        }
        uint8_t out[256];
        us->supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
        return us->supplicant.sae();
    };
    CHECK(isSAE(both));
    std::vector<uint8_t> one = both;
    one[14] = 1; // one method, and what follows is something else
    CHECK(!isSAE(one));
    std::vector<uint8_t> cut(both.begin(), both.begin() + 20);
    cut[1] = 18; // two methods, but it ends after the first: the second is the older element's
    CHECK(!isSAE(cut));
    for (const uint8_t many : { 3, 9, 255 }) { // so many ciphers that the methods would be far behind the element
        std::vector<uint8_t> far = both;
        far[8] = many, far[9] = many;
        CHECK(isSAE(far));
    }
    Alone us; // a list that says it has 2 bytes, and has
    const std::vector<uint8_t> shortList = setVar("wsec_info", { 1, 0, 0, 1, 7, 1, 2, 0, kOnlyWPA2, 0 });
    const std::unique_ptr<uint8_t[]> exact(new uint8_t[shortList.size()]);
    std::copy(shortList.begin(), shortList.end(), exact.get());
    us.supplicant.noteCommand(exact.get(), shortList.size());
}

#pragma mark - Several access points with one name

namespace {

/// macOS's join with a list of access points: their channels, then their addresses.
std::vector<uint8_t> joinList(const std::vector<unsigned> &networks)
{
    const std::string name = ChipModel::kNetworks[networks[0]].name;
    std::vector<uint8_t> value(48 + 8 * networks.size(), 0);
    value[0] = uint8_t(name.size()), value[42] = uint8_t(networks.size());
    memcpy(&value[4], name.data(), name.size());
    for (size_t i = 0; i < networks.size(); i++) {
        memcpy(&value[48 + 2 * i], &ChipModel::kNetworks[networks[i]].chanspec, 2);
        memcpy(&value[48 + 2 * networks.size() + 6 * i], ChipModel::kNetworks[networks[i]].bssid, 6);
    }
    return value;
}

void giveKey(Bus &bus, bool sae)
{
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { uint8_t(sae ? 0 : 0x80), 0, uint8_t(sae ? 4 : 0), 0 }));
    bus.command(setIoctl(bcdc::kSetWsecPmk, sae ? password(ChipModel::kProtectedPassphrase) : rightKey(0)));
}

std::vector<uint8_t> addressOf(const std::vector<uint8_t> &join) { return { join.begin() + 36, join.begin() + 42 }; }

} // namespace

TEST(an_access_point_that_does_not_answer_is_left_for_the_next)
{
    for (const bool sae : { false, true }) {
        const unsigned first = sae ? 2 : 1, second = sae ? ChipModel::kSecondWPA3 : ChipModel::kSecondWPA2;
        logged.clear();
        Bus bus;
        bus.exchange.searchTests = sae;
        bus.chip.timesBusy = second == ChipModel::kSecondWPA3;
        bus.chip.show(second);
        bus.chip.silence(first);
        scanFor(bus);
        std::vector<unsigned> joined;
        for (int i = 0; i < 4; i++) {
            giveKey(bus, sae);
            bus.port.sent.clear();
            bus.command(setIoctl(bcdc::kSetSsid, joinList({ first, second })));
            bus.step(300);
            const std::vector<uint8_t> sent = joinOf(bus.port);
            const unsigned expected = i % 2 == 0 ? first : second; // a good join begins from the front again
            CHECK(addressOf(sent) == std::vector<uint8_t>(ChipModel::kNetworks[expected].bssid, ChipModel::kNetworks[expected].bssid + 6));
            CHECK(sent[42] == 0 && sent[43] == 0 && sent[44] == 1 && memcmp(&sent[48], &ChipModel::kNetworks[expected].chanspec, 2) == 0);
            CHECK(sent.size() == 50); // the list of addresses is gone
            CHECK(i % 2 == 0 ? bus.chip.joined() == nullptr : works(bus, second));
        }
        CHECK(wasLogged("2 access points to join") && wasLogged("number 1 is taken") && wasLogged("number 2 is taken"));
        CHECK(wasWrong("handshake: the authentication fails (status 2)"));
        CHECK(wasLogged(sae ? "the authentication fails (status 2) at an access point with WPA3, channel 40 (5 GHz), -58 dBm; it was try 1, with number 1 of 2"
                            : "the authentication fails (status 2) at an access point with WPA2, channel 36 (5 GHz)"));
        // Only in a test: is the radio held back by noise?
        CHECK(wasLogged("the channel it is on in a login as the chip sees it: 1001, status 0") == sae);
        CHECK(wasLogged("the noise after a failed login: " + std::to_string(bus.chip.phyNoise) + " dBm, status 0") == sae);
        CHECK(wasLogged("how busy the channel was before a failed login: 51001 100 101 102 103 104 105 106 107 108 109, status 0") == sae);
        for (const std::string &line : logged) { // no name, no address
            CHECK(line.find("cyw43455-model") == std::string::npos && line.find("5e") == std::string::npos);
        }
    }
}

/// Whether the real chip knows how busy a channel was is not known.
TEST(a_chip_that_does_not_know_how_busy_a_channel_was_says_so_in_the_log)
{
    logged.clear();
    Bus bus;
    bus.exchange.searchTests = true;
    bus.chip.silence(1);
    scanFor(bus);
    giveKey(bus, false);
    bus.command(setIoctl(bcdc::kSetSsid, joinList({ 1, ChipModel::kSecondWPA2 })));
    bus.step(300);
    CHECK(wasLogged("the noise after a failed login") && wasLogged("how busy the channel was before a failed login:, status -23"));
}

/// Seen on a Pi 5: the access point went silent in a WPA3 login. After five tries the firmware ended the join; 700 ms later our frame went out
/// again, and the firmware stopped.
TEST(a_password_exchange_ends_with_its_join)
{
    for (const bool another : { false, true }) { // the core tries again at once, or not at all
        logged.clear();
        Bus bus;
        scanFor(bus);
        bus.chip.silence(2);
        joinWPA3(bus);
        CHECK(bus.coreEvents.back() == bcdc::kSetSsidEvent && bus.coreStatuses.back() == bcdc::kStatusFail);
        CHECK(std::count(bus.coreEvents.begin(), bus.coreEvents.end(), bcdc::kAuth) == 5);
        if (another) {
            joinWPA3(bus);
        }
        const std::vector<std::string> before = namesOf(bus.port);
        bus.step(12000); // longer than all repeats
        const std::vector<std::string> after = namesOf(bus.port);
        CHECK(std::count(after.begin(), after.end(), "mgmt_frame") == std::count(before.begin(), before.end(), "mgmt_frame"));
        CHECK(std::count(after.begin(), after.end(), "auth_status") == 0);
        CHECK(bus.chip.lateFrames == 0 && !bus.chip.fails && !wasLogged("does not work any more") && !wasLogged("our frame again"));
        scanFor(bus);
        joinNumber(bus, 1); // and another network is joined as ever
        CHECK(works(bus, 1));
    }
    // One try ends, and the firmware takes its time with the next
    Alone us;
    us.request();
    us.next();
    const std::vector<uint8_t> frame = us.next().second;
    CHECK(frame.size() > 32);
    us.event(bcdc::kAuth, 2, {});
    us.event(bcdc::kFrameSent, bcdc::kStatusFail, { frame.begin() + 28, frame.begin() + 32 }); // that it did not arrive is said only now
    CHECK(!us.supplicant.exchangeWaiting());
    us.board.delay(5000000);
    us.supplicant.look();
    CHECK(!us.supplicant.exchangeWaiting());
    const std::vector<uint8_t> late = { 3, 0, 1, 0, 1, 0 }; // the access point answers after all: the firmware is not to hear of an end again
    us.frame(late);
    CHECK(!us.supplicant.exchangeWaiting());
    us.request();
    us.next();
    CHECK(us.next().first == "mgmt_frame");
    // The join's end alone, without its tries' ends; a good end is none
    for (const uint32_t status : { bcdc::kStatusSuccess, bcdc::kStatusFail, bcdc::kStatusNoNetworks }) {
        Alone them;
        them.request();
        them.next();
        them.next();
        them.event(bcdc::kSetSsidEvent, status, {});
        them.board.delay(1000000);
        them.supplicant.look();
        CHECK(them.supplicant.exchangeWaiting() == (status == bcdc::kStatusSuccess));
    }
}

TEST(only_access_points_with_the_right_security_are_tried)
{
    // One name for an old and a new access point: the list says WPA3, WPA2, WPA3, and one that no scan had
    const std::vector<uint8_t> psk = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
    std::vector<uint8_t> sae = psk;
    sae[19] = 8, sae[20] = 0xc0;
    const uint8_t key[32] = { 1 };
    const auto taken = [&](bool scanned3, uint8_t may, bool coreAsksWPA3, unsigned tries) {
        Alone us;
        std::vector<uint8_t> list(48 + 4 * 8, 0);
        list[0] = 4, list[42] = 4;
        memcpy(&list[4], "Name", 4);
        for (uint8_t i = 0; i < 4; i++) {
            const uint8_t address[6] = { 2, 0, 0, 0, 9, i };
            list[48 + 2 * i] = uint8_t(36 + i), list[49 + 2 * i] = 0xd0;
            memcpy(&list[48 + 8 + 6 * i], address, 6);
            if (i < 3 && (i == 1 || scanned3)) {
                us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(address, i == 1 ? psk : sae));
            }
        }
        std::vector<unsigned> numbers;
        for (unsigned i = 0; i < tries; i++) {
            for (const std::vector<uint8_t> &each : { setIoctl(165, { uint8_t(coreAsksWPA3 ? 0 : 0x80), 0, uint8_t(coreAsksWPA3 ? 4 : 0), 0 }), setVar("wsec_info", bothKeys(key, "password")),
                     setVar("wsec_info", allowed(may)) }) {
                us.supplicant.noteCommand(each.data(), each.size());
            }
            uint8_t out[256];
            std::vector<uint8_t> once = setIoctl(bcdc::kSetSsid, list), again = once;
            us.supplicant.choose(once.data(), once.size(), true);
            us.supplicant.joinCommand(0, { once.data(), once.size() }, out, sizeof(out), 1);
            us.supplicant.choose(again.data(), again.size(), false); // the same command, after our own ones
            CHECK(once == again && once[16 + 42] == 1);
            numbers.push_back(once[16 + 50 + 5]);
            CHECK(once[16 + 48] == 36 + numbers.back());
        }
        return std::pair(numbers, us.supplicant.sae());
    };
    using Result = std::pair<std::vector<unsigned>, bool>;
    CHECK(taken(true, kBoth, true, 4) == Result({ 0, 2, 0, 2 }, true));
    CHECK(taken(true, kOnlyWPA2, false, 3) == Result({ 1, 1, 1 }, false));
    CHECK(taken(false, kBoth, true, 3) == Result({ 1, 1, 1 }, false));           // only the one with WPA2 was heard
    CHECK(taken(false, kOnlyWPA3, true, 5) == Result({ 0, 1, 2, 3, 0 }, true)); // none is known to have WPA3: all in turn
}

TEST(the_first_scan_results_say_what_the_chip_takes_for_noise)
{
    logged.clear();
    Bus bus;
    for (int i = 0; i < 5; i++) {
        scanFor(bus);
    }
    const auto said = std::count_if(logged.begin(), logged.end(), [](const std::string &each) { return each.find("scan: ") == 0; });
    CHECK(said == 6 && wasLogged("scan: a network on channel 40 with -58 dBm, noise 0 dBm, signal to noise 0"));
}

TEST(nothing_of_a_join_is_lost_when_the_chip_takes_no_more_for_a_moment)
{
    const auto joined = [](unsigned stingy, unsigned network) {
        Bus bus;
        bus.port.stingy = stingy;
        if (ChipModel::kNetworks[network].security == ChipModel::Network::Security::wpa3) {
            joinWPA3(bus);
        } else {
            scanFor(bus);
            giveKey(bus, false);
            bus.command(setIoctl(bcdc::kSetSsid, joinList({ 1, network })));
        }
        bus.step(300);
        CHECK(works(bus, network));
        std::vector<std::string> names;
        for (const auto &each : bus.port.sent) {
            if (each.first != "counters" && each.first != "#135") { // by the clock, not by the join
                names.push_back(each.first);
            }
        }
        return names;
    };
    for (const unsigned network : { 1u, 2u }) {
        const auto usual = joined(0, network);
        CHECK(usual.size() > 5);
        for (const unsigned stingy : { 1u, 2u, 7u }) {
            CHECK(joined(stingy, network) == usual); // each once, in the same order
        }
    }
    // What waits when the chip is given up does not go to the next one: it may be a key
    Bus bus;
    joinWPA3(bus);
    bus.port.sent.clear();
    bus.port.stingy = 1000;
    bus.command(setIoctl(bcdc::kSetSsid, { 4, 0, 0, 0, 'N', 'a', 'm', 'e' }), false);
    bus.step(5);
    bus.exchange.drop();
    bus.port.stingy = 0;
    bus.exchange.setPort(&bus.port);
    bus.step(20);
    CHECK(bus.port.sent.empty());
}

TEST(the_core_gets_the_noise_that_the_chip_leaves_out)
{
    Bus bus;
    std::vector<std::vector<uint8_t>> results;
    bus.heard = [&](const std::vector<uint8_t> &event) {
        if (const size_t start = 4 + size_t(event[3]) * 4 + 24; cyw::loadBig32(&event[start + 4]) == bcdc::kEscanResult && cyw::loadBig32(&event[start + 8]) == bcdc::kStatusPartial) {
            results.emplace_back(event.begin() + long(start + bcdc::kEventMessage + 12), event.end());
        }
    };
    const auto scanInto = [](Bus &of) {
        std::vector<uint8_t> parameters(8 + 64);
        parameters[0] = 1, parameters[4] = 1;
        CHECK(of.command(setVar("escan", parameters)) == 0);
        of.step(20);
    };
    const auto scan = [&] {
        results.clear();
        scanInto(bus);
        CHECK(!results.empty());
        return results;
    };
    const auto questions = [&] {
        return std::count_if(bus.port.sent.begin(), bus.port.sent.end(), [](const auto &each) { return each.first == "#135"; });
    };
    const auto all = [](const std::vector<std::vector<uint8_t>> &of, bool filled) {
        for (const auto &each : of) {
            const int rssi = int16_t(cyw::load16(&each[78]));
            CHECK(int8_t(each[80]) == (filled ? -91 : 0) && int16_t(cyw::load16(&each[124])) == (filled ? rssi + 91 : 0));
        }
    };
    bus.port.sent.clear();
    all(scan(), false); // not known yet: nothing is made up
    CHECK(questions() == 1);
    const auto before = bus.port.sent.size();
    all(scan(), true);
    CHECK(questions() == 1 && bus.port.sent.size() > before); // what is known is new enough
    bus.board.patience = 120000000;
    bus.board.delay(61000000);
    all(scan(), true);
    CHECK(questions() == 2);
    for (const int32_t nonsense : { 0, 5, -128, -1000 }) { // the last good one stays
        bus.chip.phyNoise = nonsense;
        bus.board.patience += 70000000;
        bus.board.delay(61000000);
        scan();
        all(scan(), true);
    }
    // A chip that does not tell it: as without us, and it is not asked in each scan
    Bus mute;
    mute.port.refuses = "#135";
    mute.port.sent.clear();
    mute.heard = bus.heard;
    results.clear();
    for (int i = 0; i < 3; i++) {
        scanInto(mute);
    }
    all(results, false);
    CHECK(std::count_if(mute.port.sent.begin(), mute.port.sent.end(), [](const auto &each) { return each.first == "#135"; }) == 1);
}

TEST(only_a_whole_scan_result_without_noise_is_changed)
{
    std::vector<uint8_t> event(4 + 24 + bcdc::kEventMessage + 12 + 128);
    const size_t start = 28 + bcdc::kEventMessage + 12;
    event[0] = 2 << 4, event[4 + 12] = 0x88, event[4 + 13] = 0x6c;
    const auto is = [&](uint8_t type, uint8_t status) { event[28 + 7] = type, event[28 + 11] = status; };
    is(69, 8);
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    if (!commands::readEvent(event.data(), event.size(), type, status, flags)) { // the head as the chip makes it
        const uint8_t head[] = { 0x80, 0x01, 0, 0, 0, 0x00, 0x10, 0x18, 0, 1 };
        memcpy(&event[18], head, sizeof(head));
    }
    CHECK(commands::readEvent(event.data(), event.size(), type, status, flags) && type == 69 && status == 8);
    CHECK(commands::resultWithoutNoise(event.data(), event.size()) == start);
    CHECK(commands::resultWithoutNoise(event.data(), start + 126) == start && commands::resultWithoutNoise(event.data(), start + 125) == 0);
    is(69, 0);
    CHECK(commands::resultWithoutNoise(event.data(), event.size()) == 0);
    is(16, 8);
    CHECK(commands::resultWithoutNoise(event.data(), event.size()) == 0);
    is(69, 8), event[start + 80] = uint8_t(-90);
    CHECK(commands::resultWithoutNoise(event.data(), event.size()) == 0);
}

TEST(a_list_of_access_points_is_not_read_past_its_end)
{
    const std::vector<uint8_t> whole = setIoctl(bcdc::kSetSsid, joinList({ 1, ChipModel::kSecondWPA2, 1 }));
    Alone us;
    for (size_t length = 0; length <= whole.size(); length++) {
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[length]);
        std::copy(whole.begin(), whole.begin() + long(length), exact.get());
        us.supplicant.choose(exact.get(), length, true);
        CHECK(length == whole.size() || std::equal(exact.get(), exact.get() + length, whole.begin()));
    }
    for (const auto &[at, value] : { std::pair<size_t, uint8_t> { 42, 0 }, { 42, 4 }, { 43, 1 }, { 44, 1 } }) { // no access points, more than there are, channels as well
        std::vector<uint8_t> other = whole;
        other[16 + at] = value;
        const std::vector<uint8_t> before = other;
        us.supplicant.choose(other.data(), other.size(), true);
        CHECK(other == before);
    }
}

TEST(after_a_join_that_got_us_in_the_first_access_point_is_taken_again)
{
    Bus bus;
    bus.chip.show(ChipModel::kSecondWPA2);
    scanFor(bus);
    for (int i = 0; i < 3; i++) {
        giveKey(bus, false);
        bus.command(setIoctl(bcdc::kSetSsid, joinList({ 1, ChipModel::kSecondWPA2 })));
        bus.step(300);
        CHECK(works(bus, 1));
    }
    // Without a password there are no keys to tell: there the link does
    Alone open;
    for (const std::vector<uint8_t> &each : { setVar("sup_wpa", { 1, 0, 0, 0 }), setIoctl(165, { 0, 0, 0, 0 }) }) { // the core sets both so
        open.supplicant.noteCommand(each.data(), each.size());
    }
    for (int i = 0; i < 3; i++) {
        std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, joinList({ 0, 1 }));
        open.supplicant.choose(join.data(), join.size(), true);
        CHECK(memcmp(&join[16 + 50], ChipModel::kNetworks[i < 2 ? 0 : 1].bssid, 6) == 0);
        std::vector<uint8_t> link = eventFrame(bcdc::kLink, 0, ChipModel::kNetworks[0].bssid, {});
        link[4 + 24 + 3] = i == 0 ? bcdc::kLinkUp : 0; // the second time it only goes down
        open.supplicant.noteEvent(link.data(), link.size());
    }
}

/// What counts is the list of this join: not another access point of that name, and not the list of the join before.
TEST(the_joins_own_list_decides_on_the_security)
{
    const std::vector<uint8_t> psk = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
    std::vector<uint8_t> sae = psk;
    sae[19] = 8, sae[20] = 0xc0;
    const uint8_t key[32] = { 1 }, other[6] = { 2, 0, 0, 0, 9, 1 };
    Alone us;
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(us.kThem, psk));
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(other, sae));
    const auto isSAE = [&](const uint8_t *address) {
        for (const std::vector<uint8_t> &each : { setIoctl(165, { 0, 0, 4, 0 }), setVar("wsec_info", bothKeys(key, "password")), setVar("wsec_info", allowed(kBoth)) }) {
            us.supplicant.noteCommand(each.data(), each.size());
        }
        std::vector<uint8_t> value(48 + (address != nullptr ? 8 : 0), 0);
        value[0] = 4;
        memcpy(&value[4], "Name", 4);
        if (address != nullptr) {
            value[42] = 1;
            memcpy(&value[50], address, 6);
        }
        std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, value);
        uint8_t out[256];
        us.supplicant.choose(join.data(), join.size(), true);
        us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
        return us.supplicant.sae();
    };
    CHECK(!isSAE(us.kThem) && isSAE(other) && !isSAE(us.kThem) && isSAE(nullptr)); // without a list by the name: there WPA3 goes first
}

TEST(an_access_point_that_refuses_for_ever_does_not_fill_the_log)
{
    Alone us;
    logged.clear();
    for (int i = 0; i < 500; i++) {
        us.event(bcdc::kAuth, 2, {});
    }
    CHECK(!logged.empty() && logged.size() <= 25);
}

#pragma mark - The radio in a join

TEST(each_joins_end_leaves_the_noise_and_the_counters_that_moved)
{
    logged.clear();
    Bus bus;
    bus.chip.show(ChipModel::kSecondWPA2);
    bus.chip.silence(1);
    scanFor(bus);
    for (int i = 0; i < 2; i++) {
        giveKey(bus, false);
        bus.command(setIoctl(bcdc::kSetSsid, joinList({ 1, ChipModel::kSecondWPA2 })));
        bus.step(300);
        bus.board.delay(300000);
        bus.step(20);
    }
    CHECK(wasLogged("radio: a join ended with status 1, noise -91 dBm; the chip's counters are read first, at"));
    CHECK(wasLogged("radio: a join ended with status 0, noise -91 dBm; the chip's counters moved in the last"));
    CHECK(works(bus, ChipModel::kSecondWPA2));
    std::vector<uint8_t> packet(60, 0);
    memset(packet.data(), 0xff, 6);
    memcpy(&packet[6], kUs, 6);
    OK(bus.exchange.transmit({ packet.data(), packet.size() }));
    // Many joins are all written, and a chip that starts again is read as a new one
    logged.clear();
    for (int i = 0; i < 60; i++) {
        giveKey(bus, false);
        bus.command(setIoctl(bcdc::kSetSsid, joinList({ 1 })));
        bus.step(60);
        bus.board.delay(300000);
        bus.step(20);
        if (i == 3) {
            bus.exchange.drop();
        }
    }
    const auto count = [](const char *part) { return std::count_if(logged.begin(), logged.end(), [&](const std::string &each) { return each.find(part) != std::string::npos; }); };
    CHECK(count("radio: a join ended") == 60 && count("are read first") == 1); // each join's end
    CHECK(count("radio: 4:") == 1); // the frames that went out in between, once
}

#pragma mark - What the real chip says when it wants the password exchange

TEST(a_request_is_a_start_unless_it_says_that_it_is_an_end)
{
    for (const auto &[flags, starts] : { std::pair<uint8_t, bool> { 0, true }, { 1, true }, { 2, false }, { 3, false }, { 4, false }, { 5, true } }) {
        logged.clear();
        Bus bus;
        bus.chip.requestFlags = flags;
        joinWPA3(bus);
        CHECK(joinedWPA3(bus) == starts && wasLogged("the password exchange begins") == starts && wasLogged("the chip ends the password exchange") == !starts);
    }
}

TEST(a_request_with_an_impossible_name_is_cut_as_brcmfmac_does)
{
    Alone us;
    std::vector<uint8_t> request(60, 'n');
    request[0] = request[1] = 0;
    memcpy(&request[2], us.kThem, 6);
    for (const uint32_t length : { 33u, 0x7fffffffu, 0xffffffffu }) {
        logged.clear();
        memcpy(&request[8], &length, 4);
        us.event(bcdc::kExtAuthRequest, 0, request);
        CHECK(wasLogged("the password exchange begins"));
    }
}

TEST(the_frames_go_out_on_the_channel_that_the_scan_found)
{
    const std::vector<uint8_t> sae = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0 };
    struct {
        uint16_t chanspec;
        uint8_t said, expected;
    } const all[] = { { 0xd02c, 44, 44 }, { 0xd02c, 0, 44 }, { 0xd02c, 48, 48 }, { 0xe12a, 40, 40 }, { 0xe22a, 0, 44 }, { 0xd82e, 0, 44 }, { 0x1006, 0, 6 } }; // 20, 80 (around 42) and 40 MHz (around 46)
    for (const auto &each : all) {
        logged.clear();
        Alone us;
        std::vector<uint8_t> result = scanned(us.kThem, sae);
        memcpy(&result[12 + 72], &each.chanspec, 2);
        result[12 + 88] = each.said;
        us.event(bcdc::kEscanResult, bcdc::kStatusPartial, result);
        us.request();
        const auto [name, frame] = us.next();
        CHECK(name == "mgmt_frame" && cyw::load16(&frame[12]) == each.expected && wasLogged("scan: a network on channel " + std::to_string(each.expected) + " with"));
    }
    // An access point that no scan had: the chip is asked, and if it does not know either, there is no exchange, and it hears so
    Alone us;
    us.request();
    CHECK(us.next(bcdc::kUnsupported).first == "#29" && wasLogged("does not say its channel"));
    const auto end = us.next();
    CHECK(end.first == "auth_status" && end.second[0] == 3 && !us.supplicant.exchangeWaiting());
}

namespace {
/// A scan result of a network with the name of the model's network `n`, from another address.
std::vector<uint8_t> beacon(unsigned n, const uint8_t bssid[6], const std::vector<uint8_t> &elements)
{
    std::vector<uint8_t> r = scanned(bssid, elements);
    const std::string name = ChipModel::kNetworks[n].name;
    r[12 + 18] = uint8_t(name.size());
    memcpy(&r[12 + 19], name.data(), name.size());
    return eventFrame(bcdc::kEscanResult, bcdc::kStatusPartial, bssid, r);
}
const uint8_t kStranger[6] = { 2, 0, 0, 0, 7, 7 };
/// The first frame of the password exchange, with mgmt_frame's 32 bytes in front.
std::vector<uint8_t> commitOf(const Bus &bus)
{
    const auto commit = std::find_if(bus.port.sent.begin(), bus.port.sent.end(), [](const auto &each) { return each.first == "mgmt_frame"; });
    return commit == bus.port.sent.end() ? std::vector<uint8_t>(64, 0xee) : commit->second;
}
} // namespace

TEST(the_group_cipher_is_the_chosen_access_points)
{
    for (const bool stranger : { false, true }) {
        Bus bus;
        scanFor(bus);
        if (stranger) {
            bus.port.held = beacon(1, kStranger, { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 2, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 });
            bus.port.late = 0;
            bus.step(1);
            bus.port.late = 0;
        }
        giveKey(bus, false);
        bus.port.sent.clear();
        bus.command(setIoctl(bcdc::kSetSsid, joinList({ 1 })));
        bus.step(300);
        const std::vector<uint8_t> sent = joinOf(bus.port), element = lastOf(bus.port, "wpaie");
        CHECK(addressOf(sent) == std::vector<uint8_t>(ChipModel::kNetworks[1].bssid, ChipModel::kNetworks[1].bssid + 6));
        CHECK(element[7] == 4);
    }
}

TEST(the_way_to_the_element_is_the_chosen_access_points)
{
    for (const bool stranger : { false, true }) {
        Bus bus;
        bus.chip.element = ChipModel::Element::hunting;
        scanFor(bus);
        if (stranger) {
            bus.port.held = beacon(2, kStranger, { 1, 2, 0x8c, 0xfb, 48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6 });
            bus.port.late = 0;
            bus.step(1);
            bus.port.late = 0;
        }
        giveKey(bus, true);
        bus.port.sent.clear();
        bus.command(setIoctl(bcdc::kSetSsid, joinList({ 2 })));
        bus.step(300);
        const std::vector<uint8_t> sent = joinOf(bus.port);
        CHECK(addressOf(sent) == std::vector<uint8_t>(ChipModel::kNetworks[2].bssid, ChipModel::kNetworks[2].bssid + 6));
        CHECK(lastOf(bus.port, "extsae_pwe")[0] == (stranger ? 2 : 0)); // the firmware may roam to that one
        CHECK(commitOf(bus)[32 + 4] == 0 && works(bus, 2));
    }
}

/// Some access points offer both ways to the password's element and refuse a client that says it can do the newer one (hash to element) and uses the older.
TEST(each_way_to_the_element_is_joined_whatever_the_firmware_says)
{
    using Element = ChipModel::Element;
    for (const Element element : { Element::hunting, Element::either, Element::hash }) {
        for (const int32_t own : { 0, 1, 2, -1 }) { // -1: it does not say
            for (int turn = 0; turn < 8; turn++) {
                logged.clear();
                Bus bus;
                const bool hash = element != Element::hunting;
                bus.chip.element = element;
                bus.chip.firmwaresWay = own;
                bus.chip.wantsToken = turn % 2 != 0;
                bus.chip.altered = ChipModel::Altered(turn / 2);
                joinWPA3(bus);
                CHECK(joinedWPA3(bus) && bus.supplicant.exchanges == 1 && commitOf(bus)[32 + 4] == (hash ? 126 : 0));
                CHECK(lastOf(bus.port, "extsae_pwe")[0] == (!hash ? 0 : own < 0 ? 2 : own));
                const std::vector<uint8_t> said = lastOf(bus.port, "wpaie");
                CHECK(said.size() == (hash ? 31 : 28) && (!hash || (said[28] == 244 && said[29] == 1 && said[30] == 0x20)));
                CHECK(wasLogged(hash ? "begins, by hash-to-element" : "begins, by hunting and pecking"));
                joinWPA3(bus); // what we set must not be taken for the firmware's own way
                CHECK(joinedWPA3(bus) && lastOf(bus.port, "extsae_pwe")[0] == (!hash ? 0 : own < 0 ? 2 : own));
            }
        }
    }
}

TEST(after_an_older_network_the_newer_way_gets_the_firmwares_setting_back)
{
    Bus bus;
    bus.chip.firmwaresWay = 1;
    for (const ChipModel::Element element : { ChipModel::Element::hunting, ChipModel::Element::either, ChipModel::Element::hunting, ChipModel::Element::hash }) {
        bus.chip.element = element;
        joinWPA3(bus);
        CHECK(joinedWPA3(bus) && lastOf(bus.port, "extsae_pwe")[0] == (element == ChipModel::Element::hunting ? 0 : 1));
    }
}

TEST(what_is_said_of_the_newer_way_is_read_with_care)
{
    const std::vector<uint8_t> rsn = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0 };
    const auto lengthFor = [](Alone &us, const uint8_t *address) { // of our element, which says it or not
        std::vector<uint8_t> value(48);
        value[0] = 4;
        memcpy(&value[4], "Name", 4);
        memcpy(&value[36], address, 6);
        const std::vector<uint8_t> join = setIoctl(bcdc::kSetSsid, value);
        uint8_t out[1024];
        return us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1) - 16 - 6;
    };
    const auto with = [&](std::vector<uint8_t> before, const std::vector<uint8_t> &after) {
        before.insert(before.end(), rsn.begin(), rsn.end());
        before.insert(before.end(), after.begin(), after.end());
        return before;
    };
    Alone empty; // RSNX without a byte: the next element's number is not its content
    empty.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(Alone::kThem, with({ 244, 0 }, {})));
    CHECK(lengthFor(empty, Alone::kThem) == 28);

    Alone nameless; // the one chosen counts, also if its name has not been heard
    std::vector<uint8_t> hidden = scanned(Alone::kThem, with({}, { 244, 1, 0x20 }));
    hidden[12 + 18] = 0;
    nameless.event(bcdc::kEscanResult, bcdc::kStatusPartial, hidden);
    CHECK(lengthFor(nameless, Alone::kThem) == 31 && lengthFor(nameless, kStranger) == 28);

    Alone roams; // an access point that was in no scan: as the others of its network
    roams.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(kStranger, with({}, { 244, 1, 0x20 })));
    CHECK(lengthFor(roams, kStranger) == 31);
    roams.request();
    std::pair<std::string, std::vector<uint8_t>> frame = roams.next();
    if (frame.first == "#29") {
        frame = roams.next();
    }
    CHECK(frame.first == "mgmt_frame" && frame.second[32 + 4] == 126);

    Alone after; // the same after an access point that knows only the older way: nothing of it stays
    after.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(Alone::kThem, with({}, {})));
    after.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(kStranger, with({}, { 244, 1, 0x20 })));
    CHECK(lengthFor(after, Alone::kThem) == 31); // for the whole network, as the firmware may roam
    for (const bool known : { true, false }) {
        const uint8_t unseen[6] = { 2, 0, 0, 0, 7, 9 };
        after.request(1, known ? Alone::kThem : unseen);
        for (frame = after.next(); frame.first == "#29";) {
            frame = after.next();
        }
        CHECK(frame.first == "mgmt_frame" && frame.second[32 + 4] == (known ? 0 : 126));
    }
}

/// Somebody in between takes the word about hash-to-element out of the beacon. The access point does not let us in that way, and the next scan mends it.
TEST(a_beacon_without_the_newer_way_does_not_get_us_in_by_the_older)
{
    logged.clear();
    Bus bus;
    scanFor(bus);
    std::vector<uint8_t> plain = { 1, 1, 0x8c, 48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6 };
    bus.port.held = beacon(2, ChipModel::kNetworks[2].bssid, plain);
    bus.port.late = 0;
    bus.step(1);
    bus.port.late = 0;
    giveKey(bus, true);
    bus.port.sent.clear();
    bus.command(setIoctl(bcdc::kSetSsid, joinList({ 2 })));
    bus.step(300);
    CHECK(commitOf(bus)[32 + 4] == 0 && bus.chip.joined() == nullptr && bus.supplicant.handshakes == 0);
    CHECK(bus.coreEvents.back() == bcdc::kSetSsidEvent && bus.coreStatuses.back() == bcdc::kStatusFail);
    joinWPA3(bus);
    CHECK(joinedWPA3(bus) && commitOf(bus)[32 + 4] == 126);
}

/// Each event whose contents are read here, cut at each length, in memory that ends there; and with a length that promises more.
TEST(no_event_is_read_past_its_end)
{
    std::vector<uint8_t> request(60), received(40 + 104), number = { 1, 0, 0, 0 };
    memcpy(&request[2], Alone::kThem, 6);
    request[8] = 4;
    memcpy(&request[12], "Name", 4);
    received[40] = 3, received[42] = 1, received[46] = 19;
    const std::vector<uint8_t> result = scanned(Alone::kThem, { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0 });
    const std::pair<uint32_t, std::vector<uint8_t>> all[] = { { bcdc::kEscanResult, result }, { bcdc::kExtAuthRequest, request }, { bcdc::kExtAuthFrame, received }, { bcdc::kFrameSent, number } };
    for (const auto &[type, data] : all) {
        for (size_t length = 0; length <= data.size(); length++) {
            Alone us;
            us.request(); // so that frames and their confirmations are waited for
            us.next(), us.next();
            const std::vector<uint8_t> cut(data.begin(), data.begin() + long(length));
            us.event(type, type == bcdc::kEscanResult ? bcdc::kStatusPartial : 0, cut);
            // The same, promising more than there is
            std::vector<uint8_t> frame = eventFrame(type, type == bcdc::kEscanResult ? bcdc::kStatusPartial : 0, Alone::kThem, cut);
            const uint8_t head[] = { 0x80, 0x01, 0, 0, 0, 0x00, 0x10, 0x18, 0, 1 };
            memcpy(&frame[18], head, sizeof(head));
            for (const uint32_t more : { 1u, 0x10000u, 0xffffffffu - uint32_t(length) }) {
                const uint32_t promised = uint32_t(length) + more;
                for (unsigned i = 0; i < 4; i++) {
                    frame[bcdc::kEventStart + 20 + i] = uint8_t(promised >> (24 - 8 * i));
                }
                const std::unique_ptr<uint8_t[]> exact(new uint8_t[frame.size()]);
                std::copy(frame.begin(), frame.end(), exact.get());
                CHECK(!commands::soundEvent(exact.get(), frame.size())); // where the chip's frames come in
                us.supplicant.noteEvent(exact.get(), frame.size());      // and where they are read
            }
        }
    }
}

TEST(the_chosen_access_point_decides_whatever_the_others_have)
{
    const uint8_t other[6] = { 2, 0, 0x5e, 0, 0, 8 };
    const auto elements = [](uint8_t rate, uint8_t group, uint8_t method) {
        return std::vector<uint8_t>{ 1, 2, 0x8c, rate, 48, 20, 1, 0, 0x00, 0x0f, 0xac, group, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, method, uint8_t(method == 8 ? 0xc0 : 0), 0 };
    };
    const auto joinTo = [](const uint8_t *address) {
        std::vector<uint8_t> value(48);
        value[0] = 4;
        memcpy(&value[4], "Name", 4);
        memcpy(&value[36], address, 6);
        return setIoctl(bcdc::kSetSsid, value);
    };
    const uint8_t any[6] = { 255, 255, 255, 255, 255, 255 };
    uint8_t out[1024];
    {
        Bus bus; // WPA2: one with TKIP for all, one with CCMP
        giveKey(bus, false);
        Supplicant &us = const_cast<Supplicant &>(bus.supplicant);
        for (const auto &[who, group] : { std::pair<const uint8_t *, uint8_t>{ Alone::kThem, 2 }, { other, 4 } }) {
            const std::vector<uint8_t> event = eventFrame(bcdc::kEscanResult, bcdc::kStatusPartial, who, scanned(who, elements(0x8b, group, 2)));
            us.noteEvent(event.data(), event.size());
        }
        for (const auto &[who, group] : { std::pair<const uint8_t *, uint8_t>{ Alone::kThem, 2 }, { other, 4 }, { any, 4 } }) {
            const std::vector<uint8_t> join = joinTo(who);
            CHECK(us.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1) == 16 + 6 + 22 && out[16 + 6 + 7] == group);
        }
    }
    Alone us; // WPA3: one can do hash-to-element, and the firmware may roam to it
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(Alone::kThem, elements(0xfb, 4, 8)));
    us.event(bcdc::kEscanResult, bcdc::kStatusPartial, scanned(other, elements(0x8b, 4, 8)));
    for (const auto &[who, way] : { std::pair<const uint8_t *, uint8_t>{ Alone::kThem, 2 }, { other, 2 }, { any, 2 } }) {
        const std::vector<uint8_t> join = joinTo(who);
        us.supplicant.joinCommand(0, { join.data(), join.size() }, out, sizeof(out), 1);
        CHECK(us.supplicant.joinCommand(3, { join.data(), join.size() }, out, sizeof(out), 1) == 16 + 11 + 4 && out[16 + 11] == way);
    }
    us.request(); // roaming to the one that takes nothing else, though the join was to another
    std::pair<std::string, std::vector<uint8_t>> frame = us.next();
    if (frame.first == "#29") {
        frame = us.next();
    }
    CHECK(frame.first == "mgmt_frame" && frame.second[32 + 4] == 126);
}

#pragma mark - Leaving and joining as the core orders it

namespace {

/// A link on 2.4 GHz: the model's open network, on channel 6. `found`: it was searched for already.
void joinLow(Bus &bus, bool found = false)
{
    const std::string name = ChipModel::kNetworks[0].name;
    if (!found) {
        scanFor(bus);
    }
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { 0, 0, 0, 0 }));
    std::vector<uint8_t> ssid(4 + 32, 0);
    ssid[0] = uint8_t(name.size());
    memcpy(&ssid[4], name.data(), name.size());
    bus.command(setIoctl(bcdc::kSetSsid, ssid));
    bus.step(300);
    CHECK(bus.chip.joinedNumber() == 0 && (ChipModel::kNetworks[0].chanspec & 0xc000) == 0);
}

std::vector<uint8_t> leaveOrder() { return setIoctl(bcdc::kDisassociate, { 0, 0, 0, 0 }); }

long linesWith(const std::string &what)
{
    return std::count_if(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(what) != std::string::npos; });
}

/// What the chip says of its link from here on, as the core hears it: the last word of one that is up, and of one that has ended. Until the next search.
void hearLink(Bus &bus, std::vector<uint8_t> &up, std::vector<uint8_t> &down)
{
    bus.heard = [&](const std::vector<uint8_t> &frame) {
        uint32_t type = 0, status = 0;
        uint16_t flags = 0;
        if (commands::readEvent(frame.data(), frame.size(), type, status, flags) && type == bcdc::kLink) {
            ((flags & bcdc::kLinkUp) != 0 ? up : down) = frame;
        }
    };
}

/// The chip says it once more, and the Exchange hears it in this step.
void sayAgain(Bus &bus, const std::vector<uint8_t> &words)
{
    CHECK(!words.empty() && bus.port.held.empty());
    bus.port.held = words;
    bus.port.late = 0;
    bus.step(1);
    bus.port.late = 0;
    CHECK(bus.port.held.empty());
}

} // namespace

#pragma mark - The chip starts anew just after a join on 5 GHz

using cyw::FreshStart;

namespace {

constexpr uint64_t s = 1000000;
constexpr uint32_t lowBand = 0x1006, highBand = 0xd024;
const uint8_t kHome[] = { 'H', 'o', 'm', 'e' }, kElse[] = { 'H', 'o', 'm', 'f' };

/// The rule with a clock that is written here, not taken from the class.
struct Rule : FreshStart {
    void up(uint64_t at, uint32_t to, bool order = true, const uint8_t *name = kHome, size_t length = 4)
    {
        ordered(order);
        link(true, at, name, length);
        CHECK(asks() && gigahertz() == 0 && !wonders() && !due(at + 50 * s)); // nothing before the chip has said where it is
        band(to, false);
        CHECK(!asks() && gigahertz() == (to == highBand ? 5 : 2));
    }
    void down(uint64_t at) { link(false, at, nullptr, 0); CHECK(!asks() && gigahertz() == 0 && !wonders()); }
    /// 2.4 GHz for so long, up to `at`, and then 5 GHz with Bluetooth on.
    void change(uint64_t at, uint64_t stay = 6 * s, bool order = true, uint32_t onMS = 0)
    {
        up(at - stay, lowBand);
        down(at);
        up(at, highBand, order);
        if (wonders()) {
            bluetooth(onMS, at);
            CHECK(!wonders());
        }
    }
};

} // namespace

TEST(a_link_may_be_slow_after_five_seconds_on_2_4_ghz_with_bluetooth)
{
    {
        Rule rule;
        CHECK(!rule.on() && !rule.slow());
        rule.up(s, highBand);
        CHECK(!rule.wonders() && !rule.slow());
        rule.change(100 * s, 5 * s - 1);
        CHECK(!rule.slow());
        rule.up(101 * s, lowBand); // two stays count together, and 5 GHz between them not
        rule.down(101 * s + 1);
        CHECK(rule.stayUS(900 * s) == 5 * s && !rule.slow());
        rule.up(200 * s, highBand, false); // also if the chip changes by itself
        CHECK(rule.wonders());
        rule.bluetooth(0, 200 * s);
        CHECK(rule.slow() && !rule.wonders() && !rule.watches() && !rule.due(203 * s)); // told, although the switch is off
        rule.up(300 * s, lowBand);
        CHECK(rule.slow()); // the chip keeps the state
        rule.up(400 * s, highBand);
        CHECK(rule.slow() && !rule.wonders());
        rule.halted();
        CHECK(!rule.slow() && rule.gigahertz() == 0 && rule.stayUS(900 * s) == 0);
    }
    const auto slow = [](uint32_t onMS) { Rule rule; rule.change(100 * s, 6 * s, true, onMS); return rule.slow(); };
    CHECK(slow(0) && slow(6000) && !slow(6001) && !slow(FreshStart::kNever)); // on at the beginning of the stay only; before it only; never
    {
        Rule two; // on in the first of two stays only: that counts
        two.up(s, lowBand);
        two.down(4 * s);
        two.up(100 * s, lowBand);
        two.down(103 * s);
        two.up(103 * s, highBand);
        two.bluetooth(100 * 1000, 103 * s);
        CHECK(two.slow());
    }
    Rule rule;
    rule.change(100 * s, 6 * s, true, FreshStart::kNever);
    CHECK(!rule.slow());
    rule.down(110 * s), rule.up(120 * s, highBand);
    CHECK(rule.wonders()); // asked for each link anew
    rule.link(true, 130 * s, kHome, 4);
    rule.band(0, true); // the chip does not tell: no guess, and not asked again
    CHECK(!rule.asks() && !rule.wonders() && rule.gigahertz() == 0);
}

TEST(the_switch_restarts_once_for_each_stay)
{
    Rule rule;
    rule.set(true);
    rule.change(100 * s, 5 * s);
    CHECK(rule.watches() && !rule.due(103 * s - 1) && rule.due(103 * s) && !rule.late(108 * s - 1) && rule.late(108 * s) && rule.linkedUS(103 * s) == 3 * s);
    rule.again(103 * s);
    CHECK(!rule.due(103 * s + s / 2 - 1) && rule.due(103 * s + s / 2));
    rule.set(false);
    CHECK(!rule.watches() && !rule.due(104 * s));
    rule.set(true);
    CHECK(rule.due(104 * s));
    rule.link(true, 104 * s, kHome, 4); // told once more: from here on
    rule.band(highBand, false);
    CHECK(!rule.due(107 * s - 1) && rule.due(107 * s));
    rule.judged();
    CHECK(!rule.watches() && !rule.due(107 * s)); // once
    rule.change(200 * s, 6 * s, false); // the chip changes by itself, without an order
    CHECK(rule.slow() && !rule.due(204 * s));
    rule.up(300 * s, lowBand); // ordered on 5 GHz, but the chip is on 2.4: what comes after it is its own change
    rule.link(true, 310 * s, kHome, 4);
    rule.band(highBand, false);
    CHECK(!rule.due(314 * s));
    rule.change(400 * s);
    rule.down(402 * s); // the link is gone before its time
    CHECK(!rule.due(404 * s));
    rule.change(500 * s);
    rule.halted();
    CHECK(rule.on() && !rule.due(504 * s));
    rule.up(510 * s, highBand); // the same network after the start
    CHECK(!rule.wonders() && !rule.due(514 * s));
}

TEST(nobody_is_cut_off_who_uses_the_network_in_earnest)
{
    Rule rule;
    rule.set(true);
    rule.change(100 * s);
    CHECK(rule.quiet(FreshStart::kNever) && rule.quiet(5000) && !rule.quiet(4999) && !rule.quiet(0));
    rule.traffic(700000000, 100 * s); // what went before does not count
    CHECK(rule.quiet(5000));
    rule.traffic(700250000, 101 * s);
    CHECK(rule.quiet(5000)); // 250 kB in a second: just not yet
    rule.traffic(702000000, 101 * s + s / 2); // within the second: not looked at
    CHECK(rule.quiet(5000));
    rule.traffic(702000000, 102 * s);
    CHECK(!rule.quiet(5000));
    rule.traffic(702400000, 104 * s); // 200 kB a second, over two
    CHECK(rule.quiet(5000));
    rule.traffic(712400000, 105 * s);
    CHECK(!rule.quiet(5000));
    rule.link(true, 106 * s, kHome, 4);
    CHECK(rule.quiet(5000));
}

TEST(the_switch_goes_off_after_two_restarts_without_coming_back)
{
    using Back = FreshStart::Back;
    uint64_t at = 1000 * s;
    Rule rule;
    rule.set(true);
    const auto restart = [&](const uint8_t *name, bool asked = false, size_t length = 4) { // name: that comes after it; nullptr: none
        CHECK(!rule.awaited());
        at += 100 * s;
        rule.restarts(at, kHome, 4, asked);
        rule.halted();
        CHECK(rule.awaited() && rule.came(at + 60 * s - 1) == Back::waits);
        if (name != nullptr) {
            rule.link(true, at + 7 * s, name, length);
        }
        const Back back = rule.came(at + (name != nullptr ? 7 : 60) * s);
        CHECK(!rule.awaited() && rule.came(at + 90 * s) == Back::waits); // told once
        return back;
    };
    CHECK(restart(kHome) == Back::same && restart(kElse) == Back::missed && rule.on());
    CHECK(restart(kHome) == Back::same && restart(nullptr) == Back::missed && rule.on()); // one that came back in between
    CHECK(restart(kHome, true) == Back::same); // so does one that was asked for
    CHECK(restart(kHome, false, 3) == Back::missed && rule.on());
    CHECK(restart(kElse, true) == Back::missed && restart(nullptr, true) == Back::missed && rule.on()); // asked for: these do not count
    CHECK(restart(kElse) == Back::missedAndOff && !rule.on());
    rule.set(true); // switched on again: from the beginning
    CHECK(restart(kElse, true) == Back::missed && restart(nullptr) == Back::missed && rule.on());
    rule.set(true); // it is on already: nothing is forgotten
    CHECK(restart(nullptr) == Back::missedAndOff && !rule.on());
    rule.restarts(at, kHome, 4, true);
    CHECK(!rule.mayAsk(at + 30 * s - 1) && rule.mayAsk(at + 30 * s));
    CHECK(Rule().mayAsk(0) && Rule().mayAsk(1));
}

TEST(both_halves_mean_the_same_call_for_the_devices_in_use)
{
    CHECK(strcmp(FreshStart::kUseCall, BluetoothUse::kCall) == 0 && FreshStart::kNever == BluetoothUse::kNever);
    CHECK(std::string(FreshStart::kBluetoothClass) == "InfineonCYW43455Bluetooth"); // the driver's class
}

namespace {

struct Joined { bool before, after; uint64_t linkUS, givenUpUS; }; // given up before the link, or after it; since the order

/// What the core sets before it joins number 1.
void setKey(Bus &bus)
{
    bus.command(setVar("cur_etheraddr", std::vector<uint8_t>(kUs, kUs + 6)));
    bus.command(setVar("sup_wpa", { 1, 0, 0, 0 }));
    bus.command(setVar("wpa_auth", { 0x80, 0, 0, 0 }));
    bus.command(setIoctl(bcdc::kSetWsecPmk, rightKey(0)));
}

/// Joined on 2.4 GHz for so many ms, then the core's leave, and its join on 5 GHz: whether and when the chip was given up.
Joined joinAfterStay(Bus &bus, unsigned stayMS, unsigned network = 1, const std::function<void()> &linked = nullptr)
{
    joinLow(bus);
    bus.step(stayMS);
    CHECK(bus.command(leaveOrder()) == 0);
    bus.step(50);
    if (network == 1) {
        setKey(bus);
    }
    bus.kept = setIoctl(bcdc::kSetSsid, joinList({ network }));
    const uint32_t both = uint32_t(bus.kept.size() - 16) << 16 | 4;
    memcpy(&bus.kept[4], &both, 4);
    bus.port.sent.clear();
    const uint64_t began = bus.board.now();
    CHECK(bus.exchange.command(&bus, { bus.kept.data(), bus.kept.size() }));
    Joined said = {};
    for (unsigned i = 0; i < 12000; i++) {
        if (bus.exchange.step() != kIOReturnSuccess) {
            (said.linkUS != 0 ? said.after : said.before) = true;
            said.givenUpUS = bus.board.now() - began;
            return said;
        }
        if (said.linkUS == 0 && bus.chip.joinedNumber() == network) {
            said.linkUS = bus.board.now() - began;
            if (linked) {
                linked();
            }
        }
        bus.board.delay(1000);
    }
    CHECK(said.linkUS != 0 && (network == 0 || works(bus, network)));
    return said;
}

} // namespace

namespace {

/// As the core after the chip was given up. Joins once more with the order kept, if there is one.
void startAgain(Bus &bus, bool joins = true)
{
    bus.chip.reset();
    const uint8_t address[6] = { 2, 0, 0x5e, 0x10, 0x9f, 0xfe };
    bus.chip.configure(address, "wl0: version test");
    bus.exchange.setPort(&bus.port);
    CHECK(bus.command(setIoctl(2, {})) == 0);
    if (joins) {
        setKey(bus);
        CHECK(bus.exchange.command(&bus, { bus.kept.data(), bus.kept.size() }));
        bus.step(300);
    }
}

/// How many steps, a ms apart, until the chip is given up; 3000: it is not.
unsigned stepsToTheEnd(Bus &bus)
{
    unsigned steps = 1;
    for (; steps < 3000 && bus.exchange.step() != kIOReturnAborted; steps++) {
        bus.board.delay(1000);
    }
    return steps;
}

} // namespace

TEST(the_chip_starts_anew_after_a_join_on_5_ghz_after_a_stay_on_2_4)
{
    CHECK((ChipModel::kNetworks[1].chanspec & 0xc000) == 0xc000);
    for (const bool on : { false, true }) {
        logged.clear();
        Bus bus;
        bus.board.useResult = kIOReturnSuccess, bus.board.useDevices = 2;
        bus.exchange.fresh.set(on);
        const Joined said = joinAfterStay(bus, 5000);
        const auto &counters = bus.exchange.counters();
        CHECK(!said.before && said.after == on); // the order itself always goes to the chip
        CHECK(counters.freshStarts == unsigned(on) && counters.freshLeft == 0);
        CHECK(linesWith("downloads may be slow until the chip starts anew") == 1 && linesWith("the chip starts anew; 2 Bluetooth devices are connected") == long(on));
        CHECK(bus.exchange.fresh.slow() == !on);
        CHECK(wasLogged("the chip is given up") == on && !wasLogged("does not work any more")); // on purpose is no fault
        if (!on) {
            CHECK(bus.exchange.fresh.gigahertz() == 5);
            continue;
        }
        const uint64_t after = said.givenUpUS - said.linkUS;
        CHECK(after >= 3000000 && after < 3050000);
        // The core starts the chip again, and macOS joins the same network: that link is left alone, although the switch is still on
        startAgain(bus);
        CHECK(linesWith("macOS is back on the same network") == 1);
        bus.step(12000);
        CHECK(works(bus, 1) && counters.freshStarts == 1 && counters.freshLeft == 0 && counters.freshAway == 0 && bus.exchange.fresh.on() && !bus.exchange.fresh.slow());
    }
}

TEST(the_chip_does_not_start_anew_without_need)
{
    const auto run = [](unsigned stayMS, IOReturn result, uint32_t soundMS, uint32_t onMS = 0, unsigned network = 1) {
        Bus bus;
        bus.exchange.fresh.set(true);
        bus.board.useResult = result, bus.board.useDevices = 1, bus.board.useSoundMS = soundMS, bus.board.useOnMS = onMS;
        const bool givenUp = joinAfterStay(bus, stayMS, network).after, slow = bus.exchange.fresh.slow();
        CHECK(bus.exchange.counters().freshLeft == (slow && !givenUp ? 1u : 0u)); // judged once, although the link stays
        CHECK(bus.board.useAsked <= 1 + 11); // for the link, and twice a second for 5 s
        return givenUp;
    };
    CHECK(!run(3000, kIOReturnSuccess, FreshStart::kNever));                       // too short a stay
    CHECK(!run(6000, kIOReturnSuccess, FreshStart::kNever, 0, 0));                 // back to 2.4 GHz
    CHECK(!run(6000, kIOReturnUnsupported, 0) && !run(6000, kIOReturnOffline, 0)); // no Bluetooth
    CHECK(!run(6000, kIOReturnSuccess, FreshStart::kNever, FreshStart::kNever) && !run(6000, kIOReturnSuccess, FreshStart::kNever, 9000));
    CHECK(run(6000, kIOReturnSuccess, FreshStart::kNever) && run(6000, kIOReturnSuccess, 5000) && run(6000, kIOReturnSuccess, 5000, 3000));
    CHECK(!run(6000, kIOReturnSuccess, 4999) && !run(6000, kIOReturnSuccess, 0));
}

/// Sound that ends in time is waited for; switched on in the middle of a link whose first seconds are over, it does not cut that.
TEST(the_restart_waits_for_silence_but_not_for_long)
{
    for (const unsigned wait : { 6900u, 7900u, 8100u }) {
        logged.clear();
        Bus bus;
        bus.board.useResult = kIOReturnSuccess;
        bus.exchange.fresh.set(true);
        const Joined said = joinAfterStay(bus, 6000, 1, [&] {
            bus.step(300); // the handshake, and the chip has said its channel
            bus.board.delay(1000 * (wait - 300));
        });
        CHECK(!said.before && said.after == (wait < 8000) && bus.exchange.counters().freshLeft == unsigned(wait > 8000));
        CHECK(linesWith("it was not quiet in time") == long(wait > 8000));
    }
    Bus bus;
    bus.board.useResult = kIOReturnSuccess, bus.board.useSoundMS = 0;
    bus.exchange.fresh.set(true);
    const Joined said = joinAfterStay(bus, 6000, 1, [&] {
        bus.step(4000);
        bus.board.useSoundMS = FreshStart::kNever;
    });
    CHECK(said.after && said.givenUpUS - said.linkUS >= 4000000 && said.givenUpUS - said.linkUS < 4700000);
}

/// During a join: the order goes to its end first, as long as that is quick; a chip that does not answer is given up after 2 s all the same.
TEST(a_restart_asked_for_waits_for_the_orders_under_way)
{
    for (const bool answers : { true, false }) {
        Bus bus;
        joinLow(bus);
        const std::vector<uint8_t> order = setVar("mpc", { 0, 0, 0, 0 });
        std::vector<uint8_t> kept[300];
        CHECK(bus.exchange.askRestart() == kIOReturnSuccess);
        const size_t before = bus.answers.size();
        unsigned steps = 0;
        for (; steps < 300; steps++) { // the core goes on giving orders, unless it is to be quiet
            kept[steps] = order;
            const uint32_t both = uint32_t(order.size() - 16) << 16 | 4;
            memcpy(&kept[steps][4], &both, 4);
            if (steps < (answers ? 3u : 300u) && !bus.exchange.working()) {
                CHECK(bus.exchange.command(&bus, { kept[steps].data(), kept[steps].size() }));
            }
            if (bus.exchange.step() == kIOReturnAborted) {
                break;
            }
            bus.board.delay(10000);
        }
        CHECK(bus.answers.size() > before && (answers ? steps < 20 : steps >= 195 && steps < 230));
    }
}

/// The computer sleeps, and the chip has no power: every order is refused at once, by the core's own thread. Awake again the first order stays without an answer, and that is how the core learns
/// that it has to start the chip. A restart of before the sleep is not held against anybody.
TEST(a_sleep_takes_the_chip_and_the_core_starts_it_again)
{
    for (const bool restarted : { false, true }) {
        logged.clear();
        Bus bus;
        bus.board.patience = 300000000;
        const auto &counters = bus.exchange.counters();
        joinLow(bus);
        if (restarted) {
            CHECK(bus.exchange.askRestart() == kIOReturnSuccess && stepsToTheEnd(bus) <= 5 && bus.exchange.fresh.awaited());
        }
        const std::vector<uint8_t> order = setVar("mpc", { 0, 0, 0, 0 });
        bus.exchange.drop(); // as the bus's stopChip()
        bus.exchange.setPort(nullptr);
        CHECK(bus.exchange.fresh.gigahertz() == 0 && !bus.exchange.fresh.slow());
        const size_t answers = bus.answers.size();
        bus.mayRefuse = true;
        for (unsigned i = 1; i <= 3; i++) {
            CHECK(bus.exchange.command(&bus, { order.data(), order.size() }) && !bus.exchange.stillWorks());
            CHECK(bus.exchange.step() == kIOReturnSuccess && bus.refused == i && !bus.exchange.working());
        }
        CHECK(bus.exchange.pause() == 0 && bus.exchange.askRestart() == kIOReturnNotReady); // nothing runs while it sleeps
        bus.exchange.wake();
        CHECK(bus.exchange.command(&bus, { order.data(), order.size() }) && !bus.exchange.stillWorks());
        CHECK(bus.exchange.step() == kIOReturnSuccess && bus.answers.size() == answers && bus.refused == 3);
        bus.mayRefuse = false;
        CHECK(!wasLogged("does not work any more"));
        startAgain(bus, false);
        bus.step(61000);
        CHECK(!bus.exchange.fresh.awaited() && counters.freshAway == 0 && !wasLogged("macOS did not come back"));
        joinLow(bus);
        bus.step(1000); // the chip is asked for its channel 0.5 s after a link
        CHECK(bus.exchange.fresh.gigahertz() == 2);
    }
}

/// macOS orders the chip to doze after each join. With the wish it is told to stay awake behind that, on 2.4 GHz only; without it nobody but macOS says anything about it.
using Awake = cyw::Exchange::Awake;
TEST(the_chip_stays_awake_on_2_4_ghz_only_and_only_on_a_wish)
{
    Bus bus;
    bus.board.patience = 300000000;
    const auto &counters = bus.exchange.counters();
    const auto doze = [&](uint8_t how) { return bus.command(setIoctl(bcdc::kSetPowerSaving, { how, 0, 0, 0 })); };
    const auto orders = [&] { // since the last call
        const unsigned count = bus.chip.dozeSets;
        bus.chip.dozeSets = 0;
        return count;
    };
    joinLow(bus);
    orders();
    CHECK(doze(0) == 0 && doze(0) == 0 && doze(2) == 0); // as macOS does it at a join
    bus.step(2000);
    CHECK(orders() == 3 && bus.chip.dozes == 2 && counters.dozes == cyw::Exchange::kNotAsked && bus.exchange.fresh.gigahertz() == 2);
    bus.exchange.awake = Awake::always;
    bus.step(50);
    CHECK(orders() == 1 && bus.chip.dozes == 0 && counters.dozes == 0 && wasLogged("on 2 GHz the chip stays awake now (0)"));
    CHECK(doze(2) == 0); // macOS hears that it was done, and so it was
    bus.step(50);
    CHECK(orders() == 2 && bus.chip.dozes == 0);
    CHECK(doze(0) == 0); // while macOS wants it awake there is nothing to add
    bus.step(50);
    CHECK(orders() == 1 && bus.chip.dozes == 0);
    CHECK(doze(2) == 0);
    bus.step(50);
    orders();
    bus.exchange.awake = Awake::no; // macOS's own order again
    bus.step(50);
    CHECK(orders() == 1 && bus.chip.dozes == 2 && counters.dozes == 2);
    bus.exchange.awake = Awake::always;
    bus.step(50);
    CHECK(bus.chip.dozes == 0);
    joinAfterStay(bus, 1000, 1, [&] { orders(); }); // to 5 GHz: macOS's order holds
    CHECK(doze(2) == 0);
    bus.step(2000);
    CHECK(orders() >= 1 && bus.chip.dozes == 2 && counters.dozes == 2 && bus.exchange.fresh.gigahertz() == 5);
    orders();
    bus.step(5000);
    CHECK(orders() == 0);
    joinLow(bus); // and back, before macOS has said anything about it: the chip is awake as soon as the band is known
    bus.step(2000);
    CHECK(bus.chip.dozes == 0 && counters.dozes == 0 && bus.exchange.fresh.gigahertz() == 2);
    bus.exchange.drop();
    CHECK(counters.dozes == cyw::Exchange::kNotAsked);
}

/// Awake in the pauses only: during a transfer macOS's order holds, and before the chip can doze after it (200 ms without a frame) it is told to stay awake.
TEST(the_chip_stays_awake_in_the_pauses_only)
{
    logged.clear();
    Bus bus;
    bus.board.patience = 300000000;
    const auto &counters = bus.exchange.counters();
    joinLow(bus);
    CHECK(bus.command(setIoctl(bcdc::kSetPowerSaving, { 2, 0, 0, 0 })) == 0);
    bus.exchange.awake = Awake::pauses;
    bus.step(1000);
    CHECK(bus.chip.dozes == 0 && counters.dozes == 0 && counters.dozeOrders == 1 && wasLogged("only in the pauses"));
    std::vector<uint8_t> packet(200, 0x55);
    const auto send = [&](unsigned times, unsigned apart) {
        for (unsigned i = 0; i < times; i++) {
            OK(bus.exchange.transmit({ packet.data(), packet.size() }));
            bus.step(apart);
        }
    };
    send(100, 1); // many, but not for long
    CHECK(bus.chip.dozes == 0 && counters.dozeOrders == 1);
    bus.step(100);
    send(1000, 5); // long, but not many: as a ping each 10 ms with its answers
    CHECK(bus.chip.dozes == 0 && counters.dozeOrders == 1);
    bus.step(100);
    send(450, 1); // not for long enough
    CHECK(bus.chip.dozes == 0 && counters.dozeOrders == 1);
    send(100, 1); // now it is
    CHECK(bus.chip.dozes == 2 && counters.dozeOrders == 2 && counters.dozes == 2);
    for (int i = 0; i < 20; i++) { // short stops within it
        send(80, 1);
        bus.step(40);
    }
    CHECK(bus.chip.dozes == 2 && counters.dozeOrders == 2);
    send(30, 40); // it dies away to a trickle
    CHECK(bus.chip.dozes == 0 && counters.dozeOrders == 3);
    send(1200, 1);
    CHECK(bus.chip.dozes == 2 && counters.dozeOrders == 4);
    bus.step(100);
    CHECK(bus.chip.dozes == 0 && counters.dozeOrders == 5); // long before the 200 ms are over
    bus.step(3000);
    CHECK(counters.dozeOrders == 5 && counters.dozes == 0);
    send(600, 1);
    CHECK(bus.chip.dozes == 2);
    CHECK(bus.command(setIoctl(bcdc::kSetPowerSaving, { 0, 0, 0, 0 })) == 0); // macOS itself wants it awake: then it is, in transfers too
    send(600, 1);
    CHECK(bus.chip.dozes == 0);
    CHECK(bus.command(setIoctl(bcdc::kSetPowerSaving, { 2, 0, 0, 0 })) == 0);
    bus.step(100);
    CHECK(bus.chip.dozes == 0);
    bus.exchange.awake = Awake::no;
    bus.step(50);
    CHECK(bus.chip.dozes == 2 && counters.dozes == 2);
}

TEST(the_chip_is_asked_how_warm_it_is_only_on_a_wish)
{
    for (const uint32_t warmth : { 51u, 0u }) {
        Bus bus;
        bus.board.patience = 300000000;
        const auto &counters = bus.exchange.counters();
        bus.chip.warmth = warmth;
        joinLow(bus);
        bus.step(11000);
        CHECK(bus.chip.warmthAsked == 0 && counters.warmth == cyw::Exchange::kNotAsked);
        bus.exchange.feelsWarmth = true;
        bus.step(50);
        CHECK(counters.warmth == (warmth != 0 ? warmth : cyw::Exchange::kNotAsked));
        bus.step(20500);
        CHECK(bus.chip.warmthAsked == (warmth != 0 ? 3 : 1)); // one that does not know it is asked once
        bus.exchange.feelsWarmth = false;
        bus.step(20500);
        CHECK(bus.chip.warmthAsked == (warmth != 0 ? 3 : 1));
    }
}

TEST(somebody_may_ask_for_a_restart)
{
    for (const bool returns : { true, false }) {
        logged.clear();
        Bus bus;
        bus.board.patience = 300000000; // it waits for the minute to pass
        const auto &counters = bus.exchange.counters();
        CHECK(bus.command(setIoctl(2, {})) == 0 && bus.exchange.askRestart() == kIOReturnNotReady); // no network
        joinLow(bus);
        CHECK(bus.command(leaveOrder()) == 0);
        bus.step(50);
        CHECK(bus.exchange.askRestart() == kIOReturnNotReady && counters.freshStarts == 0);
        joinLow(bus);
        CHECK(bus.exchange.askRestart() == kIOReturnSuccess && bus.exchange.askRestart() == kIOReturnBusy); // twice at once
        CHECK(stepsToTheEnd(bus) <= 5 && counters.freshStarts == 1);
        CHECK(bus.exchange.askRestart() == kIOReturnNotReady); // no chip
        startAgain(bus, false);
        CHECK(bus.exchange.askRestart() == kIOReturnNotReady);
        bus.step(5000);
        joinLow(bus);
        CHECK(linesWith("macOS is back on the same network") == 1 && !bus.exchange.fresh.awaited());
        CHECK(bus.exchange.askRestart() == kIOReturnBusy); // not long ago
        bus.step(30000);
        CHECK(bus.exchange.askRestart() == kIOReturnSuccess && counters.freshAway == 0);
        CHECK(stepsToTheEnd(bus) <= 5 && counters.freshStarts == 2);
        startAgain(bus, false);
        if (returns) {
            joinLow(bus);
        }
        bus.step(61000);
        CHECK(counters.freshAway == unsigned(!returns) && linesWith("macOS did not come back to the same network") == long(!returns));
    }
    // The link goes between the question and its moment: the chip stays, and the next question is taken
    Bus bus;
    std::vector<uint8_t> up, down;
    scanFor(bus);
    hearLink(bus, up, down);
    joinLow(bus, true);
    CHECK(bus.command(leaveOrder()) == 0);
    bus.step(50);
    joinLow(bus);
    std::vector<uint8_t> order = setVar("mpc", { 0, 0, 0, 0 }); // under way, so that the restart waits
    const uint32_t both = uint32_t(order.size() - 16) << 16 | 4;
    memcpy(&order[4], &both, 4);
    CHECK(bus.exchange.command(&bus, { order.data(), order.size() }) && bus.exchange.askRestart() == kIOReturnSuccess);
    sayAgain(bus, down);
    bus.step(3000);
    CHECK(bus.exchange.working() == false && bus.exchange.counters().freshStarts == 0);
    joinLow(bus);
    CHECK(bus.exchange.askRestart() == kIOReturnSuccess && stepsToTheEnd(bus) <= 5);
}
