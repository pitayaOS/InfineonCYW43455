// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Exchange.cpp
//  Tests
//
//  The bus's part between Apple's core and the chip, against a chip whose every answer the test gives.
//

#include "Exchange.hpp"
#include "Test.hpp"

#include <cstring>
#include <deque>
#include <string>
#include <utility>
#include <vector>

namespace {

using cyw::Bytes;
using cyw::ChipPort;
using Raw = std::vector<uint8_t>;

Raw withHeader(uint32_t command, uint32_t length, uint32_t flags, const Raw &data, int32_t status = 0)
{
    const bcdc::Header header = { command, length, flags, status };
    Raw bytes(sizeof(header));
    memcpy(bytes.data(), &header, sizeof(header));
    bytes.insert(bytes.end(), data.begin(), data.end());
    return bytes;
}

/// As the core writes it.
Raw command(uint32_t number, uint16_t id, bool set, const std::string &name = "", const Raw &value = {}, uint16_t room = 4)
{
    Raw data(name.begin(), name.end());
    if (!name.empty()) {
        data.push_back(0);
    }
    data.insert(data.end(), value.begin(), value.end());
    return withHeader(number, uint32_t(data.size()) << 16 | room, uint32_t(id) << 16 | (set ? bcdc::kFlagSet : 0), data);
}

Raw event(uint32_t type, uint32_t status = 0, uint16_t flags = 0)
{
    Raw frame(bcdc::kEventStart + bcdc::kEventMessage, 0);
    frame[0] = 0x20;
    frame[4 + 12] = 0x88, frame[4 + 13] = 0x6c;
    uint8_t *message = &frame[bcdc::kEventStart];
    message[3] = uint8_t(flags);
    message[7] = uint8_t(type);
    message[11] = uint8_t(status);
    return frame;
}

struct Scripted final : ChipPort {
    struct Said {
        Item::Kind kind;
        Raw bytes;
    };
    std::vector<Raw> commands, frames;
    std::deque<Said> toSay;
    Raw saying;
    bool full = false, broken = false, speaks = false;
    Board *board = nullptr; ///< if set, each look at the chip takes 1 ms

    IOReturn command(Bytes bcdc) override
    {
        if (full) {
            return kIOReturnNoResources;
        }
        commands.emplace_back(bcdc.data, bcdc.data + bcdc.length);
        return kIOReturnSuccess;
    }
    IOReturn transmit(Bytes frame, uint8_t) override
    {
        if (broken) {
            return kIOReturnIOError;
        }
        if (full) {
            return kIOReturnNoResources;
        }
        frames.emplace_back(frame.data, frame.data + frame.length);
        return kIOReturnSuccess;
    }
    bool room() const override { return !full; }
    IOReturn next(Item &item) override
    {
        item = Item();
        if (board != nullptr) {
            board->delay(1000);
        }
        if (broken) {
            return kIOReturnIOError;
        }
        if (!toSay.empty()) {
            saying = toSay.front().bytes;
            item = { toSay.front().kind, { saying.data(), saying.size() } };
            toSay.pop_front();
        }
        item.spoke = std::exchange(speaks, false);
        return kIOReturnSuccess;
    }
    /// The answer to the last command, with an error if `status` is one.
    void answer(int32_t status = 0, int idOff = 0)
    {
        Raw bytes = commands.back();
        bcdc::Header header;
        memcpy(&header, bytes.data(), sizeof(header));
        header.flags = (header.flags + (uint32_t(idOff) << 16)) | (status != 0 ? bcdc::kFlagError : 0);
        header.status = status;
        memcpy(bytes.data(), &header, sizeof(header));
        toSay.push_back({ Item::answer, bytes });
    }
    std::string name(size_t which) const { return reinterpret_cast<const char *>(commands.at(which).data() + 16); }
};

struct Core final : cyw::Exchange::Owner {
    Board board;
    Scripted chip;
    cyw::Exchange exchange{ board, *this };
    std::vector<std::string> heard;
    std::vector<int32_t> noteds;
    Raw last; ///< the last answer, whole

    Core() { exchange.setPort(&chip); }
    void answered(void *token, Bytes answer) override
    {
        bcdc::Header header = {};
        memcpy(&header, answer.data, answer.length != 0 ? sizeof(header) : 0);
        last.assign(answer.data, answer.data + answer.length);
        heard.push_back("answer " + std::to_string(size_t(token)) + (answer.length != 0 ? " " + std::to_string(header.status) : " none"));
    }
    void happened(Bytes frame) override
    {
        uint32_t type = 0, status = 0;
        uint16_t flags = 0;
        CHECK(commands::readEvent(frame.data, frame.length, type, status, flags));
        heard.push_back("event " + std::to_string(type));
    }
    void received(Bytes) override { heard.push_back("packet"); }
    void counted(Bytes statistics) override { heard.push_back("statistics " + std::to_string(statistics.length)); }
    void noted(uint32_t, bool, const char *, int32_t status, bool) override { noteds.push_back(status); }
    std::vector<std::pair<std::string, Raw>> values; ///< what the log may show
    void ordered(uint32_t number, const char *name, Bytes value) override { values.push_back({ std::to_string(number) + name, Raw(value.data, value.data + value.length) }); }

    /// Packets go to the chip only with a link.
    void link(bool up = true)
    {
        chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kLink, 0, up ? bcdc::kLinkUp : 0) });
        OK(exchange.step());
        heard.clear();
    }
    void ask(size_t token, const Raw &bytes) { CHECK(exchange.command(reinterpret_cast<void *>(token), { bytes.data(), bytes.size() })); }
    std::vector<std::string> take()
    {
        auto all = heard;
        heard.clear();
        return all;
    }
};

using Heard = std::vector<std::string>;

} // namespace

TEST(one_command_at_a_time_and_only_its_own_answer_counts)
{
    Core core;
    const Raw first = command(bcdc::kGetVar, 7, false, "mpc"), second = command(bcdc::kGetVar, 8, false, "ver");
    core.ask(1, first);
    core.ask(2, second);
    OK(core.exchange.step());
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 1 && core.take().empty());
    core.chip.answer(0, 1); // another number: to a command given up long ago
    OK(core.exchange.step());
    CHECK(core.take().empty() && core.chip.commands.size() == 1);
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 0" });
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 2 && core.chip.name(1) == "ver");
}

TEST(the_country_is_set_in_the_chips_own_way_and_47_is_not_passed_on)
{
    Core core;
    const Raw country = command(bcdc::kSetVar, 1, true, "autocountry_default", { 'D', 'E', 0, 0 }), regulatory = command(bcdc::kSetRegulatory, 2, true, "", { 1, 0, 0, 0 });
    for (const bool halted : { false, true }) { // a chip that starts again has no country
        core.chip.commands.clear();
        core.ask(1, country);
        core.ask(2, regulatory);
        OK(core.exchange.step());
        CHECK(core.chip.commands.size() == 1 && core.chip.name(0) == "country" && (core.chip.commands[0][8] & bcdc::kFlagSet) == 0); // what it has, for the log
        core.chip.answer();
        OK(core.exchange.step());
        OK(core.exchange.step());
        CHECK(core.chip.commands.size() == 2 && core.chip.name(1) == "country" && (core.chip.commands[1][8] & bcdc::kFlagSet) != 0);
        const Raw &sent = core.chip.commands[1];
        CHECK(Raw(sent.begin() + 24, sent.begin() + 36) == (Raw{ 'D', 'E', 0, 0, 0, 0, 0, 0, 'D', 'E', 0, 0 }));
        CHECK(std::all_of(sent.begin() + 36, sent.end(), [](uint8_t each) { return each == 0; }));
        core.chip.answer(halted ? -2 : 0); // also if the chip refuses, the core's start-up goes on
        OK(core.exchange.step());
        OK(core.exchange.step());
        CHECK(core.take() == (Heard{ "answer 1 0", "answer 2 0" }) && core.chip.commands.size() == 2);
        core.exchange.drop();
    }
}

/// The core orders the country at its first start only. Without it a chip follows its own country's rules, or only listens.
TEST(a_chip_that_starts_anew_gets_the_country_again_before_the_radio_goes_on)
{
    const Raw up = command(2, 3, true, ""), country = command(bcdc::kSetVar, 1, true, "autocountry_default", { 'D', 'E', 0, 0 });
    for (const int32_t refusal : { 0, -2 }) {
        logged.clear();
        Core core;
        core.ask(1, up); // the first start without an order: nothing of ours
        OK(core.exchange.step());
        CHECK(core.chip.commands.size() == 1 && core.chip.commands[0][0] == 2);
        core.chip.answer();
        OK(core.exchange.step());
        core.take();
        core.exchange.drop();
        core.exchange.setPort(&core.chip); // its firmware is there again
        core.chip.commands.clear();
        core.ask(2, country);
        OK(core.exchange.step());
        core.chip.answer(); // what it has
        OK(core.exchange.step());
        OK(core.exchange.step());
        core.chip.answer(); // the core's own order
        OK(core.exchange.step());
        core.ask(3, up);
        OK(core.exchange.step());
        CHECK(core.chip.commands.size() == 3 && core.chip.commands[2][0] == 2); // the same start: not twice
        core.chip.answer();
        OK(core.exchange.step());
        core.take();
        for (unsigned start = 0; start < 2; start++) {
            core.exchange.drop();
            core.exchange.setPort(&core.chip); // its firmware is there again
                core.chip.commands.clear();
            core.ask(4, up);
            OK(core.exchange.step());
            CHECK(core.chip.commands.size() == 1 && core.chip.name(0) == "country" && (core.chip.commands[0][8] & bcdc::kFlagSet) != 0);
            const Raw &sent = core.chip.commands[0];
            CHECK(sent.size() == 36 && Raw(sent.begin() + 24, sent.end()) == (Raw{ 'D', 'E', 0, 0, 0, 0, 0, 0, 'D', 'E', 0, 0 }));
            core.chip.answer(refusal); // a refusal does not stop the core's start either
            OK(core.exchange.step());
            OK(core.exchange.step());
            CHECK(core.chip.commands.size() == 2 && core.chip.commands[1][0] == 2);
            core.chip.answer();
            OK(core.exchange.step());
            CHECK(core.take() == Heard{ "answer 4 0" }); // the core hears of its own only
        }
        const auto &now = core.exchange.counters(); // the line for a real machine: as many settings as starts, or not
        CHECK(now.chipStarts == 4 && now.countriesSet == (refusal == 0 ? 3 : 1));
        CHECK(wasLogged("country: set in 0 of 1 starts of the chip") && wasLogged("country: set in 1 of 2 starts of the chip"));
        CHECK(wasLogged(refusal == 0 ? "country: set in 3 of 4 starts of the chip" : "country: set in 1 of 4 starts of the chip"));
    }
}

TEST(what_the_bus_cannot_carry_is_refused_and_the_chip_does_not_hear_of_it)
{
    Core core;
    const Raw second = command(bcdc::kGetVar, 1, false, "interface_create", Raw(28, 1), 45), monitor = command(108, 2, true, "", { 1, 0, 0, 0 }), off = command(108, 3, true, "", { 0, 0, 0, 0 }), older = command(bcdc::kSetVar, 4, true, "bsscfg:ssid", Raw(40, 1));
    core.ask(1, second);
    core.ask(2, monitor);
    core.ask(4, older);
    core.ask(3, off);
    for (unsigned i = 0; i < 5; i++) {
        OK(core.exchange.step());
    }
    CHECK(core.take() == (Heard{ "answer 1 -23", "answer 2 -23", "answer 4 -23" }));
    CHECK(core.chip.commands.size() == 1 && core.chip.commands[0][0] == 108 && core.chip.commands[0][16] == 0);
}

namespace {

constexpr uint32_t kSetCountry = 84;

/// What `country` carries: the letters, a revision, the letters again.
Raw countryValue(char first, char second)
{
    return { uint8_t(first), uint8_t(second), 0, 0, 0, 0, 0, 0, uint8_t(first), uint8_t(second), 0, 0 };
}

/// With cywcountry=macos. Each command is the core's, and the chip answers each that it gets.
struct Travelling {
    Core core;
    std::deque<Raw> asked;
    int32_t refusal = 0; ///< of a country
    explicit Travelling(bool follows = true)
    {
        core.exchange.macCountry = follows;
        core.exchange.bursts = cyw::Exchange::Bursts::untouched;
    }

    /// What the chip got for it, each with its name or number, and countries with their letters; then the core's answer.
    std::vector<std::string> ask(uint32_t number, bool set, const std::string &name, const Raw &value)
    {
        asked.push_back(command(number, uint16_t(asked.size() + 1), set, name, value));
        core.ask(asked.size(), asked.back());
        std::vector<std::string> got;
        core.chip.commands.clear();
        for (unsigned i = 0, answered = 0; i < 12; i++) {
            OK(core.exchange.step());
            for (; answered < core.chip.commands.size(); answered++) {
                const Raw &sent = core.chip.commands[answered];
                const bool named = sent[0] == 6 || sent[0] == 7; // 262 and 263
                std::string what = named ? core.chip.name(answered) : std::to_string(sent[0]);
                if (what == "country" && (sent[8] & bcdc::kFlagSet) != 0) {
                    what += std::string(" ") + char(sent[24]) + char(sent[25]);
                    CHECK(sent.size() == 36 && Raw(sent.begin() + 24, sent.end()) == countryValue(char(sent[24]), char(sent[25])));
                }
                got.push_back(what);
                core.chip.answer(what.find("country ") == 0 ? refusal : 0);
            }
        }
        for (const std::string &each : core.take()) {
            got.push_back(each.find("answer ") == 0 ? each.substr(each.find(' ', 7) + 1) : each);
        }
        return got;
    }
    std::vector<std::string> name(const char *letters) { return ask(kSetCountry, true, "", { uint8_t(letters[0]), uint8_t(letters[1]), 0, 0 }); }
    std::vector<std::string> search() { return ask(bcdc::kSetVar, true, "escan", Raw(8 + 64, 0)); }
    void happens(const Raw &frame)
    {
        core.chip.toSay.push_back({ ChipPort::Item::event, frame });
        core.board.delay(25000);
        OK(core.exchange.step());
        core.heard.clear();
    }
    void restart()
    {
        core.exchange.drop();
        core.exchange.setPort(&core.chip);
        core.heard.clear();
    }
};

} // namespace

/// AppleBCMWLANCore::setupCountryCode's three commands, in its order. It stops at the first that is refused.
TEST(the_country_that_macOS_names_reaches_the_chip)
{
    Travelling mac;
    CHECK(mac.ask(bcdc::kSetVar, true, "passive_on_restricted", { 0, 0, 0, 0 }) == (Heard{ "passive_on_restricted", "0" }));
    CHECK(mac.ask(bcdc::kSetVar, true, "country_default", { 1, 0, 0, 0 }) == Heard{ "0" }); // this firmware has no such setting
    CHECK(mac.name("DE") == (Heard{ "country DE", "0" }));
    CHECK(mac.core.last.size() >= 16 && mac.core.last[0] == kSetCountry); // the core hears of its own command
    CHECK(mac.name("DE") == Heard{ "0" }); // the chip has it
    CHECK(mac.name("FR") == (Heard{ "country FR", "0" }));
    for (const char *none : { "XX", "XA", "ZZ", "de", "D", "\0", "00" }) {
        CHECK(mac.name(none) == Heard{ "-23" });
    }
    CHECK(mac.ask(kSetCountry, true, "", { 'D', 'E', 'U', 0 }) == Heard{ "-23" });
}

TEST(a_country_that_the_chip_refuses_does_not_count_as_set)
{
    Travelling mac;
    CHECK(mac.name("DE") == (Heard{ "country DE", "0" }));
    mac.refusal = -2;
    CHECK(mac.name("FR") == (Heard{ "country FR", "0" }));
    CHECK(mac.name("FR") == (Heard{ "country FR", "0" })); // so it is tried again
    mac.refusal = 0;
    mac.restart();
    CHECK(mac.ask(2, true, "", {}) == (Heard{ "country DE", "2", "0" })); // and not for the next start
}

TEST(a_country_waits_until_the_network_is_left)
{
    Travelling mac;
    CHECK(mac.name("US") == (Heard{ "country US", "0" }));
    mac.core.link();
    CHECK(mac.name("DE") == Heard{ "0" });
    CHECK(mac.search() == (Heard{ "escan", "0" })); // the link might not survive it
    CHECK(mac.name("FR") == Heard{ "0" });
    mac.core.link(false);
    CHECK(mac.ask(bcdc::kGetVar, false, "mpc", {}) == (Heard{ "mpc", "0" })); // the chip may be on its way to another access point
    CHECK(mac.search() == (Heard{ "country FR", "escan", "0" })); // only the last one
    CHECK(mac.search() == (Heard{ "escan", "0" }));

    mac.core.link();
    CHECK(mac.name("DE") == Heard{ "0" });
    CHECK(mac.name("FR") == Heard{ "0" }); // back to what it has
    mac.core.link(false);
    CHECK(mac.search() == (Heard{ "escan", "0" }));

    // One that goes out at once makes the one that waited void
    mac.core.link();
    CHECK(mac.name("US") == Heard{ "0" });
    mac.core.link(false);
    CHECK(mac.name("DE") == (Heard{ "country DE", "0" }) && mac.search() == (Heard{ "escan", "0" }));
    CHECK(mac.name("FR") == (Heard{ "country FR", "0" }));

    // From the order to join until its end it is the same as with a link; and a join is not begun with the old country
    const auto joined = mac.ask(bcdc::kSetSsid, true, "", Raw(36, 0));
    CHECK(joined == (Heard{ "wpaie", "join", "0" }));
    mac.core.board.delay(25000); // for so long the bus hears nothing of the chip after a join
    CHECK(mac.name("DE") == Heard{ "0" });
    CHECK(mac.search() == (Heard{ "escan", "0" }));
    mac.happens(event(bcdc::kSetSsidEvent, bcdc::kStatusNoNetworks));
    CHECK(mac.ask(bcdc::kSetSsid, true, "", Raw(36, 0)) == (Heard{ "country DE", "wpaie", "join", "0" }));
    mac.core.board.delay(25000);
    CHECK(mac.name("US") == Heard{ "0" });
    CHECK(mac.ask(bcdc::kSetSsid, true, "", Raw(36, 0)) == (Heard{ "country US", "wpaie", "join", "0" })); // the join before never said that it is over
}

TEST(a_chip_that_starts_anew_gets_the_country_that_macOS_named_last)
{
    Travelling mac;
    const auto up = [&] { return mac.ask(2, true, "", {}); };
    CHECK(mac.name("US") == (Heard{ "country US", "0" }));
    mac.core.link();
    CHECK(mac.name("DE") == Heard{ "0" });
    mac.restart();
    CHECK(up() == (Heard{ "country DE", "2", "0" }));
    CHECK(mac.search() == (Heard{ "escan", "0" })); // it does not wait any more
    // The core orders it itself in later starts, before "up": the new chip has nothing yet
    mac.restart();
    CHECK(mac.name("DE") == (Heard{ "country DE", "0" }));
    CHECK(up() == (Heard{ "2", "0" }));
    // One that waited and is refused: rather the one before
    mac.core.link();
    CHECK(mac.name("FR") == Heard{ "0" });
    mac.restart();
    mac.refusal = -2;
    CHECK(up() == (Heard{ "country FR", "country DE", "2", "0" }));
}

/// The core sends these only if `cap` has the word cdef, which stays away then.
TEST(without_cywcountry_macos_the_chip_gets_what_it_got_before)
{
    for (const bool letters : { false, true }) { // two letters win
        Travelling mac(letters);
        memcpy(mac.core.exchange.country, letters ? "GB" : "", letters ? 2 : 0);
        CHECK(mac.name("DE") == (Heard{ "84", "0" }));
        CHECK(mac.core.chip.commands[0].size() == 20 && Raw(mac.core.chip.commands[0].begin() + 16, mac.core.chip.commands[0].end()) == (Raw{ 'D', 'E', 0, 0 }));
        CHECK(mac.ask(bcdc::kSetVar, true, "country_default", { 1, 0, 0, 0 }) == (Heard{ "country_default", "0" }));
        mac.core.link();
        CHECK(mac.name("FR") == (Heard{ "84", "0" }));
        mac.core.link(false);
        CHECK(mac.search() == (Heard{ "escan", "0" }));
        mac.restart();
        CHECK(mac.ask(2, true, "", {}) == (Heard{ "2", "0" }));
    }
}

TEST(what_the_chip_says_after_an_answer_waits_for_the_next_step)
{
    Core core;
    const Raw one = command(bcdc::kGetVar, 7, false, "mpc");
    core.ask(1, one);
    OK(core.exchange.step());
    core.chip.answer();
    core.chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kAuth) });
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 0" });
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "event 3" });
}

TEST(a_joins_events_wait_until_the_core_is_ready_for_them)
{
    Core core;
    const Raw join = command(bcdc::kSetSsid, 7, true, "", Raw(36, 0));
    core.ask(1, join);
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 1 && core.chip.name(0) == "wpaie"); // first the security element: none, for an open network
    CHECK(core.chip.commands[0].size() == 16 + 6);
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(core.take().empty()); // the bus's own command is not the core's
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 2 && core.chip.name(1) == "join" && core.chip.commands[1].size() == 16 + 5 + 68);
    core.chip.answer();
    core.chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kLink, 0, bcdc::kLinkUp) });
    core.chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kSetSsidEvent) });
    OK(core.exchange.step());
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 0" }); // not yet the events
    CHECK(core.exchange.pause() == 1);
    core.board.delay(25000);
    OK(core.exchange.step());
    CHECK((core.take() == Heard{ "event 0", "event 16" })); // the join's end first
}

TEST(errors_reach_the_core_as_it_can_bear_them_and_the_log_as_they_are)
{
    Core core;
    const Raw info = command(bcdc::kGetBssInfo, 7, false, "", {}, 100);
    core.ask(1, info);
    OK(core.exchange.step());
    core.chip.answer(bcdc::kNotAssociated);
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 -23" } && core.noteds == std::vector<int32_t>{ -17 });
}

TEST(a_full_chip_gets_the_command_later_and_packets_are_told_to_wait)
{
    Core core;
    core.link();
    const Raw one = command(bcdc::kGetVar, 7, false, "mpc");
    core.chip.full = true;
    core.ask(1, one);
    OK(core.exchange.step());
    const uint8_t packet[60] = {};
    CHECK(core.exchange.transmit({ packet, sizeof(packet) }) == kIOReturnNoResources);
    core.chip.full = false;
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 1);
    OK(core.exchange.transmit({ packet, sizeof(packet) }));
    CHECK(core.chip.frames.size() == 1);
}

/// The chip answers commands of up to 1556 bytes and never answered one of 1880 (measured on a Pi 5). The driver stops at 1518, as brcmfmac does.
TEST(of_a_long_command_the_chip_gets_1518_bytes_and_its_whole_length)
{
    const auto header = [](const Raw &bytes) {
        bcdc::Header h;
        memcpy(&h, bytes.data(), sizeof(h));
        return h;
    };
    Core core;
    std::deque<Raw> kept; // the queue only borrows a command's bytes
    const auto ask = [&](size_t token, const Raw &bytes) { core.ask(token, kept.emplace_back(bytes)); };
    ask(1, command(bcdc::kGetBssInfo, 7, false, "", {}, 1936)); // a question: the rest is room for the answer
    OK(core.exchange.step());
    CHECK(core.chip.commands.at(0).size() == 1518 && header(core.chip.commands[0]).length == 1936);
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 0" });

    Raw value(1518 - 16 - 8, 1); // a set that just fits, and one with zeros behind
    ask(2, command(bcdc::kSetVar, 8, true, "vndr_ie", value));
    OK(core.exchange.step());
    CHECK(core.chip.commands.at(1).size() == 1518 && header(core.chip.commands[1]).length == 1502 && core.chip.commands[1].back() == 1);
    core.chip.answer();
    OK(core.exchange.step());
    value.resize(1856);
    ask(3, command(bcdc::kSetVar, 9, true, "vndr_ie", value));
    OK(core.exchange.step());
    CHECK(core.chip.commands.at(2).size() == 1518 && header(core.chip.commands[2]).length == 1502);
    core.chip.answer();
    OK(core.exchange.step());
    CHECK((core.take() == Heard{ "answer 2 0", "answer 3 0" }));

    // Data beyond, up to the last byte: refused, said so, and never cut
    for (const size_t at : { size_t(1518 - 16 - 8), value.size() - 1 }) {
        logged.clear();
        Raw longer = value;
        longer[at] = 1;
        ask(4, command(bcdc::kSetVar, 10, true, "vndr_ie", longer));
        OK(core.exchange.step());
        CHECK(core.chip.commands.size() == 3 && core.take() == Heard{ "answer 4 -23" } && wasLogged("vndr_ie has 1880 bytes, more than the chip takes"));
    }
    ask(5, command(bcdc::kGetVar, 11, false, "ver")); // and it goes on
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 4);
}

/// An answer, even an empty one, would tell the core that all is well: it starts the chip again only for a command that stays with it.
TEST(a_silent_or_broken_chip_leaves_its_commands_with_the_core)
{
    for (const bool silent : { true, false }) {
        Core core;
        const Raw one = command(bcdc::kGetVar, 7, false, "mpc"), two = command(bcdc::kGetVar, 8, false, "ver");
        core.ask(1, one);
        core.ask(2, two);
        OK(core.exchange.step());
        core.chip.broken = !silent;
        core.board.delay(silent ? 6000000 : 1000);
        CHECK(core.exchange.step() == (silent ? kIOReturnNotResponding : kIOReturnIOError));
        CHECK(core.exchange.pause() == 0 && !core.exchange.working());
        core.ask(3, one);
        OK(core.exchange.step());
        CHECK(core.take().empty() && core.exchange.pause() == 0 && !core.exchange.working());
        const uint8_t packet[60] = {};
        CHECK(core.exchange.transmit({ packet, sizeof(packet) }) == kIOReturnNotReady);
        core.exchange.drop(); // the core halts it. From now until the chip has its firmware, commands are answered with nothing
        core.exchange.setPort(nullptr);
        core.ask(4, two);
        CHECK(core.exchange.pause() == 1);
        OK(core.exchange.step());
        CHECK(core.take() == Heard{ "answer 4 none" });
    }
}

TEST(statistics_come_while_a_network_is_joined_and_only_then)
{
    Core core;
    for (int i = 0; i < 5; i++) {
        core.board.delay(1000000);
        OK(core.exchange.step());
    }
    CHECK(core.chip.commands.empty());
    core.chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kLink, 0, bcdc::kLinkUp) });
    core.chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kSetSsidEvent) });
    OK(core.exchange.step());
    core.take();
    core.board.delay(1000000);
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 1 && core.chip.name(0) == "counters");
    Raw counters(16 + 900, 0);
    memcpy(counters.data(), core.chip.commands[0].data(), 16);
    const uint32_t versionAndSize = 0x0350000a;
    memcpy(&counters[16], &versionAndSize, 4);
    core.chip.toSay.push_back({ ChipPort::Item::answer, counters });
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "statistics " + std::to_string(commands::kStatistics) });
    for (const char *each : { "chanspec", "", "counters" }) { // the look at the radio after a join, and which band it is: not for the core
        OK(core.exchange.step());
        CHECK(core.chip.name(core.chip.commands.size() - 1) == each);
        core.chip.answer(bcdc::kUnsupported);
        OK(core.exchange.step());
    }
    CHECK(core.take().empty());
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 4); // not again at once
    core.board.delay(2100000);
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 5);
    core.chip.answer(bcdc::kUnsupported); // refused: nothing to tell
    core.chip.toSay.push_back({ ChipPort::Item::event, event(bcdc::kLink) });
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "event 16" });
    core.board.delay(5000000);
    OK(core.exchange.step());
    CHECK(core.chip.commands.size() == 5);
}

TEST(a_halt_forgets_the_commands_and_their_answers)
{
    Core core;
    const Raw one = command(bcdc::kGetVar, 7, false, "mpc"), two = command(bcdc::kGetVar, 8, false, "ver");
    core.ask(1, one);
    OK(core.exchange.step());
    core.exchange.drop();
    core.chip.answer(); // late
    OK(core.exchange.step());
    CHECK(core.take().empty());
    core.ask(2, two);
    OK(core.exchange.step());
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 2 0" });
    // As many as the core's queue holds, and not one more
    for (size_t i = 0; i < 128; i++) {
        core.ask(i, one);
    }
    CHECK(!core.exchange.command(nullptr, { one.data(), one.size() }));
}

TEST(the_counters_say_how_much_and_how_long)
{
    Core core;
    const auto &now = core.exchange.counters();
    const Raw packet(100, 1), ask = command(bcdc::kGetVar, 7, false, "ver");
    core.link(); // one event, one look
    OK(core.exchange.transmit({ packet.data(), packet.size() }));
    core.chip.full = true;
    CHECK(core.exchange.transmit({ packet.data(), packet.size() }) == kIOReturnNoResources);
    core.chip.full = false;
    CHECK(now.framesOut == 1 && now.bytesOut == 100 && now.framesLate == 1 && now.framesLost == 0);
    core.chip.toSay.push_back({ ChipPort::Item::data, Raw(60, 2) });
    core.chip.toSay.push_back({ ChipPort::Item::data, Raw(70, 2) });
    core.chip.toSay.push_back({ ChipPort::Item::event, event(124) });
    OK(core.exchange.step());
    CHECK(now.framesIn == 2 && now.bytesIn == 130 && now.events == 2 && now.steps == 2 && now.idleSteps == 0);
    OK(core.exchange.step());
    CHECK(now.steps == 3 && now.idleSteps == 1 && now.commands == 0 && now.longestGapUS == 0);

    core.ask(1, ask);
    CHECK(core.exchange.pause() == 1);
    core.board.delay(7000); // nobody looks, although a command waits
    OK(core.exchange.step());
    CHECK(now.longestGapUS >= 7000 && now.longestGapUS < 7100);
    core.board.delay(30000);
    core.chip.answer();
    OK(core.exchange.step()); // pause() was not asked before: no gap
    CHECK(now.longestGapUS < 7100 && now.commands == 1 && now.slowestCommand == bcdc::kGetVar);
    CHECK(now.longestAnswerUS >= 30000 && now.longestAnswerUS < 30100 && now.unanswered == 0);
    CHECK(now.portUS > 0 && now.portUS < 100 && now.longestStepUS > 0 && now.longestStepUS < 50); // the waits were not the port's

    core.ask(2, ask);
    OK(core.exchange.step());
    core.board.delay(6000000);
    CHECK(core.exchange.step() != kIOReturnSuccess && now.unanswered == 1 && now.longestAnswerUS < 30100);
    core.exchange.drop();
    CHECK(now.framesIn == 2 && now.commands == 1); // they go on over a halt
}

/// Who waits for whom while macOS sends: the chip takes nothing, or it does and nobody sends.
TEST(the_counters_tell_how_long_packets_wait_for_the_chip_and_how_long_for_us)
{
    Core core;
    const auto &now = core.exchange.counters();
    const Raw packet(100, 1);
    const auto sends = [&] { return core.exchange.transmit({ packet.data(), packet.size() }); };
    const auto near = [](uint64_t is, uint64_t wanted) { return is >= wanted && is < wanted + 100; };
    core.link();
    OK(sends());
    core.board.delay(50000);
    OK(core.exchange.step());
    CHECK(now.roomlessUS == 0 && now.roomUnusedUS == 0 && now.roomSteps == 0); // nobody was turned away
    core.chip.full = true;
    CHECK(sends() == kIOReturnNoResources);
    core.board.delay(5000);
    CHECK(sends() == kIOReturnNoResources); // the same wait, from its begin on
    OK(core.exchange.step());
    CHECK(now.roomlessUS == 0); // not over
    core.board.delay(3000);
    core.chip.full = false;
    core.chip.speaks = true;
    OK(core.exchange.step());
    CHECK(near(now.roomlessUS, 8000) && now.roomUnusedUS == 0 && now.idleSteps == 3 && now.roomSteps == 1);
    core.board.delay(400);
    OK(core.exchange.step());
    OK(sends());
    CHECK(near(now.roomlessUS, 8000) && near(now.roomUnusedUS, 400));
    core.board.delay(7000);
    OK(sends()); // counted once
    CHECK(near(now.roomlessUS, 8000) && near(now.roomUnusedUS, 400));
    // What macOS takes back does not count as unused room for minutes
    core.chip.full = true;
    CHECK(sends() == kIOReturnNoResources);
    core.board.delay(1000);
    core.chip.full = false;
    OK(core.exchange.step());
    core.board.delay(200000);
    OK(sends());
    CHECK(near(now.roomlessUS, 9000) && near(now.roomUnusedUS, 400));
    // Nor does a halt
    for (const bool roomy : { false, true }) {
        core.chip.full = true;
        CHECK(sends() == kIOReturnNoResources);
        core.chip.full = !roomy;
        OK(core.exchange.step());
        core.exchange.drop();
        core.chip.full = false;
        core.board.delay(2000);
        core.link();
        core.board.delay(2000);
        OK(sends());
        CHECK(near(now.roomlessUS, 9000) && near(now.roomUnusedUS, 400));
    }
    // A look that brings a packet is none of those that bring only room
    core.chip.speaks = true;
    core.chip.toSay.push_back({ ChipPort::Item::data, Raw(60, 2) });
    OK(core.exchange.step());
    CHECK(now.roomSteps == 1);
}

TEST(the_counters_keep_the_longest_and_count_the_port_and_what_is_lost)
{
    Core core;
    const auto &now = core.exchange.counters();
    const Raw first = command(bcdc::kGetVar, 7, false, "ver"), second = command(bcdc::kGetSsid, 8, false, "");
    core.ask(1, first);
    OK(core.exchange.step());
    core.board.delay(9000);
    core.chip.answer();
    OK(core.exchange.step());
    core.ask(2, second);
    OK(core.exchange.step());
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(now.commands == 2 && now.longestAnswerUS >= 9000 && now.slowestCommand == bcdc::kGetVar); // not the quicker one after it

    const uint64_t before = now.portUS;
    core.chip.board = &core.board;
    core.chip.toSay.push_back({ ChipPort::Item::data, Raw(60, 2) });
    core.chip.toSay.push_back({ ChipPort::Item::data, Raw(60, 2) });
    OK(core.exchange.step()); // two packets, and the look that finds no more
    CHECK(now.portUS - before >= 3000 && now.portUS - before < 3100 && now.longestStepUS >= 3000 && now.longestStepUS < 3100);

    core.board.delay(1000000);
    CHECK(core.exchange.pause() == 10); // nothing to do: then a long time without a look is no gap
    core.board.delay(500000);
    OK(core.exchange.step());
    CHECK(now.longestGapUS < 100);

    core.link();
    core.chip.broken = true;
    const Raw packet(100, 1);
    CHECK(core.exchange.transmit({ packet.data(), packet.size() }) == kIOReturnIOError && now.framesLost == 1 && now.framesOut == 0);
}

TEST(a_refusal_that_becomes_good_has_no_question_in_it)
{
    Core core;
    Raw ask = command(bcdc::kGetVar, 7, false, "sta_info");
    core.ask(1, ask);
    OK(core.exchange.step());
    CHECK(core.chip.name(0) == "sta_info");
    core.chip.answer(bcdc::kBadAddress); // with the question still in its buffer, as the firmware does it
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 0" } && core.last.size() > 16);
    CHECK(std::all_of(core.last.begin() + 16, core.last.end(), [](uint8_t b) { return b == 0; }));
}

/// The core gives a command up after 5 s and starts the chip again: the log must say where the time went.
TEST(a_late_command_leaves_a_line_that_says_where_the_time_went)
{
    const Raw name = command(bcdc::kGetVar, 7, false, "ver"), other = command(bcdc::kGetSsid, 8, false, "");
    { // the chip is slow
        Core core;
        logged.clear();
        core.ask(1, name);
        core.ask(2, other);
        OK(core.exchange.step());
        for (int i = 0; i < 20; i++) {
            core.exchange.pause();
            core.board.delay(100000);
            OK(core.exchange.step());
        }
        core.chip.answer();
        OK(core.exchange.step());
        CHECK(wasLogged("command 262 ver was answered after 2000 ms: the chip had commands for 2000 ms, the longest pause between two looks was 100 ms, 2 commands wait"));
        OK(core.exchange.step());
        core.chip.answer();
        OK(core.exchange.step());
        CHECK(wasLogged("command 25  was answered after 2000 ms: the chip had commands for 2000 ms, the longest pause between two looks was 100 ms, 1 commands wait"));
    }
    { // nobody looks, from the start; then the core gives up, and its command is gone before drop()
        Core core;
        logged.clear();
        {
            const std::unique_ptr<uint8_t[]> gone(new uint8_t[name.size()]);
            std::copy(name.begin(), name.end(), gone.get());
            CHECK(core.exchange.command(nullptr, { gone.get(), name.size() }));
        }
        core.board.delay(5100000);
        core.exchange.drop();
        CHECK(wasLogged("command 262 ver is given up after 5100 ms: the chip had commands for 0 ms, the longest pause between two looks was 5100 ms, 1 commands wait"));
        logged.clear();
        core.exchange.drop(); // nothing waits
        CHECK(logged.empty());
    }
    { // the chip is silent
        Core core;
        logged.clear();
        core.ask(1, name);
        OK(core.exchange.step());
        core.exchange.pause();
        core.board.delay(4990000);
        OK(core.exchange.step());
        core.exchange.drop();
        CHECK(wasLogged("command 262 ver is given up after 4990 ms: the chip had commands for 4990 ms, and has this one, the longest pause between two looks was 4990 ms"));
    }
    { // in time: no line, and no pause that a later one could be blamed for
        Core core;
        logged.clear();
        core.ask(1, name);
        core.board.delay(900000);
        OK(core.exchange.step());
        core.chip.answer();
        OK(core.exchange.step());
        CHECK(logged.empty());
        core.board.delay(9000000); // nothing to do
        core.ask(2, other);
        OK(core.exchange.step());
        for (int i = 0; i < 12; i++) {
            core.exchange.pause();
            core.board.delay(100000);
            OK(core.exchange.step());
        }
        core.exchange.drop();
        CHECK(wasLogged("command 25  is given up after 1200 ms: the chip had commands for 1200 ms, and has this one, the longest pause between two looks was 100 ms"));
    }
    { // not without end
        Core core;
        logged.clear();
        for (int i = 0; i < 40; i++) {
            core.ask(3, name);
            core.board.delay(1100000);
            core.exchange.drop();
        }
        CHECK(logged.size() == 32);
    }
}

/// Internet Sharing's bridge: its frames are lost, not kept waiting, or macOS's queue would stand still behind them.
TEST(a_frame_under_another_address_does_not_reach_the_chip)
{
    Core core;
    const auto &now = core.exchange.counters();
    const Raw address = { 2, 0, 0x5e, 0, 0x53, 1 }, taken = command(bcdc::kSetVar, 1, true, "cur_etheraddr", address);
    Raw own(60, 0xff);
    std::copy(address.begin(), address.end(), own.begin() + 6);
    Raw bridge = own;
    bridge[11] = 2;
    const auto sends = [&](const Raw &packet) { return core.exchange.transmit({ packet.data(), packet.size() }); };
    core.link();
    OK(sends(bridge)); // the chip has no address yet
    core.ask(1, taken);
    OK(core.exchange.step());
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(core.take() == Heard{ "answer 1 0" });
    OK(sends(own));
    CHECK(sends(bridge) == kIOReturnNotPermitted && now.framesForeign == 1 && wasLogged("another address than the chip's"));
    core.chip.full = true;
    CHECK(sends(own) == kIOReturnNoResources && sends(bridge) == kIOReturnNotPermitted);
    core.chip.full = false;
    OK(sends(own));
    CHECK(core.chip.frames.size() == 3 && now.framesOut == 3 && now.framesForeign == 2 && now.framesLost == 0);
}

/// macOS's queues run on after a link's end. Linux's network layer sends nothing then, and what the chip does with a packet for nobody is not known.
TEST(a_packet_without_a_link_does_not_reach_the_chip)
{
    Core core;
    const auto &now = core.exchange.counters();
    const Raw packet(100, 1);
    const auto sends = [&] { return core.exchange.transmit({ packet.data(), packet.size() }); };
    CHECK(sends() == kIOReturnOffline && now.framesUnlinked == 1);
    core.link();
    OK(sends());
    core.link(false);
    core.chip.full = true; // lost, not kept waiting: macOS must not hear "later", or its queue stands still until the next link
    CHECK(sends() == kIOReturnOffline && sends() == kIOReturnOffline);
    core.chip.full = false;
    CHECK(core.chip.frames.size() == 1 && now.framesOut == 1 && now.framesUnlinked == 3 && now.framesLate == 0 && now.framesLost == 0);
    core.link();
    OK(sends());
    core.exchange.drop(); // the chip gets its firmware anew
    CHECK(sends() == kIOReturnOffline && core.chip.frames.size() == 2);
}

TEST(what_a_test_keeps_from_the_chip)
{
    commands::HeldBack held;
    const auto notes = [&](const std::string &name) {
        Raw value(8 + 64);
        value[8] = uint8_t(name.size());
        memcpy(&value[12], name.data(), std::min<size_t>(name.size(), 32));
        const Raw scan = command(bcdc::kSetVar, 9, true, "escan", value);
        return held.note(scan.data(), scan.size());
    };
    const auto holds = [&](const Raw &bytes) { return held.holds(bytes.data(), bytes.size()); };
    const Raw threshold = command(bcdc::kSetVar, 1, true, "rtsthresh", { 32, 0, 0, 0 }), retries = command(34, 2, true, "", { 12, 0, 0, 0 });
    CHECK(!holds(threshold) && !holds(retries));
    for (const char *none : { "cywtest-x", "cywtest-", "cywtest-xWMM", "cywtest-xa b", "cywtest-xwsec_key", "cywtest-xwpa_auth", "cywtest-xjoin", "cywtest-xsup_wpa",
             "cywtest-x134", "cywtest-x268", "cywtest-x26", "cywtest-xevent_msgs", "cywtest-y", "cywtest-yy", "cywtest-crtsthresh", "home" }) {
        CHECK(!notes(none) && held.count() == 0);
    }
    CHECK(notes("cywtest-xrtsthresh") && !notes("cywtest-xrtsthresh") && notes("cywtest-x34") && held.count() == 2);
    CHECK(holds(threshold) && holds(retries));
    CHECK(!holds(command(bcdc::kGetVar, 1, false, "rtsthresh")) && !holds(command(34, 2, false, "")));                      // a question is none
    CHECK(!holds(command(bcdc::kSetVar, 1, true, "rtsthres")) && !holds(command(bcdc::kSetVar, 1, true, "rtsthresh2")) && !holds(command(3, 2, true, "")) && !holds(command(340, 2, true, "")));
    CHECK(!holds(command(bcdc::kSetVar, 1, true, "a_name_that_is_longer_than_any_network_can_have")));
    CHECK(notes("cywtest-x" + std::string(23, 'a')) && holds(command(bcdc::kSetVar, 1, true, std::string(23, 'a'))) && !holds(command(bcdc::kSetVar, 1, true, std::string(24, 'a'))));
    for (int i = 0; i < 5; i++) {
        CHECK(notes("cywtest-xb" + std::to_string(i)));
    }
    CHECK(!notes("cywtest-xone_too_many") && held.count() == 8);
    CHECK(notes("cywtest-y") && held.count() == 0 && !holds(threshold));
}

/// A letter behind "cywtest-" asks for a test only if the Exchange has something for it: a to h and k to u. b0 to b9, x and y are handled elsewhere. Any other letter would
/// reach beyond the end of the list in Exchange::testRadio.
TEST(only_the_letters_with_a_test_behind_them_ask_for_one)
{
    const auto asked = [](const std::string &name) {
        Raw value(8 + 64);
        value[8] = uint8_t(name.size());
        memcpy(&value[12], name.data(), std::min<size_t>(name.size(), 32));
        const Raw scan = command(bcdc::kSetVar, 9, true, "escan", value);
        return commands::radioTest(scan.data(), scan.size());
    };
    for (int each = 0; each < 256; each++) {
        CHECK(asked("cywtest-b" + std::string(1, char(each))) == 0 && asked("cywtest-c" + std::string(1, char(each))) == 0);
    }
    CHECK(asked("cywtest-b10") == 0);
    const std::string letters = "abcdefghklmnopqrstu";
    for (int each = 0; each < 256; each++) {
        const char letter = char(each);
        CHECK(asked("cywtest-" + std::string(1, letter)) == (letters.find(letter) != std::string::npos ? letter : 0));
    }
    for (const char *none : { "cywtest-", "cywtest-cc", "cywtest-uu", "cywtest", "cywtestc", "c", "home" }) {
        CHECK(asked(none) == 0);
    }
}

/// The log may show what the listed settings are set to, and nothing of any other: no key, no name of a network, no address
TEST(only_listed_settings_are_shown_with_their_value)
{
    Core core;
    size_t token = 1;
    const auto set = [&](const char *name, const Raw &value) {
        const Raw order = command(bcdc::kSetVar, uint16_t(token), true, name, value); // it stays where it is until its answer
        core.ask(token, order);
        token++;
        for (int i = 0; i < 5 && core.chip.commands.empty(); i++) {
            OK(core.exchange.step());
        }
        CHECK(core.chip.commands.size() == 1 && core.chip.name(0) == name);
        core.chip.answer();
        OK(core.exchange.step());
    };
    set("bcn_li_dtim", { 3, 0, 0, 0 });
    CHECK(core.values.size() == 1 && core.values[0].first == std::to_string(bcdc::kSetVar) + "bcn_li_dtim" && core.values[0].second.size() >= 4 && core.values[0].second[0] == 3);
    for (const char *name : { "wsec_key", "sup_wpa_tmo", "wpaie", "cur_etheraddr", "mcast_list", "wsec_pmk", "bcn_li_dtim2", "escan" }) {
        CHECK(!commands::shown(bcdc::kSetVar, name));
    }
    for (uint32_t number = 0; number < 400; number++) {
        CHECK(commands::shown(number, "") == (number == 32 || number == 34 || number == 86)); // 26 is a network's name, 45 and 268 are keys
    }
    const Raw question = command(bcdc::kGetVar, uint16_t(token), false, "bcn_li_dtim"); // no order
    core.ask(token, question);
    for (int i = 0; i < 5 && core.chip.commands.size() == 1; i++) {
        OK(core.exchange.step());
    }
    CHECK(core.chip.commands.size() == 2);
    core.chip.answer();
    OK(core.exchange.step());
    CHECK(core.values.size() == 1);
}
