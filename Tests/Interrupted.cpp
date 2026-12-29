// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Interrupted.cpp
//  Tests
//
//  What is left of something that another thing came between: a chip that takes no more, a second request, a halt.
//

#include "Exchange.hpp"
#include "ModelPort.hpp"
#include "Test.hpp"
#include <cstring>
#include <deque>
#include <string>
#include <utility>
#include <vector>
namespace {
using cyw::Bytes; using cyw::ChipPort; using Raw = std::vector<uint8_t>;
Raw bcdcOf(uint32_t number, uint32_t length, uint32_t flags, const std::string &name, const Raw &value) {
    const bcdc::Header h = { number, length, flags, 0 };
    Raw b(16); memcpy(b.data(), &h, 16);
    if (!name.empty()) { b.insert(b.end(), name.begin(), name.end()); b.push_back(0); }
    b.insert(b.end(), value.begin(), value.end());
    return b;
}
Raw coreCommand(uint32_t number, uint16_t id, bool set, const std::string &name = "", const Raw &value = {}, uint16_t room = 4) {
    const uint32_t n = uint32_t((name.empty() ? 0 : name.size() + 1) + value.size());
    return bcdcOf(number, n << 16 | room, uint32_t(id) << 16 | (set ? bcdc::kFlagSet : 0), name, value);
}
Raw chipSet(uint32_t number, const std::string &name, const Raw &value) {
    return bcdcOf(number, uint32_t((name.empty() ? 0 : name.size() + 1) + value.size()), bcdc::kFlagSet, name, value);
}
const uint8_t kUs[6] = { 2, 0, 0, 0, 0, 1 }, kA[6] = { 2, 0, 0, 0, 0, 0xa }, kB[6] = { 2, 0, 0, 0, 0, 0xb };
Raw eventFrame(uint32_t type, uint32_t status, const uint8_t *from, const Raw &data, uint16_t flags = 0) {
    Raw e(bcdc::kEventStart + bcdc::kEventMessage);
    e[0] = 0x20, e[16] = 0x88, e[17] = 0x6c;
    uint8_t *m = &e[bcdc::kEventStart];
    m[3] = uint8_t(flags), m[7] = uint8_t(type), m[11] = uint8_t(status), m[22] = uint8_t(data.size() >> 8), m[23] = uint8_t(data.size());
    if (from) memcpy(m + 24, from, 6);
    e.insert(e.end(), data.begin(), data.end());
    return e;
}
/// Credits as Link has them: shared by commands and packets, spent at the send, learnt only in next(). The air takes `rate` packets in a ms.
struct Credits final : ChipPort {
    Board &board; unsigned window = 20, rate; 
    uint64_t sent = 0, done = 0, allowed = 0, start; unsigned commands = 0; std::deque<Raw> answers; Raw saying; bool loses = false, lost = false; // the next answer, on the wire
    Credits(Board &b, unsigned r) : board(b), rate(r) { allowed = window; start = b.now(); }
    IOReturn command(Bytes b) override {
        if (sent == allowed) return kIOReturnNoResources;
        sent++, commands++; answers.emplace_back(b.data, b.data + b.length); return kIOReturnSuccess;
    }
    IOReturn transmit(Bytes, uint8_t) override { if (sent == allowed) return kIOReturnNoResources; sent++; return kIOReturnSuccess; }
    void air() { done = std::min(sent, done + rate); }
    IOReturn next(Item &item) override {
        item = Item();
        allowed = done + window;
        if (loses && !answers.empty()) { answers.pop_front(); loses = false, lost = true; return kIOReturnSuccess; }
        if (!answers.empty()) { saying = answers.front(); answers.pop_front(); item = { Item::answer, { saying.data(), saying.size() } }; }
        return kIOReturnSuccess;
    }
    bool lostAnswer() override { return std::exchange(lost, false); }
};
struct Plain final : ChipPort {
    std::vector<Raw> commands; std::deque<std::pair<Item::Kind, Raw>> toSay; Raw saying; bool full = false, lost = false;
    bool lostAnswer() override { return std::exchange(lost, false); }
    IOReturn command(Bytes b) override { if (full) return kIOReturnNoResources; commands.emplace_back(b.data, b.data + b.length); return kIOReturnSuccess; }
    IOReturn transmit(Bytes, uint8_t) override { return full ? kIOReturnNoResources : kIOReturnSuccess; }
    IOReturn next(Item &item) override {
        item = Item();
        if (!toSay.empty()) { saying = toSay.front().second; item = { toSay.front().first, { saying.data(), saying.size() } }; toSay.pop_front(); }
        return kIOReturnSuccess;
    }
    void answer(int32_t status = 0) {
        Raw b = commands.back(); bcdc::Header h; memcpy(&h, b.data(), 16);
        if (status) h.flags |= bcdc::kFlagError; h.status = status; memcpy(b.data(), &h, 16); toSay.push_back({ Item::answer, b });
    }
    uint32_t number() const { return commands.empty() ? 0 : cyw::load32(commands.back().data()); }
    std::string name() const { return number() != bcdc::kSetVar ? "" : reinterpret_cast<const char *>(commands.back().data()) + 16; }
};
struct Core final : cyw::Exchange::Owner {
    Board board; cyw::Exchange exchange{ board, *this }; unsigned answers = 0;
    void answered(void *, Bytes) override { answers++; }
    std::vector<uint32_t> heard; ///< the events' types
    void happened(Bytes e) override { heard.push_back(cyw::loadBig32(e.data + bcdc::kEventStart + 4)); } void received(Bytes) override {} void counted(Bytes) override {}
    void noted(uint32_t, bool, const char *, int32_t, bool) override {}
    Core() { board.patience = 600000000; }
};
/// Packets go to the chip only with a link; whichever port comes afterwards.
void link(Core &core) {
    Plain first; core.exchange.setPort(&first);
    first.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kLink, 0, kA, {}, bcdc::kLinkUp) });
    OK(core.exchange.step()); core.exchange.setPort(nullptr); core.heard.clear();
}
/// ms until the command is answered, 8000 if never; as the bus does it: step, then the packets that wait.
unsigned upload(unsigned offered, unsigned rate, uint64_t &packets, bool loses = false) {
    Core core; link(core); Credits port(core.board, rate); core.exchange.setPort(&port);
    const Raw packet(1500), ask = coreCommand(bcdc::kGetVar, 7, false, "ver");
    uint64_t queue = 0; unsigned ms = 0;
    const auto turn = [&] {
        port.air(); OK(core.exchange.step());
        queue = std::min<uint64_t>(queue + offered, 512);
        while (queue != 0 && core.exchange.transmit({ packet.data(), packet.size() }) == kIOReturnSuccess) queue--;
        core.exchange.pause(); core.board.delay(1000);
    };
    for (int i = 0; i < 500; i++) turn();
    port.loses = loses;
    CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
    while (core.answers == 0 && ms < 8000) { turn(); ms++; }
    packets = core.exchange.counters().framesOut;
    CHECK(packets != 0 && core.exchange.counters().framesUnlinked == 0);
    core.exchange.drop();
    return ms;
}
struct Alone {
    Board board; Supplicant s{ board };
    Raw lastValue;
    Alone() {
        Raw pmk = { 8, 0, 1, 0, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' }; pmk.resize(68);
        for (const Raw &c : { chipSet(bcdc::kSetVar, "sup_wpa", { 1, 0, 0, 0 }), chipSet(bcdc::kSetVar, "wpa_auth", { 0, 0, 4, 0 }),
                 chipSet(bcdc::kSetWsecPmk, "", pmk) }) s.noteCommand(c.data(), c.size());
        s.addressTaken(kUs);
    }
    void event(uint32_t type, uint32_t status, const uint8_t *from, const Raw &data, uint16_t flags = 0) { const Raw e = eventFrame(type, status, from, data, flags); s.noteEvent(e.data(), e.size()); }
    void seen(const uint8_t *who, uint8_t channel) {
        const Raw rsn = { 48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0 };
        Raw r(12 + 128); r[16] = uint8_t(128 + rsn.size()), memcpy(&r[20], who, 6), r[30] = 4, memcpy(&r[31], "Name", 4), r[12 + 88] = channel, r[12 + 116] = 128, r[12 + 120] = uint8_t(rsn.size());
        r.insert(r.end(), rsn.begin(), rsn.end()); event(bcdc::kEscanResult, bcdc::kStatusPartial, nullptr, r);
    }
    void request(const uint8_t *who) { Raw d(60); memcpy(&d[2], who, 6), d[8] = 4, memcpy(&d[12], "Name", 4); event(187, 0, who, d); }
    std::string make() {
        uint8_t out[1024]; const size_t n = s.exchangeCommand(out, sizeof(out), 1);
        if (n == 0) return "";
        if (cyw::load32(out) == bcdc::kGetChannel) { lastValue.assign(out + 16, out + n); return "#29"; }
        const std::string name = reinterpret_cast<char *>(out + 16); lastValue.assign(out + 16 + name.size() + 1, out + n); return name;
    }
    void answer(int32_t status = 0) { const uint8_t ch[12] = { 44 }; s.exchangeAnswered({ ch, 12 }, status); }
};
} // namespace

TEST(a_command_goes_out_under_a_steady_upload)
{
    unsigned worst = 0;
    for (const auto &[offered, rate] : { std::pair<unsigned, unsigned>{ 4, 8 }, { 9, 8 }, { 12, 8 }, { 30, 15 } }) {
        uint64_t packets = 0; const unsigned ms = upload(offered, rate, packets);
        worst = std::max(worst, ms);
        const unsigned again = upload(offered, rate, packets, true); // its first answer is lost on the wire
        CHECK(again >= 290 && again < 400);
    }
    CHECK(worst < 100);
}
TEST(a_question_is_asked_again_only_if_its_answer_does_not_come)
{
    const Raw ask = coreCommand(bcdc::kGetVar, 7, false, "ver"), next = coreCommand(bcdc::kGetVar, 8, false, "cap");
    const auto run = [](Core &core, unsigned ms) { for (unsigned i = 0; i < ms; i++) { OK(core.exchange.step()); core.board.delay(1000); } };
    const auto give = [](Core &core, const Raw &c) { CHECK(core.exchange.command(nullptr, { c.data(), c.size() })); };
    { // it comes 100 ms after another frame was lost
        Core core; Plain port; core.exchange.setPort(&port);
        give(core, ask); run(core, 5); port.lost = true; run(core, 100);
        port.answer(); run(core, 5); CHECK(core.answers == 1);
        give(core, next); run(core, 1000);
        CHECK(port.commands.size() == 2 && core.exchange.counters().askedAgain == 0);
        core.exchange.drop();
    }
    { // it never comes: not before its time, and once; then the same words
        Core core; Plain port; core.exchange.setPort(&port);
        give(core, ask); run(core, 5); port.lost = true; run(core, 290);
        CHECK(port.commands.size() == 1); run(core, 1000);
        CHECK(port.commands.size() == 2 && port.commands[0] == port.commands[1]);
        port.answer(); run(core, 5); CHECK(core.answers == 1);
        core.exchange.drop();
    }
    { // there is no room just then
        Core core; Plain port; core.exchange.setPort(&port);
        give(core, ask); run(core, 5); port.lost = port.full = true; run(core, 1000);
        CHECK(port.commands.size() == 1); port.full = false; run(core, 5);
        CHECK(port.commands.size() == 2);
        port.answer(); run(core, 5); CHECK(core.answers == 1);
        core.exchange.drop();
    }
    { // no room, and the first answer comes after all: packets may go again
        Core core; link(core); Plain port; core.exchange.setPort(&port);
        port.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kLink, 0, kA, {}, bcdc::kLinkUp) }); run(core, 5);
        give(core, ask); run(core, 5); port.lost = port.full = true; run(core, 400);
        port.answer(); run(core, 5); port.full = false; run(core, 5);
        const Raw packet(100);
        CHECK(core.answers == 1); OK(core.exchange.transmit({ packet.data(), packet.size() }));
        core.exchange.drop();
    }
    { // the chip is given up meanwhile
        Core core; Plain port; core.exchange.setPort(&port);
        give(core, ask); run(core, 5); port.lost = true; run(core, 5);
        core.exchange.drop(); core.exchange.setPort(&port); port.commands.clear();
        give(core, next); run(core, 1000);
        CHECK(port.commands.size() == 1);
        core.exchange.drop();
    }
}
TEST(an_old_frames_refusal_does_not_end_the_new_exchange)
{
    Alone us; us.seen(kA, 36), us.seen(kB, 44);
    us.request(kA); CHECK(us.make() == "mgmt_frame");
    us.request(kB); us.answer(-16);
    const std::string next = us.make();
    CHECK(next == "mgmt_frame" && us.lastValue[12] == 44);
}
TEST(an_old_channel_does_not_overwrite_the_new_one)
{
    Alone us; us.seen(kB, 100);
    us.request(kA); CHECK(us.make() == "#29");
    us.request(kB); us.answer();
    CHECK(us.make() == "mgmt_frame");
    CHECK(us.lastValue[12] == 100);
}
TEST(after_the_link_no_commit_goes_out)
{
    Alone us; us.seen(kA, 36);
    cyw::SAE them(us.board);
    OK(them.begin({ { reinterpret_cast<const uint8_t *>("password"), 8 }, { reinterpret_cast<const uint8_t *>("Name"), 4 }, kA, kUs, false }));
    uint8_t out[cyw::SAE::kMostFrame]; size_t n = them.commit(out, sizeof(out));
    Raw head(40), commit = head; commit.insert(commit.end(), out, out + n);
    us.request(kA); CHECK(us.make() == "mgmt_frame"); us.answer();
    OK(them.take({ &us.lastValue[32], us.lastValue.size() - 32 }, out, n));
    Raw confirm = head; confirm.insert(confirm.end(), out, out + n);
    us.event(188, 0, kA, commit); CHECK(us.make() == "mgmt_frame"); us.answer();
    us.event(188, 0, kA, confirm); CHECK(us.make() == "auth_status" && us.lastValue[0] == 4); us.answer();
    us.request(kA); CHECK(us.make() == "mgmt_frame"); us.answer(); // the chip asked twice
    us.event(bcdc::kLink, 0, kA, {}, bcdc::kLinkUp);
    CHECK(us.s.running() && !us.s.exchangeWaiting());
    logged.clear();
    us.board.delay(800000); us.s.look();
    CHECK(!us.s.exchangeWaiting());
}
TEST(an_access_point_that_moved_is_reached_in_the_end)
{
    Alone us; us.seen(kB, 36); // it is on 44 now, as the chip would say
    bool reached = false;
    for (int roam = 0; roam < 3; roam++) {
        us.request(kB); std::string last; std::string channels;
        for (int i = 0; i < 40; i++) {
            last = us.make(); if (last.empty() || last == "auth_status") break;
            const Raw value = us.lastValue; us.answer();
            if (last != "mgmt_frame") continue;
            channels += " " + std::to_string(value[12]); reached = reached || value[12] == 44;
            if (value[12] != 44) us.event(189, 1, kB, Raw(value.begin() + 28, value.begin() + 32)); else break;
        }
        us.answer();
    }
    CHECK(reached);
}
TEST(an_address_that_the_chip_refused_is_not_ours)
{
    Core core; Plain port; core.exchange.setPort(&port);
    const uint8_t other[6] = { 0x0a, 9, 9, 9, 9, 9 };
    Raw pmk = { 8, 0, 1, 0, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' }; pmk.resize(68);
    std::vector<Raw> all = { coreCommand(bcdc::kSetVar, 1, true, "cur_etheraddr", Raw(kUs, kUs + 6)), coreCommand(bcdc::kSetVar, 2, true, "cur_etheraddr", Raw(other, other + 6)) };
    for (size_t i = 0; i < 2; i++) {
        CHECK(core.exchange.command(nullptr, { all[i].data(), all[i].size() }));
        OK(core.exchange.step()); port.answer(i == 0 ? 0 : -23); OK(core.exchange.step());
    }
    CHECK(core.answers == 2);
    // keyedEvent() has it as the receiver
    Supplicant &s = const_cast<Supplicant &>(core.exchange.supplicant());
    const uint8_t *raw = reinterpret_cast<const uint8_t *>(&s);
    const bool hasOld = memmem(raw, sizeof(s), kUs, 6) != nullptr, hasNew = memmem(raw, sizeof(s), other, 6) != nullptr;
    CHECK(hasOld && !hasNew);
}
TEST(a_halt_forgets_the_question_for_the_noise)
{
    Core core; Plain port; core.exchange.setPort(&port);
    const Raw rsn = { 48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0 };
    Raw r(12 + 128); const uint32_t n = uint32_t(128 + rsn.size()); memcpy(&r[0], &(const uint32_t &)uint32_t(12 + n), 4);
    r[4] = 109; r[10] = 1; r[12] = 109, r[16] = uint8_t(n), memcpy(&r[20], kA, 6), r[12 + 72] = 36, r[12 + 73] = 0xd0, r[12 + 78] = 0xc0, r[12 + 79] = 0xff, r[12 + 116] = 128, r[12 + 120] = uint8_t(rsn.size());
    r.insert(r.end(), rsn.begin(), rsn.end());
    const Raw ask = coreCommand(bcdc::kGetVar, 7, false, "ver");
    CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
    OK(core.exchange.step());
    port.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kEscanResult, bcdc::kStatusPartial, nullptr, r) });
    port.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kEscanResult, 0, nullptr, {}) });
    OK(core.exchange.step());
    CHECK(port.commands.size() == 1);
    core.exchange.drop(); core.exchange.setPort(nullptr);
    Plain fresh; core.exchange.setPort(&fresh);
    OK(core.exchange.step());
    CHECK(fresh.commands.empty());
}

namespace {
/// A scan's result without noise, from `who`, on `channel`.
Raw resultOf(const uint8_t *who, uint8_t channel, uint8_t method)
{
    const Raw rsn = { 48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, method, uint8_t(method == 8 ? 0xc0 : 0), 0 };
    Raw r(12 + 128);
    r[12 + 4] = uint8_t(128 + rsn.size()), memcpy(&r[12 + 8], who, 6), r[12 + 18] = 4, memcpy(&r[12 + 19], "Name", 4), r[12 + 78] = 0xc0, r[12 + 79] = 0xff;
    r[12 + 88] = channel, r[12 + 116] = 128, r[12 + 120] = uint8_t(rsn.size());
    r.insert(r.end(), rsn.begin(), rsn.end());
    return eventFrame(bcdc::kEscanResult, bcdc::kStatusPartial, nullptr, r);
}
Raw requestFor(const uint8_t *who)
{
    Raw d(60);
    memcpy(&d[2], who, 6), d[8] = 4, memcpy(&d[12], "Name", 4);
    return eventFrame(187, 0, who, d);
}
} // namespace

TEST(no_packet_goes_before_a_command_of_our_own_that_waits)
{
    Core core;
    link(core);
    Plain port;
    core.exchange.setPort(&port);
    port.toSay.push_back({ ChipPort::Item::event, resultOf(kA, 36, 2) });
    port.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kEscanResult, 0, nullptr, {}) });
    port.full = true;
    OK(core.exchange.step());
    OK(core.exchange.step()); // now it wants to ask for the noise
    port.full = false;
    const Raw packet(100);
    CHECK(port.commands.empty() && core.exchange.transmit({ packet.data(), packet.size() }) == kIOReturnNoResources);
    OK(core.exchange.step());
    CHECK(port.number() == bcdc::kGetPhyNoise);
    OK(core.exchange.transmit({ packet.data(), packet.size() }));
}

TEST(a_frame_that_waits_for_an_access_point_given_up_does_not_go_out)
{
    Core core;
    Plain port;
    core.exchange.setPort(&port);
    Raw pmk = { 8, 0, 1, 0, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
    pmk.resize(68);
    std::vector<Raw> all = { coreCommand(bcdc::kSetVar, 1, true, "cur_etheraddr", Raw(kUs, kUs + 6)), coreCommand(bcdc::kSetVar, 2, true, "sup_wpa", { 1, 0, 0, 0 }),
        coreCommand(bcdc::kSetVar, 3, true, "wpa_auth", { 0, 0, 4, 0 }), coreCommand(bcdc::kSetWsecPmk, 4, true, "", pmk) };
    for (const Raw &each : all) {
        const size_t before = port.commands.size();
        CHECK(core.exchange.command(nullptr, { each.data(), each.size() }));
        OK(core.exchange.step());
        if (port.commands.size() != before) {
            port.answer();
        }
        OK(core.exchange.step());
    }
    port.toSay.push_back({ ChipPort::Item::event, resultOf(kA, 36, 8) });
    port.toSay.push_back({ ChipPort::Item::event, resultOf(kB, 44, 8) });
    OK(core.exchange.step());
    port.commands.clear();
    port.full = true;
    port.toSay.push_back({ ChipPort::Item::event, requestFor(kA) });
    OK(core.exchange.step());
    OK(core.exchange.step()); // the frame for A is made, and waits
    port.toSay.push_back({ ChipPort::Item::event, requestFor(kB) });
    OK(core.exchange.step());
    port.full = false;
    OK(core.exchange.step());
    CHECK(port.commands.size() == 1);
    const Raw &frame = port.commands[0];
    CHECK(strcmp(reinterpret_cast<const char *>(&frame[16]), "mgmt_frame") == 0 && memcmp(&frame[16 + 11 + 14], kB, 6) == 0);
}

TEST(a_link_after_a_refused_join_is_not_held)
{
    Core core;
    Plain port;
    core.exchange.setPort(&port);
    const Raw join = coreCommand(bcdc::kSetSsid, 7, true, "", Raw(48)); // a number that no command of the bus's own has: this port answers some twice
    CHECK(core.exchange.command(nullptr, { join.data(), join.size() }));
    for (int i = 0; i < 6 && core.answers == 0; i++) {
        OK(core.exchange.step());
        if (!port.commands.empty() && port.toSay.empty() && core.answers == 0) {
            port.answer(port.name() == "join" ? -2 : 0);
        }
    }
    CHECK(core.answers == 1 && port.name() == "join");
    core.board.delay(100000);
    core.heard.clear();
    port.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kLink, 0, kA, {}, bcdc::kLinkUp) });
    OK(core.exchange.step());
    CHECK(core.heard == std::vector<uint32_t>{ bcdc::kLink });
}

TEST(a_link_ends_what_an_exchange_still_wants_to_send)
{
    Alone us;
    us.seen(kA, 36), us.seen(kB, 44);
    us.request(kB);
    CHECK(us.s.exchangeWaiting());
    us.event(bcdc::kLink, 0, kA, {}, bcdc::kLinkUp); // another one, with which no key was agreed on
    CHECK(!us.s.exchangeWaiting());
}

TEST(a_new_scan_says_again_where_an_access_point_is)
{
    Alone us;
    us.seen(kB, 36);
    us.request(kB);
    for (int i = 0; i < 4; i++) {
        CHECK(us.make() == "mgmt_frame");
        us.answer();
        us.event(189, 1, kB, Raw(us.lastValue.begin() + 28, us.lastValue.begin() + 32));
    }
    CHECK(us.make() == "auth_status" && us.lastValue[0] == 3);
    us.answer();
    us.seen(kB, 48);
    us.request(kB);
    CHECK(us.make() == "mgmt_frame" && us.lastValue[12] == 48); // without a question
}

TEST(a_chip_that_takes_nothing_any_more_is_given_up)
{
    for (const bool ours : { false, true }) {
        logged.clear();
        Core core;
        Plain port;
        core.exchange.setPort(&port);
        port.full = true;
        const Raw ask = coreCommand(bcdc::kGetVar, 7, false, "ver");
        if (ours) {
            port.toSay.push_back({ ChipPort::Item::event, resultOf(kA, 36, 2) });
            port.toSay.push_back({ ChipPort::Item::event, eventFrame(bcdc::kEscanResult, 0, nullptr, {}) });
        } else {
            CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
        }
        for (int i = 0; i < 49; i++) { // each look tries again, and does not begin to count anew
            OK(core.exchange.step());
            core.board.delay(100000);
        }
        core.board.delay(400000);
        CHECK(core.exchange.step() == kIOReturnNotResponding && wasLogged("the chip does not take command") && core.answers == 0);
    }
}

TEST(the_core_hears_that_a_command_is_still_worked_on_but_not_for_ever)
{
    logged.clear();
    Core core;
    Plain port;
    core.exchange.setPort(&port);
    CHECK(!core.exchange.stillWorks());
    const Raw ask = coreCommand(bcdc::kGetVar, 7, false, "ver");
    CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
    OK(core.exchange.step());
    CHECK(core.exchange.stillWorks() && logged.empty()); // new
    core.board.delay(1200000);
    CHECK(core.exchange.stillWorks() && wasLogged("command 262 ver is still worked on after 1200 ms"));
    core.board.delay(3000000);
    CHECK(core.exchange.stillWorks());
    core.board.delay(300000);
    CHECK(!core.exchange.stillWorks() && wasWrong("the chip does not work any more"));
    port.answer(); // too late: the core may have the command for something else by now
    OK(core.exchange.step());
    CHECK(core.answers == 0 && core.exchange.pause() == 0);
    for (int i = 0; i < 200; i++) { // more than there is room for
        CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
    }
    core.exchange.setPort(&port); // started again, even without a halt before: nothing old goes out
    OK(core.exchange.step());
    CHECK(port.commands.size() == 1 && core.answers == 0);
    CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
    OK(core.exchange.step());
    port.answer();
    OK(core.exchange.step());
    CHECK(port.commands.size() == 2 && core.answers == 1);
}

TEST(no_key_or_password_stays_in_the_exchange)
{
    const Raw secret = { 's', 'e', 'c', 'r', 'e', 't', '-', 'o', 'f', '-', 'o', 'n', 'e' };
    Raw info = { 1, 0, 0, 1, 0xe7, 3, uint8_t(secret.size()), 0 }; // of a kind that the supplicant does not know, so that it keeps nothing itself
    info.insert(info.end(), secret.begin(), secret.end());
    Raw key = { uint8_t(secret.size()), 0, 0, 0 };
    key.insert(key.end(), secret.begin(), secret.end());
    key.resize(4 + 64);
    for (const Raw &ask : { coreCommand(bcdc::kSetVar, 7, true, "wsec_info", info), coreCommand(bcdc::kSetWsecPmk, 8, true, "", key) }) {
        auto core = std::make_unique<Core>();
        Plain port;
        core->exchange.setPort(&port);
        CHECK(core->exchange.command(nullptr, { ask.data(), ask.size() }));
        OK(core->exchange.step());
        if (core->answers == 0) {
            port.answer(bcdc::kUnsupported); // with the question in it, as the real chip
            OK(core->exchange.step());
        }
        const uint8_t *at = reinterpret_cast<const uint8_t *>(&core->exchange), *end = at + sizeof(core->exchange);
        CHECK(core->answers == 1 && std::search(at, end, secret.begin(), secret.end()) == end);
    }
}

/// The model's chip holds as many frames as the real one takes at once, so that a steady upload can be tried in macOS.
TEST(the_models_chip_takes_packets_slowly)
{
    for (const bool slow : { false, true }) {
        auto model = std::make_unique<ChipModel>();
        auto port = std::make_unique<cyw::ModelPort>(*model);
        Core core;
        link(core);
        core.exchange.setPort(port.get());
        model->slow = slow;
        const Raw packet(1400), ask = coreCommand(bcdc::kGetVar, 7, false, "ver", {}, 260);
        unsigned longest = 0, asked = 0, waited = 0;
        for (unsigned ms = 0; ms < 5000; ms++) {
            if (ms % 100 == 0 && asked == core.answers) {
                CHECK(core.exchange.command(nullptr, { ask.data(), ask.size() }));
                asked++, waited = 0;
            }
            OK(core.exchange.step());
            while (core.exchange.transmit({ packet.data(), packet.size() }) == kIOReturnSuccess) {
            }
            waited = asked != core.answers ? waited + 1 : 0;
            longest = std::max(longest, waited);
            core.exchange.pause();
            core.board.delay(1000);
        }
        const uint64_t sent = core.exchange.counters().framesOut;
        CHECK(slow ? sent > 2000 && sent < 6000 && longest > 100 && longest < 400 : sent > 60000 && longest < 5);
        CHECK(core.exchange.counters().framesLate > 100 && asked >= (slow ? 25u : 50u));
        port->reset();
        CHECK(!model->slow);
    }
}
