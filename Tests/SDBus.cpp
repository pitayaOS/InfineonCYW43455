// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDBus.cpp
//  Tests
//

#include "SDModel.hpp"
#include <functional>
#include <random>
#include "SDBus.hpp"

using namespace cyw;
using Reply = SDBus::Reply;

namespace {
struct Host {
    explicit Host(uint32_t mhz = 200) : model(mhz) { errors.clear(); }
    SDModel model;
    SDBus bus{ model };
    void start() { OK(bus.reset()); }
    void works() { uint8_t v = 0; model.memory(0, 0x13) = 0x5a; OK(bus.readByte(0, 0x13, v)); CHECK(v == 0x5a); }
};
}

TEST(sd_after_reset_a_card_can_be_identified)
{
    for (const uint32_t mhz : { 200u, 100u, 0u }) {
        Host r(mhz);
        r.start();
        CHECK(r.model.hz() >= 100000 && r.model.hz() <= 400000);
        CHECK((r.model.peek(0x28) & 0x3f) == 0);   // one data line, no high speed, no DMA
        CHECK(r.model.peek(0x38) == 0);            // no interrupt goes to the processor
        CHECK((r.model.peek(0x3c) >> 16) == 0);    // 3.3 V, no preset, no UHS mode
        OK(r.bus.command(0, 0, Reply::none));
        CHECK(errors.empty());
    }
}

TEST(sd_reset_works_again_whatever_was_before)
{
    Host r;
    r.start(); OK(r.bus.setHighSpeed()); r.bus.setFourLines(); r.model.badData = 1;
    Data d(512); r.model.fromCard.assign(1024, 7); CHECK(r.bus.read(2, 0, false, 512, d.data(), 512) != kIOReturnSuccess);
    r.start(); CHECK(r.model.hz() <= 400000 && (r.model.peek(0x28) & 0x3f) == 0); r.works();
}

TEST(sd_a_host_that_stays_in_reset_or_has_no_clock_is_an_error)
{
    { Host r; r.model.staysInReset = true; CHECK(r.bus.reset() == kIOReturnNotResponding); CHECK(errors.size() == 1); }
    errors.clear();
    { Host r; r.model.clockNeverStable = true; CHECK(r.bus.reset() == kIOReturnNotReady); CHECK(errors.size() == 1); }
}

TEST(sd_the_clock_is_the_fastest_that_is_not_above_the_wish)
{
    for (const uint32_t mhz : { 200u, 100u, 250u }) {
        for (const uint32_t wish : { 400000u, 1000000u, 12345678u, 24999999u, 25000000u }) {
            Host r(mhz);
            r.start(); OK(r.bus.setClock(wish));
            double best = 0;
            for (uint32_t n = 1; n < 1024; n++) if (const double f = mhz * 1e6 / (2 * n); f <= wish && f > best) best = f;
            CHECK(r.model.hz() == best);
            r.works();
        }
    }
}

TEST(sd_high_speed_four_lines_and_a_stopped_clock)
{
    Host r;
    r.start(); r.bus.setFourLines(); OK(r.bus.setHighSpeed());
    CHECK(r.model.hz() == 50e6 && (r.model.peek(0x28) & 6) == 6);
    r.works();
    r.model.enableCardInterrupt(SDBus::kStatuses);
    r.bus.stopClock();
    CHECK(r.model.hz() == 0 && r.model.peek(0x38) == 0);
}

TEST(sd_each_kind_of_answer)
{
    Host r;
    r.start();
    uint32_t a = 1;
    OK(r.bus.command(5, 0, Reply::unchecked, &a)); CHECK(a == 0x90ffff00);
    OK(r.bus.command(3, 0, Reply::normal, &a)); CHECK(a == 0x00010000);
    OK(r.bus.command(7, 0x00010000, Reply::busy, &a)); CHECK(a == 0x1e00);
    OK(r.bus.command(7, 0x00010000, Reply::busy)); // without interest in the answer; and the busy one before it is over
    r.works();
}

TEST(sd_single_bytes)
{
    Host r;
    r.start();
    OK(r.bus.writeByte(1, 0x1000e, 0x28)); CHECK(r.model.memory(1, 0x1000e) == 0x28);
    CHECK((r.model.seen.back().argument & ~(1u << 27 | 1u << 8)) == 0x92001c28);
    r.model.memory(0, 0x1ffff) = 9;
    uint8_t v = 0; OK(r.bus.readByte(0, 0x1ffff, v)); CHECK(v == 9);
    const size_t before = r.model.seen.size();
    CHECK(r.bus.readByte(8, 0, v) == kIOReturnBadArgument); CHECK(r.bus.writeByte(0, 0x20000, 1) == kIOReturnBadArgument);
    CHECK(r.model.seen.size() == before); // nothing went to the card
    r.model.refuses = true; CHECK(r.bus.readByte(2, 0, v) == kIOReturnDeviceError); CHECK(errors.size() == 1);
    r.model.refuses = false; r.works();
}

TEST(sd_data_of_all_lengths_arrive_both_ways)
{
    Host r;
    r.start(); r.bus.setFourLines(); OK(r.bus.setHighSpeed());
    const struct { uint8_t function; uint16_t block; } ways[] = { { 1, 64 }, { 2, 512 } };
    for (const auto &w : ways) {
        std::vector<size_t> lengths = { 1, 2, 3, 4, 5, 7, 8, 31, 63, size_t(w.block), size_t(w.block) * 2, size_t(w.block) * 3, size_t(w.block) * 64, size_t(w.block) * 511 };
        if (w.block == 512) for (const size_t n : { 64, 65, 510, 511 }) lengths.push_back(n);
        for (const size_t n : lengths) {
            Data out = noise(n + 1), in(n + 2, 0xee);
            const bool fits = n <= 0x8000;
            if (fits) {
                OK(r.bus.write(w.function, 0x8000, true, w.block, out.data() + 1, n)); // also from an odd address in memory
                for (size_t i = 0; i < n; i++) CHECK(r.model.memory(w.function, uint32_t(0x8000 + i)) == out[1 + i]);
                OK(r.bus.read(w.function, 0x8000, true, w.block, in.data() + 1, n));
                CHECK(std::equal(in.begin() + 1, in.end() - 1, out.begin() + 1));
            }
            r.model.toCard.clear();
            OK(r.bus.write(w.function, 0, false, w.block, out.data(), n));
            CHECK(r.model.toCard.size() == n && std::equal(r.model.toCard.begin(), r.model.toCard.end(), out.begin()));
            r.model.fromCard.assign(out.begin(), out.begin() + ptrdiff_t(n));
            OK(r.bus.read(w.function, 0, false, w.block, in.data() + 1, n));
            CHECK(std::equal(in.begin() + 1, in.end() - 1, out.begin()) && in.front() == 0xee && in.back() == 0xee); // and not a byte beside it
        }
    }
    CHECK(errors.empty() && r.bus.wireErrors == 0);
}

TEST(sd_impossible_transfers_never_reach_the_card)
{
    Host r;
    r.start();
    Data d(300000);
    const size_t before = r.model.seen.size();
    const struct { uint8_t function; uint32_t address; bool rising; uint16_t block; size_t length; } bad[] = {
        { 8, 0, false, 64, 4 }, { 1, 0x20000, false, 64, 4 }, { 1, 0x1ffff, true, 64, 4 }, { 1, 0x1ff80, true, 64, 192 }, { 1, 0, false, 64, 0 },
        { 1, 0, false, 64, 65 }, { 2, 0, false, 512, 513 }, { 2, 0, false, 512, 512 * 512 }, { 1, 0, false, 0, 4 },
    };
    for (const auto &b : bad) {
        CHECK(r.bus.read(b.function, b.address, b.rising, b.block, d.data(), b.length) == kIOReturnBadArgument);
        CHECK(r.bus.write(b.function, b.address, b.rising, b.block, d.data(), b.length) == kIOReturnBadArgument);
        CHECK(r.bus.beginTransfer(Direction::read, b.function, b.address, b.rising, b.block, b.length, 1) == kIOReturnBadArgument);
    }
    CHECK(r.model.seen.size() == before);
}

TEST(sd_errors_on_the_wire_are_told_and_the_next_command_works)
{
    Host r;
    r.start();
    Data d(1024, 1);
    uint8_t v = 0;
    r.model.badCommands = 1; CHECK(r.bus.readByte(0, 0, v) == kIOReturnIOError); CHECK(errors.size() == 1 && r.bus.wireErrors == 1); r.works();
    r.model.badCommands = 1; CHECK(r.bus.command(7, 0, Reply::busy) == kIOReturnIOError); r.works(); OK(r.bus.command(7, 0, Reply::busy));
    r.model.badCommands = 1; CHECK(r.bus.write(2, 0, false, 512, d.data(), 1024) == kIOReturnIOError); r.works();
    r.model.badData = 1; CHECK(r.bus.write(2, 0, false, 512, d.data(), 1024) == kIOReturnIOError); r.works();
    r.model.fromCard.assign(4096, 3);
    r.model.badData = 1; CHECK(r.bus.read(2, 0, false, 512, d.data(), 1024) == kIOReturnIOError); r.works();
    OK(r.bus.read(2, 0, false, 512, d.data(), 1024));
    CHECK(errors.size() == 5 && r.bus.wireErrors == 5);
    r.model.refuses = true; CHECK(r.bus.read(2, 0, false, 512, d.data(), 1024) == kIOReturnDeviceError); r.model.refuses = false;
    r.works(); OK(r.bus.write(2, 0, false, 512, d.data(), 1024));
    CHECK(errors.size() == 6 && r.bus.wireErrors == 5); // the card's refusal is no error of the wire
}

TEST(sd_nothing_waits_for_ever)
{
    { Host r; r.start(); r.model.noCard = true; CHECK(r.bus.command(5, 0, Reply::unchecked) == kIOReturnIOError); r.model.noCard = false; r.works(); }
    errors.clear();
    { Host r; r.start(); r.model.neverEnds = true; CHECK(r.bus.command(5, 0, Reply::unchecked) == kIOReturnTimeout); CHECK(errors.size() == 1); r.model.neverEnds = false; r.works(); }
    errors.clear();
    { Host r; r.start(); r.model.alwaysBusy = true; CHECK(r.bus.command(0, 0, Reply::none) == kIOReturnBusy); CHECK(errors.size() == 1); }
}

TEST(sd_a_quiet_bus_logs_and_counts_nothing)
{
    Host r;
    r.start(); r.bus.setQuiet(true);
    uint8_t v;
    r.model.badCommands = 1; CHECK(r.bus.readByte(0, 0, v) == kIOReturnIOError);
    r.model.refuses = true; CHECK(r.bus.readByte(0, 0, v) == kIOReturnDeviceError); r.model.refuses = false;
    CHECK(errors.empty() && r.bus.wireErrors == 0);
    r.bus.setQuiet(false); r.model.badCommands = 1; CHECK(r.bus.readByte(0, 0, v) == kIOReturnIOError); CHECK(errors.size() == 1);
}

TEST(sd_the_cards_interrupt_belongs_to_somebody_else)
{
    Host r;
    r.start();
    r.model.enableCardInterrupt(SDBus::kStatuses);
    r.model.cardWants = r.model.signalLocked = true;
    r.works();
    r.model.badCommands = 1; uint8_t v; CHECK(r.bus.readByte(0, 0, v) == kIOReturnIOError); r.works();
    Data d(1024, 5); OK(r.bus.write(2, 0, false, 512, d.data(), 1024));
    CHECK((r.model.peek(0x34) & 0x100) != 0 && r.model.peek(0x38) == 0x100);
}

TEST(sd_a_transfer_whose_data_somebody_else_moves)
{
    Host r;
    r.start();
    OK(r.bus.beginTransfer(Direction::read, 2, 0, false, 512, 2048, 1));
    OK(r.bus.endTransfer());
    CHECK(r.model.direct == 1 && (r.model.seen.back().mode & 1) != 0 && r.model.seen.back().blocks == (4u << 16 | 512));
    r.model.badData = 1;
    OK(r.bus.beginTransfer(Direction::write, 2, 0, true, 512, 512, 1));
    CHECK(r.bus.endTransfer() == kIOReturnIOError); CHECK(errors.size() == 1);
    r.works();
}

namespace {
/// Between the bus and the model: it sees each access and can change what the host says.
struct Spy final : cyw::Platform {
    SDModel model;
    uint32_t longestDelay = 0;
    std::function<uint32_t(uint32_t, uint32_t)> change = [](uint32_t, uint32_t v) { return v; };

    uint32_t read(uint32_t o) override { return change(o, model.read(o)); }
    void write(uint32_t o, uint32_t v) override { model.write(o, v); }
    uint64_t now() override { return model.now(); }
    void delay(uint32_t us) override { longestDelay = std::max(longestDelay, us); model.delay(us); }
    void expectInterrupt(uint32_t s) override { model.expectInterrupt(s); }
    bool sleepUntilInterrupt(uint32_t us) override { return model.sleepUntilInterrupt(us); }
    IOReturn drive(uint32_t l, bool h) override { return model.drive(l, h); }
    IOReturn setPin(uint32_t p, const char *f, const char *u) override { return model.setPin(p, f, u); }
    void random(uint8_t *o, size_t l) override { model.random(o, l); }
};
struct Sleeper {
    Spy spy;
    SDModel &model = spy.model;
    SDBus bus{ spy };
    Sleeper() { errors.clear(); OK(bus.reset()); }
    void works() { uint8_t v = 0; model.memory(0, 0x13) = 0x5a; OK(bus.readByte(0, 0x13, v)); CHECK(v == 0x5a); }
};
bool isAbort(const SDModel::Seen &s, uint32_t function) { return s.index == 52 && s.argument == (0x80000000u | 6u << 9 | function); }
}

// MARK: Asleep

namespace {
IOReturn transfer(Sleeper &r, size_t length = 1536, Direction direction = Direction::read)
{
    const IOReturn result = r.bus.beginTransfer(direction, 2, 0, false, 512, length, 1);
    return result == kIOReturnSuccess ? r.bus.endTransfer() : result;
}
}

TEST(sd_asleep_from_the_length_that_was_asked_for)
{
    for (const size_t from : { size_t(0), size_t(1), size_t(1024), size_t(1025), size_t(SIZE_MAX) }) {
        for (const size_t length : { size_t(4), size_t(512), size_t(1024), size_t(1536), size_t(511 * 512) }) {
            Sleeper r; r.bus.sleepsFrom = from;
            OK(transfer(r, length)); OK(transfer(r, length, Direction::write));
            const bool asleep = length >= from;
            CHECK(r.model.sleeps == (asleep ? 2 : 0) && r.bus.sleeps == r.model.sleeps && (r.model.expects != 0) == asleep && r.bus.missedEnds == 0);
            r.works();
        }
    }
    Sleeper r; CHECK(r.bus.sleepsFrom == SIZE_MAX); // as before, if nobody asks for it
}

TEST(sd_what_moves_by_hand_never_sleeps_this_way)
{
    Sleeper r; r.bus.sleepsFrom = 0; Data d(2048, 7);
    OK(r.bus.write(2, 0, false, 512, d.data(), 2048)); r.model.fromCard.assign(2048, 1); OK(r.bus.read(2, 0, false, 512, d.data(), 2048));
    OK(r.bus.command(7, 0x10000, Reply::busy)); r.works();
    CHECK(r.model.expects == 0 && r.model.sleeps == 0);
    OK(transfer(r)); CHECK(r.model.sleeps == 1); // and the next transfer of the driver's does
}

TEST(sd_the_processor_is_left_alone_meanwhile)
{
    Sleeper r; r.bus.sleepsFrom = 0; r.model.moves = 1500;
    OK(r.bus.beginTransfer(Direction::read, 2, 0, false, 512, 1536, 1));
    unsigned reads = 0; r.spy.longestDelay = 0;
    r.spy.change = [&](uint32_t, uint32_t x) { reads++; return x; };
    OK(r.bus.endTransfer());
    CHECK(reads == 3 && r.model.sleeps == 1 && r.model.tells == 1 && r.spy.longestDelay == 0);
}

TEST(sd_an_end_before_the_first_look)
{
    Sleeper r; r.bus.sleepsFrom = 0;
    OK(r.bus.beginTransfer(Direction::read, 2, 0, false, 512, 1536, 1)); r.model.delay(500);
    OK(r.bus.endTransfer()); CHECK(r.model.expects == 0 && r.model.sleeps == 0); r.works();
}

/// It ends between the look and expectInterrupt(), or between that and the sleep; and the interrupt of it may still come when the next transfer runs.
TEST(sd_an_end_between_the_two_calls)
{
    for (const bool lost : { false, true }) {
        Sleeper r; r.bus.sleepsFrom = 0;
        r.model.lost = lost; r.model.late = 30;
        r.model.asExpected = [&] { r.model.delay(200); };
        const uint64_t start = r.model.now();
        OK(transfer(r)); CHECK(r.model.sleeps == 0 && r.bus.sleeps == 0 && r.model.now() - start < 1000);
        r.model.asExpected = nullptr;
        for (int i = 0; i < 5; i++) { OK(transfer(r)); r.works(); }
    }
    Sleeper r; r.bus.sleepsFrom = 0; bool first = true; // the transfer ends exactly after the look that follows expectInterrupt()
    r.spy.change = [&](uint32_t o, uint32_t x) { if (o == 0x30 && r.model.expects == 1 && first) { first = false; r.model.delay(200); return x & ~2u; } return x; };
    const uint64_t start = r.model.now();
    OK(transfer(r)); CHECK(r.model.now() - start < 2000 && r.model.sleeps == 1);
}

TEST(sd_an_interrupt_that_never_comes)
{
    Sleeper r; r.bus.sleepsFrom = 0; r.model.lost = 1000000;
    for (int i = 0; i < 20; i++) {
        const uint64_t start = r.model.now();
        OK(transfer(r)); CHECK(r.model.now() - start < 3000); // not a second
    }
    CHECK(r.bus.missedEnds == 20 && r.bus.sleeps == 20 && errors.empty() && r.bus.wireErrors == 0); r.works();
}

TEST(sd_an_interrupt_that_comes_late)
{
    for (const uint32_t late : { 1u, 100u, 1900u, 2100u, 50000u }) {
        Sleeper r; r.bus.sleepsFrom = 0; r.model.late = late;
        for (int i = 0; i < 20; i++) { OK(transfer(r)); r.works(); }
        CHECK(errors.empty());
    }
}

/// "It has come" may speak of an old one, and what is wanted now is switched off with it.
TEST(sd_an_interrupt_left_over_from_before)
{
    for (const unsigned times : { 1u, 2u, 5u }) {
        Sleeper r; r.bus.sleepsFrom = 0; r.model.leftOver = times; r.model.moves = 1000;
        const uint64_t start = r.model.now();
        OK(transfer(r)); CHECK(r.model.now() - start < 2000 && r.model.expects == times + 1 && r.model.tells == 1 && r.bus.sleeps == 1);
        r.works();
    }
}

TEST(sd_sleeps_that_end_early)
{
    Sleeper r; r.bus.sleepsFrom = 0; r.model.early = 3;
    OK(transfer(r)); CHECK(r.model.sleeps == 4 && r.bus.sleeps == 1 && r.bus.missedEnds == 0); r.works();
    r.model.early = 1000000; OK(transfer(r)); r.works(); // never really asleep
}

TEST(sd_the_cards_interrupt_is_no_end)
{
    Sleeper r; r.bus.sleepsFrom = 0; r.model.enableCardInterrupt(SDBus::kStatuses); r.model.cardWants = true; r.model.signalLocked = true;
    OK(transfer(r)); OK(transfer(r, 2048, Direction::write)); CHECK(r.model.sleeps == 2 && r.model.tells == 2);
    CHECK(r.model.peek(0x38) & 0x100); // still wanted by the driver
}

TEST(sd_failures_asleep_are_the_same_as_awake)
{
    std::vector<std::string> said[2]; unsigned counted[2]; std::vector<uint32_t> after[2];
    for (const int asleep : { 0, 1 }) {
        Sleeper r; r.bus.sleepsFrom = asleep ? 0 : SIZE_MAX; const size_t lines = errors.size();
        r.model.badData = 1; CHECK(transfer(r) == kIOReturnIOError); CHECK(isAbort(r.model.seen.back(), 2)); r.works();
        r.model.badCommands = 1; CHECK(transfer(r) == kIOReturnIOError); r.works();
        r.model.refuses = true; CHECK(transfer(r) == kIOReturnDeviceError); r.model.refuses = false; r.works();
        r.spy.change = [](uint32_t o, uint32_t x) { return o == 0x30 && x & 2 ? x | 0x00108000 : x; }; OK(transfer(r)); // done in the last moment
        r.spy.change = [](uint32_t o, uint32_t x) { return o == 0x30 && x & 2 ? x | 0x00208000 : x; }; CHECK(transfer(r) == kIOReturnIOError);
        r.spy.change = [](uint32_t, uint32_t x) { return x; }; r.works();
        r.bus.setQuiet(true); r.model.badData = 1; CHECK(transfer(r) == kIOReturnIOError); r.bus.setQuiet(false); r.works();
        said[asleep].assign(errors.begin() + long(lines), errors.end()); counted[asleep] = r.bus.wireErrors;
        for (const auto &c : r.model.seen) { after[asleep].push_back(c.index); after[asleep].push_back(c.argument); }
    }
    CHECK(said[0] == said[1] && said[0].size() == 4 && counted[0] == counted[1] && after[0] == after[1]);
}

TEST(sd_a_transfer_that_never_ends_asleep)
{
    uint64_t took[2];
    for (const int asleep : { 0, 1 }) {
        Sleeper r; r.bus.sleepsFrom = asleep ? 0 : SIZE_MAX; r.model.moves = 20000000; const size_t lines = errors.size();
        const uint64_t start = r.model.now();
        CHECK(transfer(r) == kIOReturnTimeout); took[asleep] = r.model.now() - start;
        CHECK(errors.size() == lines + 1 && r.bus.wireErrors == 1 && isAbort(r.model.seen.back(), 2) && r.bus.missedEnds == 0 && r.model.longestSleep <= 2000);
        r.model.moves = 60; r.works(); OK(transfer(r));
    }
    CHECK(took[1] >= 1000000 && took[1] < took[0] + 5000);
}

TEST(sd_changed_between_two_transfers)
{
    Sleeper r;
    for (int i = 0; i < 6; i++) { r.bus.sleepsFrom = i % 2 ? 0 : SIZE_MAX; OK(transfer(r)); CHECK(r.model.sleeps == unsigned(i + 1) / 2); }
}

TEST(sd_any_mixture_with_an_interrupt_that_does_what_it_likes)
{
    std::mt19937 random(2);
    Sleeper r; r.bus.setFourLines(); OK(r.bus.setHighSpeed()); r.model.enableCardInterrupt(SDBus::kStatuses);
    unsigned bad = 0, good = 0;
    for (int n = 0; n < 6000; n++) {
        r.bus.sleepsFrom = random() % 3 ? random() % 4000 : 0;
        r.model.lost = random() % 4 == 0; r.model.leftOver = random() % 4 ? 0 : random() % 3; r.model.early = random() % 4 ? 0 : random() % 3; r.model.late = random() % 3 ? 0 : random() % 3000;
        r.model.moves = 1 + random() % (random() % 2 ? 60 : 6000); r.model.cardWants = random() % 2;
        r.model.asExpected = [&, pause = random() % 5 ? 0 : random() % 100] { if (pause) r.model.delay(uint32_t(pause)); };
        const bool fails = random() % 4 == 0; r.model.badData = fails;
        const uint64_t start = r.model.now(); const size_t lines = errors.size();
        const IOReturn result = transfer(r, random() % 5 ? 512 * (1 + random() % 8) : 1 + random() % 511, random() % 2 ? Direction::read : Direction::write);
        CHECK(result == (fails ? kIOReturnIOError : kIOReturnSuccess) && errors.size() == lines + fails && r.model.now() - start < 6000 + 2500);
        (fails ? bad : good)++;
        r.model.badData = 0; r.works();
    }
    CHECK(good > 3000 && bad > 1000 && r.bus.sleeps > 2000);
}
