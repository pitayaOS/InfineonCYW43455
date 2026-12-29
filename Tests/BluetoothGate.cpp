// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothGate.cpp
//  Tests
//
//  What passes between the chip and macOS, what does not, and the answers that are changed or made on the way.
//

#include "BluetoothGate.hpp"
#include "BluetoothModel.hpp"
#include "BluetoothSending.hpp"
#include "Test.hpp"

namespace {

struct Heard {
    BluetoothGate::News news;
    uint16_t command;
    uint8_t value;
    bool operator==(const Heard &) const = default;
};
using News = BluetoothGate::News;

struct Gate {
    BluetoothGate gate;
    std::vector<Heard> heard;
    Gate()
    {
        gate.onNews([](void *self, News news, uint16_t command, uint8_t value) { static_cast<Gate *>(self)->heard.push_back({ news, command, value }); }, this);
    }
    /// All of it to the gate, and out of it, in pieces.
    Data up(const Data &bytes, size_t piece)
    {
        Data all;
        for (size_t at = 0; at < bytes.size();) {
            const size_t some = std::min({ piece, bytes.size() - at, gate.room() });
            CHECK(some != 0);
            gate.fromChip(bytes.data() + at, some);
            at += some;
            const Data out = read(piece);
            all.insert(all.end(), out.begin(), out.end());
        }
        return all;
    }
    Data read(size_t piece)
    {
        Data all, part(piece);
        while (const size_t count = gate.toHost(part.data(), piece)) {
            all.insert(all.end(), part.begin(), part.begin() + long(count));
        }
        return all;
    }
    /// What macOS sends, in pieces; returns what goes on to the chip.
    Data down(const Data &bytes, size_t piece)
    {
        Data all;
        for (size_t at = 0; at < bytes.size(); at += piece) {
            const size_t some = std::min(piece, bytes.size() - at);
            const Data in(bytes.begin() + long(at), bytes.begin() + long(at + some)); // a copy, so that reading past it is seen
            Data out(some + BluetoothGate::kLongestCommand);
            out.resize(gate.fromHost(in.data(), some, out.data()));
            all.insert(all.end(), out.begin(), out.end());
        }
        return all;
    }
};

Data operator+(Data a, const Data &b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

/// The model's answers to these commands, one after the other.
Data answers(BluetoothModel &model, const std::vector<uint16_t> &commands)
{
    Data all;
    for (const uint16_t command : commands) {
        const uint8_t ask[] = { 1, uint8_t(command), uint8_t(command >> 8), 0 };
        model.take(ask, sizeof(ask), model.rate());
        Data part(300);
        part.resize(model.give(part.data(), part.size()));
        all = all + part;
    }
    return all;
}

const Data kCrash = { 4, 0x10, 1, 0x42 }, kError = { 4, 0x10, 1, 0 };

/// The UART: what the chip has said waits in it.
struct Wire {
    Data queue;
    UARTState now = {};
    bool broken = false, loses = false; ///< bytes, just as the next ones are fetched
    uint32_t give(uint8_t *out, uint32_t room)
    {
        now.overruns += loses ? 1 : 0;
        loses = false;
        const size_t count = std::min<size_t>(room, queue.size());
        std::copy_n(queue.begin(), count, out);
        queue.erase(queue.begin(), queue.begin() + long(count));
        return uint32_t(count);
    }
    UARTState state() const { return now; }
    bool failed() const { return broken; }
};

/// As the kext does it: a fault goes to the gate, which tells macOS.
bool receive(BluetoothReceiving &receiving, Wire &wire, BluetoothGate &gate)
{
    const bool well = receiving.pump(wire, gate);
    if (!well) {
        gate.fail();
    }
    return well;
}

// What the CYW43455 of a Pi 5 answered under Linux
const uint8_t kReal[36] = { 0xff, 0xff, 0xff, 0x03, 0xcc, 0xff, 0xef, 0xff, 0xff, 0xff, 0xec, 0x1f, 0xf2, 0x0f, 0xe8, 0xfe, 0x3f, 0xf7, 0x8f, 0xff, 0x1c, 0x00, 0x04, 0x00,
                            0x61, 0xf7, 0xff, 0xff, 0x7f, 0xf8, 0xff, 0xff, 0xff, 0xff, 0x07, 0x08 };

} // namespace

TEST(bluetooth_only_the_chip_id_is_changed_on_the_way)
{
    BluetoothModel model;
    const Data said = answers(model, { 0x0c03, 0xfc79, 0x1002, 0x1009, 0xfc79 });
    Data wanted = said;
    wanted[7 + 7] = 63; // after the answer to Reset, 7 bytes long
    wanted[said.size() - 6] = 63;
    CHECK(said[7 + 7] == 107 && said[said.size() - 6] == 107);
    for (size_t piece = 1; piece < 20; piece++) {
        Gate g;
        CHECK(g.up(said, piece) == wanted);
        CHECK((g.heard == std::vector<Heard>{ { News::chip, 0xfc79, 107 }, { News::chip, 0xfc79, 107 } }));
        CHECK(g.gate.packets() == 5 && g.gate.noise() == 0 && !g.gate.failed());
    }
}

TEST(bluetooth_a_chip_that_does_not_tell_its_id_gets_the_known_one)
{
    const Data wanted = { 4, 0x0e, 10, 1, 0x79, 0xfc, 0, 63, 0, 0, 0, 0, 0 };
    Gate refused, small;
    CHECK(refused.up({ 4, 0x0e, 4, 1, 0x79, 0xfc, 1 }, 3) == wanted && (refused.heard == std::vector<Heard>{ { News::refused, 0xfc79, 1 } }));
    CHECK(small.up({ 4, 0x0e, 5, 1, 0x79, 0xfc, 0, 107 }, 8) == wanted && small.heard.empty());
}

TEST(bluetooth_bits_that_macos_needs_are_put_into_the_list_of_commands_and_no_others)
{
    Data list = { 4, 0x0e, 68, 1, 0x02, 0x10, 0 };
    list.resize(7 + 64);
    list[7 + 5] = 0x41; // 5.6 is there, 5.7 is not; 5.0 is nobody's business
    Data full = list;
    const uint8_t needed[][2] = { { 5, 6 }, { 5, 7 }, { 10, 5 }, { 10, 6 }, { 14, 3 }, { 14, 4 }, { 14, 5 }, { 14, 6 }, { 14, 7 }, { 17, 6 },
        { 18, 3 }, { 22, 2 }, { 24, 6 }, { 25, 0 }, { 25, 1 }, { 25, 2 }, { 26, 6 }, { 28, 3 } };
    for (const auto &bit : needed) {
        full[7 + bit[0]] |= uint8_t(1 << bit[1]);
    }
    Gate g;
    CHECK(g.up(list, 3) == full && g.heard.size() == 10);
    CHECK((g.heard[0] == Heard{ News::missing, 5, 0x80 }));
    g.heard.clear();
    CHECK(g.up(full, 71) == full && g.heard.empty());
    list[6] = 1; // refused: what follows is no list
    CHECK(g.up(list, 5) == list && (g.heard == std::vector<Heard>{ { News::refused, 0x1002, 1 } }));
}

TEST(bluetooth_the_real_chips_list_of_commands_lacks_one_bit)
{
    Data list = { 4, 0x0e, 68, 1, 0x02, 0x10, 0 };
    list.insert(list.end(), kReal, kReal + sizeof(kReal));
    list.resize(7 + 64);
    list[7 + 41] = 0x08;
    Data wanted = list;
    wanted[7 + 14] |= 0x10; // Read Local Supported Commands itself
    Gate g;
    CHECK(g.up(list, 5) == wanted && (g.heard == std::vector<Heard>{ { News::missing, 14, 0x10 } }));
}

TEST(bluetooth_refusals_are_told_and_pass_unchanged)
{
    const Data said = { 4, 0x0e, 4, 1, 0x05, 0x04, 2, 4, 0x0f, 4, 0, 1, 0x05, 0x04, 4, 0x0f, 4, 0x0c, 1, 0x05, 0x04 };
    for (size_t piece = 1; piece <= said.size(); piece++) {
        Gate g;
        CHECK(g.up(said, piece) == said && g.gate.packets() == 3);
        CHECK((g.heard == std::vector<Heard>{ { News::refused, 0x0405, 2 }, { News::refused, 0x0405, 0x0c } }));
    }
}

TEST(bluetooth_data_and_voice_that_look_like_answers_pass_unchanged)
{
    const Data inside = { 4, 0x0e, 10, 1, 0x79, 0xfc, 0, 107, 0, 0, 0, 0, 0, 4, 0x10, 1, 0x42 };
    Data said = Data{ 2, 0x0b, 0x20, uint8_t(inside.size()), 0 } + inside + Data{ 3, 0x0b, 0x00, uint8_t(inside.size()) } + inside
        + Data{ 4, 0x13, uint8_t(inside.size()) } + inside + Data{ 2, 0x0b, 0x20, 0x00, 0x04 };
    for (int i = 0; i < 1024; i++) {
        said.push_back(inside[size_t(i) % inside.size()]);
    }
    said = said + Data{ 2, 0x0b, 0x20, 0, 0, 3, 0x0b, 0, 0, 4, 0xff, 0 };
    for (const size_t piece : { size_t(1), size_t(2), size_t(7), size_t(64), said.size() }) {
        Gate g;
        CHECK(g.up(said, piece) == said && g.heard.empty() && g.gate.packets() == 7 && g.gate.noise() == 0 && !g.gate.failed());
    }
}

TEST(bluetooth_noise_and_diagnostics_do_not_reach_macos)
{
    Data diagnostic(63, 4); // 62 bytes that could be taken for events
    diagnostic[0] = 7;
    const Data event = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 };
    for (size_t piece = 1; piece < 80; piece += 3) {
        Gate g;
        CHECK(g.up(Data{ 0, 0xff, 9, 1 } + event + diagnostic + event + Data{ 0 } + event, piece) == event + event + event);
        CHECK(g.gate.noise() == 5 && g.gate.packets() == 3 && g.heard.empty());
    }
}

TEST(bluetooth_macos_never_sees_a_part_of_a_packet)
{
    const Data event = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 };
    Gate g;
    for (size_t i = 0; i < event.size(); i++) {
        CHECK(g.gate.waiting() == 0 && g.gate.begun() == (i != 0));
        g.gate.fromChip(&event[i], 1);
    }
    CHECK(g.gate.waiting() == event.size() && !g.gate.begun());
    g.gate.reset(); // the port was closed: what waited is not for the next one who opens it
    CHECK(g.gate.waiting() == 0);
    const Data half = { 2, 0x0b, 0x20, 100, 0, 1 };
    g.gate.fromChip(half.data(), half.size());
    g.gate.reset(); // the chip was started again in the middle of a packet, longer than the next
    CHECK(g.up(event, 2) == event);
}

TEST(bluetooth_a_crash_is_told_once_and_ends_everything_until_a_new_start)
{
    const Data event = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 }, command = { 1, 0x03, 0x0c, 0 };
    const Data dump = { 4, 0xff, 4, 0x1b, 0x03, 1, 2 }, tooLong = { 2, 0x0b, 0x20, 0xff, 0xff, 1 };
    const struct {
        Data said, wanted;
        Heard heard;
    } cases[] = { { kCrash, kCrash, { News::crashed, 0, 0x42 } }, { dump, kError, { News::dumps, 0, 0 } }, { tooLong, kError, { News::tooLong, 0, 0 } } };
    for (const auto &each : cases) {
        for (const size_t piece : { size_t(1), size_t(3), size_t(100) }) {
            Gate g;
            CHECK(g.up(event + each.said + each.said + event, piece) == event + each.wanted);
            CHECK(g.gate.failed() && (g.heard == std::vector<Heard>{ each.heard }));
            CHECK(g.down(command, 4).empty()); // the chip is not to be spoken to
            g.gate.fail(9); // once is enough
            CHECK(g.gate.waiting() == 0);
            g.gate.reset();
            CHECK(!g.gate.failed() && g.up(event, 2) == event && g.down(command, 4) == command);
        }
    }
    const Data other = { 4, 0xff, 3, 0x1b, 0x04, 1 }; // another event of the maker's
    Gate line, passes;
    CHECK(passes.up(other, 6) == other && !passes.gate.failed());
    line.gate.fromChip(event.data(), 3); // the UART fails in the middle of a packet
    line.gate.fail();
    CHECK(line.read(3) == kError);
}

TEST(bluetooth_nothing_that_came_behind_lost_bytes_reaches_macos)
{
    const Data first = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 }, second = { 4, 0x0f, 4, 0, 1, 0x05, 0x04 }, all = first + second + first + second;
    for (size_t at = 0; at < all.size(); at++) {
        for (size_t length = 1; length <= all.size() - at; length++) {
            for (const bool told : { false, true }) { // the UART's event may come after macOS's own thread has fetched the bytes
                Gate g;
                Wire wire;
                BluetoothReceiving receiving;
                wire.now.overruns = 5; // of before
                receiving.begin(wire.state());
                wire.queue = first;
                CHECK(receive(receiving, wire, g.gate) && g.read(9) == first);
                wire.queue = Data(all.begin(), all.begin() + long(at)) + Data(all.begin() + long(at + length), all.end());
                if (told) {
                    receiving.heard(kUARTReceived | kUARTOverrun);
                } else {
                    wire.loses = true;
                }
                CHECK(!receive(receiving, wire, g.gate) && g.read(9) == kError);
                receiving.heard(kUARTOverrun);
                CHECK(!receive(receiving, wire, g.gate) && g.read(9).empty()); // once
                g.gate.reset(); // the chip was started anew
                wire.queue = all;
                receiving.begin(wire.state());
                CHECK(receive(receiving, wire, g.gate) && g.read(9) == all);
            }
        }
    }
    // Also when macOS reads nothing, so that nothing is fetched
    Gate full;
    Wire wire;
    BluetoothReceiving receiving;
    for (int i = 0; i < 2000; i++) {
        wire.queue = wire.queue + first;
    }
    CHECK(receive(receiving, wire, full.gate) && full.gate.room() == 0 && !wire.queue.empty());
    wire.now.overruns = 1;
    CHECK(!receive(receiving, wire, full.gate));
    const Data out = full.read(5000);
    CHECK(out.size() % 7 == 4 && Data(out.end() - 4, out.end()) == kError);
}

TEST(bluetooth_a_uart_that_failed_is_told_after_the_packets_that_it_still_has)
{
    const Data event = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 }, half = { 4, 0x0e, 4, 1 };
    for (const bool told : { false, true }) {
        Gate g;
        Wire wire;
        BluetoothReceiving receiving;
        wire.queue = event + event + half;
        wire.broken = !told;
        receiving.heard(told ? kUARTFailed : 0);
        CHECK(!receive(receiving, wire, g.gate) && g.read(3) == event + event + kError);
        CHECK(!receive(receiving, wire, g.gate) && g.read(3).empty());
        wire.broken = false;
        g.gate.reset();
        receiving.begin(wire.state());
        wire.queue = event;
        CHECK(receive(receiving, wire, g.gate) && g.read(3) == event);
    }
    Gate crashed; // the chip said it itself: no second fault
    Wire wire;
    BluetoothReceiving receiving;
    wire.queue = kCrash + event;
    CHECK(receive(receiving, wire, crashed.gate) && crashed.read(3) == kCrash);
}

TEST(bluetooth_framing_errors_and_breaks_are_no_fault_and_told_once)
{
    const Data event = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 };
    for (const bool broke : { false, true }) {
        Gate g;
        Wire wire;
        BluetoothReceiving receiving;
        wire.now.framingErrors = 3, wire.now.breaks = 1; // as BT_ON rose
        receiving.begin(wire.state());
        const auto take = [&] {
            wire.queue = event;
            CHECK(receive(receiving, wire, g.gate) && g.read(9) == event);
            return receiving.firstDamage();
        };
        CHECK(!take());
        const UARTState open = wire.now;
        wire.now = {}; // the line was closed: it tells nothing
        CHECK(!take() && receiving.framingErrors() == 0 && receiving.breaks() == 0);
        wire.now = open;
        (broke ? wire.now.breaks : wire.now.framingErrors) += 2;
        CHECK(take() && receiving.framingErrors() == (broke ? 0 : 2) && receiving.breaks() == (broke ? 2 : 0));
        CHECK(!take());
        wire.now.framingErrors++;
        CHECK(!take());
        receiving.begin(wire.state());
        wire.now.breaks++;
        CHECK(!take());
    }
}

TEST(bluetooth_a_flush_leaves_the_hardware_error_that_macos_has_not_read)
{
    const Data event = { 4, 0x0e, 4, 1, 0x03, 0x0c, 0 };
    Gate g;
    g.gate.fromChip(event.data(), event.size());
    CHECK(g.gate.drop() == event.size() && g.gate.waiting() == 0 && g.gate.drop() == 0);
    for (size_t read = 0; read <= event.size() + kError.size(); read++) { // macOS has read so much when it flushes
        for (const bool crash : { false, true }) {
            Gate each;
            each.gate.fromChip(event.data(), event.size());
            crash ? each.gate.fromChip(kCrash.data(), kCrash.size()) : each.gate.fail();
            const Data error = crash ? kCrash : kError;
            Data got(read);
            CHECK(each.gate.toHost(got.data(), read) == read);
            CHECK(each.gate.drop() == (read < event.size() ? event.size() - read : 0) && each.gate.drop() == 0);
            const size_t had = read < event.size() ? 0 : read - event.size();
            CHECK(each.read(3) == Data(error.begin() + long(had), error.end())); // the rest of it, once
            CHECK(each.gate.drop() == 0 && each.gate.waiting() == 0);
            each.gate.reset();
            CHECK(each.up(event, 3) == event);
        }
    }
}

TEST(bluetooth_macos_is_told_another_chip_id_only_when_asked_for)
{
    BluetoothModel model;
    const Data said = answers(model, { 0x0c03, 0xfc79, 0x1002, 0x1009, 0xfc79 });
    const Data refusal = { 4, 0x0e, 4, 1, 0x79, 0xfc, 1 }, cut = { 4, 0x0e, 5, 1, 0x79, 0xfc, 0, 107 };
    const auto tells = [&](Gate &g, uint8_t id) {
        for (int i = 0; i < 2; i++) { // and after a Reset of the gate
            Data wanted = said;
            wanted[7 + 7] = wanted[said.size() - 6] = id;
            const Data none = { 4, 0x0e, 10, 1, 0x79, 0xfc, 0, id, 0, 0, 0, 0, 0 };
            CHECK(g.up(said, 5) == wanted && g.up(refusal, 3) == none && g.up(cut, 8) == none && g.gate.knownChip() == id);
            g.gate.reset();
        }
    };
    Gate g;
    tells(g, 63);
    for (const char *other : { "", "0", "1", "10", "1020", "103", "107", "630", "0x66", " 102", "102 ", "no" }) {
        CHECK(!g.gate.setKnownChip(other));
    }
    tells(g, 63);
    CHECK(g.gate.setKnownChip("102"));
    tells(g, 102);
    CHECK(!g.gate.setKnownChip("7"));
    tells(g, 102);
    CHECK(g.gate.setKnownChip("63"));
    tells(g, 63);
}

TEST(bluetooth_the_longest_packets_fit_and_a_slow_reader_loses_nothing)
{
    Data longest = { 2, 0x0b, 0x20, uint8_t((2032 - 5) & 0xff), (2032 - 5) >> 8 };
    longest.resize(2032, 0x5a);
    Gate g;
    CHECK(g.up(longest, 100) == longest);
    Data longer = longest;
    longer[3]++;
    CHECK(g.up(longer, 100) == kError && g.gate.failed());

    // The reader takes less than comes: room() says stop, and all arrives in order. Events up to 202 bytes, then data as long as the chip sends it and longer
    for (const size_t length : { size_t(0), size_t(1026), size_t(2032) }) {
        for (const size_t piece : { size_t(64), size_t(256), size_t(100000) }) {
            Gate slow;
            Data all, got;
            for (size_t i = 0; i < 200; i++) {
                Data packet = length == 0 ? Data{ 4, 0x13, uint8_t(i) } : Data{ 2, 0x0b, 0x20, uint8_t(length - 5), uint8_t((length - 5) >> 8) };
                packet.resize(length == 0 ? 3 + i : length, uint8_t(i));
                all = all + packet;
            }
            size_t at = 0;
            bool full = false;
            while (at < all.size() || slow.gate.waiting() != 0) {
                const size_t some = std::min({ all.size() - at, slow.gate.room(), piece });
                full = full || slow.gate.room() < piece;
                slow.gate.fromChip(all.data() + at, some);
                at += some;
                uint8_t out[77];
                const size_t count = slow.gate.toHost(out, sizeof(out));
                got.insert(got.end(), out, out + count);
                if (some == 0 && count == 0) {
                    break; // stuck
                }
            }
            CHECK((full || piece == 64) && got == all);
        }
    }
}

TEST(bluetooth_events_of_our_own_find_room_when_macos_reads_nothing)
{
    Data packet = { 4, 0x13, 61 }; // 64 bytes with its kind, so that whole packets fill the queue to its end
    packet.resize(64, 1);
    Gate g;
    size_t given = 0;
    while (g.gate.room() != 0) {
        const size_t some = std::min(g.gate.room(), packet.size());
        g.gate.fromChip(packet.data(), some);
        given += some;
    }
    CHECK(given > 7000);
    CHECK(g.down({ 1, 0x3b, 0xfc, 1, 0 }, 5).empty());
    g.gate.fail();
    const Data all = g.read(1000), end = Data{ 4, 0x0e, 4, 1, 0x3b, 0xfc, 1 } + kError;
    CHECK(all.size() == given / 64 * 64 + end.size() && Data(all.end() - long(end.size()), all.end()) == end);
}

TEST(bluetooth_commands_go_to_the_chip_whole_and_three_never)
{
    const Data reset = { 1, 0x03, 0x0c, 0 }, name = Data{ 1, 0x13, 0x0c, 255 } + Data(255, 1), data = { 2, 0x0b, 0x20, 3, 0, 1, 0x37, 0xfc },
               voice = { 3, 0x0b, 0, 2, 1, 2 }, none = { 2, 0x0b, 0x20, 0, 0 };
    const Data kept = { 1, 0x37, 0xfc, 2, 1, 3, 1, 0x39, 0xfc, 0, 1, 0x3b, 0xfc, 1, 0 };
    for (const size_t piece : { size_t(1), size_t(2), size_t(5), size_t(1000) }) {
        Gate g;
        CHECK(g.down(reset + name + data + kept + voice + none + reset, piece) == reset + name + data + voice + none + reset);
        CHECK((g.heard == std::vector<Heard>{ { News::kept, 0xfc37, 0 }, { News::kept, 0xfc39, 0 }, { News::kept, 0xfc3b, 0 } }));
        CHECK((g.read(4) == Data{ 4, 0x0e, 4, 1, 0x37, 0xfc, 1, 4, 0x0e, 4, 1, 0x39, 0xfc, 1, 4, 0x0e, 4, 1, 0x3b, 0xfc, 1 }));
        CHECK(g.gate.commands() == 6);
    }
    Gate half;
    CHECK(half.down({ 1, 0x13, 0x0c, 9, 1, 2 }, 6).empty()); // macOS closed the port in the middle: the chip never hears of it
    half.gate.reset();
    CHECK(half.down(reset, 1) == reset);
    CHECK(half.down(Data{ 0, 9 } + reset, 1) == reset);
}

/// For the log at a close: was the chip still thinking about something?
TEST(bluetooth_the_gate_knows_whether_the_last_command_was_answered)
{
    BluetoothGate gate;
    uint8_t out[600];
    const auto ask = [&](const std::vector<uint8_t> &bytes) { return gate.fromHost(bytes.data(), bytes.size(), out); };
    const auto say = [&](const std::vector<uint8_t> &bytes) { gate.fromChip(bytes.data(), bytes.size()); };
    CHECK(gate.last() == 0 && !gate.answered());
    CHECK(ask({ 1, 3, 0x0c, 0 }) == 4 && gate.last() == 0x0c03 && !gate.answered());
    say({ 4, 0x3e, 2, 1, 1 });          // an event of its own
    say({ 4, 0x0e, 4, 1, 1, 0x10, 0 }); // another command's answer
    CHECK(!gate.answered());
    say({ 4, 0x0e, 4, 1, 3, 0x0c, 0 });
    CHECK(gate.answered());
    say({ 4, 0x0f, 4, 0, 1, 5, 4 }); // a late one does not take it back
    CHECK(gate.answered());
    CHECK(ask({ 1, 5, 4 }) == 0 && gate.last() == 0x0c03); // not whole yet
    CHECK(ask({ 0 }) == 4 && gate.last() == 0x0405 && !gate.answered());
    say({ 4, 0x0f, 4, 0, 1, 5, 4 }); // Command Status, good
    CHECK(gate.answered());
    ask({ 1, 5, 4, 0 });
    say({ 4, 0x0f, 4, 0x0c, 1, 5, 4 }); // and with an error
    CHECK(gate.answered());
    ask({ 1, 0x37, 0xfc, 0 }); // answered here: it never went to the chip
    CHECK(gate.last() == 0x0405 && gate.answered());
    gate.reset();
    CHECK(gate.last() == 0 && !gate.answered());
}

/// Which connections there are, and when sound last went over them: for Wi-Fi's start of the chip (BluetoothUse).
TEST(the_gate_knows_which_devices_are_connected_and_when_there_was_sound)
{
    Gate g;
    const BluetoothUse &use = g.gate.use();
    CHECK(use.onMS(5000) == BluetoothUse::kNever);
    g.gate.use().opened(true, 500);
    CHECK(use.onMS(500) == 0 && use.onMS(99999) == 0);
    g.gate.reset(); // the chip's Reset does not switch macOS's Bluetooth off
    CHECK(use.onMS(99999) == 0);
    g.gate.use().opened(false, 100000);
    CHECK(use.onMS(100000) == 0 && use.onMS(103000) == 3000);
    const auto at = [&](uint64_t ms) { g.gate.setNow(ms); };
    CHECK(use.devices() == 0 && use.soundMS(5000) == BluetoothUse::kNever);
    at(1000);
    const Data low = { 4, 0x3e, 19, 1, 0, 0x40, 0, 0, 0, 1, 2, 3, 4, 5, 6, 24, 0, 0, 0, 72, 0, 0 };
    Data refused = low, enhanced(34, 0), none = low;
    refused[4] = 0x02;
    enhanced[0] = 4, enhanced[1] = 0x3e, enhanced[2] = 31, enhanced[3] = 0x0a, enhanced[5] = 0x41;
    none[3] = 0x02; // a report of an advertisement
    g.up(refused, 5), g.up(none, 5);
    CHECK(use.devices() == 0 && use.soundMS(1000) == BluetoothUse::kNever);
    g.up(low, 5);
    CHECK(use.devices() == 1 && use.soundMS(1000) == 0 && use.soundMS(3500) == 2500);
    g.up(low, 7); // told twice: still one
    CHECK(use.devices() == 1);
    at(2000);
    g.up(enhanced, 9);
    CHECK(use.devices() == 2 && use.soundMS(2000) == 0);
    at(3000);
    const Data classic = { 4, 3, 11, 0, 0x0b, 0, 1, 2, 3, 4, 5, 6, 1, 0 };
    Data failed = classic;
    failed[3] = 4;
    g.up(failed, 14);
    CHECK(use.devices() == 2);
    g.up(classic, 14);
    CHECK(use.devices() == 3);
    at(9000);
    const auto packet = [](size_t length) { Data all(length, 0); all[0] = 2, all[1] = 0x0b, all[2] = 0x20, all[3] = uint8_t(length - 5), all[4] = uint8_t((length - 5) >> 8); return all; };
    for (unsigned i = 0; i < 266; i++) { // two seconds of a quick mouse, and keys
        at(9000 + i * 1000 / 133);
        g.up(packet(20), 3);
    }
    CHECK(use.soundMS(11000) == 8000); // only the last device's coming counts
    for (unsigned i = 0; i < 40; i++) { // a second of music at 16 kB
        at(11000 + i * 25);
        g.down(packet(400), 97);
    }
    CHECK(use.soundMS(12000) <= 500);
    at(30000);
    for (unsigned i = 0; i < 10; i++) { // to and fro count together
        g.down(packet(400), 97), g.up(packet(400), 50);
    }
    CHECK(use.soundMS(30000) == 0);
    at(31000);
    g.up(packet(400), 50); // a second later the count has begun anew
    CHECK(use.soundMS(31000) == 1000);
    Data voice(20, 0);
    voice[0] = 4, voice[1] = 0x2c, voice[2] = 17, voice[4] = 0x0c, voice[12] = 2;
    g.up(voice, 6);
    at(60000);
    CHECK(use.devices() == 3 && use.soundMS(60000) == 0); // a voice link is no device of its own, and sound as long as it is up
    g.up({ 4, 5, 4, 0, 0x0c, 0, 0x13 }, 7);
    CHECK(use.devices() == 3 && use.soundMS(60000) == 29000);
    g.down({ 1, 5, 0x14, 2, 0x0b, 0 }, 6); // a command is no use of a device
    g.up({ 4, 0x13, 5, 1, 0x0b, 0, 1, 0 }, 8); // nor is an event
    CHECK(use.soundMS(60000) == 29000);
    CHECK(use.soundMS(11000) == 0); // asked with an older time: not a huge number
    g.up({ 4, 5, 4, 0, 0x40, 0, 0x13 }, 7);
    CHECK(use.devices() == 2);
    g.up({ 4, 5, 4, 0, 0x40, 0, 0x13 }, 7);
    g.up({ 4, 5, 4, 2, 0x41, 0, 0x13 }, 7); // a refusal ends nothing
    CHECK(use.devices() == 2);
    g.up({ 4, 0x0e, 4, 1, 3, 0x0c, 1 }, 7); // a Reset that was refused
    CHECK(use.devices() == 2);
    g.up({ 4, 0x0e, 4, 1, 3, 0x0c, 0 }, 7);
    CHECK(use.devices() == 0 && use.soundMS(13000) == BluetoothUse::kNever);
    g.up(low, 22);
    CHECK(use.devices() == 1);
    g.gate.fail();
    CHECK(use.devices() == 0);
    g.gate.reset();
    g.up(low, 22);
    g.gate.reset();
    CHECK(use.devices() == 0 && use.soundMS(13000) == BluetoothUse::kNever);
    for (uint8_t i = 0; i < 40; i++) { // more than it can hold: no harm, and one that goes is not counted twice
        Data each = low;
        each[5] = i;
        g.up(each, 22);
    }
    CHECK(use.devices() == BluetoothUse::kMost);
}
