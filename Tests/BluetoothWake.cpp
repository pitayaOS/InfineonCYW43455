// Copyright 2027 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothWake.cpp
//  Tests
//
//  Who wakes the computer by Bluetooth, and who does not; and that macOS gets every byte afterwards. The packets are as macOS and the made-up devices in QEMU send them.
//

#include "BluetoothGate.hpp"
#include "Test.hpp"

namespace {

using Who = BluetoothWake::Who;

constexpr uint8_t kClassicKeys = 1, kLEKeys = 2, kHeadset = 3, kPhone = 4;

Data address(uint8_t who) { return { who, 0x0e, 0x0d, 0x0c, 0x0b, 0xc0 }; }
Data operator+(Data a, const Data &b) { a.insert(a.end(), b.begin(), b.end()); return a; }
Data event(uint8_t code, const Data &body) { return Data{ 4, code, uint8_t(body.size()) } + body; }
Data connected(uint8_t who) { return event(0x03, Data{ 0, who, 0 } + address(who) + Data{ 1, 0 }); }
Data connectedLE(uint8_t who, uint8_t status = 0, uint8_t role = 0) { return event(0x3e, Data{ 1, status, who, 0, role, 0 } + address(who) + Data{ 6, 0, 0, 0, 0x24, 0, 0 }); }
Data gone(uint8_t who, uint8_t reason) { return event(0x05, { 0, who, 0, reason }); }
Data asks(uint8_t who, uint8_t low, uint8_t high) { return event(0x04, address(who) + Data{ low, high, 0, 1 }); }
/// A packet of data. `first`: the flags of a first piece, 0x20 from the chip, 0 from macOS
Data data(uint8_t who, uint8_t channel, const Data &body, uint8_t flags = 0x20)
{
    return Data{ 2, who, flags, uint8_t(body.size() + 4), 0, uint8_t(body.size()), 0, channel, 0 } + body;
}
Data notified(uint8_t who, const Data &value) { return data(who, 4, Data{ 0x1b, 0x12, 0 } + value); }
Data report(uint8_t who, const Data &value) { return data(who, 0x41, Data{ 0xa1, 1 } + value); }
const Data kPressed = { 0, 0, 4, 0, 0, 0, 0, 0 }, kLetGo = Data(8, 0);

struct Night {
    BluetoothWake wake;
    void chip(const Data &p) { wake.came(p.data(), p.size()); }
    void mac(const Data &p) { wake.sent(p.data(), p.size()); }
    /// Two keyboards, a headset and a phone by Low Energy, as macOS leaves them when it goes to sleep.
    Night()
    {
        chip(connected(kClassicKeys)), chip(connectedLE(kLEKeys)), chip(connected(kHeadset)), chip(connectedLE(kPhone));
        mac(data(kClassicKeys, 1, { 2, 7, 4, 0, 0x13, 0, 0x50, 0 }, 0));
        mac(data(kLEKeys, 4, { 0x52, 0x16, 0, 0 }, 0));
        wake.begin(Who::nobody);
    }
    Who hears(const Data &p, size_t piece = 64)
    {
        Who who = wake.heard(nullptr, 0);
        for (size_t at = 0; at < p.size(); at += piece) {
            who = wake.heard(p.data() + at, std::min(piece, p.size() - at));
        }
        return who;
    }
    Data all()
    {
        Data out(wake.stored());
        size_t at = 0;
        while (const size_t count = wake.give(out.data() + at, 7)) {
            at += count;
        }
        return out;
    }
};

} // namespace

TEST(bluetooth_a_key_wakes_the_computer)
{
    CHECK(Night().wake.devices() == 2);
    for (const size_t piece : { 1, 3, 17, 64 }) {
        for (const Data &key : { report(kClassicKeys, kPressed), notified(kLEKeys, kPressed), notified(kLEKeys, { 0, 1, 0, 0 }) }) {
            Night night;
            CHECK(night.hears(key, piece) == Who::person);
            CHECK(night.all() == key); // and macOS gets the key
        }
    }
    Night night; // half of it says nothing yet, and is not lost if something else wakes the computer meanwhile
    const Data key = notified(kLEKeys, kPressed), half(key.begin(), key.begin() + 17);
    CHECK(night.hears(half) == Who::nobody && night.all() == half);
}

TEST(bluetooth_the_others_do_not_wake_it)
{
    const Data quiet[] = {
        report(kClassicKeys, kLetGo), notified(kLEKeys, kLetGo),                       // the key with which somebody sent it to sleep comes up
        notified(kLEKeys, { 87 }),                                                     // a battery
        data(kClassicKeys, 0x41, { 0xa1, 1, 0, 0, 4 }, 0x10),                          // not the beginning of anything
        report(kHeadset, kPressed), notified(kPhone, kPressed), data(kHeadset, 0x41, { 1, 2, 3, 4, 5 }),
        event(0x13, { 1, kHeadset, 0, 1, 0 }), event(0x14, { 0, kHeadset, 0, 2, 0, 3 }), // packets sent, a change of mode
        asks(kHeadset, 0x04, 0x24), asks(kPhone, 0x0c, 0x02), asks(9, 0x04, 0x05),      // headphones, a phone, a game controller want to connect
        gone(kHeadset, 0x13), gone(kPhone, 8), gone(kClassicKeys, 0x13),
        connectedLE(9, 0x3e), connectedLE(9, 0, 1),                                     // it did not come about; or the other side has chosen us
    };
    for (const Data &each : quiet) {
        Night night;
        CHECK(night.hears(each) == Who::nobody && night.all() == each);
    }
    Night night;
    Data all;
    for (const Data &each : quiet) {
        all = all + each;
    }
    CHECK(night.hears(all, 17) == Who::nobody && night.all() == all);
}

TEST(bluetooth_a_keyboard_that_comes_back_wakes_it)
{
    for (const uint8_t low : { 0x40, 0x80, 0xc0 }) { // one that was away before the sleep: known by its class
        Night night;
        CHECK(night.hears(asks(7, low, 0x05)) == Who::person);
    }
    Night known; // and one that macOS has had as a keyboard, whatever class it names
    CHECK(known.hears(gone(kClassicKeys, 0x13) + asks(kClassicKeys, 0, 0)) == Who::person);
    Night slept;
    slept.chip(gone(kLEKeys, 0x13));
    slept.wake.begin(Who::nobody);
    CHECK(slept.hears(connectedLE(kLEKeys)) == Who::person); // known by its address
    Night other;
    CHECK(other.hears(connectedLE(9)) == Who::macOS); // macOS wanted it, so macOS may look what it is
    Night off;                                        // it goes to sleep itself. macOS has to tell the chip that it may come back
    CHECK(off.hears(gone(kLEKeys, 0x13)) == Who::macOS);
    // Lost in the air a classic one comes back with nobody at it. Later it is a key again
    for (const bool later : { false, true }) {
        Night lost;
        CHECK(lost.hears(gone(kClassicKeys, 0x08)) == Who::nobody);
        for (unsigned i = 0; later && i < BluetoothWake::kSoon; i++) {
            lost.wake.heard(nullptr, 0);
        }
        CHECK(lost.hears(asks(kClassicKeys, 0x40, 0x05)) == (later ? Who::person : Who::macOS));
    }
}

/// How macOS tells that a link is a keyboard's: HID's channels, opened by either side, or its "suspend".
TEST(bluetooth_it_learns_who_is_a_keyboard)
{
    const auto learns = [](bool le, const auto &tell) {
        BluetoothWake wake;
        const Data comes = le ? connectedLE(5) : connected(5), key = le ? notified(5, kPressed) : report(5, kPressed);
        wake.came(comes.data(), comes.size());
        CHECK(wake.devices() == 0 && wake.came(key.data(), key.size()) == Who::nobody);
        tell(wake);
        return wake.came(key.data(), key.size()) == Who::person && wake.devices() == 1;
    };
    const auto mac = [](const Data &p) { return [p](BluetoothWake &w) { w.sent(p.data(), p.size()); }; };
    const auto chip = [](const Data &p) { return [p](BluetoothWake &w) { w.came(p.data(), p.size()); }; };
    CHECK(learns(false, mac(data(5, 1, { 2, 1, 4, 0, 0x11, 0, 0x40, 0 }, 0))) && learns(false, chip(data(5, 1, { 2, 1, 4, 0, 0x13, 0, 0x40, 0 }))));
    CHECK(learns(false, mac(data(5, 0x45, { 0x13 }, 0))) && learns(true, mac(data(5, 4, { 0x52, 0x16, 0, 1 }, 0))));
    const Data battery = { 9, 7, 2, 0, 0x12, 3, 0, 0x19, 0x2a }, service = { 9, 7, 0x0f, 0, 6, 0x10, 0, 0x4e, 0x2a, 0x11, 0, 2, 0x12, 0, 0x4a, 0x2a };
    CHECK(learns(true, chip(data(5, 4, service))) && !learns(true, chip(data(5, 4, battery)))); // what macOS reads when it is paired
    CHECK(!learns(false, mac(data(5, 1, { 2, 1, 4, 0, 0x19, 0, 0x40, 0 }, 0)))); // sound
    CHECK(!learns(false, mac(data(6, 0x45, { 0x13 }, 0))));                      // another link
    CHECK(!learns(true, mac(data(5, 4, { 0x12, 0x16, 0, 1, 0 }, 0))));           // another order
    Night night; // after the chip's Reset there is no link, but the keyboard stays known
    night.chip(event(0x0e, { 1, 3, 0x0c, 0 }));
    CHECK(night.wake.devices() == 0);
    night.chip(connectedLE(kLEKeys));
    CHECK(night.wake.devices() == 1);
}

TEST(bluetooth_a_long_night_fits)
{
    Night night;
    const Data sign = event(0x3e, Data{ 2, 1, 0, 0 } + address(9) + Data{ 31 } + Data(32, 0x55)), other = event(0x13, { 1, kHeadset, 0, 1, 0 });
    Data kept;
    for (int i = 0; i < 20000; i++) {
        CHECK(night.hears(sign, 17) == Who::nobody);
        if (i % 100 == 0) {
            CHECK(night.hears(other) == Who::nobody);
            kept = kept + other;
        }
    }
    CHECK(night.wake.advertising() == 20000 && night.wake.packets() == 20200 && night.all() == kept);

    Night loud; // what cannot be thrown away fills the store: macOS has to read it, and no byte is lost
    const Data long_ = data(kHeadset, 0x41, Data(200, 0x55));
    Data said;
    while (!loud.wake.full()) {
        CHECK(loud.hears(long_, 64) == (loud.wake.full() ? Who::macOS : Who::nobody));
        said = said + long_;
    }
    CHECK(loud.all() == said && said.size() > 30000);
}

TEST(bluetooth_a_fault_in_the_night_wakes_macos_only)
{
    const Data noise = { 0x55, 1, 2 }, tooLong = { 2, kHeadset, 0x20, 0xff, 0xff, 1 };
    for (const Data &each : { noise, tooLong, event(0x10, { 0x42 }), event(0xff, { 0x1b, 3, 1, 2 }) }) {
        Night night;
        CHECK(night.hears(each) == Who::macOS && night.all() == each);
    }
    Night night; // behind lost bytes nothing is a key
    CHECK(night.hears(noise + report(kClassicKeys, kPressed)) == Who::macOS);
}

/// The gate sees both directions, and knows of a key that macOS has not read when it falls asleep.
TEST(bluetooth_a_key_just_before_the_sleep)
{
    BluetoothGate gate;
    gate.setNow(1000);
    const Data comes = connectedLE(kLEKeys), suspend = data(kLEKeys, 4, { 0x52, 0x16, 0, 0 }, 0), key = notified(kLEKeys, kPressed);
    gate.fromChip(comes.data(), comes.size());
    Data out(600);
    CHECK(gate.fromHost(suspend.data(), suspend.size(), out.data()) == suspend.size() && gate.wake().devices() == 1);
    CHECK(gate.waiting() != 0 && !gate.personWaits(1000));
    gate.fromChip(key.data(), key.size());
    CHECK(gate.personWaits(1000) && gate.personWaits(3900) && !gate.personWaits(4100));
    while (gate.toHost(out.data(), out.size()) != 0) { }
    CHECK(!gate.personWaits(1000)); // macOS has it
    gate.fail();
    CHECK(gate.wake().devices() == 0);
    gate.wake().begin(Who::person);
    CHECK(gate.wake().heard(nullptr, 0) == Who::person); // and the first look of the sleep says so
}
