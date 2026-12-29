// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Bluetooth.cpp
//  Tests
//
//  The model of the chip's Bluetooth half. It must be right about HCI itself, or a run of macOS against it says nothing.
//

#include "BluetoothModel.hpp"
#include "Test.hpp"

namespace {

struct Bluetooth {
    BluetoothModel model;
    Bluetooth()
    {
        const uint8_t address[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
        model.configure(address);
    }
    void send(const Data &data, uint32_t rate = BluetoothModel::kRate) { model.take(data.data(), data.size(), rate); }
    Data receive(size_t room = 4096)
    {
        Data out(room);
        out.resize(model.give(out.data(), room));
        return out;
    }
    Data ask(const Data &data)
    {
        send(data);
        return receive();
    }
};

} // namespace

TEST(bluetooth_reset_is_answered_and_vendor_commands_are_refused_but_for_the_known_ones)
{
    Bluetooth chip;
    CHECK((chip.ask({ 1, 0x03, 0x0c, 0 }) == Data{ 4, 0x0e, 4, 1, 0x03, 0x0c, 0 }));
    CHECK((chip.ask({ 1, 0x79, 0xfc, 0 }) == Data{ 4, 0x0e, 10, 1, 0x79, 0xfc, 0, 107, 0xfe, 0xff, 0xff, 0x7e, 0x01 }));
    for (int low = 0; low < 256; low++) {
        const bool known = low == 0x79 || low == 0x1c || low == 0x1d || low == 0x27 || low == 0x28; // these have another length
        CHECK((chip.ask({ 1, uint8_t(low), 0xfc, 1, 7 }) == Data{ 4, 0x0e, 4, 1, uint8_t(low), 0xfc, uint8_t(known ? 0x12 : 1) }));
    }
    CHECK((chip.ask({ 1, 0x1c, 0xfc, 5, 0, 1, 2, 3, 4 }) == Data{ 4, 0x0e, 4, 1, 0x1c, 0xfc, 0 }) && !chip.model.voiceIsHere());
    CHECK((chip.ask({ 1, 0x1d, 0xfc, 0 }) == Data{ 4, 0x0e, 9, 1, 0x1d, 0xfc, 0, 0, 1, 2, 3, 4 }));
    const uint8_t address[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    Bluetooth other;
    other.model.configure(address, 63);
    CHECK(other.ask({ 1, 0x79, 0xfc, 0 })[7] == 63);
    CHECK((chip.ask({ 1, 0x03, 0x0c, 1, 0 }) == Data{ 4, 0x0e, 4, 1, 0x03, 0x0c, 0x12 })); // Reset takes nothing
    CHECK((chip.ask({ 1, 0x09, 0x10, 0 }) == Data{ 4, 0x0e, 10, 1, 0x09, 0x10, 0, 0x55, 0x44, 0x33, 0x22, 0x11, 0x02 }));
}

TEST(bluetooth_packets_may_come_in_any_pieces_and_answers_leave_in_any)
{
    Bluetooth whole, pieces;
    const Data all = { 1, 0x03, 0x0c, 0, 2, 0x0b, 0x20, 3, 0, 9, 9, 9, 1, 0x01, 0x10, 0, 1, 0x01, 0x0c, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    whole.send(all);
    for (const uint8_t byte : all) {
        pieces.send({ byte });
    }
    const Data expected = whole.receive();
    Data got;
    while (pieces.model.waiting() != 0) {
        const Data part = pieces.receive(3);
        got.insert(got.end(), part.begin(), part.end());
    }
    CHECK(got == expected);
    CHECK((Data(expected.begin() + 7, expected.begin() + 15) == Data{ 4, 0x13, 5, 1, 0x0b, 0, 1, 0 })); // the data's room given back
    CHECK(whole.model.noise() == 0 && pieces.model.noise() == 0);
}

TEST(bluetooth_at_the_wrong_rate_nothing_arrives)
{
    Bluetooth chip;
    chip.send({ 1, 0x03, 0x0c, 0 }, 115200);
    CHECK(chip.receive().empty() && chip.model.noise() == 4);
    CHECK(chip.ask({ 1, 0x03, 0x0c, 0 }).size() == 7);
    CHECK((chip.ask({ 0, 9, 1, 0x03, 0x0c, 0 }).size() == 7)); // what is no packet is passed over
    CHECK(chip.model.noise() == 6);
}

TEST(bluetooth_the_list_of_supported_commands_says_what_the_model_answers)
{
    // Every standard command that is answered has its bit in the list, and no two share one
    Bluetooth chip;
    const Data list = chip.ask({ 1, 0x02, 0x10, 0 });
    CHECK(list.size() == 7 + 64);
    int bits = 0, answered = 0;
    for (size_t i = 7; i < list.size(); i++) {
        bits += __builtin_popcount(list[i]);
    }
    for (uint32_t number = 0; number < 0xfc00; number++) {
        const Data answer = chip.ask({ 1, uint8_t(number), uint8_t(number >> 8), 0 });
        CHECK(answer.size() >= 7);
        if (answer[1] == 0x0e && answer[6] != 1) {
            answered++;
        }
    }
    CHECK(bits == answered);
    CHECK((list[7 + 5] & 0x80) != 0 && (list[7 + 14] & 0x08) != 0 && (list[7 + 25] & 0x07) == 0x07);
}

TEST(bluetooth_what_bluetoothd_must_have_is_in_the_list)
{
    // bluetoothd of macOS 26.5 does not send a command that the list lacks, and ends its start-up without one of these
    Bluetooth chip;
    const Data list = chip.ask({ 1, 0x02, 0x10, 0 });
    const uint8_t needed[][2] = { { 5, 6 }, { 5, 7 }, { 10, 5 }, { 10, 6 }, { 14, 3 }, { 14, 4 }, { 14, 5 }, { 14, 6 }, { 14, 7 }, { 17, 6 },
        { 18, 3 }, { 22, 2 }, { 24, 6 }, { 25, 0 }, { 25, 1 }, { 25, 2 }, { 26, 6 }, { 28, 3 } };
    for (const auto &bit : needed) {
        CHECK((list[7 + bit[0]] >> bit[1] & 1) != 0);
    }
}

TEST(bluetooth_the_hosts_completed_packets_are_not_answered)
{
    Bluetooth chip;
    CHECK(chip.ask({ 1, 0x31, 0x0c, 1, 1 }).size() == 7);
    CHECK((chip.ask({ 1, 0x35, 0x0c, 5, 1, 0x0b, 0, 1, 0 }).empty()));
    CHECK((chip.ask({ 1, 0x35, 0x0c, 9, 2, 0x0b, 0, 1, 0, 0x0c, 0, 1, 0 }).empty()));
    CHECK((chip.ask({ 1, 0x35, 0x0c, 5, 2, 0x0b, 0, 1, 0 }) == Data{ 4, 0x0e, 4, 1, 0x35, 0x0c, 0x12 }));
}

TEST(bluetooth_answers_without_room_are_counted_and_the_rest_stay_whole)
{
    Bluetooth chip;
    for (int i = 0; i < 100; i++) {
        chip.send({ 1, 0x14, 0x0c, 0 }); // the name: 255 bytes each
    }
    const Data all = chip.receive();
    CHECK(all.size() % 255 == 0 && all.size() / 255 + chip.model.dropped() == 100);
}
