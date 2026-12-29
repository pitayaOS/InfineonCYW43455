// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Turns.cpp
//  Tests
//

#include "Test.hpp"
#include "Turns.hpp"

#include <algorithm>
#include <vector>

using cyw::Turns;

namespace {

enum { kRest, kBackground, kVideo, kVoice };

/// macOS's queues as Skywalk.cpp has them, and a chip that has room for so many frames in each pass.
struct Line {
    Turns turns;
    std::vector<unsigned> has = std::vector<unsigned>(4), sent = std::vector<unsigned>(4);
    unsigned room = 0;

    Line() // macOS's order (the rest is asked first)
    {
        turns.setClass(kRest, Turns::Class::rest);
        turns.setClass(kBackground, Turns::Class::background);
        turns.setClass(kVideo, Turns::Class::video);
        turns.setClass(kVoice, Turns::Class::voice);
    }
    void send(unsigned queue) // as transmit()
    {
        if (has[queue] == 0) {
            return;
        }
        if (!turns.may(queue)) {
            return;
        }
        const unsigned taken = std::min(has[queue], room);
        has[queue] -= taken, room -= taken, sent[queue] += taken;
        if (taken != 0) {
            turns.took(queue);
        }
        if (has[queue] != 0) {
            turns.wait(queue);
        }
    }
    void pass(unsigned more) // as completeTransmitted()
    {
        room = more;
        turns.askAll([this](unsigned queue) { send(queue); });
    }
};

} // namespace

TEST(a_single_packet_does_not_wait_for_the_end_of_an_upload)
{
    for (const unsigned room : { 1u, 2u, 40u }) {
        for (unsigned upload = 0; upload < 4; upload++) {
            for (unsigned other = 0; other < 4; other++) {
                if (other == upload) {
                    continue;
                }
                Line line;
                line.has[upload] = 1000000;
                line.send(upload);
                const bool better = other > upload && other >= kVideo; // in the order of the numbers above: voice, video
                for (unsigned i = 0; i < 100; i++) {
                    line.has[other] = 1;
                    line.send(other); // macOS brings it: no room
                    unsigned passes = 0;
                    while (line.has[other] != 0) {
                        CHECK(passes < Turns::kPatience + 1);
                        line.has[upload]++;
                        line.send(upload); // and more of the upload
                        line.pass(room);
                        passes++;
                    }
                    CHECK(!better || passes <= (room == 1 ? 2 : 1)); // with room for one, an upload that was passed over has its turn between
                }
                CHECK(line.sent[other] == 100 && line.sent[upload] >= 100 * room - 100);
            }
        }
    }
}

TEST(endless_flows_share_the_air_by_their_class_and_none_is_left_out)
{
    const auto run = [](std::vector<unsigned> flows) {
        Line line;
        for (const unsigned each : flows) {
            line.has[each] = 1000000;
            line.send(each);
        }
        for (unsigned i = 0; i < 700; i++) {
            line.pass(10);
        }
        CHECK(line.sent[0] + line.sent[1] + line.sent[2] + line.sent[3] == 7000); // no room is wasted
        return line.sent;
    };
    const auto both = run({ kRest, kBackground });
    CHECK(both[kBackground] == 1400 && both[kRest] == 5600); // one of five
    const auto all = run({ kRest, kBackground, kVideo, kVoice });
    CHECK(all[kVoice] == 2820 && all[kVideo] == 1400 && all[kRest] == 1390 && all[kBackground] == 1390);
    const auto call = run({ kRest, kVoice });
    CHECK(call[kVoice] == 5600 && call[kRest] == 1400);
    CHECK(run({ kBackground })[kBackground] == 7000);
}

TEST(room_goes_to_a_waiting_queue_of_a_better_class_first)
{
    Line line;
    line.has[kRest] = 100, line.has[kVoice] = 1, line.has[kVideo] = 1;
    line.send(kRest), line.send(kVideo), line.send(kVoice);
    line.room = 5;
    line.send(kRest); // macOS brings more before the others were asked
    CHECK(line.sent[kRest] == 0);
    line.pass(1);
    CHECK(line.sent[kVoice] == 1 && line.sent[kVideo] == 0);
    line.pass(1);
    CHECK(line.sent[kVideo] == 1 && line.sent[kRest] == 0);
    line.pass(5);
    CHECK(line.sent[kRest] == 5);
}

TEST(a_queue_that_lost_its_packets_holds_nobody_up)
{
    Line line;
    line.has[0] = 5, line.has[3] = 5;
    line.send(0);
    line.send(3);
    CHECK(line.turns.waits(0) && line.turns.waits(3));
    line.has[0] = 0; // Wi-Fi went off, and macOS threw them away
    line.pass(5);
    CHECK(line.sent[3] == 5 && !line.turns.anyWaits());
    line.room = 3;
    line.has[1] = 2;
    line.send(1); // nobody waits: at once
    CHECK(line.sent[1] == 2 && !line.turns.anyWaits());
}

TEST(a_queue_saves_up_no_turns_while_it_has_nothing)
{
    for (const bool emptied : { false, true }) {
        Line line;
        line.has[kVoice] = 1000000;
        line.send(kVoice);
        if (emptied) { // it waited and was passed over, and then macOS threw its packets away
            line.has[kBackground] = 5;
            line.send(kBackground);
            for (unsigned i = 0; i < Turns::kPatience; i++) {
                line.pass(1);
            }
            CHECK(line.sent[kBackground] == 0);
            line.has[kBackground] = 0;
            line.pass(1);
        }
        for (unsigned i = 0; i < 20; i++) {
            line.pass(1);
        }
        line.has[kBackground] = 5;
        line.send(kBackground);
        for (unsigned i = 0; i < Turns::kPatience; i++) {
            line.pass(1);
            CHECK(line.sent[kBackground] == 0);
        }
        line.pass(1);
        CHECK(line.sent[kBackground] == 1);
    }
}

/// 802.1D's numbers, as 802.11 puts them into its classes: 1 and 2 background, 0 and 3 the rest, 4 and 5 video, 6 and 7 voice.
TEST(each_queues_class_has_its_priority_on_the_air)
{
    using Class = cyw::Turns::Class;
    cyw::Turns turns;
    CHECK(turns.priority(0) == 0);
    const Class order[] = { Class::rest, Class::background, Class::video, Class::voice };
    const uint8_t expected[] = { 0, 1, 5, 6 };
    for (unsigned i = 0; i < 4; i++) {
        turns.setClass(i, order[i]);
        CHECK(turns.priority(i) == expected[i]);
    }
}
