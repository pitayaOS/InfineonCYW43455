// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Journal.cpp
//  Tests
//

#include "Commands.hpp"
#include "Journal.hpp"
#include "Supplicant.hpp"
#include "Test.hpp"

using cyw::Journal;

TEST(the_log_has_joins_and_each_refusal_once_and_nothing_that_repeats)
{
    Journal journal;
    CHECK(!journal.command(bcdc::kGetVar, false, "chanspecs", 0) && !journal.command(bcdc::kSetVar, true, "mpc", 0));
    for (int i = 0; i < 2; i++) {
        CHECK(journal.command(bcdc::kSetSsid, true, "", 0) && journal.command(bcdc::kDisassociate, true, "", 0));
        CHECK(journal.command(bcdc::kSetVar, true, "join", 0));
        CHECK(journal.command(bcdc::kReassociate, true, "", 0) && journal.command(bcdc::kSetVar, true, "reassoc", 0) && journal.command(bcdc::kSetVar, true, "roam_off", 0));
    }
    CHECK(!journal.command(bcdc::kGetSsid, false, "", 0) && !journal.command(bcdc::kSetVar, true, "join_pref", 0)
        && !journal.command(bcdc::kSetVar, true, "roam_prof", 0) && !journal.command(bcdc::kGetVar, false, "roam_off", 0));
    CHECK(journal.command(bcdc::kGetVar, false, "sta_info", -21) && !journal.command(bcdc::kGetVar, false, "sta_info", -21));
    CHECK(journal.command(bcdc::kGetVar, false, "sta_info", -23)); // another reason
    CHECK(journal.command(bcdc::kGetVar, false, "ecounters", -23)); // another name
    CHECK(journal.command(bcdc::kSetVar, true, "sta_info", -21) && journal.command(47, true, "", -21) && journal.command(48, true, "", -21));
    CHECK(!journal.command(48, true, "", -21) && !journal.command(bcdc::kGetVar, false, "sta_info", -21));
    const char *const longName = "a_name_that_is_longer_than_the_place_for_it";
    CHECK(journal.command(bcdc::kGetVar, false, longName, -1) && !journal.command(bcdc::kGetVar, false, longName, -1));
}

TEST(the_log_does_not_grow_with_refusals_without_end_and_all_shows_everything)
{
    Journal journal;
    unsigned lines = 0;
    for (int i = 0; i < 1000; i++) {
        lines += journal.command(uint32_t(i), false, "", -1) ? 1 : 0;
    }
    CHECK(lines == 64 && !journal.command(0, false, "", -1));
    CHECK(journal.command(bcdc::kSetSsid, true, "", 0));
    journal.all = 1;
    CHECK(journal.command(0, false, "", -1) && journal.command(bcdc::kGetVar, false, "ver", 0));
    for (uint32_t type = 0; type < 200; type++) {
        CHECK(journal.event(type, 0));
    }
}

/// Without the packets the log can stay on in a measurement (with them 2 Mbit/s).
TEST(the_log_can_have_the_settings_without_the_packets)
{
    Journal journal;
    CHECK(!journal.everything());
    journal.all = Journal::kSets;
    CHECK(!journal.everything() && journal.command(bcdc::kSetVar, true, "mpc", 0) && journal.command(86, true, "", 0));
    CHECK(!journal.command(bcdc::kGetVar, false, "counters", 0) && !journal.event(bcdc::kEscanResult, 0) && !journal.event(bcdc::kAuth, 0));
    CHECK(journal.command(bcdc::kGetVar, false, "sta_info", -21) && !journal.command(bcdc::kGetVar, false, "sta_info", -21) && journal.event(bcdc::kLink, 0));
    journal.all = 1;
    CHECK(journal.everything());
}

TEST(the_log_has_the_events_that_begin_or_end_something)
{
    const Journal journal;
    std::vector<uint32_t> good, bad;
    for (uint32_t type = 0; type < 200; type++) {
        if (journal.event(type, 0)) {
            good.push_back(type);
        }
        if (journal.event(type, 2)) {
            bad.push_back(type);
        }
    }
    CHECK((good == std::vector<uint32_t>{ 0, 5, 6, 11, 12, 16, 19 }));
    CHECK((bad == std::vector<uint32_t>{ 0, 3, 5, 6, 7, 11, 12, 16, 19 }));
}
