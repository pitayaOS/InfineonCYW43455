// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Journal.cpp
//  InfineonCYW43455
//

#include "Journal.hpp"
#include "Commands.hpp"
#include "Supplicant.hpp"

#include <string.h>

namespace cyw {

bool Journal::command(uint32_t number, bool set, const char *name, int32_t status)
{
    if (everything() || (all == kSets && set)) {
        return true;
    }
    // kReassociate is also macOS's order to look for a better access point, some seconds after a join; roam_off its lock on that (0 at each finished join). Both are rare
    if (set && (number == bcdc::kSetSsid || number == bcdc::kDisassociate || number == bcdc::kReassociate
                || (number == bcdc::kSetVar && (strcmp(name, "join") == 0 || strcmp(name, "reassoc") == 0 || strcmp(name, "roam_off") == 0)))) {
        return true;
    }
    if (status == 0) {
        return false;
    }
    char shortened[sizeof(_refused[0].name)] = {};
    memcpy(shortened, name, strnlen(name, sizeof(shortened) - 1));
    for (size_t i = 0; i < _count; i++) {
        const Refused &each = _refused[i];
        if (each.number == number && each.status == status && memcmp(each.name, shortened, sizeof(shortened)) == 0) {
            return false;
        }
    }
    if (_count == sizeof(_refused) / sizeof(_refused[0])) {
        return false; // more kinds of refusals than this firmware has: `all` shows them
    }
    Refused &added = _refused[_count++];
    added.number = number;
    added.status = status;
    memcpy(added.name, shortened, sizeof(shortened));
    return true;
}

bool Journal::event(uint32_t type, uint32_t status) const
{
    switch (type) {
    case bcdc::kSetSsidEvent:
    case bcdc::kDeauth:
    case bcdc::kDeauthByThem:
    case bcdc::kDisassoc:
    case bcdc::kDisassocByThem:
    case bcdc::kLink:
    case bcdc::kRoam:
        return true;
    case bcdc::kAuth:
    case bcdc::kAssoc:
        return everything() || status != 0;
    default:
        return everything();
    }
}

} // namespace cyw
