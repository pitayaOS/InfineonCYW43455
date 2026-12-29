// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Journal.hpp
//  InfineonCYW43455
//
//  What is worth a line in the kernel's log. On the Pi the log goes over a serial line of 115200 baud and whoever prints waits for it: a line for
//  each packet held a download at 246 KB/s. So normally only what begins or ends something, and each refusal once; how much and
//  how fast is in Exchange::Counters. With `all`, everything.
//

#ifndef Journal_hpp
#define Journal_hpp

#include <stddef.h>
#include <stdint.h>

namespace cyw {

class Journal {
public:
    /// May change at any time. Not for measuring speed.
    volatile int all = 0;
    static constexpr int kSets = 2; // `all`: besides what is always said only each command that sets something, a few a second. Harmless beside a measurement
    bool everything() const { return all != 0 && all != kSets; }

    /// A command, 0 for its status if it went well.
    bool command(uint32_t number, bool set, const char *name, int32_t status);
    bool event(uint32_t type, uint32_t status) const;

private:
    struct Refused {
        uint32_t number;
        int32_t status;
        char name[24];
    };
    Refused _refused[64] = {};
    size_t _count = 0;
};

} // namespace cyw

#endif /* Journal_hpp */
