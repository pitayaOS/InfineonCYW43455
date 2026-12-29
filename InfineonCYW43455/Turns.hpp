// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Turns.hpp
//  InfineonCYW43455
//
//  Whose turn it is when the chip has room again. macOS has a queue for each class of traffic, and each gives all it has as soon as it is asked. Asked always
//  in the same order, the first one with an upload took all the room for as long as the upload went on, and a ping in another queue waited for its end
//  (on a Pi 5 up to 32 s).
//

#ifndef Turns_hpp
#define Turns_hpp

#include <stdint.h>

namespace cyw {

/// Queues are numbers from 0, each of a class: voice first, then video, the rest, the background, as Wi-Fi's classes intend. One that finds no room waits, and none goes
/// before a waiting one of a better class. One that was passed over kPatience times comes first, so none waits for ever. Not thread-safe.
class Turns {
public:
    enum class Class : uint8_t { voice, video, rest, background };
    static constexpr unsigned kMost = 8, kPatience = 4;

    void setClass(unsigned queue, Class of) { _class[queue] = of; }

    /// The priority that stands for a class in a frame: one of the two that Wi-Fi puts there, the one that access points use for it too.
    static constexpr uint8_t priorityOf(Class of) { return of == Class::voice ? 6 : of == Class::video ? 5 : of == Class::background ? 1 : 0; }
    uint8_t priority(unsigned queue) const { return priorityOf(_class[queue]); }

    /// Whether this queue may send now. If not, it waits.
    bool may(unsigned queue)
    {
        for (unsigned other = 0; other < kMost; other++) {
            if (other != queue && waits(other) && before(other, queue)) {
                wait(queue);
                return false;
            }
        }
        return true;
    }

    /// It had more than there was room for.
    void wait(unsigned queue) { _waiting |= 1u << queue; }

    /// It has sent something: those that wait were passed over.
    void took(unsigned queue)
    {
        for (unsigned other = 0; other < kMost; other++) {
            _passed[other] += other != queue && waits(other) && _passed[other] < UINT8_MAX ? 1 : 0;
        }
        _passed[queue] = 0;
    }

    bool anyWaits() const { return _waiting != 0; }
    bool waits(unsigned queue) const { return (_waiting >> queue & 1) != 0; }

    /// The queues that wait now, each once, the first in the line first: `ask` is to make it send, which calls may(), wait() and took(). One that has nothing any more just
    /// does not wait any longer.
    template <class Ask> void askAll(Ask ask)
    {
        for (uint32_t left = _waiting; left != 0;) {
            unsigned first = kMost;
            for (unsigned queue = 0; queue < kMost; queue++) {
                if ((left >> queue & 1) != 0 && (first == kMost || before(queue, first))) {
                    first = queue;
                }
            }
            left &= ~(1u << first);
            _waiting &= ~(1u << first);
            ask(first);
            if (!waits(first)) {
                _passed[first] = 0;
            }
        }
    }

private:
    bool before(unsigned a, unsigned b) const
    {
        const unsigned late = _passed[a] >= kPatience ? _passed[a] : 0, later = _passed[b] >= kPatience ? _passed[b] : 0;
        return late != later ? late > later : _class[a] != _class[b] ? _class[a] < _class[b] : a < b;
    }

    Class _class[kMost] = { Class::rest, Class::rest, Class::rest, Class::rest, Class::rest, Class::rest, Class::rest, Class::rest };
    uint8_t _passed[kMost] = {};
    uint32_t _waiting = 0;
};

} // namespace cyw

#endif /* Turns_hpp */
