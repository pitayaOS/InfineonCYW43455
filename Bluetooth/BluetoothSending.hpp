// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothSending.hpp
//  InfineonCYW43455Bluetooth
//
//  What macOS's terminal layer hears about bytes on their way to the chip. It waits without a time limit until all are gone when the port is closed, and
//  only after that is the chip started anew. So bytes that can never leave must not count: a dead chip holds the UART off (CTS) for ever.
//  And whether a packet from the chip stays without its end.
//
//  BluetoothReceiving: the way of the chip's bytes into the gate, and what the UART's own faults mean for them. BluetoothWatching: how long macOS's layer
//  may sleep for a change of the port's state.
//
//  The decisions of the kext's class that need no kernel, so that Tests can check them. Not thread-safe. No kernel headers.
//

#ifndef BluetoothSending_hpp
#define BluetoothSending_hpp

#include <stddef.h>
#include <stdint.h>

#include "BluetoothGate.hpp"
#include "UARTCalls.hpp"

class BluetoothSending {
public:
    static constexpr uint32_t kQueue = 4096;        ///< the UART's
    static constexpr uint32_t kPatience = 3000;     ///< ms without a byte leaving. bluetoothd waits 10 s for an answer
    static constexpr uint32_t kEnd = 1000;          ///< ms without a byte more of a packet that has begun

    /// Bytes on their way: `line` in the UART, where 1 stands for its FIFO, and `ours` in front of it. None once the chip or the line has failed.
    static uint32_t waiting(bool failed, uint32_t line, uint32_t ours) { return failed ? 0 : line + ours; }
    static bool empty(uint32_t waiting) { return waiting <= 1; } ///< no event tells when the FIFO is empty too
    /// macOS must hear that nothing waits before our thread sleeps, `told` being what the port's state says: the UART gives no event if the chip stops it
    /// with only the FIFO's bytes left, and a close of the port waits for this without a time limit.
    static bool tellFirst(uint32_t waiting, bool told) { return empty(waiting) && !told; }
    static bool low(uint32_t waiting, uint32_t ours) { return ours == 0 && waiting <= kQueue / 2; }
    static uint32_t room(uint32_t waiting, uint32_t ours) { return ours == 0 && waiting < kQueue ? kQueue - waiting : 0; }

    /// Asked again and again while bytes wait: whether none has left for kPatience. `sent`: how many ever have.
    bool stuck(uint32_t waiting, uint64_t sent, uint64_t milliseconds)
    {
        if (empty(waiting) || !_watching || sent != _sent) {
            _watching = !empty(waiting);
            _sent = sent;
            _since = milliseconds;
            return false;
        }
        return milliseconds - _since >= kPatience;
    }

    /// Asked again and again: whether a packet that has `begun` has had no byte more for kEnd. `received`: how many bytes ever have come.
    bool cut(bool begun, uint64_t received, uint64_t milliseconds)
    {
        if (!begun || !_begun || received != _received) {
            _begun = begun;
            _received = received;
            _cutSince = milliseconds;
            return false;
        }
        return milliseconds - _cutSince >= kEnd;
    }

private:
    bool _begun = false;
    uint64_t _received = 0, _cutSince = 0;
    bool _watching = false;
    uint64_t _sent = 0, _since = 0;
};

class BluetoothReceiving {
public:
    /// The line as it is when the gate begins anew: what it lost before that is of no matter.
    void begin(const UARTState &now)
    {
        _begin = _now = now;
        _lost = _failed = false;
    }
    /// The UART's events, before pump().
    void heard(uint32_t events)
    {
        _lost = _lost || (events & kUARTOverrun) != 0;
        _failed = _failed || (events & kUARTFailed) != 0;
    }
    /// What the chip has said, into the gate, as far as there is room. false: bytes were lost or the UART has failed, so where the next packet begins is not
    /// known any more.
    template <class Line> bool pump(Line &line, BluetoothGate &gate)
    {
        uint8_t part[256];
        for (;;) {
            const size_t room = gate.room() < sizeof(part) ? gate.room() : sizeof(part);
            const size_t count = room == 0 ? 0 : line.give(part, uint32_t(room));
            _now = line.state(); // after the bytes were fetched: who fetches them may be quicker than the UART's event
            _lost = _lost || _now.overruns > _begin.overruns;
            if (_lost || count == 0) {
                break;
            }
            gate.fromChip(part, count);
            if (gate.failed()) {
                break;
            }
        }
        return !_lost && !_failed && !line.failed();
    }
    /// True once, when the first framing errors or breaks have come. They are no fault: a new start of the chip disconnects every device for seconds, and one
    /// damaged byte in a sound is a click.
    bool firstDamage()
    {
        const bool first = !_damaged && (framingErrors() != 0 || breaks() != 0);
        _damaged = _damaged || first;
        return first;
    }
    uint32_t framingErrors() const { return more(_now.framingErrors, _begin.framingErrors); } ///< since begin()
    uint32_t breaks() const { return more(_now.breaks, _begin.breaks); }

private:
    static uint32_t more(uint32_t now, uint32_t before) { return now > before ? now - before : 0; } ///< a closed line says 0

    UARTState _begin = {}, _now = {};
    bool _lost = false, _failed = false, _damaged = false;
};

class BluetoothWatching {
public:
    static constexpr uint32_t kEnds = 0xc0000000;           ///< the state bits "taken" and "active"
    static constexpr uint32_t kReceiveEvent = 0x00100000;   ///< a state bit that only macOS's layer sets, when somebody has read from its full queue
    static constexpr uint32_t kLimit = 100;                 ///< ms

    enum class Next : uint8_t {
        done,       ///< return, all is well
        ended,      ///< return: the port was closed or is no longer active, and the caller did not ask for that
        sleep,      ///< until the state changes
        sleepShort, ///< the same, but no longer than kLimit since the call
    };
    /// What a watcher does who sleeps until one of the bits in `mask` is as in `wanted`. `over`: kLimit has passed since the call.
    ///
    /// Apple's receiving thread waits for kReceiveEvent alone while its queue is full. The event does not come if somebody empties the queue just before the
    /// thread has noted that it waits, or by a flush: a blocking read() would then wait for ever. After a return the thread looks at its queue anew.
    static Next next(uint32_t state, uint32_t wanted, uint32_t mask, bool over)
    {
        if ((mask & ~(state ^ wanted)) != 0) {
            return Next::done;
        }
        if ((mask & kEnds) == 0 && (state & kEnds) != kEnds) {
            return Next::ended;
        }
        return mask != kReceiveEvent ? Next::sleep : over ? Next::done : Next::sleepShort;
    }
};

#endif /* BluetoothSending_hpp */
