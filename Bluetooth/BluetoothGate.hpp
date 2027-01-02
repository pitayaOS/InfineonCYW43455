// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothGate.hpp
//  InfineonCYW43455Bluetooth
//
//  Stands between the real chip and macOS. bluetoothd (26.5) ends itself at a byte that begins no packet, a packet that does not get whole within 2 s, and
//  the answer to a standard command that it did not send. So it gets whole, good packets only, and at a fault of the chip or the line one last event:
//  Hardware Error, after which it starts anew by its own design.
//
//  Two answers are changed so that bluetoothd takes the chip for one that it knows: the chip id in 0xFC79's, and bits that the list of commands (0x1002)
//  must have. Three commands never reach the chip: they are for Macs whose adapter plays a USB keyboard before macOS runs. See Documents/Design.md.
//
//  Not thread-safe. No kernel headers. No clock: the caller says what time it is.
//

#ifndef BluetoothGate_hpp
#define BluetoothGate_hpp

#include <stddef.h>
#include <stdint.h>

#include "BluetoothUse.hpp"
#include "BluetoothWake.hpp"

class BluetoothGate {
public:
    static constexpr uint8_t kKnownChip = 63;   ///< BCM20702A3: bluetoothd starts with it, and BlueTool leaves its flash alone
    static constexpr size_t kLongest = 2032;    ///< of a packet with its kind: bluetoothd takes no longer one
    static constexpr size_t kLongestCommand = 4 + 255;

    enum class News : uint8_t {
        refused,    ///< by the chip: `command` got the status `value`
        kept,       ///< `command` was not given to the chip
        chip,       ///< the chip's own id is `value`
        missing,    ///< octet `command` of its list lacked the bits `value`
        crashed,    ///< Hardware Error with the code `value`
        dumps,      ///< the chip's firmware writes down its memory: it has crashed
        tooLong,    ///< a packet that no chip sends: the line has lost bytes
    };
    using Tell = void (*)(void *context, News news, uint16_t command, uint8_t value);
    void onNews(Tell tell, void *context) { _tell = tell; _context = context; }

    /// Both sides begin anew: what was under way is forgotten.
    void reset();
    /// The chip id that macOS is told, as text: "63" or "102" (BCM20703A1, for which macOS has wide-band voice). false: anything else, and nothing changes.
    /// Stays over reset().
    bool setKnownChip(const char *text);
    uint8_t knownChip() const { return _knownChip; }
    /// The time in ms, for what fromChip() and fromHost() see from here on.
    void setNow(uint64_t ms) { _now = ms; }
    BluetoothUse &use() { return _use; }
    const BluetoothUse &use() const { return _use; }
    BluetoothWake &wake() { return _wake; }
    /// Somebody at a keyboard or mouse whom macOS may not have heard yet: it has not read everything, and the last such packet came within the last 3 s.
    bool personWaits(uint64_t ms) const { return waiting() != 0 && _personAt != 0 && ms + 1 - _personAt < 3000; }

    /// How many bytes from the chip there is room for.
    size_t room() const;
    void fromChip(const uint8_t *bytes, size_t length);
    /// Whole packets for macOS, in pieces as it likes them.
    size_t waiting() const { return _filled - _given; }
    size_t toHost(uint8_t *out, size_t room);
    /// macOS wants none of what waits for it. Returns how many bytes went. What it has not read of the last Hardware Error stays, as that comes only once.
    size_t drop();

    /// What macOS sent. What goes on to the chip is written to `out`, which has room for `length` and kLongestCommand more; returns how much.
    /// Commands are kept until they are whole.
    size_t fromHost(const uint8_t *bytes, size_t length, uint8_t *out);

    /// A packet from the chip has begun and is not whole. At 3,000,000 baud the longest one takes 7 ms: one that stays so has lost bytes, and what comes
    /// next would be taken for its end.
    bool begun() const { return _have != 0; }

    /// The chip or the line failed: macOS hears of it once, and nothing passes any more until reset().
    void fail(uint8_t code = 0);
    bool failed() const { return _failed; }

    /// Whole packets from the chip that macOS got, or would have got but for a fault.
    uint32_t packets() const { return _packets; }
    uint32_t commands() const { return _commands; }
    /// The last command that went to the chip, 0 if none did; and whether its answer has come.
    uint16_t last() const { return _last; }
    bool answered() const { return _answered; }
    /// Bytes from the chip that began no packet; they go nowhere.
    uint32_t noise() const { return _noise; }

private:
    void look();
    void add(const uint8_t *bytes, size_t length);
    void answer(uint16_t command, uint8_t status);
    void tell(News news, uint16_t command, uint8_t value) { if (_tell != nullptr) { _tell(_context, news, command, value); } }

    uint8_t _packet[kLongest] = {};             ///< the one that is coming from the chip
    size_t _have = 0, _length = 0;              ///< of it; _length is 0 until its header has come
    uint8_t _queue[8192] = {};                  ///< whole packets for macOS, from _given to _filled
    size_t _given = 0, _filled = 0;
    uint8_t _command[kLongestCommand] = {};     ///< the one that is coming from macOS
    size_t _hostHave = 0;                       ///< of its packet, whatever its kind
    size_t _hostLength = 0;
    bool _failed = false;
    uint16_t _last = 0;
    bool _answered = false;
    uint32_t _packets = 0, _commands = 0, _noise = 0;
    BluetoothUse _use;
    BluetoothWake _wake;
    uint64_t _personAt = 0; ///< one more than the time, so that 0 is "never"
    uint64_t _now = 0;
    uint8_t _knownChip = kKnownChip;
    Tell _tell = nullptr;
    void *_context = nullptr;
};

#endif /* BluetoothGate_hpp */
