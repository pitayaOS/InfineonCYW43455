// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Platform.hpp
//  InfineonCYW43455
//
//  What the driver's logic needs from the world around it: the SDIO host's registers, the chip's lines, time and a log. The kext implements it with
//  IOKit (Registers.cpp), the tests with a model of the board (Tests/).
//

#ifndef Platform_hpp
#define Platform_hpp

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <IOKit/IOReturn.h>
#include "Log.hpp"

namespace cyw {

class Platform {
public:
    /// The SDIO host's registers, its configuration block at 0x400. They have 32 bits; offsets are in bytes and a multiple of 4.
    virtual uint32_t read(uint32_t offset) = 0;
    virtual void write(uint32_t offset, uint32_t value) = 0;
    /// The line drives this level once it is a GPIO.
    virtual IOReturn drive(uint32_t line, bool high) = 0;
    /// Function "gpio" or "sdio" with a pull, "none" or "up"; or "orig" without one: as before anybody changed the pin.
    virtual IOReturn setPin(uint32_t pin, const char *function, const char *pull) = 0;
    /// Microseconds since some moment in the past.
    virtual uint64_t now() = 0;
    /// Waits at least this long. From a millisecond up the thread may sleep.
    virtual void delay(uint32_t us) = 0;
    /// Where the SDIO host's own DMA finds these bytes. 0: it must not go there. They must be whole lines of the cache, `kCacheLine` each.
    virtual uint64_t place(const void *, size_t) { return 0; }
    /// Writes these bytes from the caches to memory and drops them there: DMA does not look into the caches. Before it, and after it if it wrote.
    virtual void flush(const void *, size_t) {}
    static constexpr size_t kCacheLine = 64;
    /// How many Bluetooth devices are connected, and how many ms ago there was sound over Bluetooth, and how many ms ago it was on (FreshStart.hpp). kIOReturnUnsupported: there is nobody to ask. It never waits.
    virtual IOReturn bluetoothUse(uint32_t & /* devices */, uint32_t & /* soundMS */, uint32_t & /* onMS */) { return kIOReturnUnsupported; }
    /// The host's interrupt, for the bits of its status that are switched on in its register 038h. Its handler runs beside the thread that works with the host, so only these
    /// calls change that register while the card may call: each is one step for the others.
    virtual void allowSignals(uint32_t bits) { change(kSignals, bits, bits); }
    /// For the handler: switches those of `bits` off that are on, and says which these were. If one of expectInterrupt()'s is among them, the sleeper wakes up.
    virtual uint32_t takeSignals(uint32_t bits)
    {
        const uint32_t on = read(kSignals), were = on & bits;
        write(kSignals, on & ~bits);
        read(kSignals); // the write has arrived, and the line is down, before the handler ends
        return were;
    }
    static constexpr uint32_t kSignals = 0x38;
    /// From now on the host's interrupt is wanted for these statuses. An end that comes at any moment after this call is not missed by the next one.
    virtual void expectInterrupt(uint32_t statuses) { allowSignals(statuses); }
    /// Sleeps until that interrupt has come or the time is over. true: it has come. It may also return early with false; nothing is wrong then.
    virtual bool sleepUntilInterrupt(uint32_t /* limitUS */) { delay(1); return false; }
    /// Fills it with numbers that nobody can guess.
    virtual void random(uint8_t *out, size_t length) = 0;

    /// Replaces the bits of `mask` and leaves the others, which belong to someone else.
    void change(uint32_t offset, uint32_t mask, uint32_t value)
    {
        write(offset, (read(offset) & ~mask) | (value & mask));
    }

    /// Polls until `done` is true, for `limit` microseconds at most. By the clock and not by the number of polls, since one poll can
    /// take much longer than its pause.
    template <typename Done> bool wait(uint32_t limit, uint32_t pause, Done done)
    {
        const uint64_t start = now();
        for (;;) {
            const bool late = now() - start >= limit;
            if (done()) {
                return true;
            }
            if (late) {
                return false;
            }
            delay(pause);
        }
    }

protected:
    ~Platform() = default;
};

/// File contents and the like, lent.
struct Bytes {
    const uint8_t *data = nullptr;
    size_t length = 0;

    /// What follows the first `count` bytes, of which there must be as many.
    Bytes from(size_t count) const { return { data + count, length - count }; }
};

inline uint16_t load16(const uint8_t *p) { return uint16_t(p[0] | p[1] << 8); }
inline uint32_t load32(const uint8_t *p) { return load16(p) | uint32_t(load16(p + 2)) << 16; }
inline uint16_t loadBig16(const uint8_t *p) { return uint16_t(p[0] << 8 | p[1]); }
inline uint32_t loadBig32(const uint8_t *p) { return uint32_t(loadBig16(p)) << 16 | loadBig16(p + 2); }
inline void store16(uint8_t *p, uint32_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); }
inline void store32(uint8_t *p, uint32_t v) { store16(p, v); store16(p + 2, v >> 16); }

template <typename T> constexpr T smaller(T a, T b) { return a < b ? a : b; }
constexpr size_t roundUp(size_t n, size_t unit) { return (n + unit - 1) / unit * unit; }

} // namespace cyw

/// Leaves the function with the error, if it is one.
#define CYW_TRY(expression)                                         \
    do {                                                            \
        if (const IOReturn cywResult = (expression); cywResult != kIOReturnSuccess) { \
            return cywResult;                                       \
        }                                                           \
    } while (0)

#endif /* Platform_hpp */
