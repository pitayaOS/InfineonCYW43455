// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothUse.hpp
//  InfineonCYW43455Bluetooth
//
//  How many devices are connected, and when data last went as fast as sound does: for Wi-Fi, which may start its half of the chip anew only when nobody notices. Sound is
//  told by its amount, as what is in the packets is not looked at: headphones get 16 kB a second and more, a quick mouse sends 2.5. A large file counts like sound. It only
//  listens to what the gate sees, and keeps no address. Written under the driver's lock; devices(), soundMS() and onMS() may be asked without it. No kernel headers. No clock.
//

#ifndef BluetoothUse_hpp
#define BluetoothUse_hpp

#include <stddef.h>
#include <stdint.h>

class BluetoothUse {
public:
    /// The call that Wi-Fi's kext makes into this one before it starts its half of the chip anew. Out: how many devices are connected, how many ms ago there was sound, and how
    /// many ms ago macOS had Bluetooth on. The two kexts share no header: Wi-Fi's side of the name is InfineonCYW43455/FreshStart.hpp, and a test compares them.
    static constexpr char kCall[] = "cyw43455-bt-in-use";
    static constexpr uint32_t kNever = 0xffffffff;
    static constexpr unsigned kMost = 16;
    static constexpr uint32_t kMuch = 8000; ///< bytes within a second, both ways together

    void reset()
    {
        for (uint16_t &each : _handles) {
            each = 0;
        }
        count();
        _bytes = 0;
        __atomic_store_n(&_lastAt, 0, __ATOMIC_RELAXED);
    }
    /// A whole packet of data or voice, either way.
    void data(size_t length, uint64_t now)
    {
        if (now - _since >= 1000) {
            _since = now;
            _bytes = 0;
        }
        _bytes += uint32_t(length);
        if (_bytes >= kMuch) {
            mark(now);
        }
    }
    /// A whole event from the chip (begins with 04).
    void event(const uint8_t *p, size_t length, uint64_t now)
    {
        if (length >= 13 && (p[1] == 0x03 || p[1] == 0x2c) && p[3] == 0) {                       // (Synchronous) Connection Complete; link type 1 is data, the others voice
            add(uint16_t(p[4] | p[5] << 8), p[12] != 1, now);
        } else if (length >= 7 && p[1] == 0x3e && (p[3] == 0x01 || p[3] == 0x0a) && p[4] == 0) { // LE (Enhanced) Connection Complete
            add(uint16_t(p[5] | p[6] << 8), false, now);
        } else if (length >= 6 && p[1] == 0x05 && p[3] == 0) {                                  // Disconnection Complete
            drop(uint16_t(p[4] | p[5] << 8));
        } else if (length >= 7 && p[1] == 0x0e && p[4] == 0x03 && p[5] == 0x0c && p[6] == 0) {   // the answer to a Reset
            reset();
        }
    }
    /// macOS has opened the port, as it does when Bluetooth is switched on, or closed it. A Reset of the chip does not change it.
    void opened(bool open, uint64_t now)
    {
        __atomic_store_n(&_onUntil, open ? kOpen : now + 1, __ATOMIC_RELAXED);
    }
    /// So many ms ago Bluetooth was on. 0: it is. kNever: not since the driver's start.
    uint32_t onMS(uint64_t now) const { return since(__atomic_load_n(&_onUntil, __ATOMIC_RELAXED), now); }
    uint32_t devices() const { return __atomic_load_n(&_devices, __ATOMIC_RELAXED); }
    /// So many ms ago there was sound, or a device came. 0 while a voice link is up. kNever: neither since the Reset.
    uint32_t soundMS(uint64_t now) const
    {
        if (__atomic_load_n(&_voices, __ATOMIC_RELAXED) != 0) {
            return 0;
        }
        return since(__atomic_load_n(&_lastAt, __ATOMIC_RELAXED), now);
    }

private:
    static constexpr uint16_t kThere = 0x8000, kVoice = 0x4000; ///< beside the handle's 12 bits, as 0 is a handle too
    static constexpr uint64_t kOpen = ~0ull;
    static uint32_t since(uint64_t last, uint64_t now)
    {
        if (last == 0) {
            return kNever;
        }
        const uint64_t quiet = now + 1 > last ? now + 1 - last : 0;
        return quiet < kNever ? uint32_t(quiet) : kNever - 1;
    }
    void mark(uint64_t now) { __atomic_store_n(&_lastAt, now + 1, __ATOMIC_RELAXED); }
    void add(uint16_t handle, bool voice, uint64_t now)
    {
        drop(handle);
        for (uint16_t &each : _handles) {
            if (each == 0) {
                each = uint16_t((handle & 0x0fff) | kThere | (voice ? kVoice : 0));
                break;
            }
        }
        count();
        mark(now); // one that has just come is still being set up
    }
    void drop(uint16_t handle)
    {
        for (uint16_t &each : _handles) {
            if ((each & ~kVoice) == uint16_t((handle & 0x0fff) | kThere)) {
                each = 0;
            }
        }
        count();
    }
    void count()
    {
        uint32_t devices = 0, voices = 0;
        for (const uint16_t each : _handles) {
            devices += each != 0 && (each & kVoice) == 0;
            voices += (each & kVoice) != 0;
        }
        __atomic_store_n(&_voices, voices, __ATOMIC_RELAXED);
        __atomic_store_n(&_devices, devices, __ATOMIC_RELAXED);
    }

    uint16_t _handles[kMost] = {};
    uint32_t _devices = 0, _voices = 0;
    uint32_t _bytes = 0;  ///< since _since
    uint64_t _since = 0;
    uint64_t _lastAt = 0; ///< one more than the time, so that 0 is "never"
    uint64_t _onUntil = 0; ///< the same. kOpen: it is on
};

#endif /* BluetoothUse_hpp */
