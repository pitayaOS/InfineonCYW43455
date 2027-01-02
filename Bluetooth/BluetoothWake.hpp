// Copyright 2027 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothWake.hpp
//  InfineonCYW43455Bluetooth
//
//  Who wakes the computer by Bluetooth. In its sleep the chip stays on and keeps its links; what it says is looked at here, packet by packet, and kept for macOS, which gets
//  it in its order after the wake.
//
//  Awake it learns which links are keyboards and mice: by the channels of HID, by HID's service, by the class that a classic device names when it connects, and by macOS itself, which
//  sends each of them HID's "suspend" before it sleeps. Addresses stay in this memory and go into no log.
//
//  heard() runs while the computer sleeps, with interrupts off: no kernel headers, no memory but its own, no clock. Nothing else may run then. The other calls: under the
//  driver's lock.
//

#ifndef BluetoothWake_hpp
#define BluetoothWake_hpp

#include <stddef.h>
#include <stdint.h>
#include <string.h>

class BluetoothWake {
public:
    /// The numbers are the kernel's.
    enum class Who : uint8_t {
        nobody = 0,
        person = 1, ///< a key, a button, a movement; or a keyboard or mouse that connects again
        macOS = 2,  ///< something that macOS has to see to, with the screen dark
    };
    static constexpr size_t kStore = 32768, kLongest = 2032; ///< kLongest: of a packet with its kind, as in BluetoothGate
    static constexpr uint32_t kSoon = 2000;                  ///< looks, 30 ms each

    /// All links are gone. Who was a keyboard stays one.
    void reset() { memset(_links, 0, sizeof(_links)); }

    /// A whole packet from macOS, of which the first `have` bytes are here.
    void sent(const uint8_t *p, size_t have)
    {
        if (have < 10 || p[0] != kData || isRest(p)) {
            return;
        }
        const uint32_t length = two(p + 5), channel = two(p + 7);
        const bool byChannel = opensHID(p, have);
        const bool suspends = channel >= kFirstChannel && length == 1 && p[9] == kSuspend;
        // ATT's Write Command with one byte, 0 or 1: HID's control point, "suspend" and "exit suspend"
        const bool suspendsLE = channel == kATT && length == 4 && have >= 13 && p[9] == 0x52 && p[12] <= 1;
        if (byChannel || suspends || suspendsLE) {
            mark(two(p + 1));
        }
    }

    /// A whole packet from the chip. Says whom it is for, too; awake that matters only for what macOS has not read when it falls asleep.
    Who came(const uint8_t *p, size_t length)
    {
        return p[0] == kData ? data(p, length) : p[0] == kEvent ? event(p, length) : Who::nobody;
    }

    // MARK: The sleep

    /// From here on all bytes come to heard(); the next one begins a packet. `early`: somebody whom macOS has not heard any more.
    void begin(Who early)
    {
        _given = _start = _filled = _length = 0;
        _looks = _packets = _advertising = 0;
        _lostAt = 0;
        _broken = false;
        _who = early;
    }
    /// One look: what has come since the last one, perhaps nothing.
    Who heard(const uint8_t *bytes, size_t length)
    {
        _looks++;
        for (size_t i = 0; i < length && _filled < sizeof(_store); i++) {
            _store[_filled++] = bytes[i];
            if (!_broken) {
                step();
            }
        }
        if (_who == Who::nobody && full()) {
            _who = Who::macOS;
        }
        return _who;
    }
    /// No longest packet and no longest look fits any more: nothing may be fetched.
    bool full() const { return sizeof(_store) - _filled < kLongest + 64; }

    // MARK: After it

    size_t stored() const { return _filled - _given; }
    size_t give(uint8_t *out, size_t room)
    {
        const size_t count = room < stored() ? room : stored();
        memcpy(out, _store + _given, count);
        _given += count;
        return count;
    }
    void drop() { _given = _filled; }
    Who who() const { return _who; }
    /// For the log: whole packets, and how many of them were advertising, which is thrown away.
    uint32_t packets() const { return _packets; }
    uint32_t advertising() const { return _advertising; }
    /// Links that are a keyboard's or a mouse's.
    unsigned devices() const
    {
        unsigned count = 0;
        for (const Link &each : _links) {
            count += each.there && each.hid;
        }
        return count;
    }

private:
    static constexpr uint8_t kData = 2, kVoice = 3, kEvent = 4, kDiagnostic = 7;
    static constexpr uint32_t kSignals = 1, kATT = 4, kFirstChannel = 0x40; ///< L2CAP's channels
    static constexpr uint8_t kSuspend = 0x13, kInput = 0xa1;                ///< HID's, classic
    static constexpr unsigned kLinks = 16;

    struct Link {
        uint16_t handle;
        bool there, le, hid;
        uint8_t address[6];
    };

    static uint32_t two(const uint8_t *p) { return uint32_t(p[0] | p[1] << 8); }
    /// Not the first piece of a longer one.
    static bool isRest(const uint8_t *p) { return (p[2] >> 4 & 3) == 1; }
    /// L2CAP's Connection Request for one of HID's two channels.
    static bool opensHID(const uint8_t *p, size_t have)
    {
        return have >= 15 && two(p + 7) == kSignals && p[9] == 0x02 && (two(p + 13) == 0x11 || two(p + 13) == 0x13);
    }
    /// ATT's answer with a list of what a service has, each with its two-byte kind: one of those that only HID's service has.
    static bool listsHID(const uint8_t *p, size_t length)
    {
        bool found = false;
        for (size_t at = 11; two(p + 7) == kATT && p[9] == 0x09 && p[10] == 7 && at + 7 <= length; at += 7) {
            const uint32_t kind = two(p + at + 5);
            found = found || (kind >= 0x2a4a && kind <= 0x2a4e) || kind == 0x2a22 || kind == 0x2a33;
        }
        return found;
    }
    static bool any(const uint8_t *p, const uint8_t *end)
    {
        while (p < end && *p == 0) {
            p++;
        }
        return p < end;
    }

    Link *find(uint32_t handle)
    {
        for (Link &each : _links) {
            if (each.there && each.handle == (handle & 0xfff)) {
                return &each;
            }
        }
        return nullptr;
    }
    bool isKnown(const uint8_t *address) const
    {
        for (const auto &each : _known) {
            if (each.there && memcmp(each.address, address, 6) == 0) {
                return true;
            }
        }
        return false;
    }
    void know(const uint8_t *address)
    {
        if (!isKnown(address)) {
            auto &one = _known[_next++ % kLinks];
            one.there = true;
            memcpy(one.address, address, 6);
        }
    }
    void mark(uint32_t handle)
    {
        if (Link *link = find(handle)) {
            link->hid = true;
            know(link->address);
        }
    }
    void add(uint32_t handle, const uint8_t *address, bool le)
    {
        Link *link = find(handle);
        for (unsigned i = 0; link == nullptr && i < kLinks; i++) {
            link = _links[i].there ? nullptr : &_links[i];
        }
        if (link != nullptr) {
            *link = { uint16_t(handle & 0xfff), true, le, isKnown(address), {} };
            memcpy(link->address, address, 6);
        }
    }

    Who data(const uint8_t *p, size_t length)
    {
        if (length < 10 || isRest(p)) {
            return Who::nobody;
        }
        if (opensHID(p, length) || (length >= 11 && listsHID(p, length))) {
            mark(two(p + 1));
        }
        const Link *link = find(two(p + 1));
        if (link == nullptr || !link->hid) {
            return Who::nobody;
        }
        const uint32_t channel = two(p + 7);
        // A report of nothing but zeros is a key that was let go. One byte alone is how a battery tells its charge
        const bool pressed = link->le ? channel == kATT && p[9] == 0x1b && length >= 14 && any(p + 12, p + length)
                                      : channel >= kFirstChannel && p[9] == kInput && length >= 12 && any(p + 11, p + length);
        return pressed ? Who::person : Who::nobody;
    }

    Who event(const uint8_t *p, size_t length)
    {
        switch (p[1]) {
        case 0x03: // Connection Complete
            if (length >= 13 && p[3] == 0 && p[12] == 1) {
                add(two(p + 4), p + 6, false);
            }
            return Who::nobody;
        case 0x04: // Connection Request: a classic device comes. Known here, or by the class that it names: peripheral, with the bits for a keyboard or a pointer
            if (length < 13 || (!isKnown(p + 3) && ((p[10] & 0x1f) != 5 || (p[9] & 0xc0) == 0))) {
                return Who::nobody;
            }
            know(p + 3);
            return isSoon(p + 3) ? Who::macOS : Who::person;
        case 0x05: // Disconnection Complete
            return length >= 7 && p[3] == 0 ? gone(two(p + 4), p[6]) : Who::nobody;
        case 0x0e: // the answer to a Reset
            if (length >= 7 && p[4] == 0x03 && p[5] == 0x0c && p[6] == 0) {
                reset();
            }
            return Who::nobody;
        case 0x10: return Who::macOS; // Hardware Error
        case 0x3e: return length >= 4 ? lowEnergy(p, length) : Who::nobody;
        case 0xff: return length >= 5 && p[3] == 0x1b && p[4] == 0x03 ? Who::macOS : Who::nobody; // its firmware has crashed
        default: return Who::nobody;
        }
    }

    Who lowEnergy(const uint8_t *p, size_t length)
    {
        if ((p[3] != 0x01 && p[3] != 0x0a && p[3] != 0x29) || length < 15 || p[4] != 0) { // (Enhanced) Connection Complete
            return Who::nobody;
        }
        add(two(p + 5), p + 9, true);
        // As the central side it connects only whom macOS has asked for. One that is not known here as a keyboard may be one all the same: macOS looks
        return p[7] != 0 ? Who::nobody : isKnown(p + 9) && !isSoon(p + 9) ? Who::person : Who::macOS;
    }

    /// A classic device comes back by itself. For one of Low Energy macOS has to ask the chip first.
    Who gone(uint32_t handle, uint8_t reason)
    {
        Link *link = find(handle);
        if (link == nullptr) {
            return Who::nobody;
        }
        const Link was = *link;
        link->there = false;
        if (was.hid && reason == 0x08) { // lost in the air, not switched off: it will try to come back with nobody at it
            memcpy(_lost, was.address, 6);
            _lostAt = _looks + 1;
        }
        return was.hid && was.le ? Who::macOS : Who::nobody;
    }
    bool isSoon(const uint8_t *address) const { return _lostAt != 0 && _looks + 1 - _lostAt < kSoon && memcmp(_lost, address, 6) == 0; }

    static bool isAdvertising(const uint8_t *p, size_t length)
    {
        return p[0] == kEvent && p[1] == 0x3e && length >= 4 && (p[3] == 0x02 || p[3] == 0x0b || p[3] == 0x0d);
    }
    /// The length of the packet as far as its first bytes tell, or 0.
    static size_t lengthOf(const uint8_t *p, size_t have)
    {
        switch (p[0]) {
        case kVoice: return have < 4 ? 0 : size_t(4) + p[3];
        case kData: return have < 5 ? 0 : size_t(5) + two(p + 3);
        case kEvent: return have < 3 ? 0 : size_t(3) + p[2];
        default: return 1 + 62;
        }
    }
    /// One more byte is in the store.
    void step()
    {
        const uint8_t *p = _store + _start;
        const size_t have = _filled - _start;
        if (have == 1 && *p != kData && *p != kVoice && *p != kEvent && *p != kDiagnostic) {
            broke();
            return;
        }
        if (_length == 0) {
            _length = lengthOf(p, have);
            if (_length > kLongest) {
                broke();
                return;
            }
        }
        if (have != _length) {
            return;
        }
        _packets++;
        _length = 0;
        if (isAdvertising(p, have)) {
            _advertising++;
            _filled = _start;
            return;
        }
        _start = _filled;
        const Who who = came(p, have);
        if (who == Who::person || _who == Who::nobody) {
            _who = who;
        }
    }
    /// Bytes were lost, and where the next packet begins is not known. The gate will find the same and has the chip started anew; macOS has to be awake for that.
    void broke()
    {
        _broken = true;
        if (_who == Who::nobody) {
            _who = Who::macOS;
        }
    }

    Link _links[kLinks] = {};
    struct {
        bool there;
        uint8_t address[6];
    } _known[kLinks] = {};
    unsigned _next = 0;
    uint8_t _lost[6] = {};
    uint32_t _lostAt = 0; ///< one more than the look, so that 0 is "never"
    uint32_t _looks = 0, _packets = 0, _advertising = 0;
    Who _who = Who::nobody;
    bool _broken = false;
    size_t _given = 0, _start = 0, _filled = 0, _length = 0; ///< in the store: what macOS has, the packet that is coming, its end so far; and its length
    uint8_t _store[kStore] = {};
};

#endif /* BluetoothWake_hpp */
