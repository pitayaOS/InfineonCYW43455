// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothGate.cpp
//  InfineonCYW43455Bluetooth
//

#include "BluetoothGate.hpp"

#include <string.h>

namespace {

constexpr uint8_t kCommand = 1, kData = 2, kVoice = 3, kEvent = 4, kDiagnostic = 7;
constexpr size_t kDiagnosticLength = 1 + 62;        ///< Broadcom's; nobody here reads them
constexpr uint8_t kCommandComplete = 0x0e, kCommandStatus = 0x0f, kHardwareError = 0x10, kVendorEvent = 0xff;
constexpr uint8_t kUnknownCommand = 0x01;
constexpr uint16_t kReadChip = 0xfc79, kReadCommands = 0x1002;
constexpr size_t kErrorLength = 4;                  ///< of a Hardware Error, which is always the last in the queue
constexpr size_t kReserve = 256;                    ///< in the queue, for events of our own

/// The octets of the list and the bits in them without which bluetoothd's start-up ends.
constexpr struct {
    uint8_t octet, bits;
} kNeeded[] = { { 5, 0xc0 }, { 10, 0x60 }, { 14, 0xf8 }, { 17, 0x40 }, { 18, 0x08 }, { 22, 0x04 }, { 24, 0x40 }, { 25, 0x07 }, { 26, 0x40 }, { 28, 0x08 } };

/// Add HID Device, Remove HID Device, Enable HID Emulation. The last is sent at each orderly end of bluetoothd.
constexpr bool isKept(uint16_t command) { return command == 0xfc37 || command == 0xfc39 || command == 0xfc3b; }

/// The length of a packet with its kind, as far as its first bytes tell; 0 if more are needed for that.
size_t lengthOf(const uint8_t *p, size_t have)
{
    switch (p[0]) {
    case kCommand:
    case kVoice: return have < 4 ? 0 : size_t(4) + p[3];
    case kData: return have < 5 ? 0 : size_t(5) + (p[3] | size_t(p[4]) << 8);
    case kEvent: return have < 3 ? 0 : size_t(3) + p[2];
    default: return kDiagnosticLength;
    }
}

} // namespace

void BluetoothGate::reset()
{
    _have = _length = _given = _filled = _hostHave = _hostLength = 0;
    _failed = _answered = false;
    _last = 0;
    _use.reset();
    _wake.reset();
}

bool BluetoothGate::setKnownChip(const char *text)
{
    const bool other = strcmp(text, "102") == 0;
    if (!other && strcmp(text, "63") != 0) {
        return false;
    }
    _knownChip = other ? 102 : 63;
    return true;
}

size_t BluetoothGate::room() const
{
    // The packet that is coming may be finished by the first byte, and each byte after it can only add itself
    const size_t used = waiting() + _have + kReserve;
    return used < sizeof(_queue) ? sizeof(_queue) - used : 0;
}

void BluetoothGate::add(const uint8_t *bytes, size_t length)
{
    if (sizeof(_queue) - _filled < length) {
        memmove(_queue, _queue + _given, waiting());
        _filled -= _given;
        _given = 0;
    }
    if (sizeof(_queue) - _filled >= length) {
        memcpy(_queue + _filled, bytes, length);
        _filled += length;
    }
}

size_t BluetoothGate::toHost(uint8_t *out, size_t room)
{
    const size_t count = room < waiting() ? room : waiting();
    memcpy(out, _queue + _given, count);
    _given += count;
    if (_given == _filled) {
        _given = _filled = 0;
    }
    return count;
}

size_t BluetoothGate::drop()
{
    const size_t left = !_failed ? 0 : waiting() < kErrorLength ? waiting() : kErrorLength;
    const size_t count = waiting() - left;
    _given += count;
    if (_given == _filled) {
        _given = _filled = 0;
    }
    return count;
}

void BluetoothGate::fail(uint8_t code)
{
    if (!_failed) {
        const uint8_t event[kErrorLength] = { kEvent, kHardwareError, 1, code };
        _failed = true;
        _have = _length = 0;
        _use.reset();
        _wake.reset();
        add(event, sizeof(event));
    }
}

void BluetoothGate::fromChip(const uint8_t *bytes, size_t length)
{
    while (length != 0 && !_failed) {
        if (_have == 0 && *bytes != kData && *bytes != kVoice && *bytes != kEvent && *bytes != kDiagnostic) {
            _noise++;
            bytes++;
            length--;
            continue;
        }
        const size_t wanted = _length == 0 ? 1 : _length - _have, some = wanted < length ? wanted : length;
        memcpy(_packet + _have, bytes, some);
        _have += some;
        bytes += some;
        length -= some;
        if (_length == 0) {
            _length = lengthOf(_packet, _have);
            if (_length > sizeof(_packet)) {
                tell(News::tooLong, 0, 0);
                fail();
                return;
            }
        }
        if (_have == _length) {
            look();
            _have = _length = 0;
        }
    }
}

/// A whole packet from the chip.
void BluetoothGate::look()
{
    uint8_t *p = _packet;
    if (p[0] == kDiagnostic) {
        return;
    }
    if (p[0] == kEvent) {
        _use.event(p, _length, _now);
    } else {
        _use.data(_length, _now);
    }
    if (_wake.came(p, _length) == BluetoothWake::Who::person) {
        _personAt = _now + 1;
    }
    _packets++;
    if (p[0] == kEvent && p[1] == kCommandComplete && _length >= 7) {
        const uint16_t command = uint16_t(p[4] | p[5] << 8);
        _answered = _answered || command == _last;
        if (p[6] != 0) {
            tell(News::refused, command, p[6]);
        }
        if (command == kReadChip) { // also a refusal: bluetoothd's start-up would end at it
            const bool told = p[6] == 0 && _length >= 13;
            const uint8_t none[13] = { kEvent, kCommandComplete, 10, 1, 0x79, 0xfc };
            if (told) {
                tell(News::chip, command, p[7]);
            } else {
                memcpy(p, none, sizeof(none));
                _length = sizeof(none);
            }
            p[7] = _knownChip;
        } else if (command == kReadCommands && p[6] == 0) {
            for (const auto &needed : kNeeded) {
                const uint8_t missing = size_t(7) + needed.octet < _length ? uint8_t(needed.bits & ~p[7 + needed.octet]) : uint8_t(0);
                if (missing != 0) {
                    tell(News::missing, needed.octet, missing);
                    p[7 + needed.octet] |= missing;
                }
            }
        }
    } else if (p[0] == kEvent && p[1] == kCommandStatus && _length >= 7) {
        const uint16_t command = uint16_t(p[5] | p[6] << 8);
        _answered = _answered || command == _last;
        if (p[3] != 0) {
            tell(News::refused, command, p[3]);
        }
    } else if (p[0] == kEvent && p[1] == kHardwareError) {
        const uint8_t code = _length > 3 ? p[3] : uint8_t(0);
        tell(News::crashed, 0, code);
        fail(code);
        return;
    } else if (p[0] == kEvent && p[1] == kVendorEvent && _length >= 5 && p[3] == 0x1b && p[4] == 0x03) {
        tell(News::dumps, 0, 0);
        fail();
        return;
    }
    add(p, _length);
}

/// A Command Complete made here, in the chip's place.
void BluetoothGate::answer(uint16_t command, uint8_t status)
{
    const uint8_t made[] = { kEvent, kCommandComplete, 4, 1, uint8_t(command), uint8_t(command >> 8), status };
    add(made, sizeof(made));
}

size_t BluetoothGate::fromHost(const uint8_t *bytes, size_t length, uint8_t *out)
{
    size_t made = 0;
    if (_failed) { // the chip is gone, and what is for it goes nowhere
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        const uint8_t byte = bytes[i];
        if (_hostHave == 0 && byte != kCommand && byte != kData && byte != kVoice) {
            continue;
        }
        if (_hostHave < sizeof(_command)) { // the start of any packet, and all of a command
            _command[_hostHave] = byte;
        }
        _hostHave++;
        if (_command[0] != kCommand) {
            out[made++] = byte;
        }
        if (_hostLength == 0) {
            _hostLength = lengthOf(_command, _hostHave);
        }
        if (_hostHave != _hostLength) {
            continue;
        }
        if (_command[0] != kCommand) {
            _use.data(_hostLength, _now);
            _wake.sent(_command, _hostLength < sizeof(_command) ? _hostLength : sizeof(_command));
        }
        if (_command[0] == kCommand) {
            const uint16_t command = uint16_t(_command[1] | _command[2] << 8);
            _commands++;
            if (isKept(command)) {
                answer(command, kUnknownCommand);
                tell(News::kept, command, 0);
            } else {
                _last = command;
                _answered = false;
                memcpy(out + made, _command, _hostLength);
                made += _hostLength;
            }
        }
        _hostHave = _hostLength = 0;
    }
    return made;
}
