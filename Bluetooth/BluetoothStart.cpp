// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothStart.cpp
//  InfineonCYW43455Bluetooth
//

#include "BluetoothStart.hpp"

#include <string.h>

namespace {

constexpr uint16_t kReset = 0x0c03, kReadVersion = 0x1001, kReadAddress = 0x1009, kWriteAddress = 0xfc01, kSetRate = 0xfc18, kSetVoice = 0xfc1c,
                   kReadVoice = 0xfc1d, kSetSleep = 0xfc27, kDownload = 0xfc2e, kWriteRAM = 0xfc4c,
                   kLaunchRAM = 0xfc4e;
constexpr uint8_t kCommandPacket = 1, kEventPacket = 4, kCommandComplete = 0x0e, kCommandStatus = 0x0f;
constexpr uint32_t kEEPROM = 0xff000000; ///< Write_RAM's addresses from here on are the EEPROM's

constexpr uint32_t kOff = 300, kOffAgain = 1000;    ///< ms. Zephyr's, and what Raspberry Pi's script gives a chip that did not come back
constexpr uint32_t kOn = 500;                       ///< with our RTS off. So long it was off when the real chip was seen to start well on a Pi 5; whether less is enough is not known
constexpr uint32_t kBeforePatches = 200;            ///< the sleep that brcm_patchram_plus's users give it
constexpr uint32_t kAfterLaunch = 500;              ///< others wait 100 to 1000
constexpr uint32_t kNewRate = 100;                  ///< around a change of the rate, as in Infineon's btstack-integration
constexpr uint32_t kAnswer = 2000, kResetAnswer = 500;
constexpr uint32_t kLateAnswers = 100;              ///< a chip still at a Reset may lose the next command
constexpr int kResets = 6;

/// Where voice goes: to the transport, 512 kbit/s, short frames, the chip is master of both clocks. As Raspberry Pi's bthelper (BSD-3-Clause) sets it.
constexpr uint8_t kVoiceHere[5] = { 1, 2, 0, 1, 1 };
constexpr uint8_t kNeverSleep[12] = {};             ///< mode 0. The Pi 5 has no wake lines to this half of the chip

uint32_t little32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }

} // namespace

bool BluetoothStart::patchesAreGood(const uint8_t *patches, size_t length)
{
    size_t at = 0;
    while (length - at >= 3) {
        const uint16_t command = uint16_t(patches[at] | patches[at + 1] << 8);
        const uint8_t size = patches[at + 2];
        const uint8_t *parameters = patches + at + 3;
        at += 3;
        if (length - at < size) {
            return false;
        }
        at += size;
        if (command == kLaunchRAM) {
            return size == 4 && at == length;
        }
        if (command != kWriteRAM || size <= 4 || little32(parameters) >= kEEPROM) {
            return false;
        }
    }
    return false;
}

BluetoothStart::Result BluetoothStart::start(const uint8_t *patches, size_t length, const uint8_t address[6], int failed, bool quick)
{
    _command = 0;
    _status = 0;
    _taken = 0;
    _fast = false;
    _found = {};
    if (!patchesAreGood(patches, length)) {
        return Result::badPatches; // before the chip is touched
    }
    const Result result = run(patches, length, address, failed, quick && failed == 0);
    if (result != Result::done) {
        _port.power(false);
    }
    return result;
}

BluetoothStart::Result BluetoothStart::run(const uint8_t *patches, size_t length, const uint8_t address[6], int failed, bool quick)
{
    if (!_port.power(false)) {
        return Result::noPower;
    }
    _port.wait(failed != 0 ? kOffAgain : kOff);
    if (!_port.setRate(kFirstRate)) {
        return Result::portFails;
    }
    _found.held = _port.hold(true);
    if (!_port.power(true)) {
        return Result::noPower;
    }
    _port.wait(kOn);
    if (_found.held && !_port.hold(false)) {
        return Result::portFails; // the chip could never answer
    }
    uint8_t version[8] = {}; // HCI version, its revision, link manager's version, maker, subversion
    Result result = reset();
    if (result == Result::done) {
        result = ask(kReadVersion, nullptr, 0, kAnswer, version, sizeof(version));
        _found.before = result == Result::done ? uint16_t(version[1] | version[2] << 8) : uint16_t(0);
        if (quick && result == Result::done) { // without a version now, nobody could tell at the end whether the patches do anything
            result = goFast();
            if (result != Result::done) {
                return result;
            }
            _found.quick = true;
        }
        if (result != Result::portFails) {
            result = ask(kDownload, nullptr, 0, kAnswer);
        }
    }
    if (result == Result::noAnswer && _command == kDownload && !_found.quick) { // sister chips may say nothing here. The first patch will tell
        _found.silentDownload = true;
    } else if (result != Result::done) {
        return result;
    }
    _port.wait(kBeforePatches); // two bytes may follow the answer; ask() drops what came before its command

    for (size_t at = 0; at < length; at += size_t(3) + patches[at + 2]) {
        result = ask(uint16_t(patches[at] | patches[at + 1] << 8), patches + at + 3, patches[at + 2], kAnswer);
        if (result != Result::done) {
            return result;
        }
        _taken++;
    }
    if (_found.quick) {
        if (!_port.setRate(kFirstRate)) {
            return Result::portFails;
        }
        _fast = false;
    }
    _port.wait(kAfterLaunch); // the chip starts again, with the patches and at the first rate
    result = reset();
    if (result != Result::done) {
        return result;
    }

    result = goFast();
    if (result != Result::done) {
        return result;
    }

    uint8_t wire[6], now[6];
    for (int i = 0; i < 6; i++) {
        wire[i] = address[5 - i];
    }
    result = ask(kWriteAddress, wire, sizeof(wire), kAnswer);
    if (result != Result::done) {
        return result;
    }
    result = ask(kSetSleep, kNeverSleep, sizeof(kNeverSleep), kAnswer);
    _found.maySleep = result != Result::done;
    if (result != Result::portFails) {
        result = ask(kSetVoice, kVoiceHere, sizeof(kVoiceHere), kAnswer);
    }
    // macOS begins with a Reset. No document says that the chip keeps the rate, the address and the patches over it: so it is shown here
    if (result != Result::portFails) {
        result = reset();
    }
    if (result != Result::done) {
        return result;
    }
    result = ask(kReadVersion, nullptr, 0, kAnswer, version, sizeof(version));
    if (result == Result::done) {
        _found.after = uint16_t(version[1] | version[2] << 8);
        _found.maker = uint16_t(version[4] | version[5] << 8);
    }
    if (_found.quick) { // a patch lost on the way must not stay unseen
        if (result != Result::done) {
            return result;
        }
        if (_found.after == _found.before) {
            return Result::deadPatches;
        }
    }
    if (result != Result::portFails) {
        uint8_t voice[5];
        result = ask(kReadVoice, nullptr, 0, kAnswer, voice, sizeof(voice));
        _found.voice = result == Result::done ? voice[0] : uint8_t(0xff);
    }
    if (result != Result::portFails) {
        result = ask(kReadAddress, nullptr, 0, kAnswer, now, sizeof(now));
    }
    if (result == Result::done && memcmp(now, wire, sizeof(now)) != 0) {
        result = Result::otherAddress;
    }
    return result;
}

BluetoothStart::Result BluetoothStart::goFast()
{
    const uint8_t rate[6] = { 0, 0, uint8_t(kRate), uint8_t(kRate >> 8), uint8_t(kRate >> 16), uint8_t(kRate >> 24) };
    const Result result = ask(kSetRate, rate, sizeof(rate), kAnswer); // answered at the old rate
    if (result != Result::done) {
        return result;
    }
    _port.wait(kNewRate);
    if (!_port.setRate(kRate)) {
        return Result::portFails;
    }
    _fast = true;
    _port.wait(kNewRate);
    return Result::done;
}

bool BluetoothStart::answers()
{
    if (ask(kReset, nullptr, 0, kResetAnswer) != Result::done && ask(kReset, nullptr, 0, kResetAnswer) != Result::done) {
        return false;
    }
    // That may have been the answer to a Reset before ours, of the last host or our first. bluetoothd must not get one that it did not ask for: answers come in
    // the order of the commands, so after this one's there is none left
    _port.wait(kLateAnswers);
    return ask(kReadAddress, nullptr, 0, kAnswer) == Result::done;
}

/// The chip may not listen yet: asked again until it answers.
BluetoothStart::Result BluetoothStart::reset()
{
    Result result = Result::noAnswer;
    for (int i = 0; i < kResets && result == Result::noAnswer; i++) {
        result = ask(kReset, nullptr, 0, kResetAnswer);
    }
    return result;
}

BluetoothStart::Result BluetoothStart::ask(
    uint16_t command, const uint8_t *parameters, uint8_t length, uint32_t milliseconds, uint8_t *answer, uint8_t room)
{
    _command = command;
    _status = 0;
    _have = _used = 0;
    for (int i = 0; i < 64 && _port.receive(_in, sizeof(_in), 0) != 0; i++) {
        // whatever came before the command is no answer to it
    }
    uint8_t packet[4 + 255] = { kCommandPacket, uint8_t(command), uint8_t(command >> 8), length };
    if (length != 0) {
        memcpy(packet + 4, parameters, length);
    }
    if (!_port.send(packet, size_t(4) + length)) {
        return Result::portFails;
    }
    return await(milliseconds, answer, room);
}

/// The next byte, and what is then left of the time.
bool BluetoothStart::next(uint8_t &byte, uint32_t &milliseconds)
{
    while (_used == _have) {
        if (milliseconds == 0) {
            return false;
        }
        const uint32_t part = milliseconds < 10 ? milliseconds : 10;
        _used = 0;
        _have = _port.receive(_in, sizeof(_in), part);
        if (_have == 0) {
            milliseconds -= part;
        }
    }
    byte = _in[_used++];
    return true;
}

/// Reads events until the one that answers _command. Others, and bytes that begin no event, are passed over.
BluetoothStart::Result BluetoothStart::await(uint32_t milliseconds, uint8_t *answer, uint8_t room)
{
    for (int bytes = 0; bytes < 4096;) { // a line that never ends its noise must not hold us
        uint8_t kind = 0, code = 0, length = 0, body[255];
        if (!next(kind, milliseconds)) {
            return Result::noAnswer;
        }
        bytes++;
        if (kind != kEventPacket) {
            continue;
        }
        if (!next(code, milliseconds) || !next(length, milliseconds)) {
            return Result::noAnswer;
        }
        for (int i = 0; i < length; i++) {
            if (!next(body[i], milliseconds)) {
                return Result::noAnswer;
            }
        }
        bytes += 2 + length;
        if (code == kCommandComplete && length >= 4 && (body[1] | body[2] << 8) == _command) {
            _status = body[3];
            if (_status != 0 || length - 4 < room) {
                return Result::refused;
            }
            if (room != 0) {
                memcpy(answer, body + 4, room);
            }
            return Result::done;
        }
        if (code == kCommandStatus && length >= 4 && (body[2] | body[3] << 8) == _command && body[0] != 0) {
            _status = body[0];
            return Result::refused;
        }
    }
    return Result::noAnswer;
}
