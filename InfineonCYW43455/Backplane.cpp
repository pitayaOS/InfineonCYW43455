// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Backplane.cpp
//  InfineonCYW43455
//
//  Facts and what needs what before it: Linux's brcmfmac (ISC), OpenBSD's bwfm (ISC); see CREDITS.md.
//

#include "Backplane.hpp"

namespace cyw {

namespace {

constexpr uint8_t kCard = 0, kBus = 1, kFrames = 2; // the card's functions

// Function 1 has its own registers above the window.
constexpr uint32_t kWindowRegister = 0x1000A; // three of them: bits 15, 16-23 and 24-31 of the window's address
constexpr uint32_t kClockRegister = 0x1000E;
constexpr uint32_t kPullUpRegister = 0x1000F;
constexpr uint32_t kWakeRegister = 0x1001E;
constexpr uint32_t kSleepRegister = 0x1001F;
// Function 0
constexpr uint32_t kCardAbilities = 0xF0;

constexpr uint32_t kWindowSize = 0x8000;
constexpr uint32_t kWholeWords = 0x8000; // in an address of function 1 or 2: the chip shall access its bus with 32 bits

constexpr uint8_t kForceCrystal = 0x01, kForceFast = 0x02;
constexpr uint8_t kAskCrystal = 0x08, kAskFast = 0x10;
constexpr uint8_t kIgnoreChip = 0x20; // the chip's own wishes for a clock do not count
constexpr uint8_t kCrystalRuns = 0x40, kFastRuns = 0x80;
constexpr uint8_t kNobody = 0xFF; // lines that nobody drives. No request of ours has all these bits

constexpr uint8_t kWakeWaitsForFast = 0x02;
constexpr uint8_t kKeepOn = 0x01;
constexpr uint8_t kCommand14 = 0x02 | 0x04; // the card knows it, and its extension

constexpr uint32_t kPowerAbilities = 0x604, kPowerSelect = 0x650, kPowerControl = 0x654;
constexpr uint32_t kSleepControl = 3;            // the one of the selectable registers that has the bit below
constexpr uint32_t kSavesState = 0x04;
constexpr uint32_t kFirstPowerRevision = 17;     // older power units cannot save the state

constexpr uint16_t kOurChip = 0x4345;
constexpr uint8_t kOurRevision = 6, kKindAI = 1;

constexpr uint32_t kClockLimit = 1000000;        // us
constexpr uint32_t kCrystalPause = 1000, kFastPause = 5000;
constexpr uint32_t kForcedPause = 65;

constexpr size_t kBusBlock = 64, kFrameBlock = 512;
constexpr size_t kMostBlocks = 511, kMostFrameBlocks = 128;

/// Is this range of words inside the address space, and does it end before its very end?
bool allowed(uint32_t address, uint64_t length) {
    if (address % 4 != 0 || length > UINT32_MAX) return false;
    return address + ((length + 3) & ~uint64_t(3)) <= UINT32_MAX;
}

bool frameAllowed(size_t length) {
    if (length < kFrameBlock) return length != 0 && length % 4 == 0;
    return length % kFrameBlock == 0 && length / kFrameBlock <= kMostFrameBlocks;
}

/// How much of `length` the next command can carry: it stays in one window and is whole blocks or less than one.
size_t nextPiece(uint32_t address, size_t length) {
    const size_t room = kWindowSize - address % kWindowSize;
    const size_t size = length < room ? length : room;
    if (size < kBusBlock) return size;
    const size_t blocks = size / kBusBlock;
    return (blocks < kMostBlocks ? blocks : kMostBlocks) * kBusBlock;
}

} // namespace

Backplane::Backplane(SDHost &host) : _host(host) {}

SDHost &Backplane::host() { return _host; }
Platform &Backplane::platform() { return _host.platform(); }

void Backplane::forget() {
    _windowKnown = false;
    chip = 0;
    revision = 0;
}

/// After a failure nobody knows what the chip has taken or lost, so the window is set anew.
IOReturn Backplane::checked(IOReturn result) {
    if (result != kIOReturnSuccess) _windowKnown = false;
    return result;
}

// MARK: Clocks

/// Writes the request and waits for its effect. The chip may miss commands while its clock changes; only the end counts.
IOReturn Backplane::requestClock(uint8_t request, Until until, uint32_t pause) {
    const uint8_t needed = until == Until::FastRuns ? kCrystalRuns | kFastRuns : 0;
    const uint64_t begin = platform().now();
    bool written = false, answered = false, done = false;
    uint8_t seen = 0;
    IOReturn failure = kIOReturnSuccess;

    _host.setQuiet(true);
    for (;;) {
        // Taken before the question, so that it is asked once more after a sleep that was too long.
        const bool last = platform().now() - begin >= kClockLimit;
        if (!written) {
            const IOReturn result = checked(_host.writeByte(kBus, kClockRegister, request));
            written = result == kIOReturnSuccess;
            if (!written) failure = result;
        }
        if (until == Until::Accepted) {
            done = written;
        } else {
            const IOReturn result = checked(_host.readByte(kBus, kClockRegister, seen));
            if (result == kIOReturnSuccess) {
                answered = true;
                // A clock from before the request does not count, and a request that got lost is written again.
                written = seen != kNobody && (seen & request) == request;
                const bool runs = needed != 0 ? (seen & needed) == needed : (seen & (kCrystalRuns | kFastRuns)) != 0;
                done = written && runs;
            } else {
                failure = result;
            }
        }
        if (done || last) break;
        platform().delay(pause);
    }
    _host.setQuiet(false);

    if (done) return kIOReturnSuccess;
    _windowKnown = false;
    if (answered) {
        PiError("no clock within %u ms, asked with 0x%02x, its clock register has 0x%02x", kClockLimit / 1000, request, seen);
        return kIOReturnNotReady;
    }
    PiError("no answer within %u ms when asked for a clock with 0x%02x: 0x%08x", kClockLimit / 1000, request, static_cast<unsigned>(failure));
    return failure;
}

IOReturn Backplane::startSlowClock() {
    return requestClock(kAskCrystal, Until::CrystalRuns, kCrystalPause);
}

IOReturn Backplane::startFastClock() {
    const IOReturn result = requestClock(kAskFast, Until::FastRuns, kFastPause);
    if (result != kIOReturnSuccess) return result;
    // Asked for only, it would go when the firmware lets it go.
    return requestClock(kAskFast | kForceFast, Until::Accepted, kCrystalPause);
}

IOReturn Backplane::readNumber() {
    forget();
    IOReturn result = requestClock(kIgnoreChip | kAskCrystal, Until::CrystalRuns, kCrystalPause);
    if (result != kIOReturnSuccess) return result;
    result = requestClock(kIgnoreChip | kForceCrystal, Until::Accepted, kCrystalPause);
    if (result != kIOReturnSuccess) return result;
    platform().delay(kForcedPause);

    result = checked(_host.writeByte(kBus, kPullUpRegister, 0));
    if (result != kIOReturnSuccess) return result;

    uint32_t id = 0;
    result = read(kChipCommon, id);
    if (result != kIOReturnSuccess) return result;
    const uint16_t number = id & 0xFFFF;
    const uint8_t step = (id >> 16) & 0xF, kind = id >> 28;
    if (number != kOurChip || step != kOurRevision || kind != kKindAI) {
        PiError("not a 43455 of revision 6, its number register has 0x%08x", id);
        return checked(kIOReturnUnsupported);
    }
    chip = number;
    revision = step;
    return kIOReturnSuccess;
}

// MARK: Sleep

IOReturn Backplane::stayAwake() {
    uint8_t value = 0;
    const IOReturn result = checked(_host.readByte(kBus, kSleepRegister, value));
    if (result != kIOReturnSuccess || (value & kKeepOn) != 0) return result;
    return checked(_host.writeByte(kBus, kSleepRegister, value | kKeepOn));
}

IOReturn Backplane::allowSleep(uint32_t powerUnit) {
    const uint32_t base = powerUnit != 0 ? powerUnit : kChipCommon;
    if (base > UINT32_MAX - kPowerControl || !allowed(base + kPowerControl, 4)) return kIOReturnBadArgument;

    uint32_t abilities = 0, control = 0;
    IOReturn result = read(base + kPowerAbilities, abilities);
    if (result != kIOReturnSuccess) return result;
    // All ones is what a place without registers has.
    bool saves = abilities != UINT32_MAX && (abilities & 0xFF) >= kFirstPowerRevision;
    if (saves) {
        result = write(base + kPowerSelect, kSleepControl);
        if (result == kIOReturnSuccess) result = read(base + kPowerControl, control);
        if (result != kIOReturnSuccess) return result;
        saves = (control & kSavesState) != 0;
    }
    if (!saves) {
        PiDetail("does not save its state, stays awake: power unit 0x%08x, control 3 0x%08x", abilities, control);
        return kIOReturnSuccess;
    }

    uint8_t wake = 0;
    result = checked(_host.readByte(kBus, kWakeRegister, wake));
    if (result == kIOReturnSuccess) result = checked(_host.writeByte(kBus, kWakeRegister, wake | kWakeWaitsForFast));
    if (result == kIOReturnSuccess) result = checked(_host.writeByte(kCard, kCardAbilities, kCommand14));
    if (result == kIOReturnSuccess) result = checked(_host.writeByte(kBus, kClockRegister, kForceFast));
    if (result != kIOReturnSuccess) return result;
    PiDetail("saves its state, may sleep: power unit 0x%08x, control 3 0x%08x, wake-up control had 0x%02x", abilities, control, wake);
    return kIOReturnSuccess;
}

// MARK: Words and memory

IOReturn Backplane::aimWindow(uint32_t address) {
    const uint32_t window = address & ~(kWindowSize - 1);
    if (_windowKnown && window == _window) return kIOReturnSuccess;
    for (uint32_t i = 0; i < 3; i++) {
        const uint32_t shift = 8 + 8 * i;
        const IOReturn result = checked(_host.writeByte(kBus, kWindowRegister + i, (window >> shift) & 0xFF));
        if (result != kIOReturnSuccess) return result;
    }
    _window = window;
    _windowKnown = true;
    return kIOReturnSuccess;
}

IOReturn Backplane::readPiece(uint32_t address, uint8_t *data, size_t size) {
    const IOReturn result = aimWindow(address);
    if (result != kIOReturnSuccess) return result;
    return checked(_host.read(kBus, address % kWindowSize | kWholeWords, true, kBusBlock, data, size));
}

IOReturn Backplane::writePiece(uint32_t address, const uint8_t *data, size_t size) {
    const IOReturn result = aimWindow(address);
    if (result != kIOReturnSuccess) return result;
    return checked(_host.write(kBus, address % kWindowSize | kWholeWords, true, kBusBlock, data, size));
}

IOReturn Backplane::read(uint32_t address, uint32_t &value) {
    if (!allowed(address, 4)) return kIOReturnBadArgument;
    uint8_t bytes[4] = {};
    const IOReturn result = readPiece(address, bytes, sizeof bytes);
    if (result != kIOReturnSuccess) return result;
    value = uint32_t(bytes[0]) | uint32_t(bytes[1]) << 8 | uint32_t(bytes[2]) << 16 | uint32_t(bytes[3]) << 24;
    return kIOReturnSuccess;
}

IOReturn Backplane::write(uint32_t address, uint32_t value) {
    if (!allowed(address, 4)) return kIOReturnBadArgument;
    const uint8_t bytes[4] = {uint8_t(value & 0xFF), uint8_t(value >> 8 & 0xFF), uint8_t(value >> 16 & 0xFF), uint8_t(value >> 24)};
    return writePiece(address, bytes, sizeof bytes);
}

IOReturn Backplane::copyIn(uint32_t address, const uint8_t *data, size_t length) {
    if (length == 0) return kIOReturnSuccess;
    if (!allowed(address, length)) return kIOReturnBadArgument;
    while (length > 0) {
        const size_t size = nextPiece(address, length);
        IOReturn result;
        if (size % 4 == 0) {
            result = writePiece(address, data, size);
        } else { // the end of all
            uint8_t rest[kBusBlock] = {};
            memcpy(rest, data, size);
            result = writePiece(address, rest, (size + 3) & ~size_t(3));
        }
        if (result != kIOReturnSuccess) return result;
        address += static_cast<uint32_t>(size);
        data += size;
        length -= size;
    }
    return kIOReturnSuccess;
}

IOReturn Backplane::copyOut(uint32_t address, uint8_t *data, size_t length) {
    if (length == 0) return kIOReturnSuccess;
    if (length % 4 != 0 || !allowed(address, length)) return kIOReturnBadArgument;
    while (length > 0) {
        const size_t size = nextPiece(address, length);
        const IOReturn result = readPiece(address, data, size);
        if (result != kIOReturnSuccess) return result;
        address += static_cast<uint32_t>(size);
        data += size;
        length -= size;
    }
    return kIOReturnSuccess;
}

IOReturn Backplane::verify(uint32_t address, const uint8_t *data, size_t length, uint8_t *scratch, size_t scratchLength) {
    if (length == 0) return kIOReturnSuccess;
    const size_t room = scratchLength & ~size_t(3);
    if (room == 0 || !allowed(address, length)) return kIOReturnBadArgument;
    while (length > 0) {
        const size_t words = (length + 3) & ~size_t(3);
        const size_t size = nextPiece(address, words < room ? words : room);
        const IOReturn result = readPiece(address, scratch, size);
        if (result != kIOReturnSuccess) return result;
        const size_t count = size < length ? size : length;
        for (size_t i = 0; i < count; i++) {
            if (scratch[i] == data[i]) continue;
            PiError("its memory has 0x%02x at 0x%08x, not 0x%02x", scratch[i], address + static_cast<uint32_t>(i), data[i]);
            return checked(kIOReturnDeviceError);
        }
        address += static_cast<uint32_t>(size);
        data += count;
        length -= count;
    }
    return kIOReturnSuccess;
}

// MARK: Frames

// Both go to ChipCommon's place in the window, as if they were for function 1.

IOReturn Backplane::readFrame(uint8_t *data, size_t length) {
    if (!frameAllowed(length)) return kIOReturnBadArgument;
    const IOReturn result = aimWindow(kChipCommon);
    if (result != kIOReturnSuccess) return result;
    return checked(_host.read(kFrames, kChipCommon % kWindowSize | kWholeWords, false, kFrameBlock, data, length));
}

IOReturn Backplane::writeFrame(const uint8_t *data, size_t length) {
    if (!frameAllowed(length)) return kIOReturnBadArgument;
    const IOReturn result = aimWindow(kChipCommon);
    if (result != kIOReturnSuccess) return result;
    return checked(_host.write(kFrames, kChipCommon % kWindowSize | kWholeWords, true, kFrameBlock, data, length));
}

} // namespace cyw
