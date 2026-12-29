// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDHost.cpp
//  InfineonCYW43455
//
//  Registers and the change of the voltage after the SD Host Controller Simplified Specification; the table for DMA is ADMA2's, from the same specification.
//

#include "SDHost.hpp"

namespace cyw {

namespace {

constexpr uint32_t kPresent = 0x24;
constexpr uint32_t kControl = 0x28;
constexpr uint32_t kClock = 0x2c;
constexpr uint32_t kStatusEnable = 0x34;
constexpr uint32_t kStatus = 0x30;
constexpr uint32_t kEnds = 0x03ff0002; // in the status: a transfer's end, and all errors. SDBus sleeps for these
constexpr uint32_t kControl2 = 0x3c; // in the upper half
constexpr uint32_t kTablePlace = 0x58; // 64 bits

constexpr uint32_t kDataLines = 0xfu << 20; // their levels, in kPresent
constexpr uint32_t kHighSpeed = 1u << 2;
constexpr uint32_t kTableOf64Bits = 3u << 3; // in kControl: which kind of DMA, for the transfers that ask for one
constexpr uint32_t kCardClock = 1u << 2;
constexpr uint32_t kCardWants = 1u << 8; // the card's interrupt: a level, which only the card takes back
constexpr uint32_t kLowVoltage = 1u << 19;
constexpr uint32_t kRateMask = 7u << 16;
constexpr uint32_t kDoubleRate = 4u << 16;

constexpr uint32_t kModeDirect = 1u << 0;
constexpr uint32_t kOnlyEntry = 2 << 4 | 2 | 1; // a transfer, the last one, valid; its length is in the upper half

} // namespace

IOReturn SDHost::reset()
{
    CYW_TRY(SDBus::reset());
    restoreVoltage();
    change(kControl, kTableOf64Bits, _table != nullptr ? kTableOf64Bits : 0);
    return kIOReturnSuccess;
}

bool SDHost::isLow() { return (platform().read(kControl2) & kLowVoltage) != 0; }

void SDHost::restoreVoltage()
{
    platform().write(kControl2, 0);
    _doubledErrors = doubledErrors();
    lowered = doubled = false;
}

/// The SD specification's order: CMD11, the clock stops, the card pulls the lines low, the host changes over, 5 ms, the clock runs, and within 1 ms the lines are high.
IOReturn SDHost::lowerVoltage()
{
    uint32_t response;
    CYW_TRY(command(11, 0, Reply::normal, &response));
    change(kClock, kCardClock, 0);
    platform().delay(100);
    if ((platform().read(kPresent) & kDataLines) != 0) {
        PiError("1.8 V: the card does not pull its lines low, state %08x", platform().read(kPresent));
        return kIOReturnNotReady;
    }
    lowered = true;
    change(kControl2, kLowVoltage, kLowVoltage);
    platform().delay(5500);
    if ((platform().read(kControl2) & kLowVoltage) == 0) {
        PiError("1.8 V: the host does not change over");
        return kIOReturnNotReady;
    }
    change(kClock, kCardClock, kCardClock);
    platform().delay(1000);
    if ((platform().read(kPresent) & kDataLines) != kDataLines) {
        PiError("1.8 V: the lines do not come back, state %08x", platform().read(kPresent));
        return kIOReturnNotReady;
    }
    return kIOReturnSuccess;
}

IOReturn SDHost::setDoubleRate()
{
    change(kClock, kCardClock, 0); // the rate changes only while the clock stands
    change(kControl, kHighSpeed, kHighSpeed);
    change(kControl2, kRateMask, kDoubleRate);
    if (!doubled) {
        _errorsBefore = wireErrors;
        doubled = true;
    }
    return setClock(kFastHz);
}

void SDHost::allowInterrupt()
{
    platform().write(kStatusEnable, kStatuses); // forgets the last one
    platform().write(kStatusEnable, kStatuses | kCardWants);
    platform().allowSignals(kCardWants);
}

bool SDHost::takeInterrupt(Platform &platform)
{
    const uint32_t status = platform.read(kStatus);
    const bool ended = (status & platform.read(Platform::kSignals) & kEnds) != 0; // one that somebody sleeps for. The status keeps the last end until the next command
    // Without it, it was the card, even if that does not want anything any more: the bus may have read it empty meanwhile. It must be told all the same: a call that
    // nobody hears of looks like an interrupt that does not work, and what is switched off here nobody would allow again
    const bool card = !ended || (status & kCardWants) != 0;
    return (platform.takeSignals((ended ? kEnds : 0) | (card ? kCardWants : 0)) & kCardWants) != 0;
}

/// One piece of memory, so one entry: 32 bits of length and kind, 64 of its place.
bool SDHost::prepare(const uint8_t *data, size_t length)
{
    if (!direct || _table == nullptr || length < kLeastDirect || length > UINT16_MAX) {
        return false;
    }
    const uint64_t at = platform().place(data, length), table = platform().place(_table, Platform::kCacheLine);
    if (at == 0 || table == 0) {
        return false;
    }
    _table[0] = uint32_t(length) << 16 | kOnlyEntry;
    _table[1] = uint32_t(at);
    _table[2] = uint32_t(at >> 32);
    platform().flush(_table, Platform::kCacheLine);
    platform().flush(data, length); // also before a read: a line written back later would go over what the host has put there
    platform().write(kTablePlace, uint32_t(table));
    platform().write(kTablePlace + 4, uint32_t(table >> 32));
    return true;
}

void SDHost::count(uint8_t function, size_t length, bool byDMA, uint64_t since)
{
    if (function == 2 && length >= kLeastDirect) {
        ways[byDMA].transfers++;
        ways[byDMA].us += platform().now() - since;
    }
}

IOReturn SDHost::read(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, uint8_t *data, size_t length)
{
    const uint64_t since = platform().now();
    const bool byDMA = prepare(data, length);
    if (byDMA) {
        CYW_TRY(beginTransfer(Direction::read, function, address, rising, blockSize, length, kModeDirect));
        CYW_TRY(endTransfer());
        platform().flush(data, length);
    } else {
        CYW_TRY(SDBus::read(function, address, rising, blockSize, data, length));
    }
    count(function, length, byDMA, since);
    return kIOReturnSuccess;
}

IOReturn SDHost::write(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, const uint8_t *data, size_t length)
{
    const uint64_t since = platform().now();
    const bool byDMA = prepare(data, length);
    if (byDMA) {
        CYW_TRY(beginTransfer(Direction::write, function, address, rising, blockSize, length, kModeDirect));
        CYW_TRY(endTransfer());
    } else {
        CYW_TRY(SDBus::write(function, address, rising, blockSize, data, length));
    }
    count(function, length, byDMA, since);
    return kIOReturnSuccess;
}

} // namespace cyw
