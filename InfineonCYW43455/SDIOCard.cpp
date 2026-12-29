// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDIOCard.cpp
//  InfineonCYW43455
//

#include "SDIOCard.hpp"

namespace cyw {
namespace {

using Reply = SDHost::Reply;

// The answer to CMD5, and its argument
constexpr uint32_t kReady = 1u << 31, kMemory = 1u << 27, kLowVoltage = 1u << 24;
constexpr uint32_t kBoardVoltage = 3u << 20; ///< 3.2 to 3.4 V

constexpr uint32_t kGeneralError = 1u << 19; ///< in R1

// Registers of function 0, common ones and those at the beginning of each function's basic registers
constexpr uint32_t kEnabled = 0x02, kFunctionsReady = 0x03, kLines = 0x07, kSpeed = 0x13, kLowVoltageSpeeds = 0x14;
constexpr uint32_t kFunctionRegisters = 0x100, kInformationPlace = 0x09, kBlockSize = 0x10; ///< function 0 has its place at 09h too
constexpr uint8_t kLinesMask = 3, kFourLines = 2, kNoPullUp = 0x80;
constexpr uint8_t kHasHighSpeed = 1, kSpeedMask = 7 << 1, kHighSpeed = 1 << 1, kDoubleRate = 4 << 1;
constexpr uint8_t kHasDoubleRate = 4;

// Information structures
constexpr uint32_t kInformationStart = 0x1000, kInformationEnd = 0x18000;
constexpr unsigned kMostEntries = 512; ///< Broadcom's structures have at most as many bytes, and an entry has at least one
constexpr uint8_t kNothing = 0x00, kMaker = 0x20, kExtension = 0x22, kLast = 0xff;
constexpr uint16_t kBroadcom = 0x02d0;

// Limits of time in microseconds
constexpr uint64_t kWakeLimit = 1000000;
constexpr uint32_t kEnableLimit = 1000000;
constexpr uint32_t kPause = 1000; ///< between two questions

} // namespace

IOReturn SDIOCard::identify()
{
    vendor = device = 0;
    bool low = false;
    IOReturn result = wake(low);
    if (result == kIOReturnSuccess) result = select();
    if (result == kIOReturnSuccess) result = speedUp(low); // before the many bytes of the information structures
    if (result != kIOReturnSuccess) return result;

    Information card;
    result = readInformation(0, card);
    if (result != kIOReturnSuccess) return result;
    if (!card.named || card.maker != kBroadcom) {
        if (card.named) PiError("the SDIO card is not Broadcom's: maker 0x%04x, product 0x%04x", card.maker, card.product);
        else PiError("the SDIO card does not name its maker");
        return kIOReturnUnsupported;
    }
    result = setBlockSize(1, kBackplaneBlock);
    if (result == kIOReturnSuccess) result = setBlockSize(2, kPacketBlock);
    if (result == kIOReturnSuccess) result = enable(1, kEnableLimit);
    if (result != kIOReturnSuccess) return result;
    vendor = card.maker; device = card.product;
    return kIOReturnSuccess;
}

/// CMD5 until the card is ready. `low`: its lines are at 1.8 V now.
IOReturn SDIOCard::wake(bool &low)
{
    uint32_t answer = 0;
    IOReturn result = _host.command(5, 0, Reply::unchecked, &answer); // only asks
    if (result != kIOReturnSuccess) return result;
    const uint32_t voltage = answer & kBoardVoltage;
    if ((answer >> 28 & 7) < 2 || answer & kMemory || !voltage) {
        PiError("the SDIO card is not the Wi-Fi chip, or not for 3.3 V: it answers 0x%08x", answer);
        return kIOReturnNoDevice;
    }

    PiDetail("start: CMD5 is answered: %08x", answer);

    Platform &platform = _host.platform();
    const uint64_t start = platform.now();
    for (;;) {
        const bool last = platform.now() - start >= kWakeLimit;
        result = _host.command(5, voltage | (wantsDoubleRate ? kLowVoltage : 0), Reply::unchecked, &answer);
        if (result != kIOReturnSuccess) return result;
        if (answer & kReady) break;
        if (last) {
            PiError("the SDIO card does not get ready: it answers 0x%08x", answer);
            return kIOReturnNotReady;
        }
        platform.delay(kPause);
    }

    PiDetail("start: the card is ready after %u ms", unsigned((platform.now() - start) / 1000));
    if (!wantsDoubleRate) return kIOReturnSuccess;
    if (!(answer & kLowVoltage)) {
        PiError("the SDIO card does not agree to 1.8 V, it stays at 3.3 V: it answers 0x%08x", answer);
        return kIOReturnSuccess;
    }
    result = _host.lowerVoltage();
    low = result == kIOReturnSuccess;
    return result;
}

/// Gets the card's address and selects it.
IOReturn SDIOCard::select()
{
    uint32_t answer = 0;
    IOReturn result = _host.command(3, 0, Reply::normal, &answer);
    if (result != kIOReturnSuccess) return result;
    const uint32_t address = answer & 0xffff0000;
    if (!address) {
        PiError("the SDIO card gives no address: it answers 0x%08x", answer);
        return kIOReturnDeviceError;
    }
    PiDetail("start: CMD3 gives the address %04x", address >> 16);
    result = _host.command(7, address, Reply::busy, &answer);
    if (result != kIOReturnSuccess) return result;
    if (answer & kGeneralError) {
        PiError("the SDIO card reports an error when it is selected: 0x%08x", answer);
        return kIOReturnDeviceError;
    }
    return kIOReturnSuccess;
}

/// Four lines and the highest speed. Always the card first: it takes commands on their own line, which does not change its width.
IOReturn SDIOCard::speedUp(bool low)
{
    uint8_t speed = 0, lowSpeeds = 0;
    IOReturn result = _host.readByte(0, kSpeed, speed);
    if (result == kIOReturnSuccess && low) result = _host.readByte(0, kLowVoltageSpeeds, lowSpeeds);
    if (result != kIOReturnSuccess) return result;
    if (!(speed & kHasHighSpeed)) {
        PiError("the SDIO card has no high speed: 0x%02x", speed);
        return kIOReturnUnsupported;
    }

    result = change(kLines, kLinesMask, kFourLines | kNoPullUp);
    if (result != kIOReturnSuccess) return result;
    _host.setFourLines();
    PiDetail("start: the card is selected, with four lines");

    const bool twice = lowSpeeds & kHasDoubleRate;
    result = _host.writeByte(0, kSpeed, uint8_t((speed & ~kSpeedMask) | (twice ? kDoubleRate : kHighSpeed)));
    if (result != kIOReturnSuccess) return result;
    result = twice ? _host.setDoubleRate() : _host.setHighSpeed();
    if (result == kIOReturnSuccess) PiDetail("start: 50 MHz, data on %s", twice ? "both edges" : "one edge");
    return result;
}

IOReturn SDIOCard::setBlockSize(uint8_t function, uint16_t size)
{
    Information information;
    IOReturn result = readInformation(function, information);
    if (result != kIOReturnSuccess) return result;
    if (information.largestBlock < size) {
        PiError("function %u of the SDIO card cannot take blocks of %u: it names %u", function, size, information.largestBlock);
        return kIOReturnUnsupported;
    }
    const uint32_t at = function * kFunctionRegisters + kBlockSize;
    result = _host.writeByte(0, at, uint8_t(size));
    return result == kIOReturnSuccess ? _host.writeByte(0, at + 1, uint8_t(size >> 8)) : result;
}

IOReturn SDIOCard::enable(uint8_t function, uint32_t limitUS)
{
    if (function < 1 || function > 7) return kIOReturnBadArgument;
    const uint8_t bit = uint8_t(1u << function);
    IOReturn result = change(kEnabled, 0, bit);
    if (result != kIOReturnSuccess) return result;

    Platform &platform = _host.platform();
    const uint64_t start = platform.now();
    for (;;) {
        const bool last = platform.now() - start >= limitUS;
        uint8_t ready = 0;
        result = _host.readByte(0, kFunctionsReady, ready);
        if (result != kIOReturnSuccess || ready & bit) return result;
        if (last) {
            PiError("function %u of the SDIO card does not get ready within %u us: 0x%02x", function, limitUS, ready);
            return kIOReturnNotReady;
        }
        platform.delay(kPause);
    }
}

/// Goes through the structure of a function (0: the card's) from entry to entry. An entry is a code, the length of what follows, and that; the code 0 stands alone.
IOReturn SDIOCard::readInformation(uint8_t function, Information &information)
{
    const char *wrong = "it has no end";
    uint32_t start = 0;
    IOReturn result = readNumber(function * kFunctionRegisters + kInformationPlace, 3, start);
    if (result != kIOReturnSuccess) return result;
    uint32_t at = start;
    if (start < kInformationStart || start >= kInformationEnd) wrong = "that is no place for it";
    else for (unsigned n = 0; n < kMostEntries; n++) {
        uint32_t code = 0, length = 0, value = 0;
        if (at >= kInformationEnd) { wrong = "it goes past the end"; break; }
        result = readNumber(at++, 1, code);
        if (result != kIOReturnSuccess) return result;
        if (code == kLast) return kIOReturnSuccess;
        if (code == kNothing) continue;

        if (at >= kInformationEnd) { wrong = "it goes past the end"; break; }
        result = readNumber(at++, 1, length);
        if (result != kIOReturnSuccess) return result;
        const bool last = length == 0xff; // the other way to say that nothing follows; how long this one is, it does not say
        if (last) length = kInformationEnd - at;
        if (at + length > kInformationEnd) { wrong = "it goes past the end"; break; }

        if (code == kMaker && length >= 4 && !information.named) {
            result = readNumber(at, 4, value);
            information.maker = uint16_t(value); information.product = uint16_t(value >> 16); information.named = true;
        } else if (code == kExtension && function && length >= 14 && !information.largestBlock) {
            result = readNumber(at, 1, value); // of several kinds, 1 describes a function
            if (result == kIOReturnSuccess && value == 1) { result = readNumber(at + 12, 2, value); information.largestBlock = uint16_t(value); }
        }
        if (result != kIOReturnSuccess) return result;
        if (last) return kIOReturnSuccess;
        at += length;
    }
    PiError("the information structure of the SDIO card's function %u at 0x%05x makes no sense: %s", function, start, wrong);
    return kIOReturnInvalid;
}

/// Up to four bytes of function 0, the lowest first.
IOReturn SDIOCard::readNumber(uint32_t address, unsigned bytes, uint32_t &value)
{
    value = 0;
    for (unsigned i = 0; i < bytes; i++) {
        uint8_t byte = 0;
        const IOReturn result = _host.readByte(0, address + i, byte);
        if (result != kIOReturnSuccess) return result;
        value |= uint32_t(byte) << 8 * i;
    }
    return kIOReturnSuccess;
}

IOReturn SDIOCard::change(uint32_t address, uint8_t clear, uint8_t set)
{
    uint8_t value = 0;
    const IOReturn result = _host.readByte(0, address, value);
    return result == kIOReturnSuccess ? _host.writeByte(0, address, uint8_t((value & ~clear) | set)) : result;
}

} // namespace cyw
