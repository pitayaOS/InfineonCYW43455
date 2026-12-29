// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FirmwareStart.cpp
//  InfineonCYW43455
//
//  Facts and what needs what before it: Linux's brcmfmac (ISC), OpenBSD's bwfm (ISC); see CREDITS.md.
//

#include "FirmwareStart.hpp"

namespace cyw {

namespace {

constexpr uint8_t kBackplaneFunction = 1, kFrameFunction = 2;
constexpr uint32_t kFrameFunctionLimitUS = 3'000'000;
constexpr uint8_t kFirstRevisionThatSleeps = 12;

// Function 1's registers for the packet buffers
constexpr uint32_t kFrameLevel = 0x10008;   // in words of 4 bytes
constexpr uint32_t kDeviceControl = 0x10009;
constexpr uint32_t kBusyControl = 0x1001D;

constexpr uint8_t kUseFrameLevel = 0x10;    // in kDeviceControl
constexpr uint8_t kSignalBusy = 0x80;       // in kBusyControl, beside a level of 7 bits

constexpr uint8_t kFrameLevel43455 = 0x60;
constexpr uint8_t kBusyLevel43455 = 0x50;

uint32_t firstWord(const uint8_t *image) {
    return uint32_t(image[0]) | uint32_t(image[1]) << 8 | uint32_t(image[2]) << 16 | uint32_t(image[3]) << 24;
}

/// Both files into the memory. The image is read back only after the settings are in, so that it also shows if they damaged it.
IOReturn fillMemory(Backplane &backplane, const FirmwareStart &what, uint32_t settingsAt) {
    IOReturn result = backplane.copyIn(kMemory, what.image, what.imageLength);
    if (result != kIOReturnSuccess) return result;
    result = backplane.copyIn(settingsAt, what.settings, what.settingsLength);
    if (result != kIOReturnSuccess) return result;
    result = backplane.verify(kMemory, what.image, what.imageLength, what.scratch, what.scratchLength);
    if (result != kIOReturnSuccess) return result;
    return backplane.verify(settingsAt, what.settings, what.settingsLength, what.scratch, what.scratchLength);
}

IOReturn setBufferLimits(Backplane &backplane) {
    IOReturn result = backplane.writeByte(kBackplaneFunction, kFrameLevel, kFrameLevel43455);
    if (result != kIOReturnSuccess) return result;

    uint8_t control = 0;
    result = backplane.readByte(kBackplaneFunction, kDeviceControl, control);
    if (result != kIOReturnSuccess) return result;
    result = backplane.writeByte(kBackplaneFunction, kDeviceControl, uint8_t(control | kUseFrameLevel));
    if (result != kIOReturnSuccess) return result;

    return backplane.writeByte(kBackplaneFunction, kBusyControl, kSignalBusy | kBusyLevel43455);
}

} // namespace

IOReturn startFirmware(Backplane &backplane, SDIOCard &card, Sdpcm &sdpcm, const CoreTable &cores, const FirmwareStart &what, uint32_t &memoryEnd) {
    memoryEnd = 0;
    if (what.imageLength < sizeof(uint32_t)) {
        PiError("the image has only %zu bytes", what.imageLength);
        return kIOReturnNoSpace;
    }

    IOReturn result;
    if (cores.sdio.revision >= kFirstRevisionThatSleeps) {
        result = backplane.stayAwake();
        if (result != kIOReturnSuccess) return result;
    }
    result = backplane.startSlowClock();
    if (result != kIOReturnSuccess) return result;
    result = stopCores(backplane, cores.arm, cores.radio);
    if (result != kIOReturnSuccess) return result;

    uint32_t bytes = 0;
    result = memorySize(backplane, cores.arm, bytes);
    if (result != kIOReturnSuccess) return result;

    // The size comes from the chip. One that leads out of the address space is no memory at all.
    const bool possible = bytes <= UINT32_MAX - kMemory;
    if (possible) memoryEnd = kMemory + bytes;
    PiDetail("start: the processor has %u bytes of memory from %08x on", bytes, kMemory);

    // Subtracting cannot overflow, whatever the lengths are. With `room` a multiple of 4 the image's last word, filled up, still ends before the settings.
    const bool settingsFit = possible && what.settingsLength <= bytes;
    const uint32_t room = settingsFit ? bytes - uint32_t(what.settingsLength) : 0;
    if (!settingsFit || room % 4 != 0 || what.imageLength > room) {
        PiError("an image of %zu bytes and settings of %zu do not fit into %u bytes of memory", what.imageLength, what.settingsLength, bytes);
        return kIOReturnNoSpace;
    }

    result = fillMemory(backplane, what, kMemory + room);
    if (result != kIOReturnSuccess) return result;
    PiDetail("start: the firmware is in, %zu bytes, and %zu of settings; both read back", what.imageLength, what.settingsLength);

    result = sdpcm.reset(cores.sdio.base);
    if (result != kIOReturnSuccess) return result;
    result = backplane.write(0, firstWord(what.image));
    if (result != kIOReturnSuccess) return result;
    result = startProcessor(backplane, cores.arm);
    if (result != kIOReturnSuccess) return result;
    // Only a firmware that runs brings this clock, so it is also the proof.
    result = backplane.startFastClock();
    if (result != kIOReturnSuccess) return result;
    PiDetail("start: the firmware runs, first word %08x", firstWord(what.image));

    result = sdpcm.greet();
    if (result != kIOReturnSuccess) return result;
    result = card.enable(kFrameFunction, kFrameFunctionLimitUS);
    if (result != kIOReturnSuccess) return result;
    PiDetail("start: function 2 is on");

    result = sdpcm.listen();
    if (result != kIOReturnSuccess) return result;
    return setBufferLimits(backplane);
}

} // namespace cyw
