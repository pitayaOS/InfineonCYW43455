// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  CoreReset.cpp
//  InfineonCYW43455
//
//  Facts and what needs what before it: Linux's brcmfmac (ISC), OpenBSD's bwfm (ISC); see CREDITS.md.
//

#include "CoreReset.hpp"

namespace cyw {

namespace {

// In a core's wrapper
constexpr uint32_t kControl = 0x408;
constexpr uint32_t kControlClock = 0x0001;
constexpr uint32_t kControlForceClock = 0x0002; ///< everywhere in the core, so that a change of its reset gets to all of it
constexpr uint32_t kControlRadioPhyClock = 0x0004;
constexpr uint32_t kControlRadioPhyReset = 0x0008;
constexpr uint32_t kControlArmHalt = 0x0020;
constexpr uint32_t kReset = 0x800;
constexpr uint32_t kResetOn = 0x0001;

// In the processor's own registers
constexpr uint32_t kArmBanks = 0x04; ///< how many: of kind A in bits 0 to 3, of kind B in bits 4 to 7
constexpr uint32_t kArmBankSelect = 0x40;
constexpr uint32_t kArmBankInfo = 0x44;
constexpr uint32_t kBankUnits = 0x7f; ///< one less than there are
constexpr uint32_t kBankSmallUnits = 0x200;
constexpr uint32_t kBankUnit = 8 * 1024;
constexpr uint32_t kBankSmallUnit = 1024;
constexpr uint32_t kMemoryMost = 4 * 1024 * 1024;

// A wait ends at whichever comes first. The tries hold if the clock does not; the time holds if the bus is slow.
// No call has more than three waits, so it ends within a second.
constexpr uint32_t kTries = 100;
constexpr uint64_t kWaitMost = 250 * 1000;
constexpr uint32_t kEnterPause = 20;
constexpr uint32_t kLeavePause = 50;

/// Reading it back makes sure that the core has it before the next step.
IOReturn setControl(Backplane &backplane, const Core &core, uint32_t bits) {
    IOReturn result = backplane.write(core.wrapper + kControl, bits);
    if (result != kIOReturnSuccess)
        return result;
    uint32_t ignored = 0;
    return backplane.read(core.wrapper + kControl, ignored);
}

/// All ones is no state: that is what a bus gives on which nobody answers.
bool isInReset(uint32_t reset) {
    return reset != UINT32_MAX && (reset & kResetOn) != 0;
}

/// Whatever state the core is in, afterwards it is in reset with its clock forced on.
/// `before` are the core's own control bits while the reset takes hold, `during` those it has from then on.
IOReturn enterReset(Backplane &backplane, const Core &core, const char *name, uint32_t before, uint32_t during) {
    uint32_t reset = 0;
    IOReturn result = backplane.read(core.wrapper + kReset, reset);
    if (result != kIOReturnSuccess)
        return result;

    if (!isInReset(reset)) {
        result = setControl(backplane, core, before | kControlForceClock | kControlClock);
        if (result != kIOReturnSuccess)
            return result;
        result = backplane.write(core.wrapper + kReset, kResetOn);
        if (result != kIOReturnSuccess)
            return result;

        Platform &platform = backplane.platform();
        const uint64_t start = platform.now();
        for (uint32_t tries = 1;; tries++) {
            platform.delay(kEnterPause);
            result = backplane.read(core.wrapper + kReset, reset);
            if (result != kIOReturnSuccess)
                return result;
            if (isInReset(reset))
                break;
            if (tries >= kTries || platform.now() - start >= kWaitMost) {
                PiError("the chip's %s does not go into reset (0x%08x)", name, reset);
                return kIOReturnNotResponding;
            }
        }
    }
    return setControl(backplane, core, during | kControlForceClock | kControlClock);
}

/// Out of the reset that enterReset() made. `after` are the core's own control bits from then on; its clock is no longer forced.
IOReturn leaveReset(Backplane &backplane, const Core &core, const char *name, uint32_t after) {
    Platform &platform = backplane.platform();
    const uint64_t start = platform.now();
    for (uint32_t tries = 1;; tries++) {
        // Each time anew: a core may not follow the first request
        IOReturn result = backplane.write(core.wrapper + kReset, 0);
        if (result != kIOReturnSuccess)
            return result;
        platform.delay(kLeavePause);
        uint32_t reset = 0;
        result = backplane.read(core.wrapper + kReset, reset);
        if (result != kIOReturnSuccess)
            return result;
        if ((reset & kResetOn) == 0)
            break;
        if (tries >= kTries || platform.now() - start >= kWaitMost) {
            PiError("the chip's %s does not come out of reset (0x%08x)", name, reset);
            return kIOReturnNotResponding;
        }
    }
    return setControl(backplane, core, after | kControlClock);
}

constexpr const char *kArmName = "processor";
constexpr const char *kRadioName = "radio";

} // namespace

IOReturn stopCores(Backplane &backplane, const Core &arm, const Core &radio) {
    uint32_t control = 0;
    IOReturn result = backplane.read(arm.wrapper + kControl, control);
    if (result != kIOReturnSuccess)
        return result;

    // A halted processor must stay so on its way into reset, or it would run until the reset takes hold
    result = enterReset(backplane, arm, kArmName, control & kControlArmHalt, kControlArmHalt);
    if (result != kIOReturnSuccess)
        return result;
    result = leaveReset(backplane, arm, kArmName, kControlArmHalt);
    if (result != kIOReturnSuccess)
        return result;

    // The firmware takes the radio out of its reset, not the host
    return enterReset(backplane, radio, kRadioName, kControlRadioPhyReset | kControlRadioPhyClock, kControlRadioPhyClock);
}

IOReturn memorySize(Backplane &backplane, const Core &arm, uint32_t &bytes) {
    uint32_t banks = 0;
    IOReturn result = backplane.read(arm.base + kArmBanks, banks);
    if (result != kIOReturnSuccess)
        return result;
    // One index counts through both kinds
    const uint32_t count = (banks & 0xf) + ((banks >> 4) & 0xf);

    // At most 30 banks of 1 MiB, so it cannot overflow
    uint32_t sum = 0;
    for (uint32_t bank = 0; bank < count; bank++) {
        result = backplane.write(arm.base + kArmBankSelect, bank);
        if (result != kIOReturnSuccess)
            return result;
        uint32_t info = 0;
        result = backplane.read(arm.base + kArmBankInfo, info);
        if (result != kIOReturnSuccess)
            return result;
        sum += ((info & kBankUnits) + 1) * ((info & kBankSmallUnits) != 0 ? kBankSmallUnit : kBankUnit);
    }

    if (sum == 0 || sum > kMemoryMost) {
        PiError("the chip's processor cannot have %u bytes of memory (%u banks)", sum, count);
        return kIOReturnInvalid;
    }
    bytes = sum;
    return kIOReturnSuccess;
}

IOReturn startProcessor(Backplane &backplane, const Core &arm) {
    // Halted until the reset holds it, so that its first instruction is the one at address 0
    IOReturn result = enterReset(backplane, arm, kArmName, kControlArmHalt, 0);
    if (result != kIOReturnSuccess)
        return result;
    return leaveReset(backplane, arm, kArmName, 0);
}

} // namespace cyw
