// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Pins.cpp
//  InfineonCYW43455
//
//  Functions and pulls after `wl_on_pins` and `sdio2_30_pins` in the board's device tree.
//

#include "Pins.hpp"

namespace cyw {

namespace {

constexpr uint32_t kWLOn = 28, kBTOn = 29;
constexpr uint32_t kClock = 30, kLast = 35; // 31 is the command line, 32 to 35 are data

// How long WL_ON stays low, for the chip to lose its state. So long that it also clears the slow 5 GHz of
// Documents/Design.md: under Linux 274 ms were enough
constexpr uint32_t kOffUS = 300000;
constexpr uint32_t kStartUS = 150000; // `startup-delay-us` of the device tree's regulator

IOReturn checked(IOReturn result, uint32_t line)
{
    if (result != kIOReturnSuccess) {
        PiError("line %u cannot be set: %08x", line, unsigned(result));
    }
    return result;
}

} // namespace

IOReturn Pins::connect()
{
    for (uint32_t pin = kClock; pin <= kLast; pin++) {
        CYW_TRY(checked(_platform.setPin(pin, "sdio", pin == kClock ? "none" : "up"), pin));
    }
    return kIOReturnSuccess;
}

void Pins::disconnect()
{
    for (uint32_t pin = kClock; pin <= kLast; pin++) {
        _platform.setPin(pin, "orig", nullptr);
    }
    if (_raised) {
        _platform.setPin(kBTOn, "orig", nullptr);
        _raised = false;
    }
}

/// Without it Wi-Fi starts all the same: 5 GHz does not need it.
void Pins::raiseBluetooth()
{
    IOReturn result = checked(_platform.drive(kBTOn, true), kBTOn); // the level first, as below
    if (result == kIOReturnSuccess) {
        _raised = true;
        result = checked(_platform.setPin(kBTOn, "gpio", "none"), kBTOn);
    }
    if (result == kIOReturnSuccess) {
        PiDetail("the Bluetooth half has power, before Wi-Fi starts");
    }
}

IOReturn Pins::powerCycle()
{
    CYW_TRY(powerOff());
    if (powersBluetooth) {
        raiseBluetooth();
    }
    _off = false;
    CYW_TRY(checked(_platform.drive(kWLOn, true), kWLOn));
    _platform.delay(kStartUS);
    return kIOReturnSuccess;
}

IOReturn Pins::powerOff()
{
    CYW_TRY(checked(_platform.drive(kWLOn, false), kWLOn)); // the level first: as a GPIO the line shows it at once
    CYW_TRY(checked(_platform.setPin(kWLOn, "gpio", "none"), kWLOn));
    if (!_off) {
        _off = true;
        _offSince = _platform.now();
    }
    const uint64_t passed = _platform.now() - _offSince; // a chip that was stopped before a new start has been off already
    if (passed < kOffUS) {
        _platform.delay(uint32_t(kOffUS - passed));
    }
    return kIOReturnSuccess;
}

} // namespace cyw
