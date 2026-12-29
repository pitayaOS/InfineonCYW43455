// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ChipStart.cpp
//  InfineonCYW43455
//
//  The double rate is only a wish: a start that fails with it is made once more without it.
//

#include "ChipStart.hpp"

namespace cyw {

namespace {

/// So many errors on the wire the double rate may cost while the driver runs.
constexpr unsigned kToleratedErrors = 20;

constexpr uint8_t kCommonFunction = 0;
constexpr uint32_t kFastModesRegister = 0x14;

} // namespace

ChipStart::ChipStart(Pins &pins_, SDHost &host_, SDIOCard &card_, Backplane &backplane_)
    : pins(pins_), host(host_), card(card_), backplane(backplane_)
{
}

IOReturn ChipStart::identify()
{
    if (host.isLow())
        PiError("the lines to the chip were found at 1.8 V");

    if (card.wentBack) {
        card.wantsDoubleRate = false;
    } else if (card.wantsDoubleRate) {
        const unsigned errors = host.doubledErrors();
        if (errors > kToleratedErrors) {
            PiError("%u errors with the double rate: from now on without it", errors);
            giveUpDoubleRate();
        }
    }

    bool mayRepeat = false;
    IOReturn result = start(mayRepeat);
    if (result == kIOReturnSuccess || !card.wantsDoubleRate)
        return result;

    PiError("no start with the double rate (0x%08x): once more without it", static_cast<uint32_t>(result));
    giveUpDoubleRate();
    return mayRepeat ? start(mayRepeat) : result;
}

void ChipStart::powerOff()
{
    if (!touched)
        return;
    // A chip that kept its power stays "touched", so that the next call tries again.
    touched = switchOff() != kIOReturnSuccess;
    releaseLines();
}

IOReturn ChipStart::start(bool &mayRepeat)
{
    mayRepeat = false;
    touched = true;

    // powerCycle() ends with a chip that has power, and then it is too late to change the host's voltage.
    if (host.isLow()) {
        const IOReturn off = switchOff();
        if (off != kIOReturnSuccess)
            return off;
    } else {
        host.stopClock();
    }

    const IOReturn result = bringUp();
    if (result == kIOReturnSuccess)
        return result;

    const IOReturn off = switchOff();
    if (off != kIOReturnSuccess)
        return off;
    releaseLines();
    touched = false;
    mayRepeat = true;
    return result;
}

IOReturn ChipStart::bringUp()
{
    IOReturn result;

    // Only once: a second connect() could take our own setting for the one from before the driver.
    if (!connected) {
        connected = true;
        result = pins.connect();
        if (result != kIOReturnSuccess)
            return result;
    }

    // The power goes before the host is reset: the chip may have its lines at 1.8 V even when the host has not.
    result = pins.powerCycle();
    if (result != kIOReturnSuccess)
        return result;
    backplane.forget();

    result = host.reset();
    if (result != kIOReturnSuccess)
        return result;
    result = card.identify();
    if (result != kIOReturnSuccess)
        return result;
    result = backplane.readNumber();
    if (result != kIOReturnSuccess)
        return result;

    const bool tellRate = card.wantsDoubleRate || card.wentBack;
    const bool low = tellRate && host.isLow();
    uint8_t fastModes = 0;
    if (low) {
        result = host.readByte(kCommonFunction, kFastModesRegister, fastModes);
        if (result != kIOReturnSuccess)
            return result;
    }

    PiDetail("start: function 1 is on; the chip is a %04x, revision %u", backplane.chip, backplane.revision);
    if (tellRate) {
        const char *edges = host.doubled ? "both edges" : "one edge";
        if (low)
            PiDetail("the bus: 1.8 V, 50 MHz, data on %s; the card's fast modes %02x", edges, fastModes);
        else
            PiDetail("the bus: 3.3 V, 50 MHz, data on %s", edges);
    }
    return kIOReturnSuccess;
}

IOReturn ChipStart::switchOff()
{
    host.stopClock();
    const IOReturn result = pins.powerOff();
    if (result != kIOReturnSuccess)
        return result;
    backplane.forget();
    host.restoreVoltage();
    return kIOReturnSuccess;
}

void ChipStart::releaseLines()
{
    if (!connected)
        return;
    pins.disconnect();
    connected = false;
}

void ChipStart::giveUpDoubleRate()
{
    card.wantsDoubleRate = false;
    card.wentBack = true;
}

} // namespace cyw
