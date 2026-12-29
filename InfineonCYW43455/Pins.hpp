// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Pins.hpp
//  InfineonCYW43455
//
//  The chip's power (WL_ON, line 28) and its six SDIO lines (30 to 35): when they get which function. Another driver owns the registers behind
//  them, BroadcomBCM2712GPIO, as BT_ON and Bluetooth's lines are in the same ones. BT_ON (line 29), the power of the chip's Bluetooth half, on wish.
//

#ifndef Pins_hpp
#define Pins_hpp

#include "Platform.hpp"

namespace cyw {

class Pins {
public:
    explicit Pins(Platform &platform) : _platform(platform) {}

    /// The six lines become SDIO.
    IOReturn connect();
    /// The six lines go back to what they were when BroadcomBCM2712GPIO started. Not WL_ON: it may have been on then.
    void disconnect();
    /// Turns the chip off and on, so that it starts the same way whatever ran before.
    IOReturn powerCycle();
    IOReturn powerOff();

    /// Bluetooth's half gets its power before Wi-Fi's: they share the antenna on 2.4 GHz, and under Linux it has it whenever Wi-Fi starts. It goes with disconnect().
    bool powersBluetooth = false;

private:
    void raiseBluetooth();

    Platform &_platform;
    bool _raised = false; // BT_ON is high, by us
    bool _off = false;    // WL_ON is low, by us, since:
    uint64_t _offSince = 0;
};

} // namespace cyw

#endif /* Pins_hpp */
