// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ChipStart.hpp
//  InfineonCYW43455
//
//  The chip gets power and says what it is.
//

#ifndef ChipStart_hpp
#define ChipStart_hpp

#include "Backplane.hpp"
#include "Pins.hpp"
#include "SDIOCard.hpp"

namespace cyw {

class ChipStart {
public:
    ChipStart(Pins &pins, SDHost &host, SDIOCard &card, Backplane &backplane);
    /// From any state to a chip that has just got power and has said what it is. If it fails, the chip is off.
    IOReturn identify();
    void powerOff();

private:
    IOReturn start(bool &mayRepeat); ///< one start. `mayRepeat`: it failed, and the chip is off
    IOReturn bringUp();              ///< from a host at 3.3 V to a chip that is known
    IOReturn switchOff();            ///< no clock, no power, 3.3 V. When it fails, the voltage is untouched
    void releaseLines();
    void giveUpDoubleRate();

    Pins &pins;
    SDHost &host;
    SDIOCard &card;
    Backplane &backplane;
    bool touched = false;   ///< the chip may have power, or something of the host is not yet as it was
    bool connected = false; ///< connect() was called, and disconnect() not since
};

} // namespace cyw

#endif /* ChipStart_hpp */
