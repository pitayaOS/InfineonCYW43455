// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ChipPort.hpp
//  InfineonCYW43455
//
//  What the bus needs of a chip that runs its firmware: the real one over SDIO (SDIOPort), or the model (ModelPort). Commands are BCDC as the
//  firmware reads it, events whole frames from BDC's header on, data Ethernet frames. Plain C++, called by one thread at a time.
//

#ifndef ChipPort_hpp
#define ChipPort_hpp

#include "Platform.hpp"

namespace cyw {

class ChipPort {
public:
    struct Item {
        enum Kind : uint8_t { none, answer, event, data } kind = none;
        Bytes bytes; // valid until the port is used again
        bool spoke = false; // the chip had something to say, if only to the port
        bool more = false;  // nothing for the bus, but the chip was not read empty
    };

    /// Sends a command. kIOReturnNoResources: not now, but after next() was called some more. The firmware answers one after the other.
    virtual IOReturn command(Bytes bcdc) = 0;
    /// Sends an Ethernet frame. kIOReturnNoResources as above. `priority`: 802.1D's, 0 to 7, by which the chip puts it into one of Wi-Fi's four classes.
    virtual IOReturn transmit(Bytes frame, uint8_t priority) = 0;
    /// Whether the chip takes one more just now, as far as it has said.
    virtual bool room() const { return true; }
    /// What the chip has next; `none` if nothing waits. An error: the chip does not work any more.
    virtual IOReturn next(Item &item) = 0;
    /// Whether a frame was lost since the last question that may have been a command's answer.
    virtual bool lostAnswer() { return false; }
    /// The chip calls once when it has something, also if it has it already. False: it cannot, and must be asked.
    virtual bool listen() { return false; }

protected:
    ~ChipPort() = default;
};

} // namespace cyw

#endif /* ChipPort_hpp */
