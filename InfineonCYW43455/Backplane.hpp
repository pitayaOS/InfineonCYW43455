// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Backplane.hpp
//  InfineonCYW43455
//
//  The way into the Wi-Fi chip: its clock, its number, and the words, memory and frames behind function 1 and 2 of the card.
//

#ifndef Backplane_hpp
#define Backplane_hpp

#include "SDHost.hpp"

namespace cyw {

class Backplane {
public:
    static constexpr uint32_t kChipCommon = 0x18000000;
    explicit Backplane(SDHost &host);
    SDHost &host();
    Platform &platform();
    /// Registers of the card itself.
    IOReturn readByte(uint8_t function, uint32_t address, uint8_t &value) { return _host.readByte(function, address, value); }
    IOReturn writeByte(uint8_t function, uint32_t address, uint8_t value) { return _host.writeByte(function, address, value); }

    /// Gives the chip a clock and finds out which one it is. Sets `chip` and `revision` only on success.
    IOReturn readNumber();
    uint16_t chip = 0;
    uint8_t revision = 0;

    IOReturn read(uint32_t address, uint32_t &value);
    IOReturn write(uint32_t address, uint32_t value);
    /// `address` is a multiple of 4 in all three.
    IOReturn copyIn(uint32_t address, const uint8_t *data, size_t length);
    IOReturn copyOut(uint32_t address, uint8_t *data, size_t length);
    IOReturn verify(uint32_t address, const uint8_t *data, size_t length, uint8_t *scratch, size_t scratchLength);
    /// One command each, at most 128 blocks.
    IOReturn readFrame(uint8_t *data, size_t length);
    IOReturn writeFrame(const uint8_t *data, size_t length);

    IOReturn startSlowClock();
    IOReturn startFastClock();
    IOReturn stayAwake();
    IOReturn allowSleep(uint32_t powerUnit);
    void forget();

private:
    /// What has to be seen before a request to the clock register counts as fulfilled.
    enum class Until { Accepted, CrystalRuns, FastRuns };

    IOReturn requestClock(uint8_t request, Until until, uint32_t pause);
    IOReturn aimWindow(uint32_t address);
    IOReturn readPiece(uint32_t address, uint8_t *data, size_t size);
    IOReturn writePiece(uint32_t address, const uint8_t *data, size_t size);
    IOReturn checked(IOReturn result);

    SDHost &_host;
    uint32_t _window = 0;
    bool _windowKnown = false;
};

} // namespace cyw

#endif /* Backplane_hpp */
