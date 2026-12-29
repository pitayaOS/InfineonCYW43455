// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDIOCard.hpp
//  InfineonCYW43455
//
//  The Wi-Fi chip as an SDIO card: from a card with power to a selected one at full speed, with its functions' blocks set and function 1 on. How the card is found and selected
//  follows OpenBSD's sdmmc_io.c (ISC); the registers are from there too, from FreeBSD (BSD-2-Clause) and EDK2 (BSD-2-Clause-Patent), see CREDITS.md.
//

#ifndef SDIOCard_hpp
#define SDIOCard_hpp

#include "SDHost.hpp"

namespace cyw {

class SDIOCard {
public:
    /// Function 1 is the chip's backplane, function 2 the packets.
    static constexpr uint16_t kBackplaneBlock = 64;
    static constexpr uint16_t kPacketBlock = 512;

    explicit SDIOCard(SDHost &host) : _host(host) {}

    bool wantsDoubleRate = false; ///< DDR50, which needs the lines at 1.8 V. Set by the caller before identify()
    bool wentBack = false;        ///< the caller's: it was wanted and given up, until the driver starts anew
    IOReturn identify();
    /// Switches on a function and returns when it is ready.
    IOReturn enable(uint8_t function, uint32_t limitUS);

    // Known after identify()
    uint16_t vendor = 0, device = 0;

private:
    /// What an information structure tells.
    struct Information {
        bool named = false; ///< maker and product
        uint16_t maker = 0, product = 0;
        uint16_t largestBlock = 0; ///< of a function; 0: it does not say
    };

    IOReturn wake(bool &low);
    IOReturn select();
    IOReturn speedUp(bool low);
    IOReturn setBlockSize(uint8_t function, uint16_t size);
    IOReturn readInformation(uint8_t function, Information &information);
    IOReturn readNumber(uint32_t address, unsigned bytes, uint32_t &value);
    IOReturn change(uint32_t address, uint8_t clear, uint8_t set);

    SDHost &_host;
};

} // namespace cyw

#endif /* SDIOCard_hpp */
