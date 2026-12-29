// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FirmwareStart.hpp
//  InfineonCYW43455
//
//  From an identified chip to a firmware that runs.
//

#ifndef FirmwareStart_hpp
#define FirmwareStart_hpp

#include "CoreReset.hpp"
#include "SDIOCard.hpp"
#include "Sdpcm.hpp"

namespace cyw {

struct FirmwareStart {
    const uint8_t *image; size_t imageLength;       ///< the firmware's file as it is
    const uint8_t *settings; size_t settingsLength; ///< the board's settings, packed for the chip already, a multiple of 4
    uint8_t *scratch; size_t scratchLength;         ///< room for reading back
};

/// Where the processor's memory begins on a 4345. The chip does not say it.
constexpr uint32_t kMemory = 0x00198000;

/// From an identified chip to a firmware that runs and takes frames. `memoryEnd`: the first address after the processor's memory, known as soon as its size is.
IOReturn startFirmware(Backplane &backplane, SDIOCard &card, Sdpcm &sdpcm, const CoreTable &cores, const FirmwareStart &what, uint32_t &memoryEnd);

} // namespace cyw

#endif /* FirmwareStart_hpp */
