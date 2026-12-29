// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  CoreTable.hpp
//  InfineonCYW43455
//
//  The table in which the chip lists its parts ("cores") on the backplane.
//

#ifndef CoreTable_hpp
#define CoreTable_hpp

#include "Backplane.hpp"

namespace cyw {

struct Core {
    uint32_t base = 0;    ///< of its registers
    uint32_t wrapper = 0; ///< of the registers around it, which hold it in reset and give it a clock
    uint8_t revision = 0;
};

struct CoreTable {
    Core arm, sdio, radio;
    uint32_t powerUnit = 0; ///< of its registers; 0: it is no core of its own
};

/// Reads the table. kIOReturnNotFound: one of the three is missing or incomplete; kIOReturnInvalid: the table makes no sense. `found` is empty then.
IOReturn findCores(Backplane &backplane, CoreTable &found);

} // namespace cyw

#endif /* CoreTable_hpp */
