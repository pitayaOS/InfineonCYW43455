// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FirmwareReport.hpp
//  InfineonCYW43455
//
//  What a firmware says of itself: its log, and why it stopped.
//

#ifndef FirmwareReport_hpp
#define FirmwareReport_hpp

#include "Backplane.hpp"

namespace cyw {

/// The memory of the chip's processor, from the first address to the one behind the last.
struct ChipMemory { uint32_t begin = 0, end = 0; };

/// The firmware's own log into ours. A network's name may be in it.
IOReturn reportConsole(Backplane &backplane, const ChipMemory &memory);
/// Why it stopped. `all`: also the registers in which a piece of a key may be.
IOReturn reportStop(Backplane &backplane, const ChipMemory &memory, bool all);

} // namespace cyw

#endif /* FirmwareReport_hpp */
