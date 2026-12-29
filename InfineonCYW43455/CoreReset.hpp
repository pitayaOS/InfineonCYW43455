// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  CoreReset.hpp
//  InfineonCYW43455
//
//  Stops and starts the chip's processor, and says how much memory it has.
//

#ifndef CoreReset_hpp
#define CoreReset_hpp

#include "CoreTable.hpp"

namespace cyw {

/// The chip's processor stands still and its radio is in reset, so that the memory can be filled.
IOReturn stopCores(Backplane &backplane, const Core &arm, const Core &radio);
/// How much memory the processor has. It stands still.
IOReturn memorySize(Backplane &backplane, const Core &arm, uint32_t &bytes);
/// The processor runs, from the instruction at address 0. It stood still.
IOReturn startProcessor(Backplane &backplane, const Core &arm);

} // namespace cyw

#endif /* CoreReset_hpp */
