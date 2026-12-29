// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Settings.hpp
//  InfineonCYW43455
//
//  The board's settings, a text file, in the form that the firmware wants.
//

#ifndef Settings_hpp
#define Settings_hpp

#include "Platform.hpp"

namespace cyw {

/// `address`: six bytes, the board's own network address, or null to keep the one in the file. `packed`: how much of `out` is used.
IOReturn packSettings(const uint8_t *text, size_t length, const uint8_t *address, uint8_t *out, size_t room, size_t &packed);

} // namespace cyw

#endif /* Settings_hpp */
