// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Log.hpp
//  InfineonCYW43455
//
//  How the Wi-Fi driver prints: PiError, PiBasic, PiDetail and PiTrace of PiLog.h, which says what each is for. Never a network's name,
//  an address or a key in a line, and no work in a line's arguments: a release build does not evaluate them.
//

#ifndef Log_hpp
#define Log_hpp

#ifdef KERNEL
#define PI_LOG_NAME "InfineonCYW43455"
#define PI_LOG_SHORT "cyw43455"
#include "PiLog.h"
#else
namespace cyw {
/// The unit tests' own (Tests/main.cpp)
void printed(char level, const char *format, ...) __attribute__((format(printf, 2, 3)));
}
#define PiError(...) cyw::printed('e', __VA_ARGS__)
#define PiBasic(...) cyw::printed('b', __VA_ARGS__)
#define PiDetail(...) cyw::printed('d', __VA_ARGS__)
#define PiTrace(...) cyw::printed('t', __VA_ARGS__)
#endif

#endif /* Log_hpp */
