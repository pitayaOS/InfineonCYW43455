// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  AppleSerial.hpp
//  InfineonCYW43455Bluetooth
//
//  macOS's IOSerialFamily: Apple's own two headers, which the SDK does not have, and our names for the events and state bits that this kext
//  handles. What those mean is told by Apple's published source of the family (IOSerialStreamSync.h, IORS232SerialStreamSync.h,
//  IOSerialBSDClient.cpp). Tools/check-classes.py compares the places of the methods with the KDK's binary.
//

#ifndef AppleSerial_hpp
#define AppleSerial_hpp

#include <IOKit/IOService.h>
#include "../Apple/IOSerialFamily/IOSerialDriverSync.h"
#include "../Apple/IOSerialFamily/IOSerialStreamSync.h"

namespace serial {

/// Events: the number of the event times 4, plus the size of its data (0 none, 1 a byte, 3 a word of 32 bits).
constexpr uint32_t event(uint32_t number, uint32_t size) { return number << 2 | size; }
constexpr uint32_t kNothing = event(0, 0), kActive = event(1, 1);
constexpr uint32_t kSendSize = event(2, 3), kReceiveSize = event(3, 3), kSendRoom = event(8, 3), kReceiveWaiting = event(9, 3);
constexpr uint32_t kSendFlush = event(10, 0), kReceiveFlush = event(11, 3);
constexpr uint32_t kRate = event(12, 3);     // half bits per second
constexpr uint32_t kDataSize = event(14, 3); // half bits
constexpr uint32_t kParity = event(16, 3), kFlowControl = event(20, 3), kDataByte = event(21, 1), kStopBits = event(60, 3);
constexpr uint32_t kNoParity = 1;

/// State bits
constexpr uint32_t kAcquired = 0x80000000, kIsActive = 0x40000000;
constexpr uint32_t kSendEmpty = 0x04000000, kSendLow = 0x02000000;
constexpr uint32_t kReceiveEmpty = kSendEmpty >> 7, kReceiveLow = kSendLow >> 7;
constexpr uint32_t kClearToSend = 0x20, kCarrier = 0x40, kDataSetReady = 0x100;

} // namespace serial

#endif /* AppleSerial_hpp */
