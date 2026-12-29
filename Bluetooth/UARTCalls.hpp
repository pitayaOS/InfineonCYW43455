// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  UARTCalls.hpp
//  BroadcomBCM2712UART
//
//  For the kext that uses the UART: what callPlatformFunction() on the service BroadcomBCM2712UART takes. No kernel headers; take a copy.
//
//    kUARTOpen       rate, callback, context             one client at a time, or kIOReturnExclusiveAccess. The pins become the UART's
//    kUARTClose                                          no callback runs or comes once it has returned. The pins go back to what they were
//    kUARTRate       rate                                waits until all has been sent. kIOReturnTimeout after 500 ms: the rate stays as it was
//    kUARTSend       bytes, length, uint32_t *taken      never waits. Less than all is taken if the queue (4096 bytes) has no more room
//    kUARTReceive    out, room, uint32_t *count          never waits. The queue holds 16384 bytes; the other side is stopped when it is full
//    kUARTFlush      1 received, 2 to send, 3 both
//    kUARTHold       1 or 0                              1: RTS off, whatever comes, until 0, which is as after open. Close and open end it too. All else goes on
//    kUARTState      UARTState *                         to be filled
//
//  Numbers go in as they are, cast to void *. Open, close and rate may sleep; open and close must not be called from a callback, nor with a lock held that
//  a callback takes. The others do not sleep if they get their name as an OSSymbol, made before: with a const char * each call makes one, which may.
//  Always pass false for `waitForFunction`. Before open and after close all but open give kIOReturnNotOpen. After kUARTFailed, send, rate and hold
//  give kIOReturnDeviceError until it is closed and opened again.
//
//  The rate is right within 2 percent, or kIOReturnUnsupported. 8N1 with RTS and CTS, always. A byte with a framing error comes in its place; the null
//  byte of a break does not come. Both are counted.
//
//  From open on RTS is on, before open returns; the UART itself turns it off while its FIFO is too full. Hold is for a chip that looks at the line when it
//  wakes: open, hold, wake the chip, let go. kIOReturnUnsupported: this UART does not let go of RTS, as seen at the start, or the driver is older than this call.
//

#ifndef UARTCalls_hpp
#define UARTCalls_hpp

#include <stdint.h>

#define kUARTOpen "bcm2712-uart-open"
#define kUARTClose "bcm2712-uart-close"
#define kUARTRate "bcm2712-uart-rate"
#define kUARTSend "bcm2712-uart-send"
#define kUARTReceive "bcm2712-uart-receive"
#define kUARTFlush "bcm2712-uart-flush"
#define kUARTHold "bcm2712-uart-hold"
#define kUARTState "bcm2712-uart-state"

/// Runs on a thread of the UART's, with none of its locks held, and may call it. Several events may come in one call.
typedef void (*UARTCallback)(void *context, uint32_t events);
enum : uint32_t {
    kUARTReceived = 1 << 0,     ///< Something has come since the last call: take all of it
    kUARTRoom = 1 << 1,         ///< After a send that was not taken whole: half of the queue is empty again
    kUARTSent = 1 << 2,         ///< All has left the queue and the FIFO. The last byte may still be on the wire: see sendWaiting
    kUARTOverrun = 1 << 3,      ///< Bytes were lost
    kUARTFailed = 1 << 4,       ///< The UART's interrupt does not end, or it has nothing but breaks: silenced, and nothing moves until it is opened again
};
enum : uint32_t { kUARTFlushReceived = 1, kUARTFlushSend = 2 };

struct UARTState {
    uint64_t received, sent;                            ///< Bytes since open
    uint32_t overruns, framingErrors, breaks;           ///< Times since open
    uint32_t rate;
    uint32_t receiveWaiting;                            ///< Bytes in the queue, without those in the FIFO
    uint32_t sendWaiting;                               ///< The same; 1 if only the FIFO or the last byte is left. 0: all has left the wire
    uint32_t clearToSend;                               ///< 1: CTS is on, the other side can take bytes
};

#endif /* UARTCalls_hpp */
