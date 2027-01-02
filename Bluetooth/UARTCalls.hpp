//
//  UARTCalls.hpp
//  BroadcomBCM2712UART
//
//  Copyright 2026 Alex Garcia
//  SPDX-License-Identifier: Apache-2.0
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
//    kUARTQuiet      1 or 0                              1: no interrupt and no callback for what comes, until 0. For the machine's sleep, see below
//    kUARTLook       out, room, uint32_t *count          what has come while it is quiet. For a wake check: with interrupts off, never waits
//
//  Numbers go in as they are, cast to void *. Open, close, rate and quiet may sleep; open and close must not be called from a callback, nor with a lock held that
//  a callback takes. The others do not sleep if they get their name as an OSSymbol, made before: with a const char * each call makes one, which may.
//  Always pass false for `waitForFunction`. Before open and after close all but open give kIOReturnNotOpen. After kUARTFailed, send, rate, hold, quiet
//  and look give kIOReturnDeviceError until it is closed and opened again.
//
//  The rate is right within 2 percent, or kIOReturnUnsupported. 8N1 with RTS and CTS, always. A byte with a framing error comes in its place; the null
//  byte of a break does not come. Both are counted.
//
//  From open on RTS is on, before open returns; the UART itself turns it off while its FIFO is too full. Hold is for a chip that looks at the line when it
//  wakes: open, hold, wake the chip, let go. kIOReturnUnsupported: this UART does not let go of RTS, as the examination at the start shows, or the driver does not know this call.
//
//  Quiet and look are for a driver that wakes the machine: in sleep the kernel calls its check on one core, with interrupts off, and the check looks at what
//  has come. kIOReturnUnsupported: the driver does not know these calls.
//
//    kUARTQuiet 1  From a thread. It waits until all has been sent, as kUARTRate does. kIOReturnTimeout after 500 ms, as with a chip that keeps CTS off: it is
//                  not quiet then, and all goes on as before. After kIOReturnSuccess the UART gives no interrupt, whatever is called. The port stays open and RTS
//                  automatic: when the FIFO is half full the other side stops, and nothing is lost. A callback that has begun before may still run, and none
//                  begins but for kUARTFailed.
//    kUARTQuiet 0  From a thread. Interrupts and callbacks as before. kUARTReceived is told if anything waits then, from before or from meanwhile, in the queue
//                  or in the FIFO; what else there was to tell comes too. kUARTReceive goes on behind the last byte that look gave.
//    Another number is kIOReturnBadArgument. 1 twice, or 0 without 1, does nothing and is no error. Close and open end it.
//
//    Meanwhile the other calls work as always, but for this. Send: what is taken stays in the queue and leaves after 0. Receive: gives what is in the queue, in
//    order with look; only look gives what is in the FIFO. Rate: kIOReturnTimeout if something waits to be sent. State: receiveWaiting says nothing of the FIFO.
//
//    kUARTLook     Only while it is quiet, else kIOReturnNotPermitted, and only with this core's interrupts off. First what is in the queue, then what is in the
//                  FIFO, in the order in which it came; at most `room` bytes, and at most kUARTLookMost. Errors and breaks are counted as always. It waits for no
//                  lock, prints nothing, asks for no memory, calls nobody and leaves the interrupts as they are, if it gets its name as an OSSymbol. *count is
//                  0 whenever there are no bytes, with each error too, but for kIOReturnUnsupported, where nobody writes it.
//                  kIOReturnBusy: a thread is in another call at this moment. Not in a wake check: the other cores stand still, and none stops inside a call.
//                  kIOReturnDeviceError: as after kUARTFailed, which is told too. *count is right, and bytes that came before it are given.
//
//    Fewer bytes than asked for: the FIFO is empty at this moment. That is not the end of a packet: RTS goes off after about 17 bytes, and the next ones are sent
//    when look has emptied the FIFO. They need the chip's time to see RTS, and 3.3 us each at 3,000,000 baud: look again a little later, or at the next check.
//
//  After a hibernation the registers are not what they were, and quiet 0 does not set them. Close and open again, quiet or not: open writes all that the driver
//  uses, whatever was there.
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
#define kUARTQuiet "bcm2712-uart-quiet"
#define kUARTLook "bcm2712-uart-look"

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
enum : uint32_t { kUARTLookMost = 64 };     ///< Bytes that one kUARTLook gives at most

struct UARTState {
    uint64_t received, sent;                            ///< Bytes since open
    uint32_t overruns, framingErrors, breaks;           ///< Times since open
    uint32_t rate;
    uint32_t receiveWaiting;                            ///< Bytes in the queue, without those in the FIFO
    uint32_t sendWaiting;                               ///< The same; 1 if only the FIFO or the last byte is left. 0: all has left the wire
    uint32_t clearToSend;                               ///< 1: CTS is on, the other side can take bytes
};

#endif /* UARTCalls_hpp */
