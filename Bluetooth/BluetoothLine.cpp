// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothLine.cpp
//  InfineonCYW43455Bluetooth
//

#include "BluetoothLine.hpp"

#include <IOKit/IOLib.h>

#define PI_LOG_NAME "InfineonCYW43455Bluetooth"
#define PI_LOG_SHORT "cyw43455bt"
#include "../InfineonCYW43455/PiLog.h"

namespace {

constexpr uint32_t kPowerLine = 29;             ///< BT_ON
constexpr uint64_t kFindNS = 10 * NSEC_PER_SEC;
constexpr uint32_t kRoomMS = 1000;              ///< for half of the UART's queue, 2048 bytes: 180 ms at 115200
constexpr uint32_t kEmptyMS = 100;              ///< for what is left to send before the chip goes off

IOService *service(const char *name)
{
    OSDictionary *matching = IOService::serviceMatching(name);
    IOService *found = matching != nullptr ? IOService::waitForMatchingService(matching, kFindNS) : nullptr;
    OSSafeReleaseNULL(matching);
    if (found == nullptr) {
        PiError("no %s: Bluetooth stays off", name);
    }
    return found;
}

} // namespace

bool BluetoothLine::init(UARTCallback heard, void *context, bool tells)
{
    _tells = tells;
    _heard = heard;
    _context = context;
    _lock = IOLockAlloc();
    _send = OSSymbol::withCString(kUARTSend);
    _receive = OSSymbol::withCString(kUARTReceive);
    _state = OSSymbol::withCString(kUARTState);
    _look = OSSymbol::withCString(kUARTLook);
    return _lock != nullptr && _send != nullptr && _receive != nullptr && _state != nullptr && _look != nullptr;
}

void BluetoothLine::free()
{
    OSSafeReleaseNULL(_uart);
    OSSafeReleaseNULL(_gpio);
    OSSafeReleaseNULL(_send);
    OSSafeReleaseNULL(_receive);
    OSSafeReleaseNULL(_state);
    OSSafeReleaseNULL(_look);
    if (_lock != nullptr) {
        IOLockFree(_lock);
        _lock = nullptr;
    }
}

bool BluetoothLine::find()
{
    if (_gpio == nullptr) {
        _gpio = service("BroadcomBCM2712GPIO");
    }
    if (_gpio != nullptr && _uart == nullptr) {
        _uart = service("BroadcomBCM2712UART");
    }
    return _uart != nullptr;
}

bool BluetoothLine::open()
{
    _events = 0;
    _failed = false;
    const IOReturn ret = _uart->callPlatformFunction(kUARTOpen, false, p(BluetoothStart::kFirstRate), reinterpret_cast<void *>(&BluetoothLine::happened), this, nullptr);
    _open = ret == kIOReturnSuccess;
    if (!_open) {
        PiError("cannot open the UART: %x", ret);
    }
    return _open;
}

void BluetoothLine::close()
{
    if (_open) {
        for (uint32_t waited = 0; waited < kEmptyMS && !_failed && state().sendWaiting != 0; waited++) {
            IOSleep(1);
        }
        power(false);
        _open = false;
        _uart->callPlatformFunction(kUARTClose, false, nullptr, nullptr, nullptr, nullptr);
    }
}

/// The level first: the line shows it as soon as it is a GPIO. Never with waitForFunction: IOKit would wait for ever for a missing function.
bool BluetoothLine::power(bool on)
{
    IOReturn ret = _gpio->callPlatformFunction("bcm2712-gpio-output", false, p(kPowerLine), p(on), nullptr, nullptr);
    if (ret == kIOReturnSuccess && !on) {
        ret = _gpio->callPlatformFunction("bcm2712-pin", false, p(kPowerLine), const_cast<char *>("gpio"), const_cast<char *>("none"), nullptr);
    }
    // QEMU has no pins, so the model behind its UART reads BT_ON from these lines. A release build prints them only if the node has log-power
    const char *what = on ? "high" : "low", *how = ret == kIOReturnSuccess ? "" : " FAILED";
    if (_tells) {
        PiBasic("BT_ON %s%s", what, how);
    } else {
        PiDetail("BT_ON %s%s", what, how);
    }
    return ret == kIOReturnSuccess;
}

bool BluetoothLine::hold(bool on)
{
    const IOReturn ret = _uart->callPlatformFunction(kUARTHold, false, p(on), nullptr, nullptr, nullptr);
    if (ret != kIOReturnSuccess) { // also an older UART kext, which does not know the call
        PiError("RTS cannot be %s: %x", on ? "held off" : "let go", ret);
    }
    return ret == kIOReturnSuccess;
}

bool BluetoothLine::setRate(uint32_t rate)
{
    const IOReturn ret = _uart->callPlatformFunction(kUARTRate, false, p(rate), nullptr, nullptr, nullptr);
    if (ret != kIOReturnSuccess) {
        PiError("no %u baud: %x", rate, ret);
    }
    return ret == kIOReturnSuccess;
}

uint32_t BluetoothLine::take(const uint8_t *data, uint32_t length)
{
    uint32_t taken = 0;
    return _uart->callPlatformFunction(_send, false, const_cast<uint8_t *>(data), p(length), &taken, nullptr) == kIOReturnSuccess ? taken : 0;
}

uint32_t BluetoothLine::give(uint8_t *out, uint32_t room)
{
    uint32_t count = 0;
    return _uart->callPlatformFunction(_receive, false, out, p(room), &count, nullptr) == kIOReturnSuccess ? count : 0;
}

UARTState BluetoothLine::state()
{
    UARTState now = {};
    _uart->callPlatformFunction(_state, false, &now, nullptr, nullptr, nullptr);
    return now;
}

bool BluetoothLine::quiet(bool on)
{
    return _uart->callPlatformFunction(kUARTQuiet, false, p(on), nullptr, nullptr, nullptr) == kIOReturnSuccess;
}

uint32_t BluetoothLine::look(uint8_t *out)
{
    uint32_t count = 0; // right also with an error
    (void)_uart->callPlatformFunction(_look, false, out, p(kLook), &count, nullptr);
    return count;
}

// MARK: - For BluetoothStart, on the kext's own thread

bool BluetoothLine::send(const uint8_t *data, size_t length)
{
    while (length != 0) {
        forget(kUARTRoom);
        const uint32_t taken = take(data, uint32_t(length));
        data += taken;
        length -= taken;
        if (length != 0 && !await(kUARTRoom, kRoomMS)) {
            return false;
        }
    }
    return !_failed;
}

size_t BluetoothLine::receive(uint8_t *out, size_t room, uint32_t milliseconds)
{
    forget(kUARTReceived);
    uint32_t count = give(out, uint32_t(room));
    if (count == 0 && milliseconds != 0 && await(kUARTReceived, milliseconds)) {
        count = give(out, uint32_t(room));
    }
    return count;
}

void BluetoothLine::wait(uint32_t milliseconds)
{
    IOSleep(milliseconds);
}

// MARK: - The UART's events

void BluetoothLine::happened(void *self, uint32_t events)
{
    BluetoothLine *line = static_cast<BluetoothLine *>(self);
    IOLockLock(line->_lock);
    line->_events |= events;
    line->_failed = line->_failed || (events & kUARTFailed) != 0;
    IOLockWakeup(line->_lock, &line->_events, false);
    IOLockUnlock(line->_lock);
    line->_heard(line->_context, events);
}

void BluetoothLine::forget(uint32_t events)
{
    IOLockLock(_lock);
    _events &= ~events;
    IOLockUnlock(_lock);
}

/// Whether the event came in time; a UART that failed is not waited for, but for the time that the caller asked for, so that nobody spins on it.
bool BluetoothLine::await(uint32_t event, uint32_t milliseconds)
{
    uint64_t end;
    clock_interval_to_deadline(milliseconds, NSEC_PER_MSEC, &end);
    IOLockLock(_lock);
    while ((_events & event) == 0 && IOLockSleepDeadline(_lock, &_events, end, THREAD_UNINT) != THREAD_TIMED_OUT) {
    }
    const bool came = (_events & event) != 0;
    IOLockUnlock(_lock);
    return came;
}
