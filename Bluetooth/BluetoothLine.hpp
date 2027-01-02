// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothLine.hpp
//  InfineonCYW43455Bluetooth
//
//  The way to the real chip: the Pi's UART through BroadcomBCM2712UART, and BT_ON through BroadcomBCM2712GPIO. Only in the kext.
//
//  Nothing here waits without a limit. Wi-Fi is the other half of the same chip, but has its own power line (28), and only the GPIO kext touches both.
//

#ifndef BluetoothLine_hpp
#define BluetoothLine_hpp

#include "BluetoothStart.hpp"
#include "UARTCalls.hpp"

#include <IOKit/IOService.h>

class BluetoothLine final : public BluetoothPort {
public:
    /// `heard` is called with the UART's events, on its thread and with no lock of the line's held.
    /// `tells`: BT_ON goes to the log in every build, for the model behind QEMU's UART (the node's `log-power`).
    bool init(UARTCallback heard, void *context, bool tells);
    /// Not from `heard`, and only when the line is closed.
    void free();

    /// Waits for the two kexts, ten seconds for each at most. Says in the log which one is missing.
    bool find();
    /// At the chip's first rate. Neither open nor close may be called from `heard`, or with a lock held that it takes.
    bool open();
    /// The chip is switched off first.
    void close();
    bool isOpen() const { return _open; }
    /// The UART failed: nothing moves until the line is closed and opened again.
    bool failed() const { return _failed; }

    bool power(bool on) override;
    bool hold(bool on) override;
    bool setRate(uint32_t rate) override;
    bool send(const uint8_t *data, size_t length) override;
    size_t receive(uint8_t *out, size_t room, uint32_t milliseconds) override;
    void wait(uint32_t milliseconds) override;

    /// These never wait, and a lock that `heard` takes may be held. How many bytes were taken or given.
    uint32_t take(const uint8_t *data, uint32_t length);
    uint32_t give(uint8_t *out, uint32_t room);
    UARTState state();

    /// For the computer's sleep: the chip stays on, and the UART says nothing by itself. On: from a thread; it waits until all has been sent, half a second at most. false: it is not quiet, or the
    /// UART's kext is older than that.
    bool quiet(bool on);
    /// Only while quiet, at most kLook bytes. Waits for nothing and may be called with interrupts off.
    static constexpr uint32_t kLook = kUARTLookMost;
    uint32_t look(uint8_t *out);

private:
    static void *p(uintptr_t number) { return reinterpret_cast<void *>(number); }
    static void happened(void *self, uint32_t events);
    bool await(uint32_t event, uint32_t milliseconds);
    void forget(uint32_t events);

    UARTCallback _heard = nullptr;
    void *_context = nullptr;
    IOService *_uart = nullptr, *_gpio = nullptr;
    const OSSymbol *_send = nullptr, *_receive = nullptr, *_state = nullptr, *_look = nullptr; ///< made before: with them the calls do not sleep
    IOLock *_lock = nullptr;    ///< for _events
    uint32_t _events = 0;       ///< that have come and not been looked at
    volatile bool _failed = false;
    bool _open = false, _tells = false;
};

#endif /* BluetoothLine_hpp */
