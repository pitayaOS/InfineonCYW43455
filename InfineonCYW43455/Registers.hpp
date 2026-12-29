// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Registers.hpp
//  InfineonCYW43455
//
//  The platform of the classes in `cyw`, in the kernel: the SDIO host's mapped registers, the chip's lines
//  through BroadcomBCM2712GPIO, the kernel's clock, its random numbers, and its log. And the way to the chip's Bluetooth half, which has a kext of its own.
//

#ifndef Registers_hpp
#define Registers_hpp

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>

#include "Platform.hpp"

/// A pair in the device tree.
struct Range {
    UInt64 address, size;
};

class Registers final : public cyw::Platform {
public:
    /// The registers from the node, and the driver of the lines, for which it waits some seconds at most. Nothing is written.
    bool map(IOService *provider);
    void unmap();
    /// Memory in one piece to which the SDIO host's DMA may go, all zero. Once; it goes with unmap(). nullptr: there is none.
    void *allocate(size_t length);
    /// Makes the name of the call that the Bluetooth kext's driver takes (FreshStart.hpp). Nobody is looked for before it is made.
    /// It goes with unmap(). No registers are needed for it: the model's bus calls it too.
    void meetBluetooth();

    uint32_t read(uint32_t offset) override;
    void write(uint32_t offset, uint32_t value) override;
    IOReturn drive(uint32_t line, bool high) override;
    IOReturn setPin(uint32_t pin, const char *function, const char *pull) override;
    uint64_t now() override;
    void delay(uint32_t us) override;
    void random(uint8_t *out, size_t length) override;
    uint64_t place(const void *data, size_t length) override;
    void flush(const void *data, size_t length) override;
    void allowSignals(uint32_t bits) override;
    uint32_t takeSignals(uint32_t bits) override;
    void expectInterrupt(uint32_t statuses) override;
    bool sleepUntilInterrupt(uint32_t limitUS) override;
    IOReturn bluetoothUse(uint32_t &devices, uint32_t &soundMS, uint32_t &onMS) override;

private:
    IOSimpleLock *_lock = nullptr; // for the register of the signals, and `_told`
    bool _told = false;            // the interrupt came that expectInterrupt() was for
    IOMemoryMap *_map = nullptr;
    volatile uint32_t *_base = nullptr;
    IOBufferMemoryDescriptor *_memory = nullptr;
    uint8_t *_bytes = nullptr; // of _memory
    uint64_t _physical = 0;
    IOService *_lines = nullptr; // BroadcomBCM2712GPIO
    const OSSymbol *_useName = nullptr; // of the call, made before: with a text each call would make one, which may sleep
};

#endif /* Registers_hpp */
