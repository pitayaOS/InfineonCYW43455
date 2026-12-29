// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Registers.cpp
//  InfineonCYW43455
//

#include "Registers.hpp"
#include "FreshStart.hpp"

#include <IOKit/IOLib.h>
#include <libkern/OSAtomic.h>
#include <sys/random.h>

PI_LOG_LEVEL;

bool Registers::map(IOService *provider)
{
    // One range, the SDIO host's. The pins belong to BroadcomBCM2712GPIO
    static constexpr UInt64 kLeast = 0x600, kLinesNS = 10 * NSEC_PER_SEC;
    OSData *data = OSDynamicCast(OSData, provider->getProperty("registers"));
    if (data == nullptr || data->getLength() != sizeof(Range)) {
        PiError("the device tree's `registers` is missing or not one range");
        return false;
    }
    Range range;
    memcpy(&range, data->getBytesNoCopy(), sizeof(range));
    _lock = _lock != nullptr ? _lock : IOSimpleLockAlloc();
    if (_lock == nullptr) {
        return false;
    }
    if (range.size < kLeast) {
        PiError("`registers` is too small");
        return false;
    }
    OSDictionary *matching = IOService::serviceMatching("BroadcomBCM2712GPIO");
    _lines = matching != nullptr ? IOService::waitForMatchingService(matching, kLinesNS) : nullptr;
    OSSafeReleaseNULL(matching);
    if (_lines == nullptr) {
        PiError("no BroadcomBCM2712GPIO: the chip cannot be switched on");
        return false;
    }
    IOMemoryDescriptor *memory = IOMemoryDescriptor::withAddressRange(range.address, range.size, kIODirectionOutIn, nullptr);
    _map = memory != nullptr ? memory->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(memory);
    if (_map == nullptr) {
        PiError("cannot map `registers` at 0x%llx", range.address);
        return false;
    }
    _base = reinterpret_cast<volatile uint32_t *>(_map->getVirtualAddress());
    return true;
}

void Registers::unmap()
{
    _base = nullptr;
    if (_lock != nullptr) { // the interrupt was removed before
        IOSimpleLockFree(_lock);
        _lock = nullptr;
    }
    OSSafeReleaseNULL(_map);
    OSSafeReleaseNULL(_lines);
    OSSafeReleaseNULL(_useName);
    if (_bytes != nullptr) {
        _memory->complete();
    }
    _bytes = nullptr;
    _physical = 0;
    OSSafeReleaseNULL(_memory);
}

/// Below 4 GiB: the host's table for DMA (ADMA2) has addresses of 32 bits.
void *Registers::allocate(size_t length)
{
    _memory = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task, IOOptionBits(kIODirectionInOut) | kIOMemoryPhysicallyContiguous, length, 0xffffc000ull);
    if (_memory == nullptr || _memory->prepare() != kIOReturnSuccess) {
        OSSafeReleaseNULL(_memory);
        return nullptr;
    }
    _bytes = static_cast<uint8_t *>(_memory->getBytesNoCopy());
    _physical = _memory->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    bzero(_bytes, length);
    flush(_bytes, length); // the zeros are in memory, and no line of the cache is left to be written later
    PiDetail("the frames' memory: %zu bytes at 0x%llx, %s for the host's DMA", length, _physical, place(_bytes, cyw::Platform::kCacheLine) != 0 ? "fit" : "NOT fit");
    return _bytes;
}

uint64_t Registers::place(const void *data, size_t length)
{
    const uintptr_t at = uintptr_t(data), first = uintptr_t(_bytes);
    if (_physical == 0 || at < first || at - first > _memory->getLength() || length > _memory->getLength() - (at - first)) {
        return 0;
    }
    const uint64_t place = _physical + (at - first);
    return place % kCacheLine == 0 && length % kCacheLine == 0 ? place : 0;
}

void Registers::flush(const void *data, size_t length)
{
    _memory->performOperation(kIOMemoryIncoherentIOFlush, uintptr_t(data) - uintptr_t(_bytes), length);
}

uint32_t Registers::read(uint32_t offset)
{
    return _base[offset / 4];
}

void Registers::write(uint32_t offset, uint32_t value)
{
    _base[offset / 4] = value;
    OSSynchronizeIO();
}

void Registers::allowSignals(uint32_t bits)
{
    const IOInterruptState state = IOSimpleLockLockDisableInterrupt(_lock);
    write(kSignals, read(kSignals) | bits);
    IOSimpleLockUnlockEnableInterrupt(_lock, state);
}

uint32_t Registers::takeSignals(uint32_t bits)
{
    constexpr uint32_t kCard = 0x100; // all others are expectInterrupt()'s
    const IOInterruptState state = IOSimpleLockLockDisableInterrupt(_lock);
    const uint32_t on = read(kSignals), were = on & bits;
    write(kSignals, on & ~bits);
    read(kSignals); // the write has arrived, and the line is down, before the handler ends
    const bool tells = (were & ~kCard) != 0;
    _told = _told || tells;
    IOSimpleLockUnlockEnableInterrupt(_lock, state);
    if (tells) {
        thread_wakeup(&_told);
    }
    return were;
}

void Registers::expectInterrupt(uint32_t statuses)
{
    const IOInterruptState state = IOSimpleLockLockDisableInterrupt(_lock);
    _told = false;
    write(kSignals, read(kSignals) | statuses);
    IOSimpleLockUnlockEnableInterrupt(_lock, state);
}

/// With the work queue's gate closed, as everything that uses the host: whoever wants it waits as long as before, when the processor was kept busy.
bool Registers::sleepUntilInterrupt(uint32_t limitUS)
{
    uint64_t deadline;
    clock_interval_to_deadline(limitUS, kMicrosecondScale, &deadline);
    IOInterruptState state = IOSimpleLockLockDisableInterrupt(_lock);
    if (!_told) {
        assert_wait_deadline(&_told, THREAD_UNINT, deadline); // under the lock: a wake-up from now on is not missed
        IOSimpleLockUnlockEnableInterrupt(_lock, state);
        thread_block(THREAD_CONTINUE_NULL);
        state = IOSimpleLockLockDisableInterrupt(_lock);
    }
    const bool told = _told;
    IOSimpleLockUnlockEnableInterrupt(_lock, state);
    return told;
}

// Never with waitForFunction: IOKit would wait for ever for a function that the driver does not have
IOReturn Registers::drive(uint32_t line, bool high)
{
    return _lines == nullptr ? kIOReturnNotAttached
        : _lines->callPlatformFunction("bcm2712-gpio-output", false, reinterpret_cast<void *>(uintptr_t(line)), reinterpret_cast<void *>(uintptr_t(high)), nullptr, nullptr);
}

IOReturn Registers::setPin(uint32_t pin, const char *function, const char *pull)
{
    return _lines == nullptr ? kIOReturnNotAttached
        : _lines->callPlatformFunction("bcm2712-pin", false, reinterpret_cast<void *>(uintptr_t(pin)), const_cast<char *>(function), const_cast<char *>(pull), nullptr);
}

void Registers::meetBluetooth()
{
    if (_useName == nullptr) {
        _useName = OSSymbol::withCString(cyw::FreshStart::kUseCall); // with the text copied: the name is everybody's, and may outlive this kext
    }
}

// From the work queue's gate. It does not wait: the driver is looked for and not waited for. Never with waitForFunction, as above.
IOReturn Registers::bluetoothUse(uint32_t &devices, uint32_t &soundMS, uint32_t &onMS)
{
    if (_useName == nullptr) {
        return kIOReturnUnsupported;
    }
    OSDictionary *matching = IOService::serviceMatching(cyw::FreshStart::kBluetoothClass);
    IOService *bluetooth = matching != nullptr ? IOService::copyMatchingService(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    const IOReturn result = bluetooth != nullptr ? bluetooth->callPlatformFunction(_useName, false, &devices, &soundMS, &onMS, nullptr) : kIOReturnUnsupported;
    OSSafeReleaseNULL(bluetooth);
    return result;
}

uint64_t Registers::now()
{
    uint64_t time, ns;
    clock_get_uptime(&time);
    absolutetime_to_nanoseconds(time, &ns);
    return ns / 1000;
}

void Registers::delay(uint32_t us)
{
    if (us >= 1000) {
        IOSleep((us + 999) / 1000);
    } else {
        IODelay(us);
    }
}

void Registers::random(uint8_t *out, size_t length)
{
    read_random(out, unsigned(length));
}
