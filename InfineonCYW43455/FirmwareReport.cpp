// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FirmwareReport.cpp
//  InfineonCYW43455
//
//  What the firmware shares with the host: Linux's brcmfmac, sdio.c (ISC); see CREDITS.md.
//

#include "FirmwareReport.hpp"

namespace cyw {
namespace {

// The structures below are copied from the chip as they are: its processor and ours are both little-endian.

/// The beginning of what the firmware shares. More follows that nobody here needs.
struct Shared {
    uint32_t flags;
    uint32_t trap;
    uint32_t condition;
    uint32_t file;
    uint32_t line;
    uint32_t console;
};
constexpr uint32_t kSharedSize = 64; // with the part that is not read

constexpr uint32_t kAssertsBuiltIn = 0x100;
constexpr uint32_t kAssertFailed = 0x200;
constexpr uint32_t kTrapped = 0x400;

/// The ring in which the firmware writes its log.
struct Ring {
    uint32_t address;
    uint32_t size;
    uint32_t next; // where the next character goes, so the oldest one is there
};
constexpr uint32_t kRingInConsole = 8;

// More than this is a wrong number: a real log has some kilobytes, and all of the memory would take seconds.
constexpr uint32_t kLargestRing = 32 * 1024;

// The record of a trap: four words, the registers r0 to r12, three words.
struct TrapHead { uint32_t type, where, status, savedStatus; };
struct TrapTail { uint32_t stack, link, counter; };
constexpr uint32_t kGeneralRegisters = 13;
constexpr uint32_t kGeneralInTrap = sizeof(TrapHead);
constexpr uint32_t kTailInTrap = kGeneralInTrap + kGeneralRegisters * 4;
constexpr uint32_t kTrapSize = kTailInTrap + sizeof(TrapTail);

constexpr uint32_t kLineLength = 160;
constexpr uint32_t kTextLength = 64;
constexpr uint32_t kBufferSize = 224; // each fetch gets at least 60 bytes, mostly far more

bool isInside(const ChipMemory &memory, uint32_t address, uint32_t length)
{
    return address >= memory.begin && address <= memory.end && length <= memory.end - address;
}

bool isRecord(const ChipMemory &memory, uint32_t address, uint32_t length)
{
    return address != 0 && address % 4 == 0 && isInside(memory, address, length);
}

bool isPrintable(uint8_t character)
{
    return character >= 0x20 && character < 0x7f;
}

template <typename Record>
IOReturn copyRecord(Backplane &backplane, uint32_t address, Record &record)
{
    static_assert(sizeof(Record) % 4 == 0);
    return backplane.copyOut(address, reinterpret_cast<uint8_t *>(&record), sizeof(Record));
}

IOReturn findShared(Backplane &backplane, const ChipMemory &memory, Shared &shared)
{
    uint32_t address = 0;
    if (isInside(memory, memory.end - 4, 4)) {
        const IOReturn result = backplane.read(memory.end - 4, address);
        if (result != kIOReturnSuccess)
            return result;
    }
    // Until the firmware puts its address there, the word holds the length of the NVRAM and, in the upper half, its complement.
    const bool isLength = (address >> 16) == (~address & 0xffff);
    if (isLength || !isRecord(memory, address, kSharedSize)) {
        PiError("chip: the firmware shares nothing: at the end of its memory is 0x%08x%s", address,
                isLength ? ", still the length of the NVRAM" : "");
        return kIOReturnNotFound;
    }
    return copyRecord(backplane, address, shared);
}

/// Fetches the console and writes a line whenever one is complete. Line and fetched characters share one buffer, since the stack is small: the line begins it, what is fetched goes behind the line.
class LogWriter {
public:
    explicit LogWriter(Backplane &backplane) : backplane_(backplane) {}

    IOReturn copy(uint32_t address, uint32_t length)
    {
        while (length != 0) {
            const uint32_t place = (length_ + 3) & ~3u;
            const uint32_t before = address % 4;
            const uint32_t room = kBufferSize - place - before;
            const uint32_t count = length < room ? length : room;
            const IOReturn result = backplane_.copyOut(address - before, buffer_ + place, (before + count + 3) & ~3u);
            if (result != kIOReturnSuccess)
                return result;
            for (uint32_t i = 0; i < count; i++)
                add(buffer_[place + before + i]);
            address += count;
            length -= count;
        }
        return kIOReturnSuccess;
    }

    void finish()
    {
        if (length_ == 0)
            return;
        buffer_[length_] = 0;
        PiDetail("chip: %s", reinterpret_cast<const char *>(buffer_));
        length_ = 0;
    }

private:
    // The line grows by one character at most for each one taken, so neither it nor its zero reaches one not yet taken.
    void add(uint8_t character)
    {
        if (character == '\n') {
            finish();
        } else if (isPrintable(character)) {
            if (length_ == kLineLength)
                finish();
            buffer_[length_++] = character;
        }
    }

    Backplane &backplane_;
    uint32_t length_ = 0;
    uint8_t buffer_[kBufferSize];
};

/// A text of the firmware, empty if there is none.
struct Text {
    char characters[kTextLength + 4]; // has room for an address that is no multiple of 4, and for the zero

    IOReturn copy(Backplane &backplane, const ChipMemory &memory, uint32_t address)
    {
        characters[0] = 0;
        if (address == 0 || !isInside(memory, address, 1))
            return kIOReturnSuccess;

        const uint32_t before = address % 4;
        const uint32_t left = memory.end - address;
        const uint32_t count = left < kTextLength ? left : kTextLength;
        uint8_t *bytes = reinterpret_cast<uint8_t *>(characters);
        const IOReturn result = backplane.copyOut(address - before, bytes, (before + count + 3) & ~3u);
        if (result != kIOReturnSuccess)
            return result;

        uint32_t length = 0;
        for (; length < count && bytes[before + length] != 0; length++)
            characters[length] = isPrintable(bytes[before + length]) ? characters[before + length] : '?';
        characters[length] = 0;
        return kIOReturnSuccess;
    }

    const char *orElse(const char *other) const { return characters[0] != 0 ? characters : other; }
};

IOReturn reportTrap(Backplane &backplane, const ChipMemory &memory, uint32_t address, bool all)
{
    if (!isRecord(memory, address, kTrapSize)) {
        PiError("chip: the firmware ran into a trap, but its record cannot be at 0x%08x", address);
        return kIOReturnSuccess;
    }

    // The registers between the two are not even fetched unless they are wanted.
    TrapHead head;
    TrapTail tail;
    IOReturn result = copyRecord(backplane, address, head);
    if (result == kIOReturnSuccess)
        result = copyRecord(backplane, address + kTailInTrap, tail);
    if (result != kIOReturnSuccess)
        return result;
    PiError("chip: the firmware's trap: type 0x%x at 0x%08x", head.type, head.where);
    PiError("chip: pc 0x%08x lr 0x%08x sp 0x%08x cpsr 0x%08x spsr 0x%08x", tail.counter, tail.link, tail.stack,
            head.status, head.savedStatus);
    if (!all)
        return kIOReturnSuccess;

    uint32_t general[kGeneralRegisters];
    result = copyRecord(backplane, address + kGeneralInTrap, general);
    if (result != kIOReturnSuccess)
        return result;
    PiError("chip: r0 0x%08x r1 0x%08x r2 0x%08x r3 0x%08x", general[0], general[1], general[2], general[3]);
    PiError("chip: r4 0x%08x r5 0x%08x r6 0x%08x r7 0x%08x", general[4], general[5], general[6], general[7]);
    PiError("chip: r8 0x%08x r9 0x%08x r10 0x%08x r11 0x%08x r12 0x%08x", general[8], general[9], general[10],
            general[11], general[12]);
    return kIOReturnSuccess;
}

IOReturn reportAssert(Backplane &backplane, const ChipMemory &memory, const Shared &shared)
{
    Text file, condition;
    IOReturn result = file.copy(backplane, memory, shared.file);
    if (result == kIOReturnSuccess)
        result = condition.copy(backplane, memory, shared.condition);
    if (result != kIOReturnSuccess)
        return result;
    PiError("chip: the firmware found wrong: %s, line %u: %s", file.orElse("(unknown file)"), shared.line,
            condition.orElse("(unknown condition)"));
    return kIOReturnSuccess;
}

} // namespace

IOReturn reportConsole(Backplane &backplane, const ChipMemory &memory)
{
    Shared shared;
    IOReturn result = findShared(backplane, memory, shared);
    if (result != kIOReturnSuccess)
        return result;
    if (!isRecord(memory, shared.console, kRingInConsole + sizeof(Ring))) {
        PiError("chip: the firmware's console cannot be at 0x%08x", shared.console);
        return kIOReturnNotFound;
    }

    Ring ring;
    result = copyRecord(backplane, shared.console + kRingInConsole, ring);
    if (result != kIOReturnSuccess)
        return result;
    // `next` may be seen at the very end, just before the firmware sets it back to the beginning.
    if (ring.address == 0 || ring.size == 0 || ring.size > kLargestRing || ring.next > ring.size ||
        !isInside(memory, ring.address, ring.size)) {
        PiError("chip: the firmware's log cannot be: 0x%x bytes at 0x%08x, the next one at 0x%x", ring.size,
                ring.address, ring.next);
        return kIOReturnNotFound;
    }

    // If the ring has not been full yet, the first part is zeros, which leave no trace.
    LogWriter writer(backplane);
    result = writer.copy(ring.address + ring.next, ring.size - ring.next);
    if (result == kIOReturnSuccess)
        result = writer.copy(ring.address, ring.next);
    if (result == kIOReturnSuccess)
        writer.finish();
    return result;
}

IOReturn reportStop(Backplane &backplane, const ChipMemory &memory, bool all)
{
    Shared shared;
    IOReturn result = findShared(backplane, memory, shared);
    if (result != kIOReturnSuccess)
        return result;

    const bool trapped = (shared.flags & kTrapped) != 0;
    // Without the first flag the second one means nothing.
    const bool failed = (shared.flags & kAssertsBuiltIn) != 0 && (shared.flags & kAssertFailed) != 0;
    if (!trapped && !failed)
        PiError("chip: the firmware does not say why it stopped (flags 0x%08x)", shared.flags);
    if (trapped)
        result = reportTrap(backplane, memory, shared.trap, all);
    if (failed && result == kIOReturnSuccess)
        result = reportAssert(backplane, memory, shared);
    return result;
}

} // namespace cyw
