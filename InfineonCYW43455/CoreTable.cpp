// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  CoreTable.cpp
//  InfineonCYW43455
//
//  Reads the table once from front to back. Its format is in Linux's brcmfmac (chip.c, chipcommon.h; ISC, see CREDITS.md), the parts' numbers in OpenBSD's bwfmreg.h (ISC).
//

#include "CoreTable.hpp"

namespace cyw {
namespace {

constexpr uint32_t kTablePointer = Backplane::kChipCommon + 0xfc;
constexpr uint32_t kTableSize = 0x1000;
constexpr uint32_t kNoAnswer = 0xffffffff; ///< what a bus gives if nobody answers; its low bits would look like the table's end

// The low four bits of an entry say what it is.
constexpr uint32_t kKindMask = 0xf;
constexpr uint32_t kPart = 0x1;   ///< two of them in a row describe a part; what follows belongs to it
constexpr uint32_t kMaster = 0x3; ///< the part can start transfers itself
constexpr uint32_t kRegion = 0x5; ///< a range of addresses; also with kWide
constexpr uint32_t kEnd = 0xf;
constexpr uint32_t kWide = 0x8;   ///< in a region and in a size: the upper 32 bits are in the next word

enum RegionType : uint32_t { kRegisters = 0, kBridge = 1, kSlaveWrapper = 2, kMasterWrapper = 3, kRegionTypes = 4 };
constexpr uint32_t kSize8K = 1;       ///< 0 is 4 KiB
constexpr uint32_t kSizeFollows = 3;  ///< in a word of its own

/// A part that is looked for, and what the table said of it.
struct Wanted {
    uint16_t number;
    bool listed = false;
    bool master = false;
    uint8_t revision = 0;
    uint32_t place[kRegionTypes] = {}; ///< the first small region of each type; 0: none

    uint32_t wrapper() const { return place[master ? kMasterWrapper : kSlaveWrapper]; }
    bool complete() const { return place[kRegisters] && wrapper(); }
    Core core() const { return { place[kRegisters], wrapper(), revision }; }
    const char *state() const { return !listed ? "not listed" : !place[kRegisters] ? "without registers" : !wrapper() ? "without a wrapper" : "there"; }
};

/// Hands out the table's words, each once and none from outside of its 4 KiB.
class Words {
public:
    explicit Words(Backplane &backplane) : backplane(backplane) {}

    IOReturn open()
    {
        const IOReturn result = backplane.read(kTablePointer, start);
        if (result != kIOReturnSuccess) return result;
        if (start == 0 || start % 4) return invalid("that is no address");
        left = (kTableSize - start % kTableSize) / 4;
        return kIOReturnSuccess;
    }

    IOReturn next(uint32_t &word)
    {
        if (!left) return invalid("it has no end");
        const IOReturn result = backplane.read(start + taken * 4, word);
        if (result != kIOReturnSuccess) return result;
        taken++; left--;
        return word == kNoAnswer ? invalid("the chip gives only ones") : kIOReturnSuccess;
    }

    IOReturn invalid(const char *why) const
    {
        PiError("the chip's table of cores at 0x%08x makes no sense at word %u: %s", start, taken, why);
        return kIOReturnInvalid;
    }

private:
    Backplane &backplane;
    uint32_t start = 0, taken = 0, left = 0;
};

/// The rest of a region whose first word is `first`. `place` is 0 if it is not one of 4 or 8 KiB that a 32-bit bus reaches.
IOReturn readRegion(Words &words, uint32_t first, uint32_t &place)
{
    uint32_t upper = 0, size = 0, ignored;
    IOReturn result = kIOReturnSuccess;
    const uint32_t sizeCode = first >> 4 & 3;
    if (first & kWide) result = words.next(upper);
    if (result == kIOReturnSuccess && sizeCode == kSizeFollows) {
        result = words.next(size);
        if (result == kIOReturnSuccess && size & kWide) result = words.next(ignored);
    }
    place = sizeCode <= kSize8K && !upper ? first & 0xfffff000 : 0;
    return result;
}

} // namespace

IOReturn findCores(Backplane &backplane, CoreTable &found)
{
    found = {};
    Wanted arm { 0x83e }, sdio { 0x829 }, radio { 0x812 }, power { 0x827 };
    Wanted *const all[] = { &arm, &sdio, &radio, &power };
    Wanted *current = nullptr; // whom the regions belong to; none for a part that nobody looks for, and for the second of its kind

    Words words(backplane);
    IOReturn result = words.open();
    if (result != kIOReturnSuccess) return result;

    for (uint32_t word = 0; (result = words.next(word)) == kIOReturnSuccess && (word & kKindMask) != kEnd;) {
        if ((word & kKindMask) == kPart) {
            uint32_t second;
            result = words.next(second);
            if (result != kIOReturnSuccess) return result;
            if ((second & kKindMask) != kPart) return words.invalid("half of a part's description");
            current = nullptr;
            for (Wanted *w : all) {
                if (w->number != (word >> 8 & 0xfff) || w->listed) continue;
                w->listed = true;
                w->revision = second >> 24;
                current = w;
            }
        } else if ((word & kKindMask) == kMaster) {
            if (current) current->master = true;
        } else if ((word & kKindMask & ~kWide) == kRegion) {
            uint32_t place;
            result = readRegion(words, word, place);
            if (result != kIOReturnSuccess) return result;
            const uint32_t type = word >> 6 & 3;
            if (current && !current->place[type]) current->place[type] = place;
        } // Anything else is passed over: a table may have entries that are not known here, and it ends in any case.
    }
    if (result != kIOReturnSuccess) return result;

    if (!arm.complete() || !sdio.complete() || !radio.complete()) {
        PiError("the chip's table of cores is not enough: ARM %s, SDIO %s, radio %s", arm.state(), sdio.state(), radio.state());
        return kIOReturnNotFound;
    }
    found = { arm.core(), sdio.core(), radio.core(), power.place[kRegisters] };
    return kIOReturnSuccess;
}

} // namespace cyw
