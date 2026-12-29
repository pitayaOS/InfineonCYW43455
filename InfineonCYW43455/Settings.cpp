// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Settings.cpp
//  InfineonCYW43455
//
//  The format is from Linux's brcmfmac, firmware.c (ISC); see CREDITS.md.
//

// The board's settings: from the text file to what stands at the end of the chip's memory.
//
// The packed form: each setting as "key=value" and a zero byte, then zeros up to a multiple of 4 (at least one, so that an empty setting closes the list), then a little-endian word: below the number of 32-bit words before it, above the same 16 bits inverted.

#include "Settings.hpp"

namespace cyw {
namespace {

constexpr char kDefaultRevision[] = "boardrev=0xff";
constexpr char kAddressKey[] = "macaddr=";
constexpr size_t kAddressBytes = 6;
constexpr size_t kMostWords = 0xffff;

/// Takes the packed bytes. What does not fit is counted but not written, so that the whole text is judged before the room is.
class Output {
public:
    Output(uint8_t *bytes, size_t room) : bytes(bytes), room(room) {}

    void add(const void *from, size_t count) {
        if (used <= room && count <= room - used) {
            memcpy(bytes + used, from, count);
        }
        used += count;
    }

    void addByte(uint8_t value) { add(&value, 1); }

    size_t size() const { return used; }

private:
    uint8_t *bytes;
    size_t room;
    size_t used = 0;
};

/// A byte that a value may have. '#' opens a comment, also behind a value.
bool isReadable(uint8_t byte) {
    return byte >= 0x20 && byte < 0x7f && byte != '#';
}

/// brcmfmac compares only the beginning of a key: "boardrev2" counts as a boardrev.
bool startsWith(const uint8_t *key, size_t length, const char *beginning) {
    const size_t count = strlen(beginning);
    if (length < count) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        if (key[i] != static_cast<uint8_t>(beginning[i])) {
            return false;
        }
    }
    return true;
}

/// Where the next line begins. A zero byte ends a line that is skipped, too.
size_t nextLine(const uint8_t *text, size_t length, size_t at) {
    while (at < length && text[at] != '\n' && text[at] != 0) {
        at++;
    }
    return at < length ? at + 1 : length;
}

void addAddress(Output &output, const uint8_t *address) {
    constexpr char digits[] = "0123456789abcdef";
    output.add(kAddressKey, strlen(kAddressKey));
    for (size_t i = 0; i < kAddressBytes; i++) {
        if (i != 0) {
            output.addByte(':');
        }
        output.addByte(static_cast<uint8_t>(digits[address[i] >> 4]));
        output.addByte(static_cast<uint8_t>(digits[address[i] & 0xf]));
    }
    output.addByte(0);
}

} // namespace

IOReturn packSettings(const uint8_t *text, size_t length, const uint8_t *address, uint8_t *out, size_t room, size_t &packed) {
    packed = 0;
    Output output(out, room);
    bool hasRevision = false;

    size_t at = 0;
    while (at < length) {
        if (text[at] == '#') {
            at = nextLine(text, length, at);
            continue;
        }
        if (text[at] == ' ' || !isReadable(text[at])) {
            at++;
            continue;
        }

        const uint8_t *const setting = text + at;
        const size_t start = at;
        while (at < length && text[at] != '=' && text[at] != ' ' && isReadable(text[at])) {
            at++;
        }
        if (at == length) {
            break;
        }
        if (text[at] != '=') {
            at = nextLine(text, length, at);
            continue;
        }

        const size_t keyLength = at - start;
        if (startsWith(setting, keyLength, "devpath") || startsWith(setting, keyLength, "pcie/")) {
            PiError("the file is for several boards in one, which is not supported");
            return kIOReturnInvalid;
        }
        if (startsWith(setting, keyLength, "RAW1") || (address != nullptr && startsWith(setting, keyLength, "macaddr"))) {
            at = nextLine(text, length, at);
            continue;
        }

        while (at < length && isReadable(text[at])) {
            at++;
        }
        output.add(setting, at - start);
        output.addByte(0);
        // Only here and not at the key, so that a line that was left out does not keep the default away.
        hasRevision = hasRevision || startsWith(setting, keyLength, "boardrev");
    }

    if (output.size() == 0) {
        PiError("there is no setting in the file's %lu bytes", static_cast<unsigned long>(length));
        return kIOReturnInvalid;
    }

    if (!hasRevision) {
        output.add(kDefaultRevision, sizeof(kDefaultRevision));
    }
    if (address != nullptr) {
        addAddress(output, address);
    }

    const size_t words = output.size() / 4 + 1;
    const size_t total = words * 4 + 4;
    if (words > kMostWords || total > room) {
        PiError("%lu bytes do not fit, there is room for %lu", static_cast<unsigned long>(total),
                static_cast<unsigned long>(room < (kMostWords + 1) * 4 ? room : (kMostWords + 1) * 4));
        return kIOReturnNoSpace;
    }

    while (output.size() < words * 4) {
        output.addByte(0);
    }
    const uint32_t count = static_cast<uint32_t>(words);
    const uint32_t last = count | (~count & 0xffff) << 16;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        output.addByte(static_cast<uint8_t>(last >> shift & 0xff));
    }
    packed = output.size();
    return kIOReturnSuccess;
}

} // namespace cyw
