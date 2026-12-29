// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  WiFiChip.hpp
//  InfineonCYW43455
//
//  The parts that together are the chip, and its firmware's files. Not thread-safe: the owner lets in one caller at a time.
//

#ifndef WiFiChip_hpp
#define WiFiChip_hpp

#include "ChipStart.hpp"
#include "FirmwareReport.hpp"
#include "FirmwareStart.hpp"

namespace cyw {

/// Two of the files of Linux's /lib/firmware/brcm for this board, as they are. The third, the regulations, goes to Apple's core. They have their own licence and never come with this driver: the
/// loader hands them over.
struct FirmwareFiles {
    Bytes code;     // .bin
    Bytes settings; // .txt
    const uint8_t *address = nullptr; // the board's own network address, 6 bytes, or null for the one in the settings, a sample
};

class WiFiChip final {
public:
    explicit WiFiChip(Platform &platform) : pins(platform), host(platform) {}

    IOReturn identify() { return _start.identify(); }
    void powerOff();

    /// Starts the firmware of a chip that has been identified and not used since. The buffers of `sdpcm` are its workspace.
    IOReturn load(const FirmwareFiles &files);
    bool letsSleep = false; ///< the start ends with brcmfmac's settings for the chip's sleep (Backplane::allowSleep)

    /// The firmware's own log into ours, if one was started at all. Only for a start that failed: once a network is joined its name may be in there.
    void tellConsole();
    /// Why a firmware that ran has stopped. `all`: its own log and the other registers too, where a network's name or a piece of a key may be: only for a network of our own.
    void tellStop(bool all);

    /// Where the processor's memory ends. 0: not known.
    uint32_t memoryEnd() const { return _memory.end; }

    Pins pins;
    SDHost host;
    SDIOCard card { host };
    Backplane backplane { host };
    Sdpcm sdpcm { backplane };

private:
    ChipStart _start { pins, host, card, backplane };
    ChipMemory _memory; ///< of a firmware that was put in; empty before
};

} // namespace cyw

#endif /* WiFiChip_hpp */
