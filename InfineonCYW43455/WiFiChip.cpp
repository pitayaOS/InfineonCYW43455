// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  WiFiChip.cpp
//  InfineonCYW43455
//

#include "WiFiChip.hpp"
#include "Settings.hpp"

namespace cyw {

void WiFiChip::powerOff()
{
    _memory = ChipMemory();
    _start.powerOff();
}

IOReturn WiFiChip::load(const FirmwareFiles &files)
{
    FrameBuffers &buffers = sdpcm.buffers();
    CoreTable cores;
    size_t packed = 0;
    uint32_t end = 0;
    _memory = ChipMemory();
    CYW_TRY(packSettings(files.settings.data, files.settings.length, files.address, buffers.receive, sizeof(buffers.receive), packed));
    CYW_TRY(findCores(backplane, cores));
    PiDetail("start: the cores are found: processor %08x, SDIO %08x, radio %08x", cores.arm.base, cores.sdio.base, cores.radio.base);
    const FirmwareStart what = { files.code.data, files.code.length, buffers.receive, packed, buffers.send, sizeof(buffers.send) };
    const IOReturn result = startFirmware(backplane, card, sdpcm, cores, what, end);
    _memory = { end != 0 ? kMemory : 0, end };
    CYW_TRY(result);
    return letsSleep ? backplane.allowSleep(cores.powerUnit) : kIOReturnSuccess;
}

void WiFiChip::tellConsole()
{
    if (_memory.end != 0 && reportConsole(backplane, _memory) != kIOReturnSuccess) {
        PiError("the chip's own log cannot be read");
    }
}

void WiFiChip::tellStop(bool all)
{
    if (_memory.end == 0) {
        return;
    }
    if (reportStop(backplane, _memory, all) != kIOReturnSuccess) {
        PiError("why it stopped cannot be read");
    }
    if (all) {
        tellConsole();
    }
}

} // namespace cyw
