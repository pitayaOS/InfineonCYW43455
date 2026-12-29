// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDIOPort.cpp
//  InfineonCYW43455
//

#include "SDIOPort.hpp"
#include "Commands.hpp"

namespace cyw {

namespace {

constexpr unsigned kMostForged = 8; // in one call
constexpr size_t kPacketHeader = 4, kEthernet = 14;
constexpr uint16_t kEventFrame = 0x886c;
constexpr unsigned kMostRefused = 8; // lines
constexpr uint32_t kInterruptEnable = 4; // of function 0
constexpr uint8_t kAllInterrupts = 7;    // the card's as a whole, and those of functions 1 and 2

} // namespace

IOReturn SDIOPort::start(const FirmwareFiles &files)
{
    IOReturn result = tryStart(files);
    // The chip's identity is a few bytes. Only the firmware's way in and back shows whether the bus carries much with the double rate, or by DMA
    if (result != kIOReturnSuccess && (_chip.card.wantsDoubleRate || _chip.host.direct || _turns)) {
        PiError("no start with the double rate or DMA (%08x): once more without both", unsigned(result));
        _chip.card.wentBack = _chip.card.wentBack || _chip.card.wantsDoubleRate;
        _chip.card.wantsDoubleRate = _turns = false; // until the driver starts anew
        _chip.host.direct = false;
        result = tryStart(files);
    }
    return result;
}

IOReturn SDIOPort::tryStart(const FirmwareFiles &files)
{
    stop();
    _eventsApart = _raises = _runs = false;
    setSleeps();
    CYW_TRY(_chip.identify());
    IOReturn result = _chip.load(files);
    if (result == kIOReturnSuccess) {
        // Not several frames in one, until Exchange::bundles asks for it. A firmware that does not know the variable does not do it either.
        const uint8_t off[4] = {};
        result = _chip.sdpcm.set("bus:txglom", off, sizeof(off));
        if (result == kIOReturnUnsupported) {
            result = kIOReturnSuccess;
        }
    }
    if (result != kIOReturnSuccess) {
        PiError("the firmware does not start: %08x", unsigned(result));
        _chip.tellConsole(); // no network was joined: nothing private can be in it
        stop();
    }
    _runs = result == kIOReturnSuccess;
    setSleeps();
    return result;
}

void SDIOPort::stop()
{
    _chip.powerOff();
}

/// Which of its events the chip reports was told to it at its start (Sdpcm::listen).
bool SDIOPort::listen()
{
    if (!_raises) {
        if (_chip.host.writeByte(0, kInterruptEnable, kAllInterrupts) != kIOReturnSuccess) {
            return false;
        }
        _raises = true;
    }
    _chip.host.allowInterrupt();
    return true;
}

void SDIOPort::takeWay(int way)
{
    _way = way;
    _turns = false;
    _chip.host.direct = (way & byDMA) != 0;
    setSleeps();
    PiDetail("way %d over the bus; the processor %s", way,
        _chip.host.sleepsFrom == SIZE_MAX ? "waits" : _chip.host.sleepsFrom == 0 ? "sleeps meanwhile" : "sleeps while a bundle does");
}

/// Not while the firmware goes in: a start has enough that can go wrong.
void SDIOPort::setSleeps()
{
    _chip.host.sleepsFrom = !_maySleep || !_runs ? SIZE_MAX : (_way & sleepsAlways) != 0 ? 0 : (_way & sleepsLong) != 0 ? kLong : SIZE_MAX;
}

void SDIOPort::turn()
{
    if (_maySleep && missedEnds() > kMostMissed) {
        _maySleep = false; // until the driver starts anew
        setSleeps();
        PiError("the interrupt does not tell of the transfers' ends: the processor waits for them from now on");
    }
    if (!_turns && !_heedTurns) {
        return;
    }
    const uint64_t now = _chip.host.platform().now();
    if (now - _turnedAt >= kTurnUS) {
        _turnedAt = now;
        if (_turns) {
            _chip.host.direct = !_chip.host.direct;
            PiDetail("frames go %s from now on", _chip.host.direct ? "by DMA" : "by hand");
        }
        if (_heedTurns) {
            _chip.sdpcm.heeds = !_chip.sdpcm.heeds;
            PiDetail("the chip's wish for a pause is %s from now on", _chip.sdpcm.heeds ? "heeded" : "only counted");
        }
    }
}

IOReturn SDIOPort::next(Item &item)
{
    turn();
    item = Item();
    bool spoke = false;
    for (unsigned forged = 0;;) {
        Frame frame;
        bool got = false;
        const IOReturn result = _chip.sdpcm.receive(frame, got);
        item.spoke = spoke = spoke || got || _chip.sdpcm.spoke();
        if (result != kIOReturnSuccess && _chip.sdpcm.dropped()) {
            PiError("a read from the chip failed: %08x", unsigned(result));
            continue; // a frame may be lost. What is behind it can still be read
        }
        if (result == kIOReturnOffline) {
            _chip.tellStop(tellsAll);
        }
        CYW_TRY(result);
        if (!got) {
            return kIOReturnSuccess;
        }
        const Bytes bytes = { _chip.sdpcm.buffers().receive + frame.start, frame.end - frame.start };
        if (frame.channel == Frame::command) {
            if (bytes.length != 0) {
                item = { Item::answer, bytes, true };
                return kIOReturnSuccess;
            }
        } else if (frame.channel == Frame::event || frame.channel == Frame::data) {
            const size_t start = bytes.length >= kPacketHeader ? kPacketHeader + 4u * bytes.data[3] : 0;
            if (start != 0 && bytes.length >= start + kEthernet) {
                const bool event = loadBig16(bytes.data + start + kEthernet - 2) == kEventFrame;
                if (event) {
                    // Some firmware sends its events among the data, and brcmfmac takes them there. But there anybody in the network can send one too: once
                    // the firmware has shown that it uses the channel for events, before any network was joined, no other is believed
                    _eventsApart = _eventsApart || frame.channel == Frame::event;
                    if ((frame.channel == Frame::event || !_eventsApart || eventsAnywhere) && commands::soundEvent(bytes.data, bytes.length)) {
                        item = { Item::event, bytes, true };
                        return kIOReturnSuccess;
                    }
                    if (_refused++ < kMostRefused) {
                        PiError("an event on channel %u is not believed", frame.channel);
                    }
                    if (++forged < kMostForged) {
                        continue;
                    }
                    item.more = true;
                    return kIOReturnSuccess; // whoever sends many does not keep us here
                }
                if (frame.channel == Frame::data) {
                    item = { Item::data, bytes.from(start), true };
                    return kIOReturnSuccess;
                }
            }
        }
        // Nothing in it: such frames only say how many the firmware takes
    }
}

} // namespace cyw
