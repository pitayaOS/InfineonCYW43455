// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDIOPort.hpp
//  InfineonCYW43455
//
//  The real chip over SDIO as the bus's chip: powered up, its firmware loaded and started. Everything after that, the regulations, the
//  events and the radio included, is up to Apple's core.
//

#ifndef SDIOPort_hpp
#define SDIOPort_hpp

#include "ChipPort.hpp"
#include "WiFiChip.hpp"

namespace cyw {

class SDIOPort final : public ChipPort {
public:
    explicit SDIOPort(Platform &platform) : _chip(platform) {}

    /// Where frames are put. Before anything else.
    void setBuffers(FrameBuffers *buffers)
    {
        _chip.sdpcm.setBuffers(buffers);
        _chip.host.setTable(buffers->table);
    }
    /// Whether the host moves whole frames by its own DMA. At any time.
    void setDirect(bool direct) { _chip.host.direct = direct; }
    /// How frames cross the bus, to compare the ways in one start, at any time: the sum of these. Bundles are Exchange's to ask for.
    enum Way : int { byDMA = 1, sleepsLong = 2, inBundles = 4, sleepsAlways = 8 };
    void takeWay(int way);
    /// There is an interrupt that can wake the thread. Without this it never sleeps for a transfer, whatever the way.
    void setMaySleep(bool may) { _maySleep = may; }
    unsigned sleeps() const { return _chip.host.sleeps; }
    unsigned missedEnds() const { return _chip.host.missedEnds; }
    /// Whether the lines go to 1.8 V and carry data on both edges, from the next start on. If that fails, a start goes on without it.
    void setDoubleRate(bool wants) { _chip.card.wantsDoubleRate = wants; }
    bool doubled() const { return _chip.host.doubled; }
    unsigned doubledErrors() const { return _chip.host.doubledErrors(); }
    /// Every kTurnUS the other way: to compare both in the same air.
    void setTurns(bool turns) { _turns = turns; }
    /// Whether packets wait while the firmware asks for a pause; and the same with turns.
    void setHeeds(bool heeds) { _chip.sdpcm.heeds = heeds; }
    void setHeedTurns(bool turns) { _heedTurns = turns; }
    static constexpr uint64_t kTurnUS = 10000000;
    const SDHost::Way &way(bool byDMA) const { return _chip.host.ways[byDMA]; }

    /// Whether the chip's Bluetooth half gets power before each start.
    void setPowersBluetooth(bool powers) { _chip.pins.powersBluetooth = powers; }

    /// Whether each start ends with the three settings for the chip's sleep that brcmfmac makes.
    void setEndsLikeLinux(bool ends) { _chip.letsSleep = ends; }

    /// Turns the chip off and on and starts the firmware; takes about a second. If it fails the chip is off.
    IOReturn start(const FirmwareFiles &files);
    void stop();

    IOReturn command(Bytes bcdc) override { return _chip.sdpcm.sendCommand(bcdc.data, bcdc.length); }
    IOReturn transmit(Bytes frame, uint8_t priority) override
    {
        turn();
        return _chip.sdpcm.sendPacket(frame.data, frame.length, priority);
    }
    bool room() const override { return _chip.sdpcm.room(); }
    IOReturn next(Item &item) override;
    bool lostAnswer() override
    {
        const bool lost = _chip.sdpcm.lostAnswer;
        _chip.sdpcm.lostAnswer = false;
        return lost;
    }
    bool listen() override;

    const Sdpcm &sdpcm() const { return _chip.sdpcm; }

    bool eventsAnywhere = false; ///< also among the data, after some came apart from them

    bool tellsAll = false; ///< cywlast=1: when the firmware stops, its own log is written into ours. A network's name may be in it

private:
    IOReturn tryStart(const FirmwareFiles &files);
    void turn();
    void setSleeps();

    WiFiChip _chip;
    int _way = byDMA;
    bool _maySleep = false, _runs = false;
    static constexpr size_t kLong = 4096;      // a bundle, never a single frame
    static constexpr unsigned kMostMissed = 50; // ends that no interrupt told of: each costs up to 2 ms
    bool _turns = false, _heedTurns = false;
    uint64_t _turnedAt = 0;
    bool _eventsApart = false; // the firmware uses the channel for events
    unsigned _refused = 0;
    bool _raises = false; // the card may raise its interrupt
};

} // namespace cyw

#endif /* SDIOPort_hpp */
