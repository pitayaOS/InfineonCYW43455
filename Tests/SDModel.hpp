// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDModel.hpp
//  Tests
//
//  An SD host controller after the SD Host Controller Simplified Specification, with an SDIO card behind it. It is strict: what the specification forbids throws. The Board has
//  the whole way to the chip; this one only the host, and all lengths and errors of its transfers.
//

#ifndef SDModel_hpp
#define SDModel_hpp

#include "Test.hpp"

class SDModel final : public cyw::Platform {
public:
    // What is wrong with it
    bool staysInReset = false, clockNeverStable = false, alwaysBusy = false, noCard = false, neverEnds = false, refuses = false;
    unsigned badCommands = 0; ///< so many of the next commands end with a CRC error
    unsigned badData = 0;     ///< so many of the next transfers break off with a data CRC error after their first block
    bool signalLocked = false; ///< from now on nobody but the test writes to 038h
    bool cardWants = false;   ///< the card's interrupt, a level

    // The interrupt that tells of an end: how it goes wrong, and what was asked of it
    unsigned lost = 0;              ///< so many of the next ends arrive without one
    uint32_t late = 0;              ///< they arrive so many microseconds after the end
    unsigned leftOver = 0;          ///< so many times expectInterrupt() is followed by an old interrupt at once: it says "it has come" and switches off what was wanted
    unsigned early = 0;             ///< so many of the next sleeps return at once, with false
    uint32_t moves = 60;            ///< the host takes so many microseconds for a transfer by DMA
    unsigned expects = 0, sleeps = 0, tells = 0; ///< calls, and interrupts that came
    uint32_t longestSleep = 0, wanted = 0;
    std::function<void()> asExpected; ///< after expectInterrupt()
    void expectInterrupt(uint32_t statuses) override;
    bool sleepUntilInterrupt(uint32_t limitUS) override;

    explicit SDModel(uint32_t baseMHz = 200) { _r[0x40] = baseMHz << 8 | 1u << 21; _r[0x400] = 0x40000001; _r[0x444] = 1; _r[0x28] = 0xff; _r[0x34] = 0xffffffff; _r[0x3c] = 0xffff0000; }

    uint32_t read(uint32_t offset) override;
    void write(uint32_t offset, uint32_t value) override;
    uint64_t now() override { require(++_now < 30000000, "still not done after 30 s"); return _now; }
    void delay(uint32_t us) override { _now += us; now(); }
    IOReturn drive(uint32_t, bool) override { fail("the host has nothing to do with the lines"); }
    IOReturn setPin(uint32_t, const char *, const char *) override { fail("the host has nothing to do with the pins"); }
    void random(uint8_t *, size_t) override { fail("the host has nothing to do with chance"); }

    uint32_t peek(uint32_t offset) { return _r[offset]; }
    void enableCardInterrupt(uint32_t statuses) { _r[0x34] = statuses | 0x100; _r[0x38] = 0x100; }
    double hz() const;                    ///< of the clock line; 0: it stands
    uint8_t &memory(uint8_t function, uint32_t at) { return _memory[{ function, at }]; }
    std::deque<uint8_t> toCard, fromCard; ///< what goes to and comes from one fixed address
    struct Seen { uint8_t index; uint32_t argument; uint16_t mode; uint32_t blocks; };
    std::vector<Seen> seen;               ///< all commands
    unsigned direct = 0;                  ///< transfers whose data the host moved by itself

private:
    struct Transfer { bool write, rising, dma, bad; uint8_t function; uint32_t at; size_t block, left; Data buffer; size_t used = 0; uint64_t readyAt; bool ready = false; };
    void settle();
    void happen(uint32_t bits);
    void command();
    void toBuffer();
    void blockDone();
    void breakOff();

    std::map<uint32_t, uint32_t> _r;
    std::map<std::pair<uint8_t, uint32_t>, uint8_t> _memory;
    uint64_t _now = 1000;
    std::optional<uint64_t> _resetUntil, _stableAt, _busyUntil;
    uint32_t _resetting = 0;
    bool _commandStuck = false, _dataStuck = false;
    std::optional<Transfer> _t;
    void interrupt();
    bool _came = false;
    std::optional<uint64_t> _comesAt;
};

#endif /* SDModel_hpp */
