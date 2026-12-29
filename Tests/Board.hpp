// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Board.hpp
//  Tests
//
//  A Pi 5 with its Wi-Fi chip, as seen through registers: the SDIO host, the pins, WL_ON, the card behind them, and inside it a
//  processor, its memory and a firmware that answers. It is strict: what the board would answer with silence or damage throws here. It
//  shares no constant with the driver.
//

#ifndef Board_hpp
#define Board_hpp

#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "Platform.hpp"

/// What is wrong with the board.
enum class Fault {
    none,
    // The host and the card
    noCard, hostStaysInReset, noClock, linesBusy, neverReady, memoryCard, noHighSpeed, otherVendor, cisWithoutEnd, function1Dead,
    chipClockDead, otherChip, dataError, noPins, noPower,
    // The chip's inside
    noRadio, endlessTable, armStaysInReset, badMemory, firmwareDead, packetsDead, otherProtocol, silent, halts, brokenFrame, longFrame,
};

using Data = std::vector<uint8_t>;

[[noreturn]] void fail(const std::string &what);
void require(bool condition, const std::string &what);

/// The inside of the chip.
class Chip {
public:
    void breaksOff() { _broke = true; } ///< a transfer of function 2 failed on the wire
    void signalFlow() { _status |= 0x20; } ///< asks for a pause, without a frame
    bool raises() const; ///< its interrupt, if the card lets it out
    static constexpr uint32_t kRAM = 0x00198000, kRAMBytes = 0x000c8000;

    Chip(uint32_t id, Fault fault);

    uint32_t read(uint32_t address);
    void write(uint32_t address, uint32_t value, uint64_t now);
    void poke(uint32_t address, uint32_t value);
    void setTable(std::vector<uint32_t> table) { _table = std::move(table); } ///< of its cores
    Data ram(uint32_t address, size_t length) const;

    bool fastClock(uint64_t now) const { return ranFor(now, 200000); }
    bool packetsReady(uint64_t now);
    Data readPackets(size_t length);
    void writePackets(const Data &block, bool last);
    void abort(uint8_t function);
    void endFrame(uint8_t what);
    uint16_t leftToRead();
    bool answerIsNext() const { return _reading.empty() && !_queue.empty() && _queue.front()[5] == 0; }
    void queue(uint8_t channel, const Data &data);
    void halt();
    void forget(); ///< its power was cut. What the test has set up stays
    void breakWith(Fault fault) { _fault = fault; }
    /// A packet from the network.
    void bring(const Data &packet);

    std::map<std::string, Data> variables;
    unsigned commands = 0, mailsTaken = 0;
    uint8_t priority = 0xff; ///< the last packet's
    bool quiet = false; ///< no empty frame says that more packets may come
    unsigned bundlesMade = 0;
    enum class Spoil : uint8_t { no, oddLengths, noLengths, tooMany, shortPart, tooLarge, wrongWhole, wrongPart, commandInside, unannounced } spoil = Spoil::no; // the next bundle
    uint8_t pause = 0;   // of which kinds of traffic it wants no more for now: said in each frame's header
    std::function<void(const Data &)> onPacket;
    std::function<Data(const Data &)> onCommand; // instead of the answers here: a command and its answer, with their headers

private:
    bool halted() const;
    bool ranFor(uint64_t now, uint64_t us) const { return _fault != Fault::firmwareDead && _started && now - *_started >= us; }
    void start(uint64_t now);
    void takeFrame(const Data &frame);
    void takePacket(const Data &frame);
    void bundle();
    size_t _bundles = 0; // bus:txglom
    bool _inBundle = false;

    Fault _fault;
    uint32_t _id;
    std::vector<uint32_t> _table, _ram;
    uint32_t _firstInstruction = 0xea000000, _bank = 0;
    std::map<uint32_t, uint32_t> _other;
    std::optional<uint64_t> _started;
    bool _greeted = false;
    uint32_t _status = 0xffff0000, _mask = 0, _mail = 0; // the mailbox
    std::deque<Data> _queue;                              // frames to the host
    Data _reading, _writing;                              // the one that it is reading, and the one that it is writing
    size_t _readAt = 0;
    bool _aborted = false, _broke = false;
    uint16_t _draining = 0;                // bytes of a dropped frame that the chip still has to get rid of
    uint8_t _fromHost = 255, _toHost = 0;  // the next frame's number in each direction; the host begins as brcmfmac does
    uint8_t _allowed = 3;                  // the first number that the host may not use yet
    unsigned _packets = 0;
    std::optional<unsigned> _starving;     // for how many looks the firmware keeps the host waiting
};

/// The board, as the driver's platform.
class Board final : public cyw::Platform {
public:
    static constexpr uint16_t kAddress = 1;

    /// A pin, as BroadcomBCM2712GPIO describes it.
    struct Line {
        std::string function, pull;
        bool driven = false, high = false;
        bool operator==(const Line &) const = default;
    };

    explicit Board(Fault fault = Fault::none);
    void breakLines() { _fault = Fault::noPower; } ///< from now on no line can be set
    bool startsBluetooth = false; ///< its power line, 29, may be switched, but only while Wi-Fi's half is off
    bool breaksBluetooth = false; ///< and does not follow
    bool bluetoothAtStart = false; ///< it was high when Wi-Fi's half got its power the last time
    bool lendsBluetooth = false; ///< its power line, 29, may be switched: in a test of the radio only

    uint32_t read(uint32_t offset) override { return readHost(offset); }
    void write(uint32_t offset, uint32_t value) override { writeHost(offset, value); }
    IOReturn drive(uint32_t line, bool high) override;
    IOReturn setPin(uint32_t pin, const char *function, const char *pull) override;
    void expectInterrupt(uint32_t statuses) override { allowSignals(statuses); }
    bool sleepUntilInterrupt(uint32_t limitUS) override;
    bool losesEnds = false; ///< no interrupt tells of a transfer's end
    unsigned slept = 0;
    uint32_t directTakes = 0; ///< so many µs from the command to the end of a transfer by DMA
    uint64_t directSince = 0;
    uint64_t now() override;
    unsigned badReads = 0; ///< so many reads of the chip's frames from now on fail on the wire
    unsigned badLooks = 0; ///< and of its registers
    unsigned badWrites = 0; ///< and so many frames to it
    bool badTake = false;  ///< the next write to a register reaches the chip, but the host does not hear so
    unsigned takeAfter = 0; ///< so many more writes to registers go well before that
    unsigned lookAfter = 0; ///< so many more reads of registers go well before that
    unsigned readsBefore = 0; ///< so many more reads of frames go well before the bad ones
    unsigned badAnswers = 0; ///< so many frames with a command's answer from now on fail on the wire, and no other frame
    /// Commands for one byte that the host hears no answer to. `reaches`: the card has done it all the same.
    struct {
        unsigned times = 0;
        uint8_t function = 0;
        uint32_t at = 0;
        bool write = false, reaches = false;
    } badByte;
    uint64_t patience = 60000000; ///< in µs: a test that takes longer on this clock hangs, unless it says so
    void delay(uint32_t us) override { _now += us; }
    /// Different each time, and the same in every run.
    void random(uint8_t *out, size_t length) override
    {
        for (size_t i = 0; i < length; i++) {
            out[i] = uint8_t((_seed = _seed * 1664525 + 1013904223) >> 24);
        }
    }

    /// What the Bluetooth half says of its devices (FreshStart).
    IOReturn useResult = kIOReturnUnsupported;
    uint32_t useDevices = 0, useSoundMS = 0xffffffff, useOnMS = 0;
    unsigned useAsked = 0;
    IOReturn bluetoothUse(uint32_t &devices, uint32_t &soundMS, uint32_t &onMS) override
    {
        useAsked++;
        if (useResult == kIOReturnSuccess) {
            devices = useDevices, soundMS = useSoundMS, onMS = useOnMS;
        }
        return useResult;
    }

    /// The memory to which the host's DMA may go. What a processor writes there only reaches it by flush(), and the other way round, as on the Pi.
    void lend(void *memory, size_t length);
    uint64_t place(const void *data, size_t length) override;
    void flush(const void *data, size_t length) override;
    unsigned directs = 0; ///< transfers by DMA
    bool agrees = false;       ///< the chip goes to 1.8 V if asked, and can do DDR50
    bool asked = false;        ///< for 1.8 V
    uint8_t fastModes = 7;     ///< SDR50, SDR104, DDR50
    bool staysHigh = false;    ///< but does not pull its lines low after CMD11
    bool staysLow = false;     ///< or not let them go
    bool badDoubled = false;   ///< frames with the double rate fail on the wire
    bool badBlocks = false;    ///< all blocks with the double rate do, the firmware's too; a register can be read
    bool wrongDirects = false; ///< what comes by DMA has a wrong byte, and nobody says so
    bool low() const { return _low; } ///< the chip's lines work at 1.8 V
    unsigned badDirects = 0; ///< so many of them from now on break off after their first block

    Chip chip;
    std::map<uint32_t, Line> lines; // 28 and 30 to 35. The chip was left on, as after Linux
    bool chipOn() const;
    /// Whether the host pulls its line to the processor now. `lineDead`: the card's never gets there; `lineStuck`: it is always there.
    bool interrupts() const;
    bool lineDead = false, lineStuck = false;
    unsigned armings = 0; ///< how often the host was told to let it through
    std::map<uint32_t, uint8_t> function1;
    /// Writes to function 0's addresses, as another card would have them.
    void put(uint32_t at, const Data &bytes)
    {
        for (const uint8_t b : bytes) {
            _common[at++] = b;
        }
    }
    uint8_t common(uint32_t at) const { return _common.count(at) != 0 ? _common.at(at) : 0; }
    uint32_t hz = 0;

private:
    enum class Stage { off, idle, ready, addressed, selected };
    struct Transfer {
        bool write, rising;
        uint8_t function;
        uint32_t address;
        size_t block, left;
        std::deque<uint8_t> buffer;
        bool direct = false, told = false;
    };

    bool connected() const;
    bool cardWants() const;
    void powerChanged();
    bool functionReady(uint8_t function);
    uint32_t readHost(uint32_t offset);
    void writeHost(uint32_t offset, uint32_t value);
    void command(uint8_t index, uint32_t flags, uint32_t mode);
    uint32_t byte(uint32_t argument);
    uint32_t extended(uint32_t argument, uint32_t mode);
    void begin();
    void nextRead();
    void directly();
    void dataIn(uint32_t value);
    uint32_t inside(uint32_t at);

    Fault _fault;
    uint64_t _now = 1000000;
    uint32_t _seed = 1;
    std::map<uint32_t, uint32_t> _host;
    std::map<uint32_t, uint8_t> _common;
    Stage _stage = Stage::off;
    std::optional<uint64_t> _onSince;
    std::optional<uint64_t> _offSince; // WL_ON is low; none until it was driven low for the first time
    unsigned _polls = 0;
    std::optional<Transfer> _transfer;
    uint8_t *_lent = nullptr;  // as the processor sees it
    Data _memory, _flushed;    // as the host sees it; and what the processor had there at the last flush: a line that differs is not written back yet
    bool _clockOn = false;
    bool _agreed = false, _low = false, _changing = false; // the voltage: promised; as it is; between CMD11 and the lines' return
    std::optional<uint64_t> _hostLowAt;
    bool _ran = false; // the chip had power from us before
    bool _stuck = false; // the host waits for data of a command that the card refused
public:
    unsigned windowMoves = 0;
};

#endif /* Board_hpp */
