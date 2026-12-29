// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Board.cpp
//  Tests
//

#include "Board.hpp"
#include "SDHost.hpp"

#include <algorithm>

void fail(const std::string &what) { throw std::runtime_error(what); }
void require(bool condition, const std::string &what)
{
    if (!condition) {
        fail("the board: " + what);
    }
}

namespace {
constexpr uint32_t kWLOn = 28; // by the board's device tree
constexpr uint32_t kError = 1u << 15;
}

Board::Board(Fault fault)
    : chip(fault == Fault::otherChip ? 0x15154345 : 0x15264345, fault), _fault(fault),
      _host{ { 0x40, 200 << 8 | 1 << 21 }, { 0x400, 0x40000001 }, { 0x444, 1 } }
{
    lines[kWLOn] = { "gpio", "down", true, true };
    for (uint32_t pin = 30; pin <= 35; pin++) {
        lines[pin] = { "before", "down" };
    }
    const auto put = [this](uint32_t at, const Data &bytes) {
        for (const uint8_t b : bytes) {
            _common[at++] = b;
        }
    };
    put(0x13, { uint8_t(fault != Fault::noHighSpeed) });
    for (uint32_t f = 0; f < 3; f++) {
        put(f * 0x100 + 9, { 0, uint8_t(0x10 + f), 0 });
    }
    // The numbers are the real board's.
    const uint8_t vendor = fault == Fault::otherVendor ? 0x97 : 0xd0;
    put(0x1000, { 0x20, 4, vendor, 0x02, 0x45, 0x43, 0, 0, 0x22, 4, 0, 0x20, 0x00, 0x32, 0x80, 3, 1, 2, 3, 0xff });
    for (const uint32_t f : { 1u, 2u }) {
        Data tuple(2 + 0x2a);
        tuple[0] = 0x22;
        tuple[1] = 0x2a;
        tuple[2] = 1;
        tuple[2 + 12] = f == 1 ? 64 : 0;
        tuple[2 + 13] = f == 1 ? 0 : 2;
        const Data end = fault == Fault::cisWithoutEnd ? Data{ 0x80, 0xf0 } : Data{ 0xff };
        tuple.insert(tuple.end(), end.begin(), end.end());
        put(0x1000 + 0x100 * f, tuple);
    }
}

uint64_t Board::now()
{
    require(++_now < patience, "still not done after a minute");
    return _now;
}

/// Pin by pin from the board's device tree (`sdio2_30_pins`): no pull on the clock, else up.
bool Board::connected() const
{
    return std::all_of(lines.begin(), lines.end(), [](const auto &pin) {
        return pin.first == kWLOn || pin.first == 29 || (pin.second.function == "sdio" && pin.second.pull == (pin.first == 30 ? "none" : "up"));
    });
}

bool Board::chipOn() const
{
    const Line &power = lines.at(kWLOn);
    return power.function == "gpio" && power.driven && power.high;
}

IOReturn Board::drive(uint32_t line, bool high)
{
    require(line == kWLOn || (line == 29 && (lendsBluetooth || (startsBluetooth && !chipOn()))), "a line that is not ours is driven"); // above all 29, Bluetooth's power
    if (_fault == Fault::noPower || (line == 29 && breaksBluetooth)) {
        return kIOReturnNotAttached;
    }
    lines[line].driven = true;
    lines[line].high = high;
    powerChanged();
    return kIOReturnSuccess;
}

IOReturn Board::setPin(uint32_t pin, const char *function, const char *pull)
{
    const std::string wanted = function;
    if (pin == kWLOn) {
        require(wanted == "gpio" && pull != nullptr, "WL_ON becomes something else than a GPIO"); // "orig" could switch the chip on
        require(lines[pin].driven && !lines[pin].high, "WL_ON may go high for a moment");
    } else if (pin == 29 && (lendsBluetooth || (startsBluetooth && !chipOn()))) {
        require(wanted == "orig" ? pull == nullptr : wanted == "gpio" && pull != nullptr, "no such function");
        require(lines[pin].driven, "BT_ON may jump");
    } else {
        require(pin >= 30 && pin <= 35, "a pin that is not ours changes");
        require(!_onSince, "the pins change under a running chip");
        require(wanted == "orig" ? pull == nullptr : wanted == "sdio" && pull != nullptr, "no such function");
    }
    if (_fault == Fault::noPins) {
        return kIOReturnNotAttached;
    }
    if (wanted == "orig") {
        lines[pin] = { "before", "down" };
    } else {
        lines[pin].function = wanted;
        lines[pin].pull = pull;
    }
    powerChanged();
    return kIOReturnSuccess;
}

void Board::powerChanged()
{
    if (!chipOn()) {
        _agreed = _low = _changing = false;
        _common[0x13] &= ~0xe;
        _onSince.reset();
        _offSince = _offSince ? _offSince : _now;
        _common.erase(4); // no interrupts after a cut
        _stage = Stage::off;
    } else if (!_onSince && _offSince) {
        require(_now - *_offSince >= 280000, "the chip was off too short to forget"); // the slow 5 GHz is known to go after 274 ms without power (measured under Linux); for shorter times nothing is proven
        _offSince.reset();
        _onSince = _now;
        const auto bluetooth = lines.find(29);
        bluetoothAtStart = bluetooth != lines.end() && bluetooth->second == Line{ "gpio", "none", true, true };
        _stage = Stage::idle;
        _polls = 0;
        if (_ran) {
            chip.forget();
        }
        _ran = true;
    }
}

constexpr uint64_t kLentAt = 0x3'4567'8000;

void Board::lend(void *memory, size_t length)
{
    _lent = static_cast<uint8_t *>(memory);
    _memory = Data(_lent, _lent + length);
    _flushed = Data(_lent, _lent + length);
}

uint64_t Board::place(const void *data, size_t length)
{
    const auto *at = static_cast<const uint8_t *>(data);
    if (_lent == nullptr || at < _lent || at + length > _lent + _memory.size()) {
        return 0;
    }
    require(uintptr_t(at) % 64 == 0 && length % 64 == 0, "DMA into a part of a cache line");
    return kLentAt + uint64_t(at - _lent);
}

void Board::flush(const void *data, size_t length)
{
    const size_t from = size_t(static_cast<const uint8_t *>(data) - _lent);
    require(from % 64 == 0 && length % 64 == 0 && from + length <= _memory.size(), "a flush of something else");
    for (size_t at = from; at < from + length; at += 64) {
        if (memcmp(_lent + at, &_flushed[at], 64) != 0) {
            memcpy(&_memory[at], _lent + at, 64);
        } else {
            memcpy(_lent + at, &_memory[at], 64);
        }
        memcpy(&_flushed[at], _lent + at, 64);
    }
}

/// A whole transfer by ADMA2: 12 bytes for each entry of the table, of which there must be one.
void Board::directly()
{
    const uint64_t table = (_host[0x58] | uint64_t(_host[0x5c]) << 32) - kLentAt;
    require((_host[0x28] >> 3 & 3) == 3, "DMA of another kind");
    require(table + 12 <= _memory.size(), "no table for DMA");
    const uint32_t kind = cyw::load32(&_memory[table]);
    const uint64_t place = (cyw::load32(&_memory[table + 4]) | uint64_t(cyw::load32(&_memory[table + 8])) << 32) - kLentAt;
    require((kind & 0xffff) == 0x23 && kind >> 16 == _transfer->left && place + _transfer->left <= _memory.size(), "a wrong table for DMA");
    size_t at = place;
    if (badDirects != 0) {
        badDirects--;
        if (!_transfer->write) {
            const Data block = chip.readPackets(_transfer->block);
            std::copy(block.begin(), block.end(), _memory.begin() + ptrdiff_t(at));
        }
        _transfer.reset();
        _host[0x30] |= 1 << 21 | kError;
        return;
    }
    if (_transfer->write) {
        for (; _transfer; at += 4) {
            dataIn(cyw::load32(&_memory[at]));
        }
    } else {
        for (nextRead(); _transfer; nextRead()) {
            for (; !_transfer->buffer.empty(); at++, _transfer->buffer.pop_front()) {
                require(at % 64 != 0 || memcmp(_lent + at, &_flushed[at], 64) == 0, "DMA into a line that a cache will write over it");
                _memory[at] = _transfer->buffer.front();
            }
        }
        _memory[place] ^= wrongDirects ? 1 : 0;
    }
    _host[0x30] &= ~0x30u;
    directs++;
}

uint32_t Board::readHost(uint32_t offset)
{
    if (offset == 0x30 && _transfer && _transfer->direct && (_host[0x30] & 1) != 0) {
        directSince = directSince == 0 ? _now : directSince;
    }
    if (offset == 0x30 && _transfer && _transfer->direct && (_host[0x30] & 1) != 0 && _now - directSince >= directTakes) {
        directSince = 0;
        // The data move after the command's end, and so do their errors: the first look sees only the one, the next also the other
        if (_transfer->told) {
            directly();
        } else {
            _transfer->told = true;
        }
    }
    if (offset == 0x20) {
        require(_transfer && !_transfer->direct, "data by hand during DMA");
        require(_transfer && !_transfer->buffer.empty(), "data before they are ready");
        uint32_t word = 0;
        for (unsigned i = 0; i < 4 && !_transfer->buffer.empty(); i++) {
            word |= uint32_t(_transfer->buffer.front()) << 8 * i;
            _transfer->buffer.pop_front();
        }
        if (_transfer->buffer.empty()) {
            nextRead();
        }
        return word;
    }
    if (offset == 0x24) {
        return (_fault == Fault::linesBusy ? 3 : 0) | (_changing && !staysHigh ? 0 : 0xfu << 20);
    }
    if (offset == 0x30 && cardWants()) {
        return _host[0x30] | 0x100;
    }
    return _host[offset];
}

/// The card's interrupt as the host's status shows it: a level, and only if it was asked to look.
bool Board::cardWants() const
{
    const auto host = _host.find(0x34);
    const auto card = _common.find(4);
    const bool raised = card != _common.end() && (card->second & 1) != 0 && (card->second & 6) != 0 && chip.raises() && !lineDead;
    return host != _host.end() && (host->second & 0x100) != 0 && (raised || lineStuck);
}

bool Board::interrupts() const
{
    const auto signal = _host.find(0x38);
    const uint32_t wanted = signal != _host.end() ? signal->second : 0;
    require((wanted & ~0x100u) == 0, "an interrupt that nobody handles");
    return (wanted & 0x100) != 0 && cardWants();
}

/// The handler runs as soon as the host's status has something that is wanted.
bool Board::sleepUntilInterrupt(uint32_t limitUS)
{
    slept++;
    for (const uint64_t end = now() + limitUS; now() < end; delay(2)) {
        if (!losesEnds && (readHost(0x30) & readHost(0x38) & ~0x100u) != 0) {
            require(!cyw::SDHost::takeInterrupt(*this), "the card's call is lost");
            return true;
        }
    }
    return false;
}

void Board::writeHost(uint32_t offset, uint32_t value)
{
    switch (offset) {
    case 0x30:
        _host[0x30] &= ~value;
        break;
    case 0x2c:
        if (_fault != Fault::hostStaysInReset) {
            if ((value & 1 << 24) != 0) {
                require(!(_low || _changing) || !chipOn(), "a reset at 3.3 V of the lines of a chip at 1.8 V");
                for (const uint32_t r : { 0x04, 0x08, 0x0c, 0x28, 0x30, 0x34, 0x38, 0x3c }) {
                    _host[r] = 0;
                }
            }
            if (value >> 24 != 0) {
                _transfer.reset();
                _stuck = false;
            }
            value &= 0xffffff;
        }
        if ((value & 1) != 0 && _fault != Fault::noClock) {
            value |= 2;
        }
        _clockOn = (value & 7) == 7;
        if (_clockOn && _changing) {
            require((_host[0x3c] >> 19 & 1) != 0 && _now - *_hostLowAt >= 5000, "the clock runs before the voltage has settled");
            _low = true;
            _changing = staysLow;
        }
        hz = 200000000 / std::max(1u, 2 * ((value >> 8 & 0xff) | (value >> 6 & 3) << 8));
        _host[0x2c] = value;
        break;
    case 0x0c:
        _host[0x0c] = value;
        command(uint8_t(value >> 24), value >> 16 & 0xff, value & 0xffff);
        break;
    case 0x20: dataIn(value); break;
    case 0x38:
        armings += value != 0;
        _host[0x38] = value;
        break;
    case 0x40: fail("the capabilities are read-only");
    case 0x3c: {
        const uint32_t old = _host[0x3c];
        if (((old ^ value) >> 19 & 1) != 0) {
            require((value >> 19 & 1) != 0 ? _changing && !_clockOn && !staysHigh : !(_low || _changing) || !chipOn(), "the host changes the voltage at a wrong time");
            _hostLowAt = _now;
        }
        require((old >> 16 & 7) == (value >> 16 & 7) || !_clockOn || (value >> 16 & 7) == 0, "the rate changes while the clock runs");
        _host[0x3c] = value;
        break;
    }
    default: _host[offset] = value;
    }
}

void Board::command(uint8_t index, uint32_t flags, uint32_t mode)
{
    const std::string name = "CMD" + std::to_string(index);
    const uint32_t argument = _host[0x08];
    require(_clockOn, name + " without a clock");
    require(_host[0x400] >> 30 == 2, "the host thinks that no card is in");
    require((_host[0x444] & 3) == 2, "the wrong pins");
    require((_host[0x34] & 0x027f0033) == 0x027f0033, "statuses are not enabled"); // the ends, room and data, the errors of commands and data, and DMA's
    const bool fast = (_host[0x28] & 4) != 0;
    require(hz >= 100000 && hz <= (fast ? 50000000u : _stage == Stage::selected ? 25000000u : 400000u), name + " at a wrong clock");
    static const std::map<uint8_t, uint32_t> expected = { { 0, 0 }, { 5, 0x02 }, { 3, 0x1a }, { 52, 0x1a }, { 7, 0x1b }, { 11, 0x1a }, { 53, 0x3a } };
    require(expected.count(index) == 1 && expected.at(index) == flags, name + " with wrong flags");

    require(!_changing, name + " while the voltage changes");
    require(_low == ((_host[0x3c] >> 19 & 1) != 0), name + " with two voltages");
    require(!_stuck, name + " while the host still waits for the last one's data");
    const bool awake = _onSince && _now - *_onSince >= 150000;
    std::optional<uint32_t> reply;
    if (_fault != Fault::noCard && awake && connected()) {
        if (index == 0) {
            reply = 0;
        } else if (index == 5 && _stage == Stage::idle) {
            const bool ready = argument != 0 && ++_polls > 4 && _fault != Fault::neverReady;
            if (ready) {
                _stage = Stage::ready;
                asked = (argument >> 24 & 1) != 0;
                _agreed = agrees && (argument >> 24 & 1) != 0;
            }
            reply = uint32_t(_agreed) << 24 | uint32_t(ready) << 31 | 3 << 28 | uint32_t(_fault == Fault::memoryCard) << 27 | 0x00ffff00;
        } else if (index == 11 && _stage == Stage::ready && _agreed && !_low) {
            _changing = true;
            reply = 0;
        } else if (index == 3 && _stage == Stage::ready) {
            _stage = Stage::addressed;
            reply = kAddress << 16;
        } else if (index == 7 && _stage == Stage::addressed && argument == kAddress << 16) {
            _stage = Stage::selected;
            reply = 0x1e00;
        } else if (index == 52 && _stage == Stage::selected) {
            const bool bad = badByte.times != 0 && (argument >> 31 != 0) == badByte.write && (argument >> 28 & 7) == badByte.function && (argument >> 9 & 0x1ffff) == badByte.at;
            if (!bad || badByte.reaches) {
                reply = byte(argument);
            }
            if (bad) {
                badByte.times--;
                reply.reset();
            }
        } else if (index == 53 && _stage == Stage::selected) {
            reply = extended(argument, mode);
            _stuck = !_transfer;
        }
    }
    if (reply) {
        _host[0x10] = *reply;
        _host[0x30] |= index == 7 ? 3 : 1;
        if (index == 53 && _transfer) {
            begin();
        }
    } else {
        _host[0x30] |= index == 0 ? 1 : 1 << 16 | kError;
    }
}

bool Board::functionReady(uint8_t function)
{
    const bool enabled = (_common[2] >> function & 1) != 0;
    return function == 0 || (enabled && _fault != Fault::function1Dead && (function != 2 || chip.packetsReady(_now)));
}

uint32_t Board::byte(uint32_t argument)
{
    const bool write = argument >> 31 != 0;
    const uint8_t function = argument >> 28 & 7;
    const uint32_t at = argument >> 9 & 0x1ffff;
    if (!functionReady(function)) {
        return 0x0200;
    }
    auto &space = function == 0 ? _common : function1;
    if (write) {
        space[at] = uint8_t(argument);
        windowMoves += function == 1 && at == 0x1000a;
        if (function == 0 && at == 0x06) {
            chip.abort(uint8_t(argument));
        } else if (function == 1 && at == 0x1000d) {
            chip.endFrame(uint8_t(argument));
        }
    }
    uint8_t value = function == 0 && at == 0x14 ? fastModes : space[at];
    if (function == 0 && at == 3) {
        const uint8_t enabled = _common[2];
        // The fast clock is asked for and forced; or only forced, once the chip may save its state, as with brcmfmac
        const uint8_t clock = function1[0x1000e] & 0x12;
        const bool packets = (clock == 0x12 || (clock == 2 && (function1[0x1001e] & 2) != 0 && _common[0xf0] == 6)) && chip.packetsReady(_now);
        value = _fault == Fault::function1Dead ? 0 : (enabled & ~4) | (packets ? enabled & 4 : 0);
    }
    if (function == 1 && at == 0x1000e && (value & 0x1b) != 0 && _fault != Fault::chipClockDead) {
        value |= 0x40;
        if ((value & 0x12) != 0 && chip.fastClock(_now)) {
            value |= 0x80;
        }
    }
    if (function == 1 && (at == 0x1001b || at == 0x1001c)) {
        value = uint8_t(chip.leftToRead() >> 8 * (at - 0x1001b));
    }
    return 0x1000 | value;
}

uint32_t Board::extended(uint32_t argument, uint32_t mode)
{
    const bool write = argument >> 31 != 0, byBlock = (argument >> 27 & 1) != 0, rising = (argument >> 26 & 1) != 0;
    const uint8_t function = argument >> 28 & 7;
    const uint32_t count = argument & 0x1ff, block = _host[0x04] & 0xfff, blocks = _host[0x04] >> 16;
    if (!functionReady(function)) {
        return 0x0200;
    }
    require(((mode & 0x10) != 0) != write, "CMD53 in the wrong direction");
    if (byBlock) {
        const uint32_t at = function * 0x100 + 0x10;
        require(block == (_common[at] | uint32_t(_common[at + 1]) << 8) && blocks == count, "the host counts other blocks than the card");
        require(((mode & 0x22) == 0x22) == (count > 1), "several blocks, or not");
    } else {
        require(block == (count == 0 ? 512 : count) && blocks == 1, "the host counts other bytes than the card");
    }
    _transfer = Transfer{ write, rising, function, argument >> 9 & 0x1ffff, block, size_t(block) * blocks, {}, (mode & 1) != 0 };
    return 0x1000;
}

void Board::begin()
{
    const bool four = (_host[0x28] & 2) != 0, doubled = (_host[0x3c] >> 16 & 7) == 4;
    require(doubled == ((_common[0x13] & 0xe) == 8), "host and chip do not have the same rate");
    require(!doubled || (_low && _transfer->block % 2 == 0), "DDR50 at 3.3 V, or half a clock");
    if (badLooks != 0 && !_transfer->write && _transfer->function == 1 && (lookAfter == 0 || lookAfter-- == 0)) {
        badLooks--;
        _transfer.reset();
        _host[0x30] |= 1 << 21 | kError;
    } else if (badWrites != 0 && _transfer->write && _transfer->function == 2) {
        badWrites--;
        chip.breaksOff();
        _transfer.reset();
        _host[0x30] |= 1 << 21 | kError;
    } else if (!_transfer->write && _transfer->function == 2 && ((badReads != 0 && (readsBefore == 0 || readsBefore-- == 0)) || (badAnswers != 0 && chip.answerIsNext()))) {
        (badReads != 0 ? badReads : badAnswers)--;
        chip.breaksOff();
        chip.readPackets(_transfer->block); // it has gone out, but nobody understood it
        _transfer.reset();
        _host[0x30] |= 1 << 21 | kError;
    } else if (_fault == Fault::dataError || four != ((_common[7] & 3) == 2)) {
        _transfer.reset();
        _host[0x30] |= 1 << 21 | kError;
    } else if (doubled && ((_transfer->function == 2 && badDoubled) || (_transfer->block > 4 && badBlocks))) {
        _transfer.reset();
        _host[0x30] |= 1 << 21 | kError;
    } else if (_transfer->direct) {
        // when the host has looked at the command's end
    } else if (_transfer->write) {
        _host[0x30] |= 1 << 4;
    } else {
        nextRead();
    }
}

/// The backplane's address of a place in function 1.
uint32_t Board::inside(uint32_t at)
{
    require((at & 0x8000) != 0 && at < 0x10000, "function 1: not a 32-bit access to the window");
    require((function1[0x1000e] & 0x1b) != 0, "the backplane without a clock");
    const uint32_t address = (uint32_t(function1[0x1000a]) << 8 | uint32_t(function1[0x1000b]) << 16 | uint32_t(function1[0x1000c]) << 24) + (at & 0x7fff);
    require(address % 4 == 0, "a word between two words");
    return address;
}

void Board::nextRead()
{
    Transfer &t = *_transfer;
    if (t.left == 0) {
        _transfer.reset();
        _host[0x30] |= 2;
        return;
    }
    if (t.function == 2) {
        require(!t.rising && t.address == 0x8000, "a frame from a wrong place");
        const Data data = chip.readPackets(t.block);
        t.buffer.assign(data.begin(), data.end());
    } else {
        require(t.function == 1 && t.rising, "a read from a wrong place");
        for (uint32_t i = 0; i < t.block; i += 4) {
            const uint32_t word = chip.read(inside(t.address + i));
            for (uint32_t k = 0; k < std::min<size_t>(4, t.block - i); k++) {
                t.buffer.push_back(uint8_t(word >> 8 * k));
            }
        }
        t.address += t.block;
    }
    t.left -= t.block;
    _host[0x30] |= 1 << 5;
}

void Board::dataIn(uint32_t value)
{
    require(_transfer && _transfer->write, "data that nobody wants");
    Transfer &t = *_transfer;
    for (unsigned i = 0; i < 4; i++) {
        t.buffer.push_back(uint8_t(value >> 8 * i));
    }
    if (t.buffer.size() < t.block) {
        return;
    }
    require(t.block % 4 == 0, "half a word is written");
    const Data block(t.buffer.begin(), t.buffer.end());
    t.buffer.clear();
    if (t.function == 2) {
        chip.writePackets(block, t.left == t.block);
    } else {
        require(t.rising, "a write to a wrong place");
        for (uint32_t i = 0; i < t.block; i += 4) {
            chip.write(inside(t.address + i), cyw::load32(&block[i]), _now);
        }
        t.address += t.block;
    }
    t.left -= t.block;
    _host[0x30] |= t.left == 0 ? 2 : 1 << 4;
    if (t.left == 0) {
        if (badTake && t.function == 1 && (takeAfter == 0 || takeAfter-- == 0)) {
            badTake = false;
            _host[0x30] |= 1 << 21 | kError;
        }
        _transfer.reset();
    }
}
