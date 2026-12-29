// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDModel.cpp
//  Tests
//

#include "SDModel.hpp"

namespace { constexpr uint32_t kCommandTimeout = 1u << 16, kCommandCRC = 1u << 17, kDataCRC = 1u << 21; }

double SDModel::hz() const
{
    const auto at = [this](uint32_t o) { const auto f = _r.find(o); return f == _r.end() ? 0u : f->second; };
    if ((at(0x2c) & 7) != 7) return 0;
    const uint32_t n = (at(0x2c) >> 8 & 0xff) | (at(0x2c) >> 6 & 3) << 8, mhz = (at(0x40) >> 8 & 0xff) != 0 ? at(0x40) >> 8 & 0xff : 200;
    return mhz * 1e6 / (n == 0 ? 1 : 2 * n);
}

/// A status shows only if it is enabled in 034h.
void SDModel::happen(uint32_t bits)
{
    bits &= _r[0x34];
    _r[0x30] |= bits | ((bits >> 16) != 0 ? 1u << 15 : 0);
}

void SDModel::expectInterrupt(uint32_t statuses)
{
    require((statuses & ~0x03ff0033u) == 0 && (statuses & 2) != 0, "an interrupt is expected for something else than a transfer");
    now(); expects++;
    wanted = statuses;
    _r[0x38] |= statuses; // the driver writes it, not the piece
    _came = false;
    if (leftOver != 0) { leftOver--; _r[0x38] &= ~wanted; _came = true; }
    if (asExpected) asExpected();
    settle(); interrupt();
}

/// The driver's handler: when the line rises, it switches off what was wanted and wakes the thread. The status stays.
void SDModel::interrupt()
{
    if ((_r[0x30] & _r[0x38] & ~0x100u) == 0) { _comesAt.reset(); return; }
    if (!_comesAt) {
        if (lost != 0) { lost--; _r[0x38] &= ~wanted; return; }
        _comesAt = _now + late;
    }
    if (_now < *_comesAt) return;
    _comesAt.reset(); _r[0x38] &= ~wanted; _came = true; tells++;
}

bool SDModel::sleepUntilInterrupt(uint32_t limitUS)
{
    require(limitUS != 0 && limitUS <= 1000000, "a sleep without a sensible limit");
    require(expects != 0, "a sleep without an interrupt that is expected");
    sleeps++; longestSleep = std::max(longestSleep, limitUS);
    if (early != 0) { early--; now(); return false; }
    const uint64_t end = _now + limitUS;
    while (!_came && _now < end) { now(); settle(); interrupt(); }
    return std::exchange(_came, false);
}

void SDModel::settle()
{
    if (_resetUntil && _now >= *_resetUntil && !staysInReset) {
        if ((_resetting & 1) != 0) {
            for (const uint32_t o : { 0x04, 0x08, 0x0c, 0x10, 0x28, 0x30, 0x34, 0x38, 0x3c }) _r[o] = 0;
            _stableAt.reset();
        }
        if ((_resetting & 3) != 0) { _commandStuck = false; _r[0x30] &= ~1u; }
        if ((_resetting & 5) != 0) { _dataStuck = false; _t.reset(); _busyUntil.reset(); _r[0x30] &= ~0x3eu; }
        _r[0x2c] = (_resetting & 1) != 0 ? 0 : _r[0x2c] & 0xffffff;
        _resetting = 0; _resetUntil.reset();
    }
    if (_stableAt && _now >= *_stableAt && !clockNeverStable) { _r[0x2c] |= 2; _stableAt.reset(); }
    if (_busyUntil && _now >= *_busyUntil) { _busyUntil.reset(); happen(2); }
    if (_t && _t->dma && _now >= _t->readyAt) { // the host has moved the data by itself, or not
        if (_t->bad) breakOff();
        else { direct++; _t.reset(); happen(2); }
    }
    if (_t && !_t->dma && !_t->ready && _now >= _t->readyAt) { _t->ready = true; happen(_t->write ? 0x10 : 0x20); }
}

uint32_t SDModel::read(uint32_t offset)
{
    require(offset % 4 == 0, "a register that is not on a multiple of 4");
    now(); settle();
    switch (offset) {
    case 0x20: {
        require(_t && !_t->write && !_t->dma && _t->ready, "data are read before they are there");
        uint32_t word = 0;
        for (unsigned i = 0; i < 4 && _t->used < _t->buffer.size(); i++) word |= uint32_t(_t->buffer[_t->used++]) << 8 * i;
        if (_t->used == _t->buffer.size()) blockDone();
        return word;
    }
    case 0x24: {
        const bool command = alwaysBusy || _commandStuck, data = alwaysBusy || _dataStuck || _t || _busyUntil;
        const bool ready = _t && !_t->dma && _t->ready;
        return uint32_t(command) | uint32_t(data) << 1 | uint32_t(ready && _t->write) << 10 | uint32_t(ready && !_t->write) << 11 | 7u << 16 | (_busyUntil ? 0xeu : 0xfu) << 20 | 1u << 24;
    }
    case 0x2c: return _r[0x2c] | _resetting << 24;
    case 0x30: return _r[0x30] | (cardWants && (_r[0x34] & 0x100) != 0 ? 0x100 : 0);
    default: return _r[offset];
    }
}

void SDModel::write(uint32_t offset, uint32_t value)
{
    require(offset % 4 == 0, "a register that is not on a multiple of 4");
    now(); settle();
    require(_resetting == 0 || (offset == 0x2c && value >> 24 != 0), "a register is written during a reset");
    switch (offset) {
    case 0x0c: _r[0x0c] = value; command(); break;
    case 0x20: {
        require(_t && _t->write && !_t->dma && _t->ready, "data are written before there is room");
        for (unsigned i = 0; i < 4 && _t->used < _t->buffer.size(); i++) _t->buffer[_t->used++] = uint8_t(value >> 8 * i);
        if (_t->used == _t->buffer.size()) blockDone();
        break;
    }
    case 0x2c: {
        const uint32_t old = _r[0x2c];
        if (value >> 24 != 0) {
            require((value >> 24 & ~7u) == 0, "a reset of something unknown");
            _resetting |= value >> 24; _resetUntil = _now + 25;
        }
        value &= 0xffffff;
        require((value & 1u << 5) == 0, "a clock generator that this host does not have");
        require((value >> 16 & 0xf) != 0xf, "a reserved data timeout");
        require((old & 4) == 0 || (value & 4) == 0 || ((old ^ value) & 0xffc0) == 0, "the clock's rate changes while the card gets the clock");
        const bool same = ((old ^ value) & 0xffc1) == 0;
        if ((value & 1) == 0) { _stableAt.reset(); value &= ~2u; }
        else if (!same || (old & 2) == 0) { if (!same || !_stableAt) _stableAt = _now + 40; value &= ~2u; }
        else value |= 2;
        require((value & 4) == 0 || (value & 2) != 0, "the card gets the clock before it is stable");
        _r[0x2c] = value;
        break;
    }
    case 0x30: _r[0x30] &= ~(value & 0xffff7fff); if ((_r[0x30] >> 16) == 0) _r[0x30] &= ~(1u << 15); break;
    case 0x38: require(!signalLocked, "038h is written, which belongs to somebody else now"); _r[0x38] = value; break;
    case 0x10: case 0x24: case 0x40: case 0x44: fail("the model: a register that is read-only is written");
    default: _r[offset] = value;
    }
}

void SDModel::command()
{
    const uint8_t index = _r[0x0c] >> 24 & 0x3f, flags = uint8_t(_r[0x0c] >> 16);
    const uint16_t mode = uint16_t(_r[0x0c]);
    const uint32_t a = _r[0x08];
    const std::string name = "CMD" + std::to_string(index);
    seen.push_back({ index, a, mode, _r[0x04] });
    require(_r[0x400] >> 30 == 2, name + ": the host thinks that no card is in (see the facts of the board)");
    require((_r[0x444] & 3) == 2, name + ": the wrong pins (see the facts of the board)");
    require((_r[0x28] >> 8 & 0xf) == 0xf, name + " without 3.3 V on the bus");
    const double rate = hz();
    require(rate >= 100000 && rate <= ((_r[0x28] & 4) != 0 ? 50e6 : 25e6), name + " without a clock, or at a wrong one");
    const bool data = index == 53, busy = index == 7;
    require(!_commandStuck && !(data || busy ? _dataStuck || _t || _busyUntil : false) && !alwaysBusy, name + " while the host does not take it");
    static const std::map<uint8_t, uint8_t> expected = { { 0, 0x00 }, { 3, 0x1a }, { 5, 0x02 }, { 7, 0x1b }, { 11, 0x1a }, { 52, 0x1a }, { 53, 0x3a } };
    require(expected.count(index) != 0 && expected.at(index) == flags, name + " with the flags of another kind of answer");
    if (neverEnds) { _commandStuck = true; return; }
    if (index == 0) { happen(1); return; }
    if (noCard || badCommands != 0) {
        badCommands -= badCommands != 0;
        _commandStuck = true; _dataStuck |= data || busy;
        happen(noCard ? kCommandTimeout : kCommandCRC);
        return;
    }
    _r[0x10] = index == 5 ? 0x90ffff00 : index == 3 ? 0x00010000 : index == 7 ? 0x00001e00 : 0x1000;
    if (index == 52) {
        const uint8_t function = a >> 28 & 7;
        const uint32_t at = a >> 9 & 0x1ffff;
        if (refuses) _r[0x10] = 0x1200;
        else { if (a >> 31 != 0) memory(function, at) = uint8_t(a); _r[0x10] = 0x1000u | memory(function, at); }
    }
    if (index == 7) _busyUntil = _now + 700;
    if (index == 53) {
        const bool write = a >> 31 != 0, byBlock = (a >> 27 & 1) != 0, rising = (a >> 26 & 1) != 0;
        const uint32_t count = a & 0x1ff, size = _r[0x04] & 0xfff, blocks = _r[0x04] >> 16;
        const uint8_t function = a >> 28 & 7;
        require((mode & ~0x37u) == 0 && ((mode >> 4 & 1) != 0) == !write, "CMD53 in the wrong direction, or with an unknown mode");
        if (byBlock) {
            require(count != 0 && blocks == count && size == (function == 2 ? 512 : 64), "host and card do not mean the same blocks");
            require(count == 1 || (mode & 0x22) == 0x22, "several blocks, but the host does not count them");
        } else {
            require((mode & 0x20) == 0 && blocks <= 1 && size == (count == 0 ? 512 : count), "host and card do not mean the same bytes");
        }
        const size_t length = byBlock ? size_t(size) * count : size;
        require(!rising || (a >> 9 & 0x1ffff) + length <= 0x20000, "past the function's end");
        if (refuses) { _r[0x10] = 0x1200; _dataStuck = true; }
        else {
            _t = Transfer{ write, rising, (mode & 1) != 0, badData != 0, function, a >> 9 & 0x1ffff, size, length, {}, 0, _now + 5 };
            badData -= badData != 0;
            toBuffer();
        }
    }
    happen(1);
}

void SDModel::breakOff() { _t.reset(); _commandStuck = _dataStuck = true; happen(kDataCRC); }

void SDModel::toBuffer()
{
    _t->buffer.assign(_t->block, 0); _t->used = 0; _t->ready = false; _t->readyAt = _now + (_t->dma ? moves : 5);
    if (_t->write || _t->dma) return;
    for (uint8_t &b : _t->buffer) {
        if (_t->rising) b = memory(_t->function, _t->at++);
        else { require(!fromCard.empty(), "the card has no more data"); b = fromCard.front(); fromCard.pop_front(); }
    }
}

void SDModel::blockDone()
{
    if (_t->write) for (const uint8_t b : _t->buffer) { if (_t->rising) memory(_t->function, _t->at++) = b; else toCard.push_back(b); }
    _t->left -= _t->block;
    if (_t->bad) breakOff();
    else if (_t->left != 0) toBuffer();
    else { const bool write = _t->write; _t.reset(); if (write) _busyUntil = _now + 60; else happen(2); }
}
