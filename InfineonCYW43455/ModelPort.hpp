// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ModelPort.hpp
//  InfineonCYW43455
//
//  The model of the firmware (ChipModel) as the bus's chip, for QEMU and the tests.
//

#ifndef ModelPort_hpp
#define ModelPort_hpp

#include "ChipModel.hpp"
#include "ChipPort.hpp"

namespace cyw {

class ModelPort final : public ChipPort {
public:
    explicit ModelPort(ChipModel &model) : _model(model) {}

    IOReturn command(Bytes bcdc) override
    {
        if (_answerLength != 0 || _held.kind != Item::none) {
            return kIOReturnNoResources; // one at a time, as the firmware
        }
        if (!spend()) {
            return kIOReturnNoResources;
        }
        if (dump) {
            write(bcdc);
        }
        if (bcdc.length > kMostTaken) {
            return kIOReturnSuccess; // and never an answer
        }
        if (pause != nullptr) {
            pause();
        }
        _answerLength = _model.answer(bcdc.data, bcdc.length, _answer, sizeof(_answer));
        return kIOReturnSuccess;
    }

    IOReturn transmit(Bytes frame, uint8_t) override
    {
        if (!spend()) {
            return kIOReturnNoResources;
        }
        _model.sendFrame(frame.data, frame.length); // what goes nowhere is lost, as in the air
        return kIOReturnSuccess;
    }

    bool room() const override { return _sent != _allowed; }

    /// Answers, then events, then frames: the link comes before the access point's first frame.
    IOReturn next(Item &item) override
    {
        item = _held;
        _held = Item();
        if (item.kind != Item::none) {
            return kIOReturnSuccess;
        }
        if (_model.fails) {
            return kIOReturnIOError;
        }
        send();
        _model.look();
        const bool late = _answerLength != 0 && _model.lateLooks != 0;
        _model.lateLooks -= late ? 1 : 0;
        if (_answerLength != 0 && !late) {
            item = { Item::answer, { _answer, _answerLength } };
            _answerLength = 0;
        } else if (const size_t event = _model.nextEvent(_frame, sizeof(_frame))) {
            item = { Item::event, { _frame, event } };
        } else if (const size_t frame = _model.nextFrame(_frame, sizeof(_frame))) {
            item = { Item::data, { _frame, frame } };
        }
        item.spoke = item.kind != Item::none || (_refused && _sent != _allowed);
        return kIOReturnSuccess;
    }

    /// In place of an interrupt a timer asks calls(), if the bus listens.
    bool listen() override
    {
        _listened = canCall;
        return canCall;
    }
    /// Whether the chip calls now; once for each listen().
    bool calls()
    {
        if (!_listened) {
            return false;
        }
        if (_held.kind == Item::none) {
            Item item;
            _listened = next(item) == kIOReturnSuccess && item.kind == Item::none && !(_refused && _sent != _allowed); // the real one says so with a frame, too
            _held = item;
        }
        return !_listened;
    }
    bool canCall = false;

    /// The chip halted.
    void reset()
    {
        _answerLength = 0;
        _held = Item();
        _listened = false;
        _model.fails = false;
        _refused = false;
        _model.lateLooks = 0;
        _model.slow = false;
        _sent = _done = 0;
        _allowed = kWindow;
        _model.reset();
    }

    /// The real chip never answered the core's commands of 1880 bytes with their header, and always those of 1556 (seen on a Pi 5).
    static constexpr size_t kMostTaken = 1556;

    /// Frames that the chip holds at most, commands and packets together. How many it can take, the bus learns only when it reads, as from a frame's header.
    static constexpr uint32_t kWindow = 20;

    void (*pause)() = nullptr; ///< called for each command: the bus lets the first ones after a start take as long as on the real chip
    bool dump = false; // every set and question goes to the log whole, so that it can be tried on a real chip. Keys too; the model's are made up

private:
    bool spend()
    {
        _refused = _sent == _allowed;
        _sent += _refused ? 0 : 1;
        return !_refused;
    }

    /// The air takes 16 frames for each time that the bus reads; in a slow chip (209) one, and none for 300 of 1300 times.
    void send()
    {
        const uint32_t most = !_model.slow ? 16 : ++_reads % 1300 < 300 ? 0 : 1;
        _done += _sent - _done < most ? _sent - _done : most;
        _allowed = _done + kWindow;
    }

    /// zlib's; without a table, as this is only for the log.
    static uint32_t checksum(Bytes data)
    {
        uint32_t sum = ~0u;
        for (size_t i = 0; i < 8 * data.length; i++) {
            sum ^= i % 8 == 0 ? data.data[i / 8] : 0;
            sum = sum >> 1 ^ ((sum & 1) != 0 ? 0xedb88320 : 0);
        }
        return ~sum;
    }

    static void write(Bytes bcdc)
    {
        bcdc::Header header = {};
        memcpy(&header, bcdc.data, bcdc.length >= sizeof(header) ? sizeof(header) : 0);
        const Bytes data = bcdc.from(sizeof(header));
        const bool set = (header.flags & bcdc::kFlagSet) != 0;
        if (data.length >= 8 + 12 && memcmp(data.data, "clmload", 8) == 0) { // the regulations' licence keeps them out of any log
            const Bytes piece = data.from(8);
            PiDetail("regulations: %u bytes sent, flags %#x, kind %u, %u of the file, checksum given %x, CRC-32 %08x", unsigned(data.length), load16(piece.data), load16(piece.data + 2),
                unsigned(load32(piece.data + 4)), unsigned(load32(piece.data + 8)), unsigned(checksum(piece.from(12))));
            return;
        }
        size_t most = data.length; // of a question what is not zero at its end; its length says how much room there is for the answer
        while (!set && most != 0 && data.data[most - 1] == 0) {
            most--;
        }
        for (size_t at = 0; at == 0 || at < most; at += 64) {
            char text[2 * 64 + 1] = {};
            for (size_t i = 0; i < 64 && at + i < most; i++) {
                text[2 * i] = "0123456789abcdef"[data.data[at + i] >> 4];
                text[2 * i + 1] = "0123456789abcdef"[data.data[at + i] & 15];
            }
            PiDetail("%s %u, %u bytes, from %u: %s", set ? "sent" : "asked", header.command, unsigned(data.length), unsigned(at), text);
        }
    }

    ChipModel &_model;
    uint8_t _answer[16 + 2032], _frame[2048];
    size_t _answerLength = 0;
    Item _held; // taken from the model already
    bool _listened = false, _refused = false;
    uint32_t _sent = 0, _done = 0, _allowed = kWindow, _reads = 0;
};

} // namespace cyw

#endif /* ModelPort_hpp */
