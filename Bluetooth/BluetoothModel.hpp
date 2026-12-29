// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothModel.hpp
//  InfineonCYW43455Bluetooth
//
//  A model of the chip's Bluetooth half as macOS sees it through the serial port: HCI packets in, HCI packets out (H4: a byte with the kind
//  before each). It is there to find out what bluetoothd asks and what it can bear. Of the vendor commands it knows Broadcom's
//  0xFC79 and those of a start (startCommand), and refuses the others, as a chip does that is not Apple's; of the standard commands it knows
//  those below and refuses the rest.
//
//  Its version, its list of commands and its answer to 0xFC79 are the real chip's; the other answers are assumptions. No kernel headers.
//

#ifndef BluetoothModel_hpp
#define BluetoothModel_hpp

#include <stddef.h>
#include <stdint.h>

class BluetoothModel {
public:
    static constexpr uint32_t kRate = 3000000;

    /// `id` is what 0xFC79 answers as the chip's.
    void configure(const uint8_t address[6], uint8_t id = 107);
    /// The state after a start: patched, at kRate.
    void reset();
    /// The state after power on, as BluetoothStart finds the chip: no patches, 115200, an address of the maker's. From then on it takes the
    /// vendor commands of a start, each only where it belongs.
    void powerOn();
    uint32_t rate() const { return _rate; }
    bool patched() const { return _patched; }
    bool neverSleeps() const { return _sleep[0] == 0; }
    bool voiceIsHere() const { return _voice[0] == 1; }
    /// Bytes written by Write_RAM since power on, and their sum weighted by address.
    uint32_t written() const { return _written; }
    uint32_t sum() const { return _sum; }

    /// What the host sent, in pieces of any size. At another rate than the chip's it is noise, and lost.
    void take(const uint8_t *data, size_t length, uint32_t rate);
    /// Moves what the chip has to say into `out`; returns how much that is.
    size_t give(uint8_t *out, size_t room);
    size_t waiting() const { return _outLength; }

    /// Called for each command with its number and the answer's status, for the log.
    using Seen = void (*)(void *context, uint16_t command, const uint8_t *parameters, uint8_t length, uint8_t status);
    void onCommand(Seen seen, void *context) { _seen = seen; _context = context; }

    /// Bytes that were lost: at the wrong rate, or not the start of a packet.
    uint32_t noise() const { return _noise; }
    /// Answers that found no room.
    uint32_t dropped() const { return _dropped; }

    static constexpr uint8_t kUnknownCommand = 0x01, kDisallowed = 0x0c, kBadParameters = 0x12;

private:
    void packet();
    void command(uint16_t number, const uint8_t *parameters, uint8_t length);
    void event(uint8_t code, const uint8_t *body, uint8_t length);
    void data();
    bool startCommand(uint16_t number, const uint8_t *parameters, uint8_t length);

    uint8_t _in[4 + 1021 + 1] = {}; // the longest packet: data with its kind and header
    size_t _inLength = 0;
    uint8_t _out[4096] = {};
    size_t _outLength = 0;
    uint8_t _address[6] = {};
    uint8_t _voice[5] = { 1, 2, 0, 1, 1 }, _sleep[12] = {};
    uint8_t _id = 107;
    uint8_t _random = 1;
    uint32_t _rate = kRate, _nextRate = 0; ///< _nextRate: once everything said has left
    bool _vendor = false, _download = false, _patched = true;
    uint32_t _written = 0, _sum = 0;
    uint32_t _noise = 0, _dropped = 0;
    Seen _seen = nullptr;
    void *_context = nullptr;
};

#endif /* BluetoothModel_hpp */
