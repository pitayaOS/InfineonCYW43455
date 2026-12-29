// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothStart.hpp
//  InfineonCYW43455Bluetooth
//
//  Brings the chip's Bluetooth half from power off to where macOS can have it: its patches loaded, the fast rate, the board's address.
//  The commands and their order are from Infineon's AN215184 ("Cypress Vendor-Specific Bluetooth Commands") and Broadcom's own
//  brcm_patchram_plus.c (Apache License 2.0); the times also from Zephyr's and mbed-os' drivers for its sister chips (Apache License 2.0).
//  No kernel headers.
//

#ifndef BluetoothStart_hpp
#define BluetoothStart_hpp

#include <stddef.h>
#include <stdint.h>

/// The serial line to the chip and its power line.
class BluetoothPort {
public:
    virtual bool power(bool on) = 0;
    /// Our RTS off whatever comes, until it is let go again. false: this port cannot.
    virtual bool hold(bool on) = 0;
    /// The port's own rate, once everything sent has left.
    virtual bool setRate(uint32_t rate) = 0;
    /// Sends all of it, or fails.
    virtual bool send(const uint8_t *data, size_t length) = 0;
    /// What has arrived, up to `room`; waits for the first byte at most so long. 0: nothing came.
    virtual size_t receive(uint8_t *out, size_t room, uint32_t milliseconds) = 0;
    virtual void wait(uint32_t milliseconds) = 0;

protected:
    ~BluetoothPort() = default;
};

class BluetoothStart {
public:
    static constexpr uint32_t kFirstRate = 115200, kRate = 3000000;

    enum class Result : uint8_t { done, badPatches, noPower, portFails, noAnswer, refused, otherAddress, deadPatches };

    explicit BluetoothStart(BluetoothPort &port) : _port(port) {}

    /// Whether the file is what may be sent: Write_RAM commands, none into the EEPROM, and one Launch_RAM at its end.
    static bool patchesAreGood(const uint8_t *patches, size_t length);

    /// `address`: the highest byte first, as it is written. The chip is off again if this fails. `failed`: how many starts have failed
    /// before this one. Then the chip stays off longer. Our RTS is off while BT_ON rises: with it on the real chip answers a Reset and then nothing
    /// more (seen on a Pi 5), as Infineon writes of sister chips. A port that cannot hold RTS off is tried all the same.
    /// `quick`: the patches go over at kRate, unless a start has failed. That the chip without its patches takes them so is not known, so every fault on the
    /// way ends the start, also some that are passed over otherwise.
    Result start(const uint8_t *patches, size_t length, const uint8_t address[6], int failed = 0, bool quick = false);

    /// Whether the chip, once started, still answers: a Reset, asked twice at most. It also ends what an earlier host has left going on, and no answer
    /// to anybody's command is on its way any more.
    bool answers();

    /// The last command that was sent, and what the chip answered it: for the log if something fails.
    uint16_t command() const { return _command; }
    uint8_t status() const { return _status; }
    /// What a start found out that does not end it, for the log.
    struct Found {
        uint16_t before = 0, after = 0;     ///< the chip's HCI revision without and with the patches: the same if they do nothing
        uint16_t maker = 0;                 ///< with the patches
        bool silentDownload = false;        ///< the chip did not answer Download_Minidriver, and took the patches all the same
        bool quick = false;                 ///< the patches went over at the fast rate
        bool held = false;                  ///< our RTS was off while BT_ON rose
        bool maySleep = false;              ///< it did not take "never sleep"
        uint8_t voice = 0xff;               ///< where voice goes, after a Reset: 1 is this line; 0xff: not told
    };
    const Found &found() const { return _found; }
    /// Whether the last command went out at the fast rate.
    bool fast() const { return _fast; }
    /// Commands of the patch file that the chip has taken.
    uint32_t taken() const { return _taken; }

private:
    Result run(const uint8_t *patches, size_t length, const uint8_t address[6], int failed, bool quick);
    Result goFast(); ///< the chip and the port, to kRate
    Result ask(uint16_t command, const uint8_t *parameters, uint8_t length, uint32_t milliseconds, uint8_t *answer = nullptr, uint8_t room = 0);
    Result reset();
    Result await(uint32_t milliseconds, uint8_t *answer, uint8_t room);
    bool next(uint8_t &byte, uint32_t &milliseconds);

    BluetoothPort &_port;
    uint8_t _in[64] = {};
    size_t _have = 0, _used = 0;
    uint16_t _command = 0;
    uint8_t _status = 0;
    uint32_t _taken = 0;
    bool _fast = false;
    Found _found;
};

#endif /* BluetoothStart_hpp */
