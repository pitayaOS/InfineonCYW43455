// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothModel.cpp
//  InfineonCYW43455Bluetooth
//

#include "BluetoothModel.hpp"

#include <string.h>

namespace {

enum Kind : uint8_t { kCommand = 1, kData = 2, kVoice = 3, kEvent = 4 };
constexpr uint8_t kCommandComplete = 0x0e, kCommandStatus = 0x0f, kPacketsDone = 0x13, kInquiryComplete = 0x01;

/// A command that the model knows: how many bytes of parameters it takes, how many it answers after the status, and its place in the list of
/// supported commands (Bluetooth Core, volume 4 part E, 6.27): byte and bit.
struct Known {
    uint16_t number;
    uint8_t takes, answers, byte, bit;
};
constexpr uint8_t kVendor = 0xff; // no place in that list

constexpr Known kKnown[] = {
    { 0x0401, 5, 0, 0, 0 },   // Inquiry (answered by a status and the event that it is over)
    { 0x0402, 0, 0, 0, 1 },   // Inquiry Cancel
    { 0x080e, 0, 2, 5, 3 },   // Read Default Link Policy
    { 0x080f, 2, 0, 5, 4 },   // Write Default Link Policy
    { 0x0c01, 8, 0, 5, 6 },   // Set Event Mask
    { 0x0c03, 0, 0, 5, 7 },   // Reset
    { 0x0c0d, 7, 4, 6, 5 },   // Read Stored Link Key
    { 0x0c12, 7, 2, 6, 7 },   // Delete Stored Link Key
    { 0x0c13, 248, 0, 7, 0 }, // Write Local Name
    { 0x0c14, 0, 248, 7, 1 }, // Read Local Name
    { 0x0c15, 0, 2, 7, 2 },   // Read Connection Accept Timeout
    { 0x0c16, 2, 0, 7, 3 },   // Write Connection Accept Timeout
    { 0x0c17, 0, 2, 7, 4 },   // Read Page Timeout
    { 0x0c18, 2, 0, 7, 5 },   // Write Page Timeout
    { 0x0c19, 0, 1, 7, 6 },   // Read Scan Enable
    { 0x0c1a, 1, 0, 7, 7 },   // Write Scan Enable
    { 0x0c1b, 0, 4, 8, 0 },   // Read Page Scan Activity
    { 0x0c1c, 4, 0, 8, 1 },   // Write Page Scan Activity
    { 0x0c1d, 0, 4, 8, 2 },   // Read Inquiry Scan Activity
    { 0x0c1e, 4, 0, 8, 3 },   // Write Inquiry Scan Activity
    { 0x0c23, 0, 3, 9, 0 },   // Read Class of Device
    { 0x0c24, 3, 0, 9, 1 },   // Write Class of Device
    { 0x0c25, 0, 2, 9, 2 },   // Read Voice Setting
    { 0x0c26, 2, 0, 9, 3 },   // Write Voice Setting
    { 0x0c2a, 1, 0, 9, 7 },   // Write Num Broadcast Retransmissions
    { 0x0c31, 1, 0, 10, 5 },  // Set Controller To Host Flow Control
    { 0x0c33, 7, 0, 10, 6 },  // Host Buffer Size
    { 0x0c35, 5, 0, 10, 7 },  // Host Number Of Completed Packets (never answered, unless it is wrong)
    { 0x0c43, 1, 0, 12, 5 },  // Write Inquiry Scan Type
    { 0x0c45, 1, 0, 12, 7 },  // Write Inquiry Mode
    { 0x0c47, 1, 0, 13, 1 },  // Write Page Scan Type
    { 0x0c49, 1, 0, 13, 3 },  // Write AFH Channel Assessment Mode
    { 0x0c52, 241, 0, 17, 1 },// Write Extended Inquiry Response
    { 0x0c55, 0, 1, 17, 5 },  // Read Simple Pairing Mode
    { 0x0c56, 1, 0, 17, 6 },  // Write Simple Pairing Mode
    { 0x0c58, 0, 1, 18, 0 },  // Read Inquiry Response Transmit Power
    { 0x0c5b, 1, 0, 18, 3 },  // Write Default Erroneous Data Reporting
    { 0x0c63, 8, 0, 22, 2 },  // Set Event Mask Page 2
    { 0x0c6c, 0, 2, 24, 5 },  // Read LE Host Support
    { 0x0c6d, 2, 0, 24, 6 },  // Write LE Host Support
    { 0x0c7a, 1, 0, 32, 3 },  // Write Secure Connections Host Support
    { 0x1001, 0, 8, 14, 3 },  // Read Local Version
    { 0x1002, 0, 64, 14, 4 }, // Read Local Supported Commands
    { 0x1003, 0, 8, 14, 5 },  // Read Local Supported Features
    { 0x1004, 1, 10, 14, 6 }, // Read Local Extended Features
    { 0x1005, 0, 7, 14, 7 },  // Read Buffer Size
    { 0x1009, 0, 6, 15, 1 },  // Read BD_ADDR
    { 0x2001, 8, 0, 25, 0 },  // LE Set Event Mask
    { 0x2002, 0, 3, 25, 1 },  // LE Read Buffer Size
    { 0x2003, 0, 8, 25, 2 },  // LE Read Local Supported Features
    { 0x2005, 6, 0, 25, 4 },  // LE Set Random Address
    { 0x2006, 15, 0, 25, 5 }, // LE Set Advertising Parameters
    { 0x2007, 0, 1, 25, 6 },  // LE Read Advertising Channel Transmit Power
    { 0x2008, 32, 0, 25, 7 }, // LE Set Advertising Data
    { 0x2009, 32, 0, 26, 0 }, // LE Set Scan Response Data
    { 0x200a, 1, 0, 26, 1 },  // LE Set Advertise Enable
    { 0x200b, 7, 0, 26, 2 },  // LE Set Scan Parameters
    { 0x200c, 2, 0, 26, 3 },  // LE Set Scan Enable
    { 0x200f, 0, 1, 26, 6 },  // LE Read Filter Accept List Size
    { 0x2010, 0, 0, 26, 7 },  // LE Clear Filter Accept List
    { 0x2011, 7, 0, 27, 0 },  // LE Add Device To Filter Accept List
    { 0x2012, 7, 0, 27, 1 },  // LE Remove Device From Filter Accept List
    { 0x2018, 0, 8, 27, 7 },  // LE Rand
    { 0x201c, 0, 8, 28, 3 },  // LE Read Supported States
    { 0x2023, 0, 4, 33, 7 },  // LE Read Suggested Default Data Length
    { 0x2024, 4, 0, 34, 0 },  // LE Write Suggested Default Data Length
    { 0x2029, 0, 0, 34, 5 },  // LE Clear Resolving List
    { 0x202a, 0, 1, 34, 6 },  // LE Read Resolving List Size
    { 0x202d, 1, 0, 35, 1 },  // LE Set Address Resolution Enable
    { 0x202e, 2, 0, 35, 2 },  // LE Set Resolvable Private Address Timeout
    { 0x202f, 0, 8, 35, 3 },  // LE Read Maximum Data Length
    { 0xfc1c, 5, 0, kVendor, 0 }, // Broadcom's Write SCO PCM Int Param: where voice goes
    { 0xfc1d, 0, 5, kVendor, 0 }, // and to read it
    { 0xfc27, 12, 0, kVendor, 0 }, // Set Sleepmode Param
    { 0xfc28, 0, 12, kVendor, 0 }, // and to read it
    { 0xfc79, 0, 6, kVendor, 0 }, // Read Verbose Config Version
};

const Known *find(uint16_t number)
{
    for (const Known &known : kKnown) {
        if (known.number == number) {
            return &known;
        }
    }
    return nullptr;
}

/// The length of a packet with its kind, as far as the bytes present tell; 0 if more are needed for that, SIZE_MAX if this is no packet.
size_t whole(const uint8_t *in, size_t length)
{
    switch (in[0]) {
    case kCommand: return length < 4 ? 0 : size_t(4) + in[3];
    case kVoice: return length < 4 ? 0 : size_t(4) + in[3];
    case kData: return length < 5 ? 0 : size_t(5) + (in[3] | in[4] << 8);
    default: return SIZE_MAX;
    }
}

} // namespace

void BluetoothModel::configure(const uint8_t address[6], uint8_t id)
{
    _id = id;
    for (int i = 0; i < 6; i++) {
        _address[i] = address[5 - i]; // the lowest byte is first on the wire
    }
}

void BluetoothModel::reset()
{
    _inLength = _outLength = 0;
    _rate = kRate;
    _nextRate = 0;
    _vendor = _download = false;
    _patched = true;
    static const uint8_t kHere[5] = { 1, 2, 0, 1, 1 };
    memcpy(_voice, kHere, sizeof(_voice));
    memset(_sleep, 0, sizeof(_sleep));
}

void BluetoothModel::powerOn()
{
    static const uint8_t kMakers[6] = { 0xac, 0x1f, 0x00, 0xc0, 0x45, 0x43 };
    reset();
    memcpy(_address, kMakers, sizeof(_address));
    _rate = 115200;
    _vendor = true;
    _patched = false;
    _written = _sum = 0;
    memset(_voice, 0, sizeof(_voice)); // 0: voice goes to the PCM pins. What the real chip has after power on is not known
    _sleep[0] = 1;
}

/// The vendor commands of a start; false: none of them. In download mode the chip hears nothing else.
bool BluetoothModel::startCommand(uint16_t number, const uint8_t *parameters, uint8_t length)
{
    uint8_t answer[4] = { 1, uint8_t(number), uint8_t(number >> 8), 0 };
    uint8_t &status = answer[3];
    uint32_t nextRate = 0;
    switch (number) {
    case 0xfc01:
        status = _download ? kDisallowed : length != 6 ? kBadParameters : 0;
        if (status == 0) {
            memcpy(_address, parameters, 6);
        }
        break;
    case 0xfc18: // two bytes 0: not the encoded form; the rate
        status = _download ? kDisallowed : length != 6 || parameters[0] != 0 || parameters[1] != 0 ? kBadParameters : 0;
        if (status == 0) {
            nextRate = uint32_t(parameters[2]) | uint32_t(parameters[3]) << 8 | uint32_t(parameters[4]) << 16 | uint32_t(parameters[5]) << 24;
        }
        break;
    case 0xfc2e:
        status = _download ? kDisallowed : length != 0 ? kBadParameters : 0;
        _download = _download || status == 0;
        break;
    case 0xfc4c:
        status = !_download ? kDisallowed : length <= 4 ? kBadParameters : 0;
        for (int i = 4; status == 0 && i < length; i++) {
            _written++;
            _sum += parameters[i] * (parameters[0] + uint32_t(parameters[1]) * 256 + uint32_t(i) - 3);
        }
        break;
    case 0xfc4e:
        status = !_download ? kDisallowed : length != 4 ? kBadParameters : 0;
        if (status == 0) {
            _download = false;
            _patched = _written != 0;
            nextRate = 115200;
        }
        break;
    default:
        return _download;
    }
    if (_seen != nullptr) {
        _seen(_context, number, parameters, length, status);
    }
    event(kCommandComplete, answer, sizeof(answer));
    _nextRate = nextRate;
    return true;
}

void BluetoothModel::take(const uint8_t *in, size_t length, uint32_t rate)
{
    if (rate != _rate) {
        _noise += uint32_t(length);
        return;
    }
    while (length-- > 0) {
        _in[_inLength++] = *in++;
        const size_t needed = whole(_in, _inLength);
        if (needed == SIZE_MAX || needed > sizeof(_in)) {
            _noise += uint32_t(_inLength);
            _inLength = 0;
        } else if (needed == _inLength) {
            packet();
            _inLength = 0;
        }
    }
}

size_t BluetoothModel::give(uint8_t *out, size_t room)
{
    const size_t count = room < _outLength ? room : _outLength;
    memcpy(out, _out, count);
    memmove(_out, _out + count, _outLength - count);
    _outLength -= count;
    if (_outLength == 0 && _nextRate != 0) {
        _rate = _nextRate;
        _nextRate = 0;
    }
    return count;
}

void BluetoothModel::packet()
{
    if (_in[0] == kCommand) {
        command(uint16_t(_in[1] | _in[2] << 8), _in + 4, _in[3]);
    } else if (_in[0] == kData) {
        data();
    }
}

/// Data for a connection that there is not: only its room is given back.
void BluetoothModel::data()
{
    const uint8_t done[] = { 1, _in[1], uint8_t(_in[2] & 0x0f), 1, 0 };
    event(kPacketsDone, done, sizeof(done));
}

void BluetoothModel::event(uint8_t code, const uint8_t *body, uint8_t length)
{
    if (sizeof(_out) - _outLength < size_t(3) + length) {
        _dropped++;
        return;
    }
    uint8_t *to = _out + _outLength;
    to[0] = kEvent;
    to[1] = code;
    to[2] = length;
    memcpy(to + 3, body, length);
    _outLength += size_t(3) + length;
}

void BluetoothModel::command(uint16_t number, const uint8_t *parameters, uint8_t length)
{
    if (number == 0x0c35 && length >= 1 && length == 1 + 4 * parameters[0]) {
        return; // one of these follows every packet of data
    }
    if (_vendor && startCommand(number, parameters, length)) {
        return;
    }
    const Known *known = find(number);
    uint8_t status = known == nullptr ? kUnknownCommand : known->takes != length ? kBadParameters : 0;
    if (number == 0x0c35 || (number == 0x1004 && status == 0 && parameters[0] > 2)) { // of 0x0c35, only wrong ones come this far
        status = kBadParameters;
    }
    if (_seen != nullptr) {
        _seen(_context, number, parameters, length, status);
    }

    if (number == 0x0401 && status == 0) {
        const uint8_t accepted[] = { 0, 1, 0x01, 0x04 }, over[] = { 0 };
        event(kCommandStatus, accepted, sizeof(accepted));
        event(kInquiryComplete, over, sizeof(over));
        return;
    }

    uint8_t answer[4 + 248] = { 1, uint8_t(number), uint8_t(number >> 8), status };
    uint8_t *const out = answer + 4;
    if (status != 0) {
        event(kCommandComplete, answer, 4);
        return;
    }
    static const uint8_t kFeatures[8] = { 0xbf, 0xfe, 0xcf, 0xfe, 0xdb, 0xff, 0x7b, 0x87 };
    switch (number) {
    case 0x0c03:
        _outLength = 0;
        break;
    case 0x1001: { // version, revision, link manager's version, maker (Broadcom, then Cypress), sub-version, as logs of this chip have them
        const uint8_t rom[8] = { 8, 0, 0, 8, 0x0f, 0, 0x19, 0x61 }, patched[8] = { 9, 0x7e, 0x01, 9, 0x31, 0x01, 0x19, 0x61 };
        memcpy(out, _patched ? patched : rom, sizeof(rom));
        break;
    }
    case 0x1002:
        for (const Known &each : kKnown) {
            if (each.byte != kVendor) {
                out[each.byte] |= uint8_t(1 << each.bit);
            }
        }
        break;
    case 0x1003:
        memcpy(out, kFeatures, sizeof(kFeatures));
        break;
    case 0x1004:
        out[0] = parameters[0];
        out[1] = 2;
        if (parameters[0] == 0) {
            memcpy(out + 2, kFeatures, sizeof(kFeatures));
        }
        break;
    case 0x1005: { // data 1021 bytes, voice 64, 8 packets and 1
        const uint8_t sizes[7] = { 0xfd, 0x03, 64, 8, 0, 1, 0 };
        memcpy(out, sizes, sizeof(sizes));
        break;
    }
    case 0x1009:
        memcpy(out, _address, sizeof(_address));
        break;
    case 0x0c0d: // no keys, and room for some
        out[0] = 16;
        break;
    case 0x2002: // 251 bytes, 8 packets
        out[0] = 251;
        out[2] = 8;
        break;
    case 0x2003:
        out[0] = 0x3f; // those of 4.2 up to the longer packets
        break;
    case 0x200f:
    case 0x202a:
        out[0] = 16;
        break;
    case 0x2018:
        for (int i = 0; i < 8; i++) {
            out[i] = _random = uint8_t(_random * 5 + 17); // not random, and nothing here is secret
        }
        break;
    case 0x201c:
        memset(out, 0xff, 5);
        out[5] = 0x03;
        break;
    case 0x2023:
        out[0] = 27;
        out[2] = 0x48;
        out[3] = 0x01;
        break;
    case 0x202f: { // 251 bytes in 2120 us, both ways
        const uint8_t longest[8] = { 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08 };
        memcpy(out, longest, sizeof(longest));
        break;
    }
    case 0xfc1c: memcpy(_voice, parameters, sizeof(_voice)); break;
    case 0xfc1d: memcpy(out, _voice, sizeof(_voice)); break;
    case 0xfc27: memcpy(_sleep, parameters, sizeof(_sleep)); break;
    case 0xfc28: memcpy(out, _sleep, sizeof(_sleep)); break;
    case 0xfc79: { // chip, target, build base, build number
        const uint8_t build[6] = { _id, 0xfe, 0xff, 0xff, 0x7e, 0x01 }; // as the real one, with its patches (seen on a Pi 5)
        memcpy(out, build, sizeof(build));
        break;
    }
    default:
        break; // zeros
    }
    event(kCommandComplete, answer, uint8_t(4 + known->answers));
}
