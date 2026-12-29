// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Chip.cpp
//  Tests
//

#include "Board.hpp"

#include <algorithm>

namespace {

constexpr uint32_t kTable = 0x18109000;
constexpr uint32_t kARM = 0x18002000, kARMWrapper = 0x18102000, kRadioWrapper = 0x18101000, kSDIO = 0x18005000;
constexpr uint32_t kShared = 0x00201000, kConsole = 0x00202000, kConsoleText = 0x00203000;
constexpr uint32_t kEmpty = 0xdeadbeef;
// Of a command, with its header. Written out here, so that a wrong number in the driver fails: the real chip answered 1556 bytes and never 1880, brcmfmac sends 1518 at most
constexpr size_t kMostAnswered = 1556, kMostFromHost = 1518;

void component(std::vector<uint32_t> &table, uint32_t part, uint32_t revision, uint32_t masters, uint32_t masterWrappers,
    uint32_t slaveWrappers, std::initializer_list<uint32_t> rest)
{
    table.push_back(0x4bfu << 20 | part << 8 | 1);
    table.push_back(revision << 24 | slaveWrappers << 19 | masterWrappers << 14 | 1 << 9 | masters << 4 | 1);
    table.insert(table.end(), rest);
}

void append(Data &to, std::initializer_list<uint32_t> words)
{
    for (const uint32_t w : words) {
        for (unsigned i = 0; i < 4; i++) {
            to.push_back(uint8_t(w >> 8 * i));
        }
    }
}

} // namespace

Chip::Chip(uint32_t id, Fault fault)
    : _fault(fault), _id(id), _ram(kRAMBytes / 4, kEmpty),
      _other{ { kARMWrapper + 0x408, 1 }, { kARMWrapper + 0x800, 0 }, { kRadioWrapper + 0x408, 1 }, { kRadioWrapper + 0x800, 0 } }
{
    // Chipcommon, with a 64-bit address and a region that states its size, also in 64 bits; then one without a wrapper, as the power unit is
    component(_table, 0x800, 54, 0, 0, 1, { 0x18000005, 0x2000000d, 0, 0x08000035, 0x00100008, 0, 0x18100085 });
    component(_table, 0x827, 24, 0, 0, 0, { 0x18012005 });
    if (fault != Fault::noRadio) {
        component(_table, 0x812, 50, 1, 1, 0, { 0x00000103, 0x18001005, kRadioWrapper | 0xc5 });
    }
    // Two master ports and both kinds of wrapper: the master's counts. Also three regions that must not be taken for registers, and whose
    // upper halves look like addresses: one is at 64 bits, one large, one of a size of its own.
    component(_table, 0x83e, 10, 2, 1, 1,
        { 0x00000203, 0x00000213, 0x0000002d, 0x1810b0c5, 0x00198025, 0x19000035, 0x00100008, 0x1810c0c5, 0x18002005, 0x1810a085,
            kARMWrapper | 0xc5 });
    component(_table, 0x829, 21, 1, 1, 0, { 0x00000303, 0x18005005, 0x18105000 | 0xc5 });
    component(_table, 0x829, 1, 1, 1, 0, { 0x00000303, 0x18007005, 0x18107000 | 0xc5 }); // a second one does not replace the first
    if (fault != Fault::endlessTable) {
        _table.push_back(0xf);
    }
}

Data Chip::ram(uint32_t address, size_t length) const
{
    require(address % 4 == 0 && address >= kRAM && address - kRAM + length <= kRAMBytes, "a look beside the memory");
    Data out;
    for (size_t i = (address - kRAM) / 4; out.size() < length; i++) {
        append(out, { _ram[i] });
    }
    out.resize(length);
    return out;
}

void Chip::poke(uint32_t address, uint32_t value)
{
    if (address >= kRAM && address < kRAM + kRAMBytes) {
        _ram[(address - kRAM) / 4] = value;
    } else {
        _other[address] = value;
    }
}

bool Chip::halted() const
{
    return (_other.at(kARMWrapper + 0x408) & 0x20) != 0 || (_other.at(kARMWrapper + 0x800) & 1) != 0;
}

uint32_t Chip::read(uint32_t address)
{
    if (address >= kRAM && address < kRAM + kRAMBytes) {
        return _ram[(address - kRAM) / 4] ^ (_fault == Fault::badMemory && address == kRAM + 0x12340 ? 0x00010000 : 0);
    }
    if (address >= kTable && address < kTable + 0x1000) {
        return _table[(address - kTable) / 4 % _table.size()]; // past its end the table repeats
    }
    switch (address) {
    case 0: return _firstInstruction;
    case 0x18000000: return _id;
    case 0x180000fc: return kTable;
    // Four banks of 192 KiB and two of 16, one of them counted in KiB: 800 KiB
    case kARM + 0x04: return 0x24;
    case kARM + 0x44:
        require(halted(), "the memory's size is asked while the processor runs");
        require(_bank < 6, "a bank that is not there");
        return _bank < 4 ? 0x10000 | 23 : _bank == 4 ? 1 : 0x200 | 15;
    case kSDIO + 0x20:
        if (_starving && (*_starving)-- == 0) {
            _starving.reset();
            queue(1, Data(30, 0x66));
        }
        return _status;
    case kSDIO + 0x4c: return _mail;
    }
    const auto found = _other.find(address);
    return found != _other.end() ? found->second : kEmpty;
}

void Chip::write(uint32_t address, uint32_t value, uint64_t now)
{
    if (address >= kRAM && address < kRAM + kRAMBytes) {
        require(halted(), "the memory is written under a running processor");
        _ram[(address - kRAM) / 4] = value;
        return;
    }
    switch (address) {
    case 0:
        require(halted(), "the first instruction is written under a running processor");
        _firstInstruction = value;
        break;
    case kARM + 0x40: _bank = value; break;
    case kSDIO + 0x20: _status &= ~value; break;
    case kSDIO + 0x24: _mask = value; break;
    case kSDIO + 0x40:
        require(value == 2, "mail is taken with a wrong word");
        mailsTaken++;
        break;
    case kSDIO + 0x48:
        require(value == 4 << 16, "a wrong greeting");
        _greeted = true;
        break;
    case kARMWrapper + 0x800:
    case kRadioWrapper + 0x800: {
        const bool isARM = address == kARMWrapper + 0x800;
        const uint32_t control = _other[address - 0x3f8];
        require((control & 3) == 3, "a reset without a clock");
        if (isARM && _fault == Fault::armStaysInReset && value == 0) {
            return;
        }
        const uint32_t before = _other[address];
        _other[address] = value;
        if (value == 1) {
            // Before the first stop the processor runs the chip's own code, and only then is it not halted.
            require(control == (isARM ? 0x23 : 0xf) || (isARM && control == 3 && _ram[0] == kEmpty), "a reset with wrong settings");
        }
        if (isARM && before == 1 && value == 0 && (control & 0x20) == 0) {
            start(now);
        }
        break;
    }
    default: _other[address] = value;
    }
}

void Chip::start(uint64_t now)
{
    require(_firstInstruction == _ram[0], "the processor starts with something else than the firmware");
    require(_other[kRadioWrapper + 0x800] == 1 && _other[kRadioWrapper + 0x408] == 7, "the radio is not in reset, with its clock");
    require(_status == 0, "old events are left");
    require(_ram.back() >> 16 == (~_ram.back() & 0xffff), "the settings' length");
    _started = now;
    _ram.back() = kShared;
    poke(kShared, 0x103); // its version; made to say what it finds wrong, and nothing is
    poke(kShared + 20, kConsole);
    poke(kConsole + 8, kConsoleText);
    poke(kConsole + 12, 4096);
    poke(kConsole + 16, 5);
    // A ring of 4096: it goes on at 5, so what stands there is the oldest.
    std::string text;
    for (unsigned i = 0; i < 4096; i++) {
        text += i < 5 ? "\nend\n"[i] : i % 64 == 63 ? '\n' : "0123456789abcdef"[i % 16];
    }
    for (uint32_t i = 0; i < 4096; i += 4) {
        poke(kConsoleText + i, cyw::load32(reinterpret_cast<const uint8_t *>(text.data()) + i));
    }
}

bool Chip::packetsReady(uint64_t now)
{
    const bool ready = _greeted && ranFor(now, 250000) && _fault != Fault::packetsDead;
    if (ready && _mail == 0) {
        _mail = (_fault == Fault::otherProtocol ? 3 : 4) << 16 | 8;
        _status |= 0x80;
    }
    return ready;
}

bool Chip::raises() const
{
    return (_status & _mask) != 0;
}

void Chip::halt()
{
    _mail = 4 << 16 | 0x10;
    _status |= 0x80;
}

void Chip::queue(uint8_t channel, const Data &data)
{
    const uint8_t start = 12 + _toHost % 5; // the data need not follow the header at once
    const size_t length = start + data.size();
    _allowed = _fromHost + (_starving ? 0 : 2); // two more may come from the host, or none for a while
    Data frame = { uint8_t(length), uint8_t(length >> 8), uint8_t(~length), uint8_t(~length >> 8), _toHost++, channel, 0, start, pause, _allowed, 0, 0 };
    frame.resize(start, 0xee);
    frame.insert(frame.end(), data.begin(), data.end());
    _queue.push_back(frame);
    _status |= 0x40;
}

/// Asked one byte at a time.
uint16_t Chip::leftToRead()
{
    if (_draining == 0 && !_reading.empty()) {
        return uint16_t(_reading.size() - _readAt); // nobody has ended this frame yet
    }
    _draining = _draining > 256 ? _draining - 256 : _draining > 60 ? _draining - 60 : 0; // first only the upper byte counts, then only the lower
    return _draining;
}

void Chip::forget()
{
    Chip fresh(_id, _fault);
    fresh.onPacket = onPacket, fresh.onCommand = onCommand;
    *this = std::move(fresh);
}

/// If enough wait, the first frames of the queue become one, and another before it that says how long each is.
void Chip::bundle()
{
    size_t count = 0;
    while (count < _bundles && count < _queue.size() && _queue[count][5] != 0) {
        count++;
    }
    if (_inBundle || count < 2) {
        _inBundle = false;
        return;
    }
    const uint8_t start = 12 + 4 * (bundlesMade % 3), last = uint8_t(_queue[count - 1][9]);
    Data lengths, whole(start, 0xee);
    for (size_t i = 0; i < count; i++) {
        const size_t begun = i == 0 ? 0 : whole.size();
        whole.insert(whole.end(), _queue[i].begin(), _queue[i].end());
        if (i + 1 < count) {
            whole.resize((whole.size() + 31) / 32 * 32, 0xdd); // bus:txglomalign
        }
        const size_t part = whole.size() - begun;
        lengths.push_back(uint8_t(part)), lengths.push_back(uint8_t(part >> 8));
    }
    const size_t second = cyw::load16(lengths.data()); // where the second frame begins
    switch (spoil) {
    case Spoil::no: case Spoil::wrongWhole: case Spoil::unannounced: break;
    case Spoil::oddLengths: lengths.push_back(1); break;
    case Spoil::noLengths: lengths.clear(); break;
    case Spoil::tooMany: lengths.resize(2 * 33, 0x20); break;
    case Spoil::shortPart: lengths[2] = 11, lengths[3] = 0; break;
    case Spoil::tooLarge: lengths[2] = 0xff, lengths[3] = 0xff; break;
    case Spoil::wrongPart: whole[second] ^= 1; break;
    case Spoil::commandInside: whole[second + 5] = 0; break;
    }
    const auto head = [&](uint8_t *at, size_t length, uint8_t channel, uint8_t begins) {
        const uint8_t header[12] = { uint8_t(length), uint8_t(length >> 8), uint8_t(~length), uint8_t(~length >> 8), _toHost, channel, 0, begins, pause, last, 0, 0 };
        std::copy(header, header + 12, at);
    };
    head(whole.data(), spoil == Spoil::wrongWhole ? whole.size() + 600 : whole.size(), 3, start);
    Data announcement(12);
    announcement.insert(announcement.end(), lengths.begin(), lengths.end());
    head(announcement.data(), announcement.size(), 0x83, 12);
    _queue.erase(_queue.begin(), _queue.begin() + ptrdiff_t(count));
    _queue.push_front(whole);
    if (spoil != Spoil::unannounced) {
        _queue.push_front(announcement);
        _inBundle = true;
    }
    spoil = Spoil::no;
    bundlesMade++;
}

Data Chip::readPackets(size_t length)
{
    require(_draining == 0, "the last frame is not gone yet");
    if (_reading.empty()) {
        if (_queue.empty()) {
            return Data(length);
        }
        bundle();
        _reading = _queue.front();
        _queue.pop_front();
        _readAt = 0;
    }
    const size_t now = std::min(length, _reading.size() - _readAt);
    require(length - now < 512, "the next frame is run over");
    Data out(_reading.begin() + _readAt, _reading.begin() + _readAt + now);
    out.resize(length, 0xcc);
    _readAt += now;
    if (_readAt == _reading.size()) {
        _reading.clear();
    }
    return out;
}

void Chip::abort(uint8_t function)
{
    require(function == 1 || function == 2, "the wrong function is stopped");
    _aborted = _aborted || function == 2; // a frame; a transfer to the backplane that broke off leaves nothing behind
}

void Chip::endFrame(uint8_t what)
{
    require(_aborted || !_broke, "a frame ends before its command"); // one that came whole needs no abort, as with brcmfmac
    _aborted = _broke = false;
    if (what == 1) {
        _reading.clear();
        _draining = 1024;
    } else {
        require(what == 2, "a frame ends in no known way");
        _writing.clear();
    }
}

void Chip::writePackets(const Data &block, bool last)
{
    _writing.insert(_writing.end(), block.begin(), block.end());
    if (last) {
        const Data frame = std::move(_writing);
        _writing.clear();
        takeFrame(frame);
    }
}

void Chip::bring(const Data &packet)
{
    const uint8_t words = _toHost % 2;
    Data p = { 0x20, 0, 0, words };
    p.resize(4 + 4 * words, 0xdd);
    p.insert(p.end(), packet.begin(), packet.end());
    queue(2, p);
}

void Chip::takePacket(const Data &frame)
{
    const size_t length = cyw::load16(frame.data());
    require(length >= 12 + 4 + 14 && (cyw::load32(&frame[12]) & ~0x700u) == 0x20, "a packet's header");
    priority = frame[13];
    if (++_packets % 2 == 0 && !quiet) {
        queue(2, {}); // only to allow more
    }
    if (onPacket) {
        onPacket(Data(frame.begin() + 16, frame.begin() + length));
    }
}

void Chip::takeFrame(const Data &frame)
{
    const auto word = [&frame](size_t at) { return cyw::load32(&frame.at(at)); };
    const size_t length = word(0) & 0xffff;
    require(word(0) >> 16 == (~length & 0xffff), "a frame's length");
    require(length <= frame.size() && frame.size() - length < 512, "a frame's size");
    require(std::all_of(frame.begin() + length, frame.end(), [](uint8_t b) { return b == 0; }), "a frame's end is not empty");
    const bool packet = frame[5] == 2;
    require(word(4) == (_fromHost | (packet ? 0x200u : 0) | 12u << 24) && word(8) == 0, "a frame's header");
    require((_mask & 0xc0) == 0xc0, "the host does not listen"); // to frames and mail
    require(_fromHost != _allowed, "more frames than the firmware takes");
    _fromHost++;
    if (packet) {
        takePacket(frame);
        return;
    }
    commands++;
    if (commands % 7 == 0) {
        _starving = 5;
    }
    if (length - 12 > kMostAnswered) {
        return; // as the real chip: never an answer
    }
    static const char glom[] = "bus:txglom";
    if (length >= 28 + sizeof(glom) + 4 && cyw::load32(&frame[12]) == 263 && memcmp(&frame[28], glom, sizeof(glom)) == 0) {
        _bundles = cyw::load32(&frame[28 + sizeof(glom)]);
    }
    if (onCommand && _fault != Fault::silent && _fault != Fault::halts) {
        const Data answer = onCommand(Data(frame.begin() + 12, frame.begin() + length));
        queue(1, Data(90, 0x55)); // something in the way
        if (_fault == Fault::brokenFrame) {
            _queue.back()[2] ^= 1;
            _fault = Fault::none;
        }
        queue(0, answer);
        return;
    }
    const uint32_t code = word(12), size = word(16), flags = word(20);
    require((size == length - 28 || (size > length - 28 && length - 12 == kMostFromHost && flags % 65536 == 0)) && word(24) == 0,
        "a command's header");
    if (_fault == Fault::silent) {
        return;
    }
    if (_fault == Fault::halts) {
        halt();
        return;
    }
    require(code == 263 && (flags & 0xffff) == 2, "a command that the driver has no reason to give");
    const auto end = std::find(frame.begin() + 28, frame.begin() + length, 0);
    require(end != frame.begin() + length, "a name without an end");
    const std::string name(frame.begin() + 28, end);
    const bool known = name == "bus:txglom";
    if (known) {
        variables[name] = Data(end + 1, frame.begin() + length);
    }
    const auto reply = [&](uint32_t id, const Data &text) {
        Data r;
        append(r, { code, size, id << 16 | (flags & 0xffff) | (known ? 0 : 1), known ? 0 : uint32_t(-23) });
        r.insert(r.end(), text.begin(), text.end());
        return r;
    };
    // In the way: events, and the answer to a command that nobody waits for any more.
    const uint32_t id = flags >> 16;
    queue(1, Data(90, 0x55));
    queue(0, reply((id - 1) & 0xffff, { 'w', 'r', 'o', 'n', 'g' }));
    queue(2, {});
    queue(0, reply(id, Data(size)));
    if (_fault == Fault::brokenFrame && commands == 1) {
        _queue[0][2] ^= 1;
    } else if (_fault == Fault::longFrame && commands == 1) {
        const Data header = { 0, 0x40, 0xff, 0xbf };
        std::copy(header.begin(), header.end(), _queue[0].begin());
        _queue[0].resize(0x4000);
    }
}
