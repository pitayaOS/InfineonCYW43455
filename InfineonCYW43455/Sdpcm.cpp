// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Sdpcm.cpp
//  InfineonCYW43455
//
//  Facts and what needs what before it: Linux's brcmfmac (ISC), OpenBSD's bwfm (ISC); see CREDITS.md.
//

#include "Sdpcm.hpp"

namespace cyw {

namespace {

// The SDIO core's registers, from where `reset` was told that they are.
constexpr uint32_t kStatus = 0x20;
constexpr uint32_t kInterruptMask = 0x24;
constexpr uint32_t kToFirmware = 0x40;
constexpr uint32_t kToFirmwareData = 0x48;
constexpr uint32_t kToHostData = 0x4c;

constexpr uint32_t kFlowControl = 1u << 4 | 1u << 5; ///< its state, and that it changed
constexpr uint32_t kFrameWaits = 1u << 6;
constexpr uint32_t kMailWaits = 1u << 7;
constexpr uint32_t kListened = kFrameWaits | kMailWaits;

constexpr uint32_t kMailRead = 1u << 1; ///< to the firmware

constexpr uint32_t kMailFramesAgain = 1u << 0;
constexpr uint32_t kMailReady = 1u << 1 | 1u << 3; ///< the device, the firmware: with either comes the version
constexpr uint32_t kMailStopped = 1u << 4;

constexpr uint32_t kProtocol = 4;

// The card's own registers.
constexpr uint32_t kCardAbort = 0x06; ///< in function 0; takes the number of the function
constexpr uint8_t kFrameFunction = 2;
constexpr uint32_t kFrameControl = 0x1000d; ///< in function 1

// A frame: length, its complement, then sequence, channel, length of the next one, offset of the content, wish, window, two bytes of nothing.
constexpr size_t kFrameHeader = 12;
constexpr uint8_t kChannelMask = 0x0f;
constexpr uint8_t kBundleChannel = 3;
constexpr uint8_t kAnnouncement = 0x80;
constexpr size_t kNextUnit = 16;
constexpr size_t kNextLimit = 2048;

constexpr uint8_t kSaneWindow = 0x40;
constexpr uint8_t kWindowInstead = 2;
constexpr uint8_t kFirstSequence = 255;
constexpr uint8_t kFirstWindow = 4;

constexpr size_t kBlock = 512;
constexpr size_t kCommandLimit = 65536 - kBlock;
constexpr size_t kFirstRead = 64;

// BCDC
constexpr size_t kCommandHeader = 16;
constexpr size_t kPacketHeader = 4;
constexpr uint32_t kSetVariable = 263;
constexpr uint32_t kFlagRefused = 1u << 0;
constexpr uint32_t kFlagSet = 1u << 1;
constexpr uint8_t kPacketVersion = 2 << 4;
constexpr size_t kSettingLimit = 1518;

constexpr size_t kEthernetHeader = 14;
constexpr size_t kPacketFrameLimit = 2048;
constexpr size_t kCommandRoom = sizeof(FrameBuffers::send) - kFrameHeader;

constexpr uint32_t kErrorLimit = 8;
constexpr unsigned kTries = 3;

// Microseconds
constexpr uint64_t kPauseLimit = 20000;
constexpr uint64_t kAnswerLimit = 2500000;
constexpr uint64_t kAnswerSoon = 5000;
constexpr uint32_t kShortWait = 100;
constexpr uint32_t kLongWait = 1000;
constexpr uint32_t kLetGoLimit = 100000;
constexpr uint32_t kDoubtLimit = 2000;
constexpr uint32_t kHintLimit = 500;
constexpr unsigned kLooksAtOnce = 8;

uint16_t get16(const uint8_t *at) {
    return static_cast<uint16_t>(at[0] | at[1] << 8);
}

uint32_t get32(const uint8_t *at) {
    return get16(at) | static_cast<uint32_t>(get16(at + 2)) << 16;
}

void put16(uint8_t *at, uint32_t value) {
    at[0] = static_cast<uint8_t>(value);
    at[1] = static_cast<uint8_t>(value >> 8);
}

void put32(uint8_t *at, uint32_t value) {
    put16(at, value);
    put16(at + 2, value >> 16);
}

constexpr size_t wholeUnits(size_t length, size_t unit) {
    return (length + unit - 1) / unit * unit;
}

/// The length of the command that moves it.
constexpr size_t transfer(size_t length) {
    return wholeUnits(length, length > kBlock ? kBlock : 4);
}

static_assert(transfer(kFrameHeader + kCommandRoom) <= sizeof(FrameBuffers::send));
static_assert(transfer(kPacketFrameLimit) <= sizeof(FrameBuffers::send));
static_assert(kFrameHeader + kSettingLimit <= sizeof(FrameBuffers::send));
static_assert(kCommandLimit <= sizeof(FrameBuffers::receive));

/// Length and complement belong together. All zeros do not.
bool isHeader(const uint8_t *header) {
    return (get16(header) ^ get16(header + 2)) == 0xffff;
}

bool offsetFits(const uint8_t *header) {
    return header[7] >= kFrameHeader && header[7] <= get16(header);
}

} // namespace

struct Sdpcm::Way {
    uint8_t terminate;
    uint32_t leftHigh, leftLow; ///< how many bytes the chip still has of the frame
    bool repeatable;            ///< to terminate twice hurts nobody
    const char *name;

    static const Way in, out;
};

// When the firmware sends, the next frame may be there already, and a second command would hit that one.
constinit const Sdpcm::Way Sdpcm::Way::in = {1 << 0, 0x1001c, 0x1001b, false, "from the chip"};
constinit const Sdpcm::Way Sdpcm::Way::out = {1 << 1, 0x1001a, 0x10019, true, "to the chip"};

Sdpcm::Sdpcm(Backplane &backplane) : _backplane(backplane) {}

void Sdpcm::setBuffers(FrameBuffers *buffers) {
    _buffers = buffers;
}

FrameBuffers &Sdpcm::buffers() {
    return *_buffers;
}

// MARK: - The start

IOReturn Sdpcm::reset(uint32_t registers) {
    _registers = registers;
    _ended = kIOReturnSuccess;
    _errors = 0;
    _spoke = _mail = _waiting = false;
    _nextLength = 0;
    _loss = Loss::none;
    _abort = false;
    _brokenRead = _brokenWrite = Broken::no;
    _placed = _handed = 0;
    _sequence = kFirstSequence;
    _window = static_cast<uint8_t>(kFirstSequence + kFirstWindow);
    _number = 0;
    _wish = 0;
    _wishedAt = 0;
    lostAnswer = false;

    IOReturn result = writeRegister(kInterruptMask, 0);
    if (result == kIOReturnSuccess) {
        result = writeRegister(kStatus, 0xffffffff);
    }
    return result;
}

IOReturn Sdpcm::greet() {
    return writeRegister(kToFirmwareData, kProtocol << 16);
}

IOReturn Sdpcm::listen() {
    return writeRegister(kInterruptMask, kListened);
}

/// For what may be written twice.
IOReturn Sdpcm::writeRegister(uint32_t offset, uint32_t value) {
    IOReturn result = kIOReturnSuccess;
    for (unsigned i = 0; i < kTries; i++) {
        result = _backplane.write(_registers + offset, value);
        if (result == kIOReturnSuccess) {
            break;
        }
    }
    return result;
}

// MARK: - What the chip has to tell

/// Everything that is seen here is remembered before the next command can fail.
IOReturn Sdpcm::look() {
    uint32_t status = 0;
    IOReturn result = _backplane.read(_registers + kStatus, status);
    if (result != kIOReturnSuccess) {
        _errors++;
        return result;
    }
    if (status & kFlowControl) {
        pauseSignals++;
    }
    if (status & kFrameWaits) {
        _waiting = true;
    }
    if (status & kMailWaits) {
        _mail = true;
    }
    _spoke = (status & kListened) != 0;

    const uint32_t seen = status & (kListened | kFlowControl);
    if (seen) {
        result = _backplane.write(_registers + kStatus, seen);
        if (result != kIOReturnSuccess) {
            _errors++;
            return result;
        }
    }
    _errors = 0;
    return kIOReturnSuccess;
}

IOReturn Sdpcm::readMail() {
    uint32_t mail = 0;
    IOReturn result = _backplane.read(_registers + kToHostData, mail);
    if (result != kIOReturnSuccess) {
        _errors++;
        return result;
    }
    if (mail & kMailStopped) {
        PiError("the firmware has stopped (mailbox 0x%08x)", mail);
        return _ended = kIOReturnOffline;
    }
    const uint32_t version = mail >> 16 & 0xff;
    if ((mail & kMailReady) && version != kProtocol) {
        PiError("the firmware speaks version %u of SDPCM instead of %u (mailbox 0x%08x)", version, kProtocol, mail);
        return _ended = kIOReturnUnsupportedMode;
    }
    if (mail & kMailFramesAgain) {
        _waiting = true;
    }
    // Until this has arrived the firmware may keep back what it has to say next. If it fails, all is done once more: the mailbox may hold something new by then.
    result = _backplane.write(_registers + kToFirmware, kMailRead);
    if (result != kIOReturnSuccess) {
        _errors++;
        return result;
    }
    _mail = false;
    return kIOReturnSuccess;
}

// MARK: - Receiving

IOReturn Sdpcm::receive(Frame &frame, bool &got) {
    frame = Frame();
    got = false;
    _spoke = false;
    if (_ended != kIOReturnSuccess) {
        return _ended;
    }
    if (_handed < _placed) {
        hand(frame);
        got = true;
        return kIOReturnSuccess;
    }

    IOReturn result = kIOReturnSuccess;
    if (_abort || _brokenRead != Broken::no) {
        result = mend(_brokenRead, Way::in, _errors);
    }
    // What is known already comes before another look: a look that goes well would hide that all the rest fails.
    if (result == kIOReturnSuccess && _mail) {
        result = readMail();
    }
    if (result == kIOReturnSuccess && !_waiting) {
        result = look();
        if (result == kIOReturnSuccess && _mail) {
            result = readMail();
        }
    }
    // Only an empty header shows that nothing is left: a frame that came between the look and its acknowledgement is not announced again.
    while (result == kIOReturnSuccess && _waiting && !got) {
        result = fetch(frame, got);
    }
    return result;
}

bool Sdpcm::dropped() const {
    return _ended == kIOReturnSuccess && _errors < kErrorLimit;
}

bool Sdpcm::spoke() const {
    return _spoke;
}

/// Success without `got`: there was none, or none for the caller; `_waiting` says whether to go on.
IOReturn Sdpcm::fetch(Frame &frame, bool &got) {
    uint8_t *const data = _buffers->receive;
    const bool announced = _nextLength != 0;
    const size_t have = announced ? transfer(_nextLength) : kFirstRead;
    _nextLength = 0;
    _placed = _handed = 0;

    IOReturn result = _backplane.readFrame(data, have);
    if (result != kIOReturnSuccess) {
        lostAnswer = true;
        return cutOff(result, Loss::frame);
    }

    const size_t length = get16(data);
    if (length == 0 && get16(data + 2) == 0) {
        // If the last frame promised one, the promise was wrong; ask without it before giving up.
        _waiting = announced;
        return kIOReturnSuccess;
    }
    if (!isHeader(data)) {
        lostAnswer = true;
        // Twice in a row: these are the remains of something, whatever the chip's count says.
        result = discard(_loss == Loss::none ? Broken::maybe : Broken::yes, Loss::frame);
        if (result == kIOReturnInvalid) {
            PiError("no frame: %02x %02x %02x %02x %02x %02x %02x %02x", data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]);
        }
        return result;
    }

    const uint8_t channel = data[5] & kChannelMask;
    const size_t more = length > have ? transfer(length - have) : 0;
    if (length < kFrameHeader || !offsetFits(data) || more > kCommandLimit || have + more > sizeof(_buffers->receive)) {
        if (length < kFrameHeader || channel == Frame::command) {
            lostAnswer = true;
        }
        result = discard(Broken::maybe, Loss::frame);
        if (result == kIOReturnInvalid) {
            PiError("a frame of %zu bytes on channel %u whose content begins at %u", length, channel, data[7]);
        }
        return result;
    }

    takeWindow(data);
    if (channel == kBundleChannel && !(data[5] & kAnnouncement)) {
        const Loss before = _loss;
        if (before != Loss::bundle) {
            brokenBundles++;
        }
        if (before != Loss::none) {
            // Its announcement was lost, which the caller knows already.
            _brokenRead = Broken::maybe;
            _loss = Loss::none;
            return mend(_brokenRead, Way::in, _errors);
        }
        result = discard(Broken::maybe, Loss::bundle);
        if (result == kIOReturnInvalid) {
            PiError("a bundle of %zu bytes that was not announced", length);
        }
        return result;
    }

    if (more) {
        result = _backplane.readFrame(data + have, more);
        if (result != kIOReturnSuccess) {
            if (channel == Frame::command) {
                lostAnswer = true;
            }
            if (channel != kBundleChannel) {
                return cutOff(result, Loss::frame);
            }
            brokenBundles++;
            return cutOff(result, Loss::bundle);
        }
    }
    _loss = Loss::none;
    const size_t next = data[6] * kNextUnit;
    _nextLength = next <= kNextLimit ? next : 0;

    if (channel == kBundleChannel) {
        return openBundle(length, frame, got);
    }
    frame.channel = channel;
    frame.start = data[7];
    frame.end = length;
    got = true;
    _errors = 0;
    return kIOReturnSuccess;
}

/// The announcement is in the receive buffer: after the header a length for each frame.
IOReturn Sdpcm::openBundle(size_t length, Frame &frame, bool &got) {
    uint8_t *const data = _buffers->receive;
    uint16_t sizes[kBundleLimit];
    const size_t bytes = length - kFrameHeader;
    const size_t count = bytes / 2;
    if (bytes == 0 || bytes % 2 || count > kBundleLimit) {
        return badBundle(Broken::no, "bytes in its announcement", bytes);
    }
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        sizes[i] = get16(data + kFrameHeader + 2 * i);
        // The first has the header of the whole in front of its own.
        if (sizes[i] < (i ? kFrameHeader : 2 * kFrameHeader)) {
            return badBundle(Broken::no, "bytes for one frame", sizes[i]);
        }
        total += sizes[i];
    }
    total = wholeUnits(total, kBlock);
    if (total > kCommandLimit) {
        return badBundle(Broken::no, "bytes", total);
    }

    _nextLength = 0;
    const IOReturn result = _backplane.readFrame(data, total);
    if (result != kIOReturnSuccess) {
        brokenBundles++;
        return cutOff(result, Loss::bundle);
    }
    if (!isHeader(data) || !offsetFits(data) || wholeUnits(get16(data), kBlock) != total || (data[5] & kChannelMask) != kBundleChannel || (data[5] & kAnnouncement)) {
        return badBundle(Broken::maybe, "as the length of the whole", get16(data));
    }
    takeWindow(data);
    if (!unpack(sizes, count, total)) {
        return badBundle(Broken::maybe, "frames, one of them wrong", count);
    }
    const size_t next = data[6] * kNextUnit;
    _nextLength = next <= kNextLimit ? next : 0;
    _placed = count;
    bundles++;
    bundled += static_cast<uint32_t>(count);
    if (count > mostBundled) {
        mostBundled = static_cast<uint32_t>(count);
    }
    hand(frame);
    got = true;
    return kIOReturnSuccess;
}

/// Finds the frames in a bundle. Each has to stay in the place that the announcement gave it.
bool Sdpcm::unpack(const uint16_t *sizes, size_t count, size_t total) {
    const uint8_t *const data = _buffers->receive;
    size_t begin = 0;
    for (size_t i = 0; i < count; i++) {
        const size_t end = begin + sizes[i];
        const size_t at = i ? begin : data[7];
        if (end > total || at + kFrameHeader > end) {
            return false;
        }
        const uint8_t *const header = data + at;
        const uint8_t channel = header[5] & kChannelMask;
        if (!isHeader(header) || !offsetFits(header) || get16(header) > end - at || (channel != Frame::event && channel != Frame::data)) {
            return false;
        }
        _places[i].start = static_cast<uint16_t>(at + header[7]);
        _places[i].end = static_cast<uint16_t>(at + get16(header));
        _places[i].channel = channel;
        begin = end;
    }
    return true;
}

IOReturn Sdpcm::badBundle(Broken rest, const char *what, size_t number) {
    brokenBundles++;
    const IOReturn result = discard(rest, Loss::bundle);
    if (result == kIOReturnInvalid) {
        PiError("a bundle that makes no sense: %zu %s", number, what);
    }
    return result;
}

void Sdpcm::hand(Frame &frame) {
    const Place &place = _places[_handed++];
    frame.channel = place.channel;
    frame.start = place.start;
    frame.end = place.end;
    _errors = 0;
}

/// What each frame says about ours.
void Sdpcm::takeWindow(const uint8_t *header) {
    _wish = header[8];
    if (_wish) {
        _wishedAt = _backplane.platform().now();
        pauses++;
        pausedKinds |= _wish;
    }
    const uint8_t room = static_cast<uint8_t>(header[9] - _sequence);
    if (room > kSaneWindow) {
        PiDetail("the firmware takes frames up to %u, but the next is %u", header[9], _sequence);
        _window = static_cast<uint8_t>(_sequence + kWindowInstead);
        return;
    }
    _window = header[9];
    if (room > mostRoom) {
        mostRoom = room;
    }
}

// MARK: - Mending

/// A command that read a frame has failed.
IOReturn Sdpcm::cutOff(IOReturn why, Loss loss) {
    _abort = true;
    const IOReturn result = discard(Broken::yes, loss);
    return result == kIOReturnInvalid ? why : result;
}

/// Gives up a frame. `kIOReturnInvalid` if that went well.
IOReturn Sdpcm::discard(Broken rest, Loss loss) {
    _errors++;
    _loss = loss;
    _nextLength = 0;
    _brokenRead = rest;
    const IOReturn result = mend(_brokenRead, Way::in, _errors);
    return result == kIOReturnSuccess ? kIOReturnInvalid : result;
}

/// Ends a frame on the card's and on the chip's side. What does not succeed is left for the next time.
IOReturn Sdpcm::mend(Broken &frame, const Way &way, uint32_t &errors) {
    while (_abort) {
        const IOReturn result = _backplane.writeByte(0, kCardAbort, kFrameFunction);
        if (result == kIOReturnSuccess) {
            _abort = false;
        } else if (++errors >= kErrorLimit) {
            return result;
        }
    }
    while (frame != Broken::no) {
        if (frame == Broken::yes) {
            const IOReturn result = _backplane.writeByte(1, kFrameControl, way.terminate);
            if (result == kIOReturnSuccess) {
                frame = Broken::leaving;
            } else {
                if (!way.repeatable) {
                    frame = Broken::uncertain;
                }
                if (++errors >= kErrorLimit) {
                    return result;
                }
                continue;
            }
        }
        const uint32_t patience = way.repeatable ? kHintLimit : frame == Broken::leaving ? kLetGoLimit : frame == Broken::uncertain ? kDoubtLimit : 0;
        uint32_t left = 0;
        const IOReturn result = waitGone(way, patience, errors, left);
        if (result != kIOReturnSuccess) {
            return result;
        }
        if (left == 0 || (way.repeatable && frame == Broken::leaving)) { // to the chip the count is only a hint, as in brcmfmac
            frame = Broken::no;
        } else if (frame == Broken::leaving) {
            frame = Broken::yes;
            errors++;
            PiError("the chip does not let go of a broken frame %s, count 0x%04x", way.name, left);
            return kIOReturnDeviceError;
        } else {
            frame = Broken::yes;
        }
    }
    return kIOReturnSuccess;
}

/// `left`: the chip's last count, 0 if the frame is gone.
IOReturn Sdpcm::waitGone(const Way &way, uint32_t patience, uint32_t &errors, uint32_t &left) {
    Platform &platform = _backplane.platform();
    const uint64_t begin = platform.now();
    for (unsigned looks = 0;; looks++) {
        uint8_t high = 0, low = 0;
        IOReturn result = _backplane.readByte(1, way.leftHigh, high);
        if (result == kIOReturnSuccess) {
            result = _backplane.readByte(1, way.leftLow, low);
        }
        if (result != kIOReturnSuccess) {
            if (++errors >= kErrorLimit) {
                return result;
            }
            continue;
        }
        left = static_cast<uint32_t>(high << 8 | low);
        if (left == 0 || platform.now() - begin >= patience) {
            return kIOReturnSuccess;
        }
        if (looks >= kLooksAtOnce) {
            platform.delay(kLongWait);
        }
    }
}

// MARK: - Sending

uint8_t Sdpcm::credit() const {
    const uint8_t room = static_cast<uint8_t>(_window - _sequence);
    return room & 0x80 ? 0 : room;
}

bool Sdpcm::pausing() const {
    return _wish && _backplane.platform().now() - _wishedAt < kPauseLimit;
}

bool Sdpcm::room() const {
    return _ended == kIOReturnSuccess && credit() && !(heeds && pausing());
}

/// The content is in the send buffer already, behind the place for the header.
IOReturn Sdpcm::send(uint8_t channel, size_t length) {
    uint8_t *const data = _buffers->send;
    length += kFrameHeader;
    const size_t whole = transfer(length);
    memset(data, 0, kFrameHeader);
    put16(data, static_cast<uint32_t>(length));
    put16(data + 2, ~static_cast<uint32_t>(length));
    data[4] = _sequence;
    data[5] = channel;
    data[7] = kFrameHeader;
    memset(data + length, 0, whole - length);

    uint32_t errors = 0;
    IOReturn result = mend(_brokenWrite, Way::out, errors);
    for (unsigned tries = 1; result == kIOReturnSuccess; tries++) {
        result = _backplane.writeFrame(data, whole);
        if (result == kIOReturnSuccess) {
            _sequence++;
            break;
        }
        _abort = true;
        _brokenWrite = Broken::yes;
        errors++;
        const IOReturn mended = mend(_brokenWrite, Way::out, errors);
        if (mended != kIOReturnSuccess || tries < kTries) {
            result = mended;
        }
    }
    return result;
}

IOReturn Sdpcm::sendCommand(const uint8_t *bcdc, size_t length) {
    if (length < kCommandHeader || length > kCommandRoom) {
        return kIOReturnBadArgument;
    }
    if (_ended != kIOReturnSuccess) {
        return _ended;
    }
    if (!credit()) {
        return kIOReturnNoResources;
    }
    memcpy(_buffers->send + kFrameHeader, bcdc, length);
    const IOReturn result = send(Frame::command, length);
    wipe(_buffers->send, sizeof(_buffers->send));
    return result;
}

IOReturn Sdpcm::sendPacket(const uint8_t *packet, size_t length, uint8_t priority) {
    if (length < kEthernetHeader || length > kPacketFrameLimit - kFrameHeader - kPacketHeader) {
        return kIOReturnBadArgument;
    }
    if (_ended != kIOReturnSuccess) {
        return _ended;
    }
    if (!credit()) {
        return kIOReturnNoResources;
    }
    const bool isKey = packet[12] == 0x88 && packet[13] == 0x8e;
    const bool against = heeds && _wish && !isKey;
    if (against && pausing()) {
        turnedAway++;
        return kIOReturnNoResources;
    }
    uint8_t *const header = _buffers->send + kFrameHeader;
    header[0] = kPacketVersion;
    header[1] = priority & 7;
    header[2] = 0;
    header[3] = 0;
    memcpy(header + kPacketHeader, packet, length);
    const IOReturn result = send(Frame::data, kPacketHeader + length);
    if (against && result == kIOReturnSuccess) {
        silentPauses++;
    }
    return result;
}

// MARK: - Settings

IOReturn Sdpcm::sendSetting(uint16_t number, const char *name, size_t nameLength, const uint8_t *value, size_t length) {
    uint8_t *const header = _buffers->send + kFrameHeader;
    put32(header, kSetVariable);
    put32(header + 4, static_cast<uint32_t>(nameLength + length));
    put32(header + 8, static_cast<uint32_t>(number) << 16 | kFlagSet);
    put32(header + 12, 0);
    memcpy(header + kCommandHeader, name, nameLength);
    if (length) {
        memcpy(header + kCommandHeader + nameLength, value, length);
    }
    const IOReturn result = send(Frame::command, kCommandHeader + nameLength + length);
    wipe(_buffers->send, sizeof(_buffers->send));
    return result;
}

IOReturn Sdpcm::set(const char *name, const uint8_t *value, size_t length) {
    const size_t nameLength = strlen(name) + 1;
    constexpr size_t limit = kSettingLimit - kCommandHeader;
    if (nameLength > limit || length > limit - nameLength) {
        return kIOReturnBadArgument;
    }
    if (_ended != kIOReturnSuccess) {
        return _ended;
    }

    Platform &platform = _backplane.platform();
    const uint64_t begin = platform.now();
    const uint16_t number = ++_number;
    unsigned sent = 0;
    bool due = true;
    IOReturn result;
    for (;;) {
        if (due && credit()) {
            result = sendSetting(number, name, nameLength, value, length);
            if (result != kIOReturnSuccess) {
                break;
            }
            due = false;
            sent++;
            lostAnswer = false; // what was lost before was not the answer to this
        }

        Frame frame;
        bool got = false;
        result = receive(frame, got);
        if (result != kIOReturnSuccess && !dropped()) {
            break;
        }
        const uint8_t *const answer = _buffers->receive + frame.start;
        if (sent && got && frame.channel == Frame::command && frame.end - frame.start >= kCommandHeader && get32(answer + 8) >> 16 == number) {
            result = get32(answer + 8) & kFlagRefused ? kIOReturnUnsupported : kIOReturnSuccess;
            break;
        }
        // The same number again: whichever answer comes, it is to this setting.
        if (lostAnswer && sent == 1) {
            due = true;
        }

        const uint64_t waited = platform.now() - begin;
        if (waited >= kAnswerLimit) {
            PiError("no answer to the setting %s, sent %u times, room for %u frames", name, sent, credit());
            result = kIOReturnNotResponding;
            break;
        }
        if (result == kIOReturnSuccess && !got) {
            platform.delay(waited < kAnswerSoon ? kShortWait : kLongWait);
        }
    }
    lostAnswer = false; // nobody else waits for one
    return result;
}

} // namespace cyw
