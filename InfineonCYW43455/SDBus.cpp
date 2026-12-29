// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDBus.cpp
//  InfineonCYW43455
//

#include "SDBus.hpp"

namespace cyw {
namespace {

// Registers, 32 bits each. A second name stands for the upper half.
constexpr uint32_t kBlocks = 0x04, kArgument = 0x08, kCommandAndMode = 0x0c, kResponse = 0x10, kData = 0x20, kPresent = 0x24, kControl1AndPower = 0x28,
    kClock = 0x2c, kStatus = 0x30, kStatusEnable = 0x34, kSignalEnable = 0x38, kControl2 = 0x3c, kCapabilities = 0x40;
constexpr uint32_t kBoardControl = 0x400, kBoardPins = 0x444; ///< Broadcom's own

constexpr uint32_t kCommandInhibit = 1, kDataInhibit = 2;                                              // kPresent
constexpr uint32_t kFourLines = 1 << 1, kHighSpeed = 1 << 2, kVoltage33 = 0xe << 8, kPowerOn = 1 << 8; // kControl1AndPower
constexpr uint32_t kInternalClock = 1, kClockStable = 2, kCardClock = 4, kLongestTimeout = 0xe << 16, kTimeoutMask = 0xf << 16; // kClock
constexpr uint32_t kResetAll = 1, kResetCommand = 2, kResetData = 4;                                   // kClock, from bit 24 on
constexpr uint32_t kCommandDone = 1, kTransferDone = 2, kRoom = 0x10, kDataThere = 0x20;               // kStatus
constexpr uint32_t kCommandErrors = 0xfu << 16, kDataTimeout = 1u << 20, kAllErrors = 0xffffu << 16;
constexpr uint32_t kCountBlocks = 1 << 1, kReads = 1 << 4, kSeveralBlocks = 1 << 5;                    // mode

constexpr uint8_t kByteCommand = 52, kDataCommand = 53;
constexpr uint32_t kIOAbort = 0x06; ///< in function 0: a function's number written there ends its transfer
/// Error, wrong function, wrong address. Bits 15 and 14 speak of the command before, so they do not make this one fail.
constexpr uint32_t kRefused = 0x0b00;

// Limits of time, in microseconds.
constexpr uint64_t kKeen = 100;             ///< so long it asks without a pause: a command takes a few, 2 KiB at 25 MB/s 82
constexpr uint64_t kSpin = 30000;           ///< so long the processor waits; 511 blocks of 512 take 21 ms at 25 MHz on four lines. Then the thread sleeps
constexpr uint64_t kHostLimit = 100000;     ///< for what the host does by itself, or in the time of one command
constexpr uint64_t kCardLimit = 1000000;    ///< for a card that is busy, and for each block
constexpr uint64_t kSlowestByte = 20;       ///< at 400 kHz on one line
constexpr uint64_t kLongestSleep = 2000;    ///< before it looks for itself: so much a lost interrupt costs at most. 511 blocks of 512 take 5 ms at 50 MB/s

/// Asks `done` until it is so. It is asked once more after the limit, for a thread that was not running for a while.
template <class Done> bool waitFor(Platform &platform, uint64_t limit, Done done)
{
    if (done()) return true;
    const uint64_t start = platform.now();
    for (;;) {
        const uint64_t passed = platform.now() - start;
        if (passed >= kKeen) platform.delay(passed < kSpin ? 1 : 1000);
        if (done()) return true;
        if (passed >= limit) return false;
    }
}

bool goodPlace(uint8_t function, uint32_t address) { return function < 8 && address < 0x20000; }
uint32_t place(uint8_t function, uint32_t address) { return uint32_t(function) << 28 | address << 9; }

} // namespace

// MARK: The host

IOReturn SDBus::reset()
{
    _running = _stuck = false;
    _platform.write(kSignalEnable, 0);

    // The board: no card-detect line, so say that a card is in; and the pins of a card.
    _platform.write(kBoardControl, (_platform.read(kBoardControl) & ~(1u << 30)) | 1u << 31);
    _platform.write(kBoardPins, (_platform.read(kBoardPins) & ~3u) | 2);

    if (!resetLines(kResetAll)) {
        PiError("the SD host stays in reset (0x%08x)", _platform.read(kClock));
        return kIOReturnNotResponding;
    }
    const uint32_t blockCode = _platform.read(kCapabilities) >> 16 & 3;
    _largestBlock = blockCode < 3 ? uint16_t(512 << blockCode) : 512;

    _platform.write(kControl2, 0);
    _platform.write(kStatusEnable, kStatuses);
    _platform.write(kControl1AndPower, kVoltage33);
    _platform.write(kControl1AndPower, kVoltage33 | kPowerOn);
    _platform.delay(10000); // until the voltage is there
    _platform.write(kClock, kLongestTimeout);
    const IOReturn result = startClock(400000);
    if (result != kIOReturnSuccess) return result;
    _platform.delay(2000);  // the card wants 1 ms and 74 clocks before its first command
    return kIOReturnSuccess;
}

void SDBus::stopClock()
{
    _platform.write(kSignalEnable, 0);
    _platform.write(kClock, _platform.read(kClock) & kTimeoutMask);
}

IOReturn SDBus::setClock(uint32_t hz)
{
    // The clock must not change under a command. If one still runs there, nobody waits for it any more.
    if (!waitFor(_platform, kHostLimit, [this] { return !(_platform.read(kPresent) & (kCommandInhibit | kDataInhibit)); })) resetLines(kResetCommand | kResetData);
    return startClock(hz);
}

IOReturn SDBus::startClock(uint32_t hz)
{
    const uint32_t mhz = _platform.read(kCapabilities) >> 8 & 0xff, base = (mhz ? mhz : 200) * 1000000;
    // The card gets base / 2n, or the base itself for n = 0. Rounded up, so that the clock is never above the wish.
    uint32_t n = 0;
    if (hz < base) {
        const uint64_t twice = uint64_t(hz) * 2;
        if (twice * 1023 < base) return kIOReturnBadArgument; // slower than the host can
        n = uint32_t((base + twice - 1) / twice);
    }
    const uint32_t timeout = _platform.read(kClock) & kTimeoutMask, clock = timeout | (n & 0xff) << 8 | (n >> 8) << 6 | kInternalClock;

    _platform.write(kClock, _platform.read(kClock) & ~(kCardClock | 0xff000000));
    _platform.write(kClock, clock);
    if (!waitFor(_platform, kHostLimit, [this] { return (_platform.read(kClock) & kClockStable) != 0; })) {
        PiError("the SD host's clock does not become stable (0x%08x)", _platform.read(kClock));
        return kIOReturnNotReady;
    }
    _platform.write(kClock, clock | kClockStable | kCardClock);
    return kIOReturnSuccess;
}

void SDBus::setFourLines() { _platform.write(kControl1AndPower, _platform.read(kControl1AndPower) | kFourLines); }

IOReturn SDBus::setHighSpeed()
{
    // The card must not see the change of the edges, so its clock stands meanwhile.
    _platform.write(kClock, _platform.read(kClock) & ~(kCardClock | 0xff000000));
    _platform.write(kControl1AndPower, _platform.read(kControl1AndPower) | kHighSpeed);
    return setClock(50000000);
}

bool SDBus::resetLines(uint32_t which)
{
    const uint32_t keep = which == kResetAll ? 0 : _platform.read(kClock) & 0x00ffffff;
    _platform.write(kClock, keep | which << 24);
    _stuck = !waitFor(_platform, kHostLimit, [this, which] { return !(_platform.read(kClock) & which << 24); });
    return !_stuck;
}

// MARK: Commands

/// The command and its answer. Not the data, nor the end of busy. Logs nothing.
IOReturn SDBus::send(const Request &request, uint32_t *response)
{
    if (_stuck && !resetLines(kResetCommand | kResetData)) { _said = _platform.read(kClock); return kIOReturnNotResponding; }

    const uint32_t inhibit = kCommandInhibit | (request.usesDataLines() ? kDataInhibit : 0);
    if (!waitFor(_platform, kHostLimit, [this, inhibit] { return !((_said = _platform.read(kPresent)) & inhibit); })) return kIOReturnBusy;

    // A command without data can go while a transfer runs, whose statuses it must not take away.
    const uint32_t errors = request.usesDataLines() ? kAllErrors : kCommandErrors;
    _platform.write(kStatus, request.usesDataLines() ? kStatuses : kCommandErrors | kCommandDone);
    if (request.blocks) _platform.write(kBlocks, request.blocks);
    _platform.write(kArgument, request.argument);

    // The length of the answer, with a check of its CRC and of its index; data follow.
    constexpr uint32_t answers[] = { 0x00, 0x02, 0x1a, 0x1b };
    const uint32_t flags = answers[uint8_t(request.reply)] | (request.blocks ? 0x20 : 0);
    _platform.write(kCommandAndMode, uint32_t(request.index) << 24 | flags << 16 | request.mode); // this starts it

    const IOReturn result = await(kCommandDone, errors, kHostLimit);
    if (result != kIOReturnSuccess) return result;
    if (request.reply == Reply::none) return kIOReturnSuccess;
    const uint32_t answer = _platform.read(kResponse);
    if ((request.index == kByteCommand || request.index == kDataCommand) && answer & kRefused) { _said = answer; return kIOReturnDeviceError; }
    if (response) *response = answer;
    return kIOReturnSuccess;
}

/// Waits for one of the `wanted` statuses. Those that come once for each block it takes away; send() does it for the others.
IOReturn SDBus::await(uint32_t wanted, uint32_t errors, uint64_t limit)
{
    if (!waitFor(_platform, limit, [this, wanted, errors] { return ((_said = _platform.read(kStatus)) & (wanted | errors)) != 0; })) return kIOReturnTimeout;
    const IOReturn result = judge(wanted, errors);
    if (result == kIOReturnSuccess && wanted & (kRoom | kDataThere)) _platform.write(kStatus, wanted);
    return result;
}

/// What the status in _said means, in which something wanted or an error is set.
IOReturn SDBus::judge(uint32_t wanted, uint32_t errors) const
{
    if (_said & wanted & kTransferDone) errors &= ~kDataTimeout; // it was done in the last moment
    return _said & errors ? kIOReturnIOError : kIOReturnSuccess;
}

/// As await() for the end of a transfer, but asleep. Only the status says that it has ended: an interrupt may be left over from the transfer before, come late or not at all.
IOReturn SDBus::sleepUntilEnd(uint64_t limit)
{
    constexpr uint32_t ends = kTransferDone | (kAllErrors & kStatuses);
    const auto ended = [this] { return ((_said = _platform.read(kStatus)) & ends) != 0; };
    if (ended()) return judge(kTransferDone, kAllErrors);

    const uint64_t start = _platform.now();
    for (bool slept = false;; slept = true) {
        // Each time anew: the interrupt that woke us may have been an old one, and with it the driver has switched off what we wait for.
        _platform.expectInterrupt(ends);
        if (ended()) break; // before the call, so perhaps nobody would tell us
        const uint64_t passed = _platform.now() - start;
        if (passed >= limit) return kIOReturnTimeout;
        if (!slept) sleeps++;
        const uint64_t left = limit - passed;
        const bool told = _platform.sleepUntilInterrupt(uint32_t(left < kLongestSleep ? left : kLongestSleep));
        if (ended()) {
            if (!told) missedEnds++;
            break;
        }
    }
    return judge(kTransferDone, kAllErrors);
}

/// Tells of the failure, then makes host and card ready for the next command.
IOReturn SDBus::failed(IOReturn result, const Request &request)
{
    if (!_quiet) {
        const bool wire = result == kIOReturnIOError || result == kIOReturnTimeout || result == kIOReturnBusy;
        if (wire) wireErrors++;
        PiError("SD command %u (0x%08x) failed: %s 0x%08x", request.index, request.argument,
            result == kIOReturnIOError ? "the host reports an error, status" :
            result == kIOReturnTimeout ? "the host reports nothing, status" :
            result == kIOReturnBusy ? "the host is busy, state" :
            result == kIOReturnDeviceError ? "the card refused, answer" : "the host's lines stay in reset, clock", _said);
    }
    if (result == kIOReturnNotResponding || (result == kIOReturnDeviceError && !request.blocks)) return result;
    _platform.write(kStatus, request.usesDataLines() ? kStatuses : kCommandErrors | kCommandDone); // a transfer that still runs must not take the error for its own
    resetLines(request.usesDataLines() ? kResetCommand | kResetData : kResetCommand);

    // The host has forgotten the transfer, but the card may still be in it.
    const uint32_t function = request.argument >> 28 & 7;
    if (request.blocks && function && (result == kIOReturnIOError || result == kIOReturnTimeout)) {
        Request abort;
        abort.index = kByteCommand; abort.reply = Reply::normal; abort.argument = 1u << 31 | place(0, kIOAbort) | function;
        const IOReturn aborted = send(abort, nullptr);
        if (aborted != kIOReturnSuccess && aborted != kIOReturnDeviceError) resetLines(kResetCommand);
    }
    return result;
}

IOReturn SDBus::command(uint8_t index, uint32_t argument, Reply reply, uint32_t *response)
{
    if (index > 63 || index == kDataCommand || (_running && reply == Reply::busy)) return kIOReturnBadArgument;
    Request request;
    request.index = index; request.reply = reply; request.argument = argument;
    uint32_t answer = 0;
    IOReturn result = send(request, &answer);
    if (result == kIOReturnSuccess && reply == Reply::busy) result = await(kTransferDone, kAllErrors, kCardLimit);
    if (result != kIOReturnSuccess) return failed(result, request);
    if (response) *response = answer;
    return kIOReturnSuccess;
}

IOReturn SDBus::readByte(uint8_t function, uint32_t address, uint8_t &value)
{
    if (!goodPlace(function, address)) return kIOReturnBadArgument;
    uint32_t answer;
    const IOReturn result = command(kByteCommand, place(function, address), Reply::normal, &answer);
    if (result == kIOReturnSuccess) value = uint8_t(answer);
    return result;
}

IOReturn SDBus::writeByte(uint8_t function, uint32_t address, uint8_t value)
{
    if (!goodPlace(function, address)) return kIOReturnBadArgument;
    return command(kByteCommand, 1u << 31 | place(function, address) | value, Reply::normal);
}

// MARK: Data

IOReturn SDBus::beginTransfer(Direction direction, uint8_t function, uint32_t address, bool rising, uint16_t blockSize, size_t length, uint32_t mode)
{
    const bool writes = direction == Direction::write;
    if (_running || !goodPlace(function, address) || !length || !blockSize || blockSize > _largestBlock) return kIOReturnBadArgument;
    if (mode > 0xffff || (writes && mode & kReads)) return kIOReturnBadArgument;
    const bool whole = length >= blockSize;
    const size_t count = whole ? length / blockSize : length; // of blocks, or of bytes
    if (whole ? length % blockSize != 0 || count > 511 : length > 512) return kIOReturnBadArgument;
    if (rising && length > 0x20000 - address) return kIOReturnBadArgument;

    _transfer.index = kDataCommand;
    _transfer.reply = Reply::normal;
    _transfer.argument = uint32_t(writes) << 31 | uint32_t(whole) << 27 | uint32_t(rising) << 26 | place(function, address) | (uint32_t(count) & 0x1ff); // 512 bytes are 0
    _transfer.blocks = whole ? uint32_t(count) << 16 | blockSize : 1u << 16 | uint32_t(length);
    _transfer.mode = mode | (writes ? 0 : kReads) | (whole && count > 1 ? kSeveralBlocks | kCountBlocks : 0);
    _length = length;
    _byHand = false;

    const IOReturn result = send(_transfer, nullptr);
    if (result != kIOReturnSuccess) return failed(result, _transfer);
    _running = true;
    return kIOReturnSuccess;
}

IOReturn SDBus::endTransfer()
{
    if (!_running) return kIOReturnBadArgument;
    const uint64_t limit = kCardLimit + _length * kSlowestByte;
    const IOReturn result = !_byHand && _length >= sleepsFrom ? sleepUntilEnd(limit) : await(kTransferDone, kAllErrors, limit);
    _running = false;
    return result == kIOReturnSuccess ? result : failed(result, _transfer);
}

IOReturn SDBus::read(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, uint8_t *data, size_t length)
{
    IOReturn result = beginTransfer(Direction::read, function, address, rising, blockSize, length, 0);
    if (result != kIOReturnSuccess) return result;
    _byHand = true;
    while (length) {
        result = await(kDataThere, kAllErrors, kCardLimit);
        if (result != kIOReturnSuccess) { _running = false; return failed(result, _transfer); }
        for (size_t left = length < blockSize ? length : blockSize; left;) {
            const uint32_t word = _platform.read(kData); // the first byte is the lowest
            const size_t n = left < 4 ? left : 4;
            if (n == 4) memcpy(data, &word, 4); // a single instruction, not a call
            else memcpy(data, &word, n);
            data += n; left -= n; length -= n;
        }
    }
    return endTransfer();
}

IOReturn SDBus::write(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, const uint8_t *data, size_t length)
{
    IOReturn result = beginTransfer(Direction::write, function, address, rising, blockSize, length, 0);
    if (result != kIOReturnSuccess) return result;
    _byHand = true;
    while (length) {
        result = await(kRoom, kAllErrors, kCardLimit);
        if (result != kIOReturnSuccess) { _running = false; return failed(result, _transfer); }
        for (size_t left = length < blockSize ? length : blockSize; left;) {
            uint32_t word = 0;
            const size_t n = left < 4 ? left : 4;
            if (n == 4) memcpy(&word, data, 4);
            else memcpy(&word, data, n);
            _platform.write(kData, word);
            data += n; left -= n; length -= n;
        }
    }
    return endTransfer();
}

} // namespace cyw
