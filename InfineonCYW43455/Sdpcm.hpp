// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Sdpcm.hpp
//  InfineonCYW43455
//
//  Frames to and from the running firmware: SDPCM, and BCDC in front of commands and packets.
//

// Frames to and from the running firmware, over function 2 of the SDIO card.

#ifndef Sdpcm_hpp
#define Sdpcm_hpp

#include "Backplane.hpp"
#include "Crypto.hpp"

namespace cyw {

struct FrameBuffers {
    alignas(Platform::kCacheLine) uint8_t receive[65536]; ///< the host's DMA moves less than that in one command
    alignas(Platform::kCacheLine) uint8_t send[2560];     ///< whole blocks
    alignas(Platform::kCacheLine) uint32_t table[Platform::kCacheLine / 4]; ///< for the host's DMA: what goes where
};

/// A frame in the receive buffer. Its content goes from `start` to `end`.
struct Frame {
    enum Channel : uint8_t { command = 0, event = 1, data = 2 };
    uint8_t channel = 0;
    size_t start = 0;
    size_t end = 0;
};

/// One caller at a time.
class Sdpcm {
public:
    explicit Sdpcm(Backplane &backplane);
    void setBuffers(FrameBuffers *buffers); ///< before anything else
    FrameBuffers &buffers();

    IOReturn reset(uint32_t registers);
    IOReturn greet();
    IOReturn listen();

    IOReturn receive(Frame &frame, bool &got);
    bool dropped() const;
    bool spoke() const;
    bool lostAnswer = false;

    IOReturn set(const char *name, const uint8_t *value, size_t length);
    IOReturn sendCommand(const uint8_t *bcdc, size_t length);
    IOReturn sendPacket(const uint8_t *packet, size_t length, uint8_t priority);
    bool room() const;

    volatile bool heeds = false;

    uint32_t pauses = 0, pauseSignals = 0, pausedKinds = 0, turnedAway = 0, silentPauses = 0;
    uint32_t bundles = 0, bundled = 0, mostBundled = 0, brokenBundles = 0;
    uint32_t mostRoom = 0;

private:
    static constexpr size_t kBundleLimit = 32;

    /// What is left to do about a frame that did not go through as it should.
    enum class Broken : uint8_t {
        no,
        maybe,     ///< the command was fine, the content was not: the chip's count says whether something is left
        yes,       ///< it has to be terminated
        uncertain, ///< the command to terminate failed, but may have arrived
        leaving,   ///< terminated; the chip still has to let go of it
    };
    /// Whether something was lost just before. Then the body of a bundle may come without its announcement.
    enum class Loss : uint8_t { none, frame, bundle };
    struct Way; ///< the registers of one direction
    struct Place {
        uint16_t start, end;
        uint8_t channel;
    };

    IOReturn writeRegister(uint32_t offset, uint32_t value);
    IOReturn look();
    IOReturn readMail();

    IOReturn fetch(Frame &frame, bool &got);
    IOReturn openBundle(size_t length, Frame &frame, bool &got);
    bool unpack(const uint16_t *sizes, size_t count, size_t total);
    IOReturn badBundle(Broken rest, const char *what, size_t number);
    void hand(Frame &frame);
    void takeWindow(const uint8_t *header);

    IOReturn cutOff(IOReturn why, Loss loss);
    IOReturn discard(Broken rest, Loss loss);
    IOReturn mend(Broken &frame, const Way &way, uint32_t &errors);
    IOReturn waitGone(const Way &way, uint32_t patience, uint32_t &errors, uint32_t &left);

    uint8_t credit() const;
    bool pausing() const;
    IOReturn send(uint8_t channel, size_t length);
    IOReturn sendSetting(uint16_t number, const char *name, size_t nameLength, const uint8_t *value, size_t length);

    Backplane &_backplane;
    FrameBuffers *_buffers = nullptr;
    uint32_t _registers = 0;
    IOReturn _ended = kIOReturnSuccess; ///< why there is nothing more to expect from this firmware

    uint32_t _errors = 0; ///< in a row, while receiving
    bool _spoke = false;
    bool _mail = false;    ///< the mailbox is still to be read, or to be acknowledged
    bool _waiting = false; ///< frames may wait: until the chip answers with an empty header
    size_t _nextLength = 0; ///< what the last frame said about the next one; 0: nothing
    Loss _loss = Loss::none;

    bool _abort = false; ///< the card still has to be told that a transfer of function 2 is over
    Broken _brokenRead = Broken::no;
    Broken _brokenWrite = Broken::no;

    Place _places[kBundleLimit] = {};
    size_t _placed = 0, _handed = 0;

    uint8_t _sequence = 0; ///< of our next frame
    uint8_t _window = 0;   ///< the first number that the firmware does not take yet
    uint16_t _number = 0;  ///< of the last command of `set`
    uint8_t _wish = 0;     ///< the kinds of packets that should wait, as the last frame said
    uint64_t _wishedAt = 0;
};

} // namespace cyw


#endif /* Sdpcm_hpp */
