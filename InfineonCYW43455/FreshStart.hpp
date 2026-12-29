// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FreshStart.hpp
//  InfineonCYW43455
//
//  A workaround for slow downloads on 5 GHz, off until somebody switches it on. After a stay on 2.4 GHz with Bluetooth on, the chip grants the next access point on 5 GHz a
//  receive window of 2 frames in place of 32, and downloads there are two to five times slower (Documents/Design.md); its firmware does so under Linux too. Only taking the
//  Wi-Fi half's power away has cured it every time, which each of our starts does: so 3 s after the link on 5 GHz that macOS ordered, the chip is given up once. The core starts
//  it anew, and macOS joins again by itself, mostly the same network (about 7 s without an answer on a Pi 5), but it may choose another one that it knows.
//  Not before the join: macOS gives a refused order up after 0.4 s, while the chip is away for more than 4 s, and goes back to 2.4 GHz.
//  It is done in the first seconds or not at all: what ran over the network before was cut by the change itself, what the user begins later is not to be cut again. Nor what goes
//  over it at that moment, as far as the amount tells. Bluetooth's half keeps its power: under Linux no keyboard lost a key meanwhile. Sound has not been
//  tried and would suffer first, so it is waited for. A change that the chip makes by itself inside a living link is left alone.
//  Whether a link may be slow is told also while the switch is off, and somebody may ask for the restart: then only the pause between two restarts counts.
//  Here is the rule. Plain C++, tested on the Mac; times come in as arguments, in microseconds. All of it within the work queue's gate.
//

#ifndef FreshStart_hpp
#define FreshStart_hpp

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cyw {

class FreshStart {
public:
    static constexpr uint64_t kAfterUS = 3000000;  ///< from the link on 5 GHz to the giving up. After 1 s macOS has not noted the network yet and may take another
    static constexpr uint64_t kStayUS = 5000000;   ///< on 2.4 GHz, all links since the chip's start together. 9 of 10 stays of about 10 s left the fault
    static constexpr uint64_t kLateUS = 5000000;   ///< so long after its moment it may still come, if something kept it waiting; later not
    static constexpr uint64_t kAgainUS = 500000;   ///< between two looks whether it is quiet by now
    static constexpr uint64_t kBackUS = 60000000;  ///< within this macOS is back on the same network, or it counts as not back
    static constexpr uint64_t kMuch = 250000;      ///< bytes a second over Wi-Fi, both ways together: somebody uses it in earnest
    static constexpr uint32_t kQuietMS = 5000;     ///< since the last sound over Bluetooth
    static constexpr unsigned kMostMissed = 2;     ///< so many restarts in a row without coming back, and it switches itself off
    static constexpr uint64_t kAskUS = 500000;     ///< from a link to the question for its channel
    static constexpr uint64_t kPauseUS = 30000000; ///< between two restarts that somebody asks for: nobody keeps Wi-Fi down by asking again and again
    /// The call that the Bluetooth kext's driver takes, and that driver's class: out, each a uint32_t behind a pointer: how many devices are connected; how many
    /// ms ago data last went as fast as sound does, 0 while a voice link is up; how many ms ago Bluetooth was on, 0 if it is. kNever: not at all.
    static constexpr char kUseCall[] = "cyw43455-bt-in-use", kBluetoothClass[] = "InfineonCYW43455Bluetooth";
    static constexpr uint32_t kNever = 0xffffffff;
    enum class Back : uint8_t { waits, same, missed, missedAndOff };

    /// Off after each start of the computer. Switched on again it has forgotten what went wrong before.
    void set(bool on)
    {
        _missed = on && !_on ? 0 : _missed;
        _on = on;
    }
    bool on() const { return _on; }

    /// macOS's own order to join, before it goes to the chip.
    void ordered(bool on5GHz) { _ordered = on5GHz; }
    /// The chip says that a link has come up, also one that takes another's place, or that it is gone. `name`: of the network that macOS ordered last.
    void link(bool up, uint64_t now, const uint8_t *name, size_t length)
    {
        _lowUS = stayUS(now);
        _up = up;
        _upAt = now;
        _band = Band::unknown;
        _againAt = _secondAt = 0;
        _much = _wondered = false;
        if (up && _back == Came::nowhere) {
            _back = length == _nameLength && memcmp(name, _name, length) == 0 ? Came::same : Came::elsewhere;
        }
    }
    /// The chip is to be asked for its channel (`chanspec`): once for each link.
    bool asks() const { return _up && _band == Band::unknown; }
    void band(uint32_t chanspec, bool silent)
    {
        _band = silent ? Band::untold : (chanspec & 0xc000) == 0xc000 ? Band::high : Band::low;
        _ordered = _ordered && _band == Band::high; // elsewhere than ordered: what comes after it is the chip's own change
        if (_band == Band::low && _lowUS == 0) {
            _lowAt = _upAt;
        }
    }
    /// 2 or 5, in GHz; 0: no link, or the chip has not said it (yet).
    unsigned gigahertz() const { return !_up ? 0 : _band == Band::low ? 2 : _band == Band::high ? 5 : 0; }
    uint64_t stayUS(uint64_t now) const { return _lowUS + (_up && _band == Band::low ? now - _upAt : 0); }

    /// On 5 GHz after a stay on 2.4 GHz: Bluetooth's driver is to be asked, once for each link, when Bluetooth was on. `onMS`: kNever, or so many ms ago.
    bool wonders() const { return _up && _band == Band::high && _lowUS >= kStayUS && !_slow && !_wondered; }
    /// Without Bluetooth on at some time since the chip came to 2.4 GHz the fault does not come about.
    void bluetooth(uint32_t onMS, uint64_t now)
    {
        _wondered = true;
        _slow = onMS != kNever && uint64_t(onMS) * 1000 <= now - _lowAt;
    }
    /// Downloads may be slow, from here until the chip is started anew. Nothing measures them: about 7 of 10 such links were.
    bool slow() const { return _slow; }

    /// Whether this link is one for a restart, once: macOS ordered it, and it may be slow. From then on traffic() is told of each step.
    bool watches() const { return _on && _ordered && _up && _band == Band::high && _slow; }
    /// All bytes over Wi-Fi so far, both ways.
    void traffic(uint64_t bytes, uint64_t now)
    {
        if (_secondAt == 0 || now - _secondAt >= 1000000) {
            _much = _secondAt != 0 && (bytes - _bytes) * 1000000 > kMuch * (now - _secondAt);
            _bytes = bytes;
            _secondAt = now;
        }
    }
    bool due(uint64_t now) const { return watches() && now - _upAt >= kAfterUS && now >= _againAt; }
    bool late(uint64_t now) const { return now - _upAt >= kAfterUS + kLateUS; }
    uint64_t linkedUS(uint64_t now) const { return now - _upAt; }
    void again(uint64_t now) { _againAt = now + kAgainUS; }
    void judged() { _ordered = false; }
    bool quiet(uint32_t soundMS) const { return !_much && soundMS >= kQuietMS; }

    bool mayAsk(uint64_t now) const { return _restartedAt == 0 || now - _restartedAt >= kPauseUS; }
    /// The chip is given up now, on the network with this name. `asked`: somebody asked for it, and it does not count for the
    /// switching off.
    void restarts(uint64_t now, const uint8_t *name, size_t length, bool asked)
    {
        _restartedAt = now;
        _asked = asked;
        _nameLength = length <= sizeof(_name) ? length : 0;
        memcpy(_name, name, _nameLength);
        _back = Came::nowhere;
    }
    bool awaited() const { return _back != Came::none; }
    /// Once for each restart: whether macOS came back to the network. missedAndOff: not, and this was once too often.
    Back came(uint64_t now)
    {
        if (_back == Came::none || (_back == Came::nowhere && now - _restartedAt < kBackUS)) {
            return Back::waits;
        }
        const bool same = _back == Came::same;
        _back = Came::none;
        _missed = same ? 0 : _asked ? _missed : _missed + 1;
        if (same || _asked || _missed < kMostMissed || !_on) {
            return same ? Back::same : Back::missed;
        }
        _on = false;
        return Back::missedAndOff;
    }

    /// The computer slept: where macOS is after that says nothing about a restart of before.
    void slept() { _back = Came::none; }

    /// The chip was halted: it starts without a memory. The switch stays, and whether macOS is awaited.
    void halted()
    {
        _lowUS = _lowAt = _upAt = 0;
        _up = _ordered = _slow = _wondered = false;
        _band = Band::unknown;
    }

private:
    enum class Band : uint8_t { unknown, untold, low, high };
    enum class Came : uint8_t { none, nowhere, same, elsewhere };
    bool _on = false, _up = false, _ordered = false, _much = false, _slow = false, _wondered = false, _asked = false;
    Band _band = Band::unknown;
    Came _back = Came::none;
    unsigned _missed = 0;
    uint64_t _lowUS = 0, _lowAt = 0, _upAt = 0, _againAt = 0;
    uint64_t _secondAt = 0, _bytes = 0;
    uint64_t _restartedAt = 0;
    uint8_t _name[32] = {};
    size_t _nameLength = 0;
};

} // namespace cyw

#endif /* FreshStart_hpp */
