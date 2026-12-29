// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Exchange.cpp
//  InfineonCYW43455
//

#include "Exchange.hpp"

#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <stdio.h>
#endif

#include "Crypto.hpp"

#include <string.h>

namespace cyw {

namespace {

constexpr uint32_t kUp = 2; // the command that switches the radio on
constexpr unsigned kAtOnce = 32; // what one step takes from the chip at most

bcdc::Header headerOf(Bytes bytes)
{
    bcdc::Header header = {};
    if (bytes.length >= sizeof(header)) {
        memcpy(&header, bytes.data, sizeof(header));
    }
    return header;
}

/// The iovar's name in a command, "" if it is none or damaged.
const char *nameOf(Bytes command)
{
    const bcdc::Header header = headerOf(command);
    if (header.command != bcdc::kGetVar && header.command != bcdc::kSetVar) {
        return "";
    }
    const char *name = reinterpret_cast<const char *>(command.data) + sizeof(header);
    const size_t room = command.length - sizeof(header);
    return strnlen(name, room) < room ? name : "";
}

bool joins(Bytes command)
{
    return headerOf(command).command == bcdc::kSetSsid || strcmp(nameOf(command), "join") == 0;
}

} // namespace

bool Exchange::command(void *token, Bytes bytes)
{
    if (_lost) {
        return true; // it stays with the core: see lose()
    }
    if (_count == kWaiting) {
        return false;
    }
    _activeAt = _platform.now();
    Waiting &last = _waiting[(_first + _count++) % kWaiting];
    last = { token, bytes, _activeAt, headerOf(bytes).command, {} };
    strlcpy(last.name, nameOf(bytes), sizeof(last.name));
    if (_steppedAt == 0) {
        _steppedAt = _activeAt; // from now on there is something to do
    }
    return true;
}

IOReturn Exchange::transmit(Bytes frame, uint8_t priority)
{
    if (_port == nullptr) {
        return kIOReturnNotReady;
    }
    if (!_linked) {
        _counters.framesUnlinked++;
        return kIOReturnOffline; // lost, as in the air: macOS's queues run on after a link's end, and what the chip does with a packet for nobody is not known
    }
    if (frame.length >= 12 && !_supplicant.ours(frame.data + 6)) {
        // Internet Sharing over Wi-Fi: with no second interface, macOS makes this one a member of its bridge, and its address server and router announcements
        // would reach the network that the computer is a guest in. A bridge that translates addresses (MACNAT, as for virtual machines) gives its frames ours
        if (_counters.framesForeign++ == 0) {
            PiError("a frame under another address than the chip's is not sent (Internet Sharing over Wi-Fi?); more of them are only counted");
        }
        return kIOReturnNotPermitted;
    }
    if (_eapolLength != 0 || _starved) {
        return kIOReturnNoResources; // the handshake's first, and a command that waits: packets would take all that the chip allows, for ever
    }
    const uint64_t begun = _platform.now();
    const IOReturn result = _port->transmit(frame, priority);
    _activeAt = _platform.now();
    _counters.portUS += _activeAt - begun;
    if (_roomAt != 0) {
        _counters.roomUnusedUS += begun - _roomAt < kWithdrawnUS ? begun - _roomAt : 0;
        _roomAt = 0;
    }
    if (result == kIOReturnSuccess) {
        _counters.framesOut++;
        _counters.framesClassed += priority != 0 ? 1 : 0;
        _counters.bytesOut += frame.length;
    } else if (result == kIOReturnNoResources) {
        _counters.framesLate++;
        _roomless = true;
        _roomlessAt = _roomlessAt != 0 ? _roomlessAt : _activeAt;
    } else {
        _counters.framesLost++;
    }
    return result;
}

/// The core may start the chip again for a late command, and does not say in the kernel's log which one it was.
void Exchange::sayLate(const char *how)
{
    const Waiting &head = _waiting[_first];
    const uint64_t now = _platform.now(), all = now - head.givenAt;
    if (all < kLateUS || _late >= kMostLate) {
        return;
    }
    _late++;
    const uint64_t gap = _steppedAt != 0 && now - _steppedAt > _gapUS ? now - _steppedAt : _gapUS;
    const uint64_t chip = _chipUS + (_flight != Flight::none ? now - _sentAt : 0);
    PiDetail("command %u %s %s after %u ms: the chip had commands for %u ms%s, the longest pause between two looks was %u ms, %u commands wait", head.number, head.name, how,
        unsigned(all / 1000), unsigned((chip < all ? chip : all) / 1000), _flight == Flight::none ? "" : _flight == Flight::core ? ", and has this one" : ", and has one of ours",
        unsigned((gap < all ? gap : all) / 1000), _count);
}

void Exchange::finish(Bytes answer, bool stoodIn)
{
    sayLate("was answered");
    if (_count == 1) {
        _gapUS = _chipUS = 0;
    }
    const Waiting done = _waiting[_first];
    const Bytes command = { _command, sizeof(bcdc::Header) + headerOf({ _command, sizeof(_command) }).length };
    const bcdc::Header asked = headerOf(command), said = headerOf(answer);
    _owner.noted(asked.command, (asked.flags & bcdc::kFlagSet) != 0, nameOf(command), answer.length != 0 ? said.status : -1, stoodIn);
    if (answer.length != 0 && !stoodIn && (asked.flags & bcdc::kFlagSet) != 0) {
        const char *name = asked.command == bcdc::kSetVar ? nameOf(command) : "";
        const size_t skipped = sizeof(asked) + (asked.command == bcdc::kSetVar ? strlen(name) + 1 : 0);
        if (commands::shown(asked.command, name) && skipped < command.length) {
            _owner.ordered(asked.command, name, { command.data + skipped, command.length - skipped });
        }
    }
    if (answer.length != 0 && said.status == 0 && asked.command == bcdc::kSetVar && strcmp(nameOf(command), "cur_etheraddr") == 0 && command.length >= sizeof(asked) + 14 + 6) {
        _supplicant.addressTaken(command.data + sizeof(asked) + 14);
    }
    if (bursts != Bursts::untouched && asked.command == bcdc::kSetUp && (asked.flags & bcdc::kFlagSet) != 0 && answer.length != 0 && said.status == 0) {
        _burst = Burst::set; // the radio is on
        _bursting = bursts == Bursts::on;
    }
    int32_t heard = commands::statusForApple(asked.command, nameOf(command), said.status);
    if (asked.command == bcdc::kSetKey && command.length >= sizeof(asked) + 8 && load32(command.data + sizeof(asked) + 4) == 0) {
        heard = 0; // a key of no length: the core clears four before each join, and gives the join up if one fails. There was none, then
    }
    _first = (_first + 1) % kWaiting;
    _count--;
    _joinStep = 0;
    _measured = false;
    // The core marks a join as waiting for its end only after its join command has returned, on a thread of its own that first has to get
    // the gate. Events before that make it miss the join's end.
    if (joins(command)) {
        _holdUntil = _platform.now() + kAfterJoinUS;
    }
    const bool secret = asked.command == bcdc::kSetWsecPmk || strcmp(nameOf(command), "wsec_info") == 0; // it has a key or a password
    if (secret) {
        wipe(_command, sizeof(_command));
    }
    if (answer.length != 0) { // it is in _answer: no longer than the room the core gave, and with an error that the core can bear
        bcdc::Header header = said;
        header.command = done.number; // a join was sent as another one
        header.status = said.status == 0 ? 0 : heard;
        if (header.status == 0) {
            header.flags &= ~bcdc::kFlagError;
        }
        memcpy(_answer, &header, sizeof(header));
        if (offerSAE && asked.command == bcdc::kGetVar && strcmp(nameOf(command), "cap") == 0 && header.status == 0) {
            answer.length = commands::offerSAE(_answer, answer.length, sizeof(_answer));
        }
        if (followsMac() && asked.command == bcdc::kGetVar && strcmp(nameOf(command), "cap") == 0 && header.status == 0) {
            answer.length = commands::offerCountry(_answer, answer.length, sizeof(_answer));
        }
        if (said.status != 0 && heard == 0) { // a refusal has the question in it, which the core must not take for an answer
            bzero(_answer + sizeof(header), answer.length - sizeof(header));
        }
        answer.length = commands::toApple(_answer, answer.length, commands::answerRoom(done.bytes.data, done.bytes.length));
    }
    _gave = true;
    _owner.answered(done.token, answer);
    if (secret) {
        wipe(_answer, sizeof(_answer)); // a refusal brings the question back
    }
}

/// How a command's sending went: if the chip took nothing, since when.
void Exchange::starve(IOReturn result)
{
    const bool starved = result == kIOReturnNoResources;
    if (starved && !_starved) {
        _sentAt = _platform.now();
    }
    _starved = starved;
}

/// Sends a command of the bus's own, which stands in _command. Who made it takes it for sent (a key is wiped, a frame has had its number): if the chip takes
/// nothing just now, it stays here and goes first later.
IOReturn Exchange::sendOwn(size_t length, Flight kind)
{
    const IOReturn result = _port->command({ _command, length });
    starve(result);
    if (result == kIOReturnNoResources) {
        _ownLength = length;
        _ownKind = kind;
        return kIOReturnSuccess;
    }
    _ownLength = 0;
    if (result == kIOReturnSuccess) {
        _flight = kind;
        _flightId = _ownId;
        _flightLength = length;
        _sentAt = _platform.now();
    }
    return result;
}

/// The chip gives each answer once, so one that the wire has spoilt would be waited for until the chip is given up. A question can be asked again, with the same number:
/// whichever answer comes first is right, and nobody waits for the other. An order cannot: it may have been followed, and a join or a new key twice is something else.
IOReturn Exchange::askAgain()
{
    const uint64_t now = _platform.now();
    if (_againAt == 0 || now < _againAt) {
        return kIOReturnSuccess;
    }
    _againAt = 0;
    const IOReturn result = _port->command({ _command, _flightLength });
    _starved = result == kIOReturnNoResources; // packets would take all the room again. Not starve(): the 5 s for an answer count from the first time
    if (_starved) {
        _againAt = now;
        return kIOReturnSuccess;
    }
    _counters.askedAgain++;
    PiDetail("command %u is asked again: its answer was lost", headerOf({ _command, sizeof(_command) }).command);
    return result;
}

/// A command of the bus's own with a number, in _command; `room`: for the answer. Returns its length.
size_t Exchange::make(uint32_t command, bool set, const char *name, uint32_t value, size_t room)
{
    const size_t named = name[0] != 0 ? strlen(name) + 1 : 0, own = named + 4;
    const bcdc::Header header = { command, uint32_t(own > room ? own : room), uint32_t(uint16_t(++_ownId)) << 16 | (set ? bcdc::kFlagSet : 0), 0 };
    bzero(_command, sizeof(header) + header.length);
    memcpy(_command, &header, sizeof(header));
    memcpy(_command + sizeof(header), name, named);
    memcpy(_command + sizeof(header) + named, &value, 4);
    return sizeof(header) + header.length;
}

/// First the set's answer, then the chip's own word for it. A chip that refuses is left alone until its next start.
void Exchange::takeBurst(Bytes answer, int32_t status)
{
    if (_burst == Burst::set && status == 0) {
        _burst = Burst::ask;
        return;
    }
    if (status == 0 && answer.length >= 4) {
        PiDetail("frame bursts are %s from now on: the chip says %u", _bursting ? "on" : "off", load32(answer.data));
    } else {
        PiError("frame bursts: the chip refuses command %u, status %d", _burst == Burst::set ? bcdc::kSetBursts : bcdc::kGetBursts, status);
    }
    _burstAt = status == 0 ? _platform.now() : 0;
    _burst = Burst::rest;
}

/// Each access point once, however often the chip reports it: what the chip hears, before macOS puts those with one name together.
void Exchange::countPoint(Bytes event)
{
    constexpr size_t kAddress = 8, kChannel = 72;
    const size_t start = 4 + size_t(event.data[3]) * 4 + 24 + bcdc::kEventMessage + 12; // behind wl_escan_result's head: wl_bss_info
    if (event.length < start + kChannel + 2 || _pointCount == kMostPoints) {
        return;
    }
    const Bytes point = event.from(start);
    for (unsigned i = 0; i < _pointCount; i++) {
        if (memcmp(_points[i], point.data + kAddress, 6) == 0) {
            return;
        }
    }
    memcpy(_points[_pointCount++], point.data + kAddress, 6);
    _lowPoints += (load16(point.data + kChannel) & 0xc000) == 0 ? 1 : 0;
}

/// Says once that the chip sends (nearly) nothing on 2.4 GHz, and once that it does again: the user finds no networks there, and nothing else tells why. The chip
/// asks twice on each channel, and throws away what it could not send before it had to leave. On a Pi 5, 13 to 16 of 22 were thrown away in a bad moment, 0 to 3 in
/// a good one. Several short searches count as one whole.
void Exchange::judgeLow(uint32_t broadcast, uint32_t turnedAway)
{
    if (_lowAsked < kLowChannels) {
        return;
    }
    const uint32_t sent = broadcast - _lowSent, thrown = turnedAway - _lowThrown;
    const bool bad = thrown >= _lowAsked, good = 4 * thrown <= _lowAsked && sent >= _lowAsked;
    if ((_disturbed ? good : bad) && _disturbedLines < kMostDisturbed) {
        _disturbed = !_disturbed;
        _disturbedLines++;
        PiDetail("2.4 GHz is %s: the chip threw away %u of about %u questions for networks there", _disturbed ? "disturbed" : "not disturbed any more", unsigned(thrown), 2 * _lowAsked);
    }
    _lowAsked = 0;
    _lowSent = broadcast;
    _lowThrown = turnedAway;
}

/// How many frames for all went out in a search or join, and how many the chip threw away as it was on another channel by then (txmulti and txchanrej in
/// `counters`, version 10; the names are wlioctl.h's, see CREDITS.md); then how often it took something for a frame that was none (badplcp, crsglitch, and what is presumably the same for the oldest rates of
/// 2.4 GHz): the more, the more disturbance. Ends the one that was going on; what is read is also where the next one begins.
void Exchange::saySearch(Bytes counters)
{
    constexpr size_t kBroadcast = 428, kTurnedAway = 528, kGlitches[] = { 276, 280, 664 };
    if (counters.length < kGlitches[2] + 4 || load16(counters.data) != 10) {
        return;
    }
    const uint32_t broadcast = load32(counters.data + kBroadcast), turnedAway = load32(counters.data + kTurnedAway);
    judgeLow(broadcast, turnedAway);
    if (_searching) {
        const auto more = [&](unsigned i) { return unsigned(load32(counters.data + kGlitches[i]) - _glitches[i]); };
        PiDetail("%s, test %d: %u frames for all sent, %u thrown away on another channel; %u access points on 2.4 GHz, %u on 5 GHz; glitches %u, %u, %u", _search, _searchTest,
            unsigned(broadcast - _broadcast), unsigned(turnedAway - _turnedAway), _lowPoints, _pointCount - _lowPoints, more(0), more(1), more(2));
        sayTaken();
    }
    if (_searching && _state == State::searches && !_stateListed && _stateChannel <= 14) { // the first on 2.4 GHz is over
        _state = State::after;
        _stateNext = 0;
        _stateListed = true;
    }
    _searching = false;
    _broadcast = broadcast;
    _turnedAway = turnedAway;
    for (unsigned i = 0; i < 3; i++) {
        _glitches[i] = load32(counters.data + kGlitches[i]);
    }
}

/// What the log wants to hear of the chip in a test, one after the other. The last three after a failed login: is the radio held back by noise?
enum : uint8_t { kSetRadio = 1, kChannel36 = 2, kChannel6 = 4, kHeed = 8, kLoginChannel = 16, kLoginNoise = 32, kLoginBusy = 64, kNarrow = 128 };
constexpr uint32_t kBusySeconds = 5;

IOReturn Exchange::askQuestion()
{
    _question = _questions & uint8_t(-_questions);
    _questions &= uint8_t(_questions - 1);
    size_t length;
    switch (_question) {
    case kSetRadio: length = make(bcdc::kSetVar, true, _setting >= 'g' ? "intol40" : "btc_mode", _setting == 'd' || _setting == 'h', 16); break;
    case kChannel36: length = make(bcdc::kGetVar, false, "per_chan_info", 0xd024, 16); break;
    case kChannel6: length = make(bcdc::kGetVar, false, "per_chan_info", 0x1006, 16); break;
    case kHeed: length = make(bcdc::kGetVar, false, "btc_mode", 0, 16); break;
    case kNarrow: length = make(bcdc::kGetVar, false, "intol40", 0, 16); break;
    case kLoginChannel: length = make(bcdc::kGetVar, false, "chanspec", 0, 16); break;
    case kLoginNoise: length = make(bcdc::kGetPhyNoise, false, "", 0, 4); break;
    default: length = make(bcdc::kGetVar, false, "cca_get_stats", (_loginChannel & 0xffff) | kBusySeconds << 16, 4 + kBusySeconds * 20); break;
    }
    return sendOwn(length, Flight::question);
}

void Exchange::sayAnswer(Bytes answer, int32_t status)
{
    const uint32_t value = answer.length >= 4 && status == 0 ? load32(answer.data) : 0;
    if (_question == kLoginNoise) {
        PiDetail("the noise after a failed login: %d dBm, status %d", int(value), int(status));
        return;
    }
    if (_question == kLoginBusy) {
        // As the chip gives it. For each second, probably: how long it measured, busy with its own network, with others, with what is no Wi-Fi, and when
        char line[120] = {};
        size_t used = 0;
        for (size_t at = 0; status == 0 && at + 4 <= answer.length && at < 4 + 2 * 20; at += 4) {
            used += size_t(snprintf(line + used, sizeof(line) - used, " %x", unsigned(load32(answer.data + at)))); // at most 9 characters, 11 times
        }
        PiDetail("how busy the channel was before a failed login:%s, status %d", line, int(status));
        return;
    }
    if (_question == kLoginChannel) {
        _loginChannel = value;
    }
    if (_question == kHeed && status == 0 && answer.length >= 4) {
        _counters.sharing = value; // a test's letter has changed it: the counter is what the chip said last
    }
    if (_question == kSetRadio) { // the answer to a setting has nothing in it but its name
        PiDetail("test %c: the chip answers with status %d", _setting, int(status));
        return;
    }
    static const char *const kWhat[] = { "", "channel 36", "channel 6", "how much it heeds Bluetooth", "the channel it is on in a login", "", "", "whether it refuses 40 MHz" };
    PiDetail("%s as the chip sees it: %x, status %d", kWhat[__builtin_ctz(_question)], unsigned(value), int(status)); // a channel: 1 and 2 valid, 4 5 GHz, 8 radar, 0x20 only to listen
}

/// The same settings can be asked for under Linux: where the answers differ, macOS has changed something. Not with a
/// network joined, unless it is asked for by name (cywtest-s): a disturbed chip may send on 2.4 GHz only from a login there on, and a search by name does not leave the network.
/// Nothing in the list is a network's name, an address or a key.
IOReturn Exchange::askState()
{
    if (_linked && !_stateWished) {
        PiDetail("the chip's state is not asked for: a network is joined");
        _state = State::done;
        return kIOReturnSuccess;
    }
    _takenIn = _state == State::searches && _stateChannel <= 14 && (_takesIn = !_takesIn);
    if (_takenIn) {
        return sendOwn(make(bcdc::kGetVar, false, "phy_rxiqest", 0, 64), Flight::state);
    }
    const commands::StateQuestion question = commands::stateQuestion(_stateNext);
    const bool named = question.command == bcdc::kGetVar;
    return sendOwn(make(question.command, false, !named ? "" : question.asks != nullptr ? question.asks : question.name, question.argument, named ? 64 : 16), Flight::state);
}

/// What the receiver took in during a search on 2.4 GHz (phy_rxiqest, every other question). Under Linux on a Pi 5: -62 or -63 dBm nearly every
/// time while the chip could send nothing, -80 to -68 while it could; many answers are 0 in both, so that only the spread of many tells anything.
void Exchange::sayTaken()
{
    unsigned all = 0, most = 0;
    int lowest = 0, highest = 0;
    for (unsigned i = 0; i < 256; i++) {
        all += _taken[i];
        if (i == 0 || _taken[i] == 0) {
            continue;
        }
        const int value = int8_t(i);
        lowest = most == 0 || value < lowest ? value : lowest;
        highest = most == 0 || value > highest ? value : highest;
        most = most == 0 || _taken[i] > _taken[most] ? i : most;
    }
    if (all != 0) {
        PiDetail("%s: what the receiver takes in, asked %u times: %u times nothing, else %d to %d dBm, most often %d (%u times)", _search, all, unsigned(_taken[0]), lowest, highest,
            int(int8_t(most)), most == 0 ? 0 : unsigned(_taken[most]));
    }
    bzero(_taken, sizeof(_taken));
}

void Exchange::sayState(Bytes answer, int32_t status)
{
    if (_state == State::off || _state == State::done) {
        return;
    }
    if (_takenIn) {
        if (status == 0 && answer.length >= 4) {
            _taken[load32(answer.data) & 0xff]++;
        }
        _stateDue = _platform.now() + kStateUS;
        return;
    }
    const commands::StateQuestion question = commands::stateQuestion(_stateNext);
    // "Not up": just after the chip's start. 7.45.265 does not check that for each question, and stops (mailbox 0x00040012) if it is asked for phy_dssf then. So that one is not
    // in the list, and with this answer the whole list waits for the next search
    if (status == bcdc::kNotUp) {
        _stateDown = true;
        _stateNext = 0;
        PiDetail("the chip is not up: its state is asked for before the next search");
        return;
    }
    size_t length = answer.length < 64 ? answer.length : 64;
    while (length != 0 && answer.data[length - 1] == 0) {
        length--;
    }
    char value[2 * 64 + 1] = "0";
    if (status != 0) {
        snprintf(value, sizeof(value), "refused %d", int(status));
    } else if (question.command == bcdc::kGetVar && length == strlen(question.name) && memcmp(answer.data, question.name, length) == 0) { // never so for one with a name of its own
        strlcpy(value, "nothing written", sizeof(value));
    } else {
        for (size_t i = 0; i < length; i++) {
            snprintf(value + 2 * i, 3, "%02x", unsigned(answer.data[i]));
        }
    }
    if (_state != State::searches) {
        PiDetail("state %-6s %-28s %s", _state == State::rest ? "rest" : "after", question.name, value);
        if (++_stateNext == commands::kStateQuestions) {
            _stateNext = 0;
            _state = _linked && _state == State::after ? State::done : State::searches; // with a network joined, only what was asked for
        }
        return;
    }
    uint32_t sum = 2166136261;
    for (const char *each = value; *each != 0; each++) {
        sum = (sum ^ uint8_t(*each)) * 16777619;
    }
    if (_stateSeen[_stateNext] != sum) {
        _stateSeen[_stateNext] = sum;
        char when[12];
        snprintf(when, sizeof(when), "on %u", unsigned(_stateChannel));
        PiDetail("state %-6s %-28s %s", when, question.name, value);
        if (++_stateLines == kMostStateLines) {
            PiDetail("state: no more lines");
            _state = State::done;
        }
    }
    _stateNext = (_stateNext + 1) % commands::kStateSending;
    _stateDue = _platform.now() + kStateUS;
}

/// Switches for finding out why the chip may be unable to send on 2.4 GHz (Using.md, "Known limits"): what differs from Linux, one by one while macOS runs:
/// c, d: it pays no heed to its Bluetooth half, which has the same antenna there (btc_mode 0), or does (1, as in the NVRAM).
/// e, f: that half has power (BT_ON high, as Linux has it), or not (the line as it was found: macOS finds it low).
/// s: nothing changes; the log says once more, as before the first search of all, what the chip's firmware tells of its radio (askState).
/// g, h: it does not tell others that it refuses 40 MHz on 2.4 GHz (intol40 0, as with Linux), or does (1, as Apple's core sets it).
/// Once for each time it is asked for: macOS searches for a name several times in a row. It goes out when the searches are over.
void Exchange::testLook(char letter)
{
    if (_look != 0 || _platform.now() < _lookAgainAt) {
        return;
    }
    _look = letter;
    _lookDue = _platform.now() + kLookUS;
    _lookAgainAt = _platform.now() + kLookAgainUS;
}

void Exchange::testRadio(char letter)
{
    static const char *const kWhat[] = { // c to h
        "the chip pays no heed to Bluetooth", "the chip heeds Bluetooth", "the Bluetooth half gets power", "the Bluetooth half loses its power",
        "the chip does not refuse 40 MHz", "the chip refuses 40 MHz" };
    if (letter == 's') { // can be asked for again
        if (_state == State::rest || _platform.now() < _stateAgainAt) {
            return;
        }
        _stateAgainAt = _platform.now() + kStateAgainUS;
        _state = State::rest;
        _stateNext = _stateLines = 0;
        _stateListed = false;
        _stateWished = true;
        PiDetail("the chip's state is asked for by name, with %s", _linked ? "a network joined" : "no network joined");
        return;
    }
    _radioTest = letter;
    PiDetail("test %c: %s", letter, kWhat[letter - 'c']);
    if (letter == 'e' || letter == 'f') {
        constexpr uint32_t kBTOn = 29;
        IOReturn result = _platform.drive(kBTOn, letter == 'e'); // the level first: as a GPIO the line shows it at once
        if (result == kIOReturnSuccess) {
            result = letter == 'e' ? _platform.setPin(kBTOn, "gpio", "none") : _platform.setPin(kBTOn, "orig", nullptr);
        }
        PiDetail("test %c: the line is set: %08x", letter, unsigned(result));
        _questions |= kChannel6 | kHeed;
        return;
    }
    _setting = letter;
    _questions |= kSetRadio | kChannel6 | (letter >= 'g' ? kNarrow : kHeed);
}

/// The link on 5 GHz that `fresh` has found due: whether the chip is given up for it now. If it is not quiet, it is looked at again. Says so in the log, either way.
bool Exchange::startsAnew(uint64_t now)
{
    const unsigned stay = unsigned(fresh.stayUS(now) / 1000000), linked = unsigned(fresh.linkedUS(now) / 1000);
    uint32_t devices = 0, soundMS = FreshStart::kNever, onMS = 0; // should Bluetooth's driver be gone by now, there is no sound
    if (fresh.late(now)) {
        fresh.judged();
        _counters.freshLeft++;
        PiDetail("on 5 GHz for %u ms after %u s on 2.4 GHz: the chip does not start anew, it was not quiet in time", linked, stay);
        return false;
    }
    _platform.bluetoothUse(devices, soundMS, onMS);
    if (!fresh.quiet(soundMS)) {
        fresh.again(now);
        return false;
    }
    fresh.judged();
    _counters.freshStarts++;
    PiBasic("on 5 GHz for %u ms after %u s on 2.4 GHz: the chip starts anew; %u Bluetooth devices are connected", linked, stay, unsigned(devices));
    const Bytes name = _supplicant.joinName();
    fresh.restarts(now, name.data, name.length, false);
    return true;
}

/// On 5 GHz after a stay on 2.4 GHz: whether Bluetooth was on, so that downloads may be slow.
void Exchange::judgeLink()
{
    uint32_t devices = 0, soundMS = 0, onMS = 0;
    const bool known = _platform.bluetoothUse(devices, soundMS, onMS) == kIOReturnSuccess;
    fresh.bluetooth(known ? onMS : FreshStart::kNever, _platform.now());
    PiDetail("on 5 GHz after a stay on 2.4 GHz: downloads %s", fresh.slow() ? "may be slow until the chip starts anew" : "are as ever, as Bluetooth was off");
}

IOReturn Exchange::askRestart()
{
    if (_port == nullptr || !_linked) { // without a link macOS gives no orders, and so notices only much later that the chip is gone (some 40 s)
        return kIOReturnNotReady;
    }
    const uint64_t now = _platform.now();
    if (_restartAskedAt != 0 || !fresh.mayAsk(now)) {
        return kIOReturnBusy;
    }
    _restartAskedAt = now;
    return kIOReturnSuccess;
}

/// Whether macOS came back to the network after such a start.
void Exchange::judgeBack()
{
    const FreshStart::Back back = fresh.came(_platform.now());
    if (back == FreshStart::Back::same) {
        PiBasic("macOS is back on the same network after the chip's start");
    } else if (back != FreshStart::Back::waits) {
        _counters.freshAway++;
        PiError("macOS did not come back to the same network after the chip's start%s", back == FreshStart::Back::missedAndOff ? ", the second time in a row: RestartAfter2GHz SWITCHES ITSELF OFF" : "");
    }
}

IOReturn Exchange::askCounters(Flight kind)
{
    static const char kName[] = "counters";
    const bcdc::Header header = { bcdc::kGetVar, 900, uint32_t(uint16_t(++_ownId)) << 16, 0 };
    bzero(_command, sizeof(header) + header.length);
    memcpy(_command, &header, sizeof(header));
    memcpy(_command + sizeof(header), kName, sizeof(kName));
    return sendOwn(sizeof(header) + header.length, kind);
}

/// What the chip says about sharing the antenna with its Bluetooth half and about receiving in bundles. Something there stays behind after a stay on
/// 2.4 GHz, and Wi-Fi is slow from then on (Documents/Design.md, "The slow 5 GHz"). With cywtest=searches only: every kCountersUS while there is a link, and
/// before the core's order to leave goes out; in the log when it changed, once for each link, and before each leaving.
IOReturn Exchange::askSharing()
{
    static const char *const kNames[kShares] = { "btc_dos_status", "ampdu_rxaggr", "btc_params" };
    const unsigned which = kShares - _sharesLeft;
    return sendOwn(make(bcdc::kGetVar, false, kNames[which], which == 2 ? kTaskParam : 0, 32), Flight::sharing);
}

void Exchange::takeSharing(Bytes answer, bool refused)
{
    if (_sharesLeft == 0) {
        return;
    }
    const unsigned which = kShares - _sharesLeft--;
    _shares[which] = refused || answer.length < 6 ? kRefusedShare : uint64_t(load16(answer.data + 4)) << 32 | load32(answer.data);
    if (which != 1 && _shares[which] != kRefusedShare) {
        _shares[which] &= 0xffffffff; // a number and nothing behind it but what was in the question
    }
    if (_sharesLeft != 0) {
        return;
    }
    const bool leaves = _leaveAsked, changed = memcmp(_shares, _sharesSaid, sizeof(_shares)) != 0;
    if ((!leaves && !_sharesNew && !changed) || _sharesLines >= kMostShares) {
        return;
    }
    _sharesLines++;
    _sharesNew = false;
    memcpy(_sharesSaid, _shares, sizeof(_shares));
    PiDetail("sharing%s: btc_dos_status %d, ampdu_rxaggr %d, kinds of traffic %x, btc_params 27 %x, %u ms after the link", leaves ? ", before leaving" : "",
        _shares[0] == kRefusedShare ? -1 : int(uint32_t(_shares[0])), _shares[1] == kRefusedShare ? -1 : int(uint8_t(_shares[1])), _shares[1] == kRefusedShare ? 0 : unsigned(_shares[1] >> 32),
        unsigned(_shares[2]), unsigned((_platform.now() - _linkedAt) / 1000));
}

/// The counters by their place: what most of them count is not known, but a good join and a failed one can be compared.
void Exchange::sayRadio(Bytes counters)
{
    if (counters.length < 4 * kRadioCounters || load16(counters.data) != 10) {
        return;
    }
    const uint64_t now = _platform.now();
    PiDetail("radio: a join ended with status %u, noise %d dBm; the chip's counters %s %u ms", unsigned(_joinStatus), int(_noise),
        _radioAt != 0 ? "moved in the last" : "are read first, at", unsigned((now - _radioAt) / 1000));
    char line[160];
    size_t used = 0;
    for (unsigned i = 1; i < kRadioCounters; i++) {
        const uint32_t value = load32(counters.data + 4 * i), moved = value - _lastCounters[i];
        _lastCounters[i] = value;
        if (_radioAt != 0 && moved != 0) {
            used += size_t(snprintf(line + used, sizeof(line) - used, " %u:%u", 4 * i, unsigned(moved))); // at most 15 characters
        }
        if (used > sizeof(line) - 20 || (used != 0 && i == kRadioCounters - 1)) {
            PiDetail("radio:%s", line);
            used = 0;
        }
    }
    _radioAt = now;
}

/// The core's command 84, the country as macOS has found it out, at the queue's head. False: it is now the `country` that this firmware knows, and is to go out.
/// True: it is answered from here, as the letters name no country, or the chip has it, or a network is joined, whose link a change could end: then it waits.
bool Exchange::takeCountry(size_t &length)
{
    bcdc::Header done = headerOf({ _command, length });
    char letters[4] = {};
    memcpy(letters, _command + sizeof(done), length < sizeof(done) + 3 ? 0 : 3);
    if (!commands::namesCountry(reinterpret_cast<const uint8_t *>(letters))) {
        PiDetail("macOS names no country: the chip keeps the one it has");
        done.flags |= bcdc::kFlagError;
        done.status = bcdc::kUnsupported;
    } else if (_countryTaken && memcmp(letters, _countrySet, 2) == 0) {
        _countryWaits[0] = 0;
    } else if (_linked || _order.joining()) {
        PiDetail("macOS says that the country is %c%c: it is set when the network is left", letters[0], letters[1]);
        memcpy(_countryWaits, letters, 2);
    } else {
        PiDetail("the country is set to %c%c, as macOS says", letters[0], letters[1]);
        _countryWaits[0] = 0;
        length = commands::writeCountry(_command, letters);
        return false;
    }
    done.length = 0;
    memcpy(_answer, &done, sizeof(done));
    finish({ _answer, sizeof(done) }, true);
    return true;
}

/// Whether many frames go to and fro just now, for Awake::pauses. Called in each step: pause() sees to it that there is one soon enough after the last frame.
void Exchange::judgeTransfer()
{
    if (awake != Awake::pauses) {
        _transfers = false;
        return;
    }
    const uint64_t now = _platform.now(), moved = _counters.framesIn + _counters.framesOut;
    const bool pauses = now - _movedAt > kPauseUS;
    if (moved != _moved) {
        _moved = moved;
        _movedAt = now;
        if (pauses) { // the first after one
            _transfers = false;
            _transferAt = now;
            _transferFrom = moved;
        }
    } else if (pauses) {
        _transfers = false;
        return;
    }
    if (now - _transferAt >= kTransferUS) {
        _transfers = moved - _transferFrom >= kTransferFrames;
        _transferAt = now;
        _transferFrom = moved;
    }
}

/// How the chip is to save power now, once macOS has said it
int32_t Exchange::dozeWish() const
{
    const Awake wish = awake;
    return fresh.gigahertz() != 2 || wish == Awake::no || (wish == Awake::pauses && _transfers) ? _dozeOrder : 0;
}

/// The next command, if the chip has none. The handshake's come first, then what the core queued.
IOReturn Exchange::sendNext()
{
    if (_eapolLength != 0) { // the last frame of the handshake must go before the keys are set
        CYW_TRY(_port->transmit({ _eapol, _eapolLength }, 0));
        wipe(_eapol, sizeof(_eapol));
        _eapolLength = 0;
    }
    if (_flight != Flight::none) {
        return askAgain();
    }
    if (_ownLength != 0 && _ownKind == Flight::exchange && _supplicant.exchangeStale()) { // for an access point that the chip has given up
        _supplicant.exchangeAnswered({}, 0);
        _ownLength = 0;
        _starved = false;
    }
    if (_ownLength != 0) {
        return sendOwn(_ownLength, _ownKind);
    }
    if (_silentAt != 0 && _platform.now() >= _silentAt) {
        _silentAt = 0;
        _leaves = _linked && _supplicant.unheard();
    }
    if (_farewell.at != 0 && _platform.now() - _farewell.at >= kAfterGoodbyeUS) {
        sayFarewell();
    }
    if (_locks) {
        _locks = false;
        return sendOwn(make(bcdc::kSetVar, true, "roam_off", _lock, 16), Flight::lock);
    }
    if (_leaves) {
        _leaves = false;
        return sendOwn(make(bcdc::kDisassociate, true, "", 0, 4), Flight::leave);
    }
    if (_look != 0 && _scanAt == 0 && _platform.now() >= _lookDue) {
        const uint16_t channel = _look == 't' ? 0x1006 : 0xd024;
        const size_t length = make(bcdc::kReassociate, true, "", 0, 68); // as macOS's own: any access point of the network, one channel
        uint8_t *value = _command + sizeof(bcdc::Header);
        memset(value, 0xff, 6);
        value[8] = 1;
        memcpy(value + 12, &channel, 2);
        if (_linked) {
            return sendOwn(length, Flight::look);
        }
        _look = 0;
    }
    if (_supplicant.keysWaiting()) {
        return sendOwn(_supplicant.keyCommand(_command, sizeof(_command), ++_ownId), Flight::own);
    }
    _supplicant.look();
    if (_supplicant.exchangeWaiting()) { // the access point waits for it, and the firmware for its end
        return sendOwn(_supplicant.exchangeCommand(_command, sizeof(_command), ++_ownId), Flight::exchange);
    }
    if (_supplicant.questionWaiting()) { // before the core's: the access point waits for its answer
        return sendOwn(_supplicant.question(_command, sizeof(_command), ++_ownId), Flight::elements);
    }
    if (_supplicant.eventWaiting() && !_order.holding()) { // "keyed" comes after the link
        uint8_t event[128];
        const size_t length = _supplicant.keyedEvent(event, sizeof(event));
        _owner.happened({ event, length });
    }
    if (bursts == Bursts::turns && _burst == Burst::rest && _burstAt != 0 && _platform.now() - _burstAt >= kBurstTurnUS) {
        _bursting = !_bursting;
        _burst = Burst::set;
    }
    if (_burst != Burst::rest) {
        return sendOwn(make(_burst == Burst::set ? bcdc::kSetBursts : bcdc::kGetBursts, _burst == Burst::set, "", _burst == Burst::set && _bursting, 4), Flight::burst);
    }
    if (const uint32_t wish = bundles; wish != _bundles) {
        _bundles = wish;
        return sendOwn(make(bcdc::kSetVar, true, "bus:txglom", wish, 16), Flight::bundles);
    }
    if (const int32_t wish = sharing; wish != _sharing && _upSaid) {
        _sharing = wish;
        if (wish >= 0) {
            _sharingAsked = false;
            return sendOwn(make(bcdc::kSetVar, true, "btc_mode", uint32_t(wish), 16), Flight::heed);
        }
    }
    if (!_sharingAsked) {
        _sharingAsked = true;
        return sendOwn(make(bcdc::kGetVar, false, "btc_mode", 0, 16), Flight::heeds);
    }
    if (_linked && _dozeOrder != kNoOrder && fresh.gigahertz() != 0) {
        if (const int32_t wish = dozeWish(); wish != _dozeSet) {
            _counters.dozeOrders++;
            _dozeSet = wish; // also if the chip refuses: it is not asked for ever
            _dozeAsked = false;
            return sendOwn(make(bcdc::kSetPowerSaving, true, "", uint32_t(wish), 4), Flight::doze);
        }
    }
    if (!_dozeAsked) {
        _dozeAsked = true;
        return sendOwn(make(bcdc::kGetPowerSaving, false, "", 0, 4), Flight::dozes);
    }
    if (feelsWarmth && _linked && !_warmthRefused && _platform.now() >= _warmthDue) {
        _warmthDue = _platform.now() + kWarmthUS;
        return sendOwn(make(bcdc::kGetVar, false, "phy_tempsense", 0, 16), Flight::warmth);
    }
    if (fresh.awaited()) {
        judgeBack();
    }
    if (_restartAskedAt != 0) {
        const uint64_t now = _platform.now();
        const bool patient = now - _restartAskedAt < kPatientUS;
        if (_linked && ((_count == 0 && !_order.holding()) || !patient)) {
            const Bytes name = _supplicant.joinName();
            _counters.freshStarts++;
            PiBasic("somebody asks for it: the chip starts anew");
            fresh.restarts(now, name.data, name.length, true);
            return kIOReturnAborted;
        }
        if (!patient) {
            _restartAskedAt = 0;
            PiDetail("somebody asked for a new start of the chip, but the link has gone: it stays as it is");
        }
    }
    if (fresh.wonders()) {
        judgeLink();
    }
    if (fresh.watches()) {
        const uint64_t now = _platform.now();
        fresh.traffic(_counters.bytesIn + _counters.bytesOut, now);
        if (_count == 0 && !_order.holding() && fresh.due(now) && startsAnew(now)) { // none of the core's orders is lost with it
            return kIOReturnAborted;
        }
    }
    if (_count != 0) {
        const Waiting &head = _waiting[_first];
        size_t length = commands::fromApple(head.bytes.data, head.bytes.length, _command, sizeof(_command));
        if (length == 0) {
            bzero(_command, sizeof(bcdc::Header));
            finish({}, false);
            return kIOReturnSuccess;
        }
        if (searchTests && _linked && headerOf({ _command, length }).command == bcdc::kDisassociate) {
            if (!_leaveAsked) {
                _leaveAsked = true;
                _sharesLeft = kShares;
            }
            if (_sharesLeft != 0) {
                return askSharing();
            }
        }
        // Not as soon as the link is gone: the chip may be on its way to another access point by itself. A search or a new join says that macOS has given it up
        if (_countryWaits[0] != 0 && !_linked && ((commands::isScan(_command, length) && !_order.joining()) || (joins({ _command, length }) && _joinStep == 0))) {
            make(bcdc::kSetVar, true, "country", 0, commands::kCountryCommand - sizeof(bcdc::Header));
            const size_t own = commands::writeCountry(_command, _countryWaits);
            _countryWaits[0] = 0;
            return sendOwn(own, Flight::named);
        }
        const bool measures = searchTests && (commands::isScan(_command, length) || joins({ _command, length }));
        if (measures && !_measured) {
            const int test = commands::searchTest(_command, length);
            if (test >= 0 && test != _searchTest) {
                _searchTest = test;
                _questions |= kChannel36 | kChannel6 | kHeed;
                PiDetail("searches from here on as in test %d", test);
            }
            if (const char letter = commands::radioTest(_command, length); letter == 'n') {
                // As if the chip had stopped: the core halts it and loads its firmware anew, without a restart of the computer
                if (!_renewed || _platform.now() - _renewedAt >= kRenewUS) {
                    _renewed = true;
                    _renewedAt = _platform.now();
                    PiDetail("test n: the chip is given up, so that it gets its firmware anew");
                    return kIOReturnAborted;
                }
            } else if (letter == 'a' || letter == 'b') {
                if (fresh.on() != (letter == 'b')) {
                    fresh.set(letter == 'b');
                    PiDetail("test %c: from here on the chip %s after a join on 5 GHz that comes after a stay on 2.4 GHz", letter, letter == 'b' ? "starts anew" : "does not start anew");
                }
            } else if ((letter >= 'k' && letter <= 'm') || (letter >= 'o' && letter <= 'r')) {
                const AtGoodbye wish = letter == 'l' ? AtGoodbye::always : letter == 'm' ? AtGoodbye::silent : letter == 'o' ? AtGoodbye::locked : letter == 'p' ? AtGoodbye::standing : letter == 'q' ? AtGoodbye::withheld : letter == 'r' ? AtGoodbye::held : AtGoodbye::nothing;
                if (wish != atGoodbye) {
                    setAtGoodbye(wish);
                    PiDetail("test %c: at a goodbye %s", letter, letter == 'q' ? "the link is ended from here, and macOS's order to look for another access point does not reach the chip" : letter == 'r' ? "macOS's order to look for another access point does not reach the chip" : letter == 'p' ? "the link is ended from here; the chip's changes are locked from now on" : letter == 'o' ? "changes are locked and the link is ended from here" : letter == 'l' ? "the link is ended from here" : letter == 'm' ? "the link is ended from here if no handshake follows" : "the chip does as it likes");
                }
            } else if (letter == 't' || letter == 'u') {
                testLook(letter);
            } else if (letter != 0 && letter != _radioTest) {
                testRadio(letter);
            }
            if (_heldBack.note(_command, length)) {
                PiDetail("test: %u settings are kept from the chip from here on, the last one: %s", _heldBack.count(), _heldBack.last());
            }
            _measured = true;
            _stateDown = false;
            return askCounters(Flight::search);
        }
        if (measures && !_stateDown && (_state == State::rest || _state == State::after)) {
            return askState(); // the whole list while no search runs
        }
        if (joins({ _command, length })) {
            fresh.ordered(commands::joinsOn5GHz(_command, length));
            if (_farewell.at != 0 && _farewell.join == 0) {
                _farewell.join = sinceGoodbye(_platform.now());
            }
            _supplicant.choose(_command, length, _joinStep == 0);
        }
        if (!_countryAsked && strcmp(nameOf({ _command, length }), "autocountry_default") == 0) {
            _countryAsked = true;
            return sendOwn(make(bcdc::kGetVar, false, "country", 0, 12), Flight::country);
        }
        const char *const wanted = _countryWaits[0] != 0 ? _countryWaits : _countrySet;
        if (!_countryAsked && wanted[0] != 0 && headerOf({ _command, length }).command == kUp && (headerOf({ _command, length }).flags & bcdc::kFlagSet) != 0) {
            _countryAsked = true;
            make(bcdc::kSetVar, true, "country", 0, commands::kCountryCommand - sizeof(bcdc::Header));
            const size_t own = commands::writeCountry(_command, wanted);
            _countryWaits[0] = 0;
            return sendOwn(own, Flight::again);
        }
        bool nowhere = false;
        if (strcmp(nameOf({ _command, length }), "autocountry_default") == 0) {
            nowhere = !commands::chooseCountry(_command, length, country);
            const char *letters = reinterpret_cast<const char *>(_command) + sizeof(bcdc::Header) + sizeof("autocountry_default");
            if (nowhere) {
                PiDetail("neither the chip nor cywcountry names a country: none is set");
            } else {
                PiDetail("the country is set to %c%c%s", letters[0], letters[1], country[0] != 0 ? ", as cywcountry says" : ", the chip's own");
            }
            memcpy(_countrySet, nowhere ? "\0" : letters, 2);
        }
        if (followsMac() && headerOf({ _command, length }).command == bcdc::kSetCountry && takeCountry(length)) {
            return kIOReturnSuccess;
        }
        if (headerOf({ _command, length }).command == bcdc::kReassociate && (headerOf({ _command, length }).flags & bcdc::kFlagSet) != 0 && _farewell.at != 0 && _farewell.join == 0) { // kAfterGoodbyeUS after the goodbye sayFarewell() has ended this
            _farewell.order = _farewell.order != 0 ? _farewell.order : sinceGoodbye(_platform.now());
            if (atGoodbye == AtGoodbye::withheld || atGoodbye == AtGoodbye::held) {
                _farewell.kept++;
                bcdc::Header done = headerOf({ _command, length });
                done.length = 0;
                done.flags |= bcdc::kFlagError;
                done.status = bcdc::kNotAssociated; // what the chip says without a network. The core hears "unsupported" (statusForApple); any refusal takes back its "a change is under way"
                memcpy(_answer, &done, sizeof(done));
                finish({ _answer, sizeof(done) }, true);
                return kIOReturnSuccess;
            }
        }
        if (_heldBack.holds(_command, length)) {
            _counters.heldBack++;
            bcdc::Header done = headerOf({ _command, length });
            PiDetail("test: command %u %s is kept from the chip", done.command, nameOf({ _command, length }));
            done.length = 0;
            memcpy(_answer, &done, sizeof(done));
            finish({ _answer, sizeof(done) }, true); // "done", as far as the core knows
            return kIOReturnSuccess;
        }
        commands::fit(_command, length, _linked);
        if (atGoodbye == AtGoodbye::standing && headerOf({ _command, length }).command == bcdc::kSetVar && strcmp(nameOf({ _command, length }), "roam_off") == 0
            && length >= sizeof(bcdc::Header) + sizeof("roam_off") + 4) {
            _command[sizeof(bcdc::Header) + sizeof("roam_off")] = 1; // macOS takes the lock back at each finished join
        }
        commands::setStay(_command, length, _searchTest);
        const Bytes command = { _command, length };
        if (joins(command)) {
            const size_t own = _supplicant.joinCommand(_joinStep, command, _answer, sizeof(_answer), ++_ownId);
            if (own != 0) {
                memcpy(_command, _answer, own);
                CYW_TRY(sendOwn(own, Flight::join));
                _joinStep++;
                return kIOReturnSuccess;
            }
        }
        size_t stood = 0;
        // The network's key: this firmware could do nothing with it. And "wait until an access point says which country this is": the core sends it as
        // the chip knows no `autocountry`; Linux never does. And a country without a name: the core would end its start at a refusal
        // And country_default, which the core switches on before it names macOS's country: this firmware has nothing like it
        if (_supplicant.noteCommand(_command, length) || headerOf(command).command == bcdc::kSetRegulatory || nowhere || (followsMac() && headerOf(command).command == bcdc::kSetVar && strcmp(nameOf(command), "country_default") == 0)) {
            bcdc::Header done = headerOf(command);
            done.length = 0;
            memcpy(_answer, &done, sizeof(done));
            stood = sizeof(done);
        } else if (standIns) {
            stood = _standIns.answer(_command, length, _answer, sizeof(_answer));
        }
        if (stood != 0) {
            finish({ _answer, stood }, true);
            return kIOReturnSuccess;
        }
        const uint8_t *scan = _command + sizeof(bcdc::Header) + sizeof("escan");
        if (commands::isScan(_command, length)) {
            _scanAt = _platform.now();
            _lookDue = _scanAt + kLookUS; // the chip changes to nobody while a search runs
            _lowRuns = 0;
            for (size_t i = 0; length >= sizeof(bcdc::Header) + 6 + 72 && i < load16(scan + 68) && sizeof(bcdc::Header) + 6 + 72 + 2 * i + 2 <= length; i++) {
                _lowRuns += (load16(scan + 72 + 2 * i) & 0xc000) == 0 ? 1 : 0;
            }
        }
        if (measures) {
            if (joins(command)) {
                strlcpy(_search, "join", sizeof(_search));
            } else {
                snprintf(_search, sizeof(_search), "search, %u from %u", length > sizeof(bcdc::Header) + 6 + 72 ? load16(scan + 68) : 0,
                    length > sizeof(bcdc::Header) + 6 + 72 ? scan[72] : 0); // how many channels, and the first
            }
            _searching = true;
            if (joins(command)) {
                _state = State::off; // nothing is asked for this by itself while a network is joined
                _stateWished = false;
            } else if (_state == State::searches) {
                _stateChannel = length > sizeof(bcdc::Header) + 6 + 72 ? scan[72] : 0;
                _stateNext = 0;
                bzero(_stateSeen, sizeof(_stateSeen));
            }
            _pointCount = _lowPoints = 0;
        }
        if ((_searchTest & commands::kOldJoin) == 0) {
            length = commands::joinAsLinux(_command, length, sizeof(_command));
        }
        const size_t most = commands::toSend(_command, length);
        if (most == 0) {
            bcdc::Header done = headerOf(command);
            PiError("command %u %s has %zu bytes, more than the chip takes: refused", done.command, nameOf(command), length);
            done.length = 0;
            done.flags |= bcdc::kFlagError;
            done.status = bcdc::kUnsupported;
            memcpy(_answer, &done, sizeof(done));
            finish({ _answer, sizeof(done) }, true);
            return kIOReturnSuccess;
        }
        const IOReturn result = _port->command({ _command, most });
        starve(result);
        CYW_TRY(result);
        if (joins(command)) {
            _order.joins();
        }
        _flight = Flight::core;
        _flightId = uint16_t(headerOf(command).flags >> 16);
        _flightLength = most;
        _sentAt = _platform.now();
        return kIOReturnSuccess;
    }
    if (_searchOver) {
        _searchOver = false; // asked once, whatever the answer
        return askCounters(Flight::search);
    }
    if (_questions != 0) {
        return askQuestion();
    }
    if (!_stateDown && (_state == State::after || (_state == State::searches && _searching && _platform.now() >= _stateDue))) {
        return askState();
    }
    if (_linked && _platform.now() >= _countersAt) {
        _countersAt = _platform.now() + kCountersUS;
        return askCounters(Flight::counters);
    }
    if (fresh.asks() && fresh.linkedUS(_platform.now()) >= FreshStart::kAskUS) { // not amid the handshake
        return sendOwn(make(bcdc::kGetVar, false, "chanspec", 0, 16), Flight::home);
    }
    if (searchTests && _linked) {
        if (_sharesLeft == 0 && _platform.now() >= _sharesAt) {
            _sharesAt = _platform.now() + kCountersUS;
            _sharesLeft = kShares;
        }
        if (_sharesLeft != 0) {
            return askSharing();
        }
    }
    if (_floorWanted || (_radio == Radio::noise && _platform.now() >= _radioDue)) {
        const Flight flight = _floorWanted ? Flight::floor : Flight::noise;
        _floorWanted = false;
        const bcdc::Header header = { bcdc::kGetPhyNoise, 4, uint32_t(uint16_t(++_ownId)) << 16, 0 };
        bzero(_command, sizeof(header) + header.length);
        memcpy(_command, &header, sizeof(header));
        return sendOwn(sizeof(header) + header.length, flight);
    }
    if (_radio == Radio::counters) {
        return askCounters(Flight::radio);
    }
    return kIOReturnSuccess;
}

void Exchange::takeAnswer(Bytes answer)
{
    const bcdc::Header said = headerOf(answer), asked = headerOf({ _command, sizeof(_command) });
    if (_flight == Flight::none || answer.length < sizeof(said) || said.command != asked.command || uint16_t(said.flags >> 16) != _flightId) {
        return; // to a command that was given up
    }
    const Flight flight = _flight;
    _flight = Flight::none;
    if (_againAt != 0) { // the first answer came after all
        _againAt = 0;
        _starved = false;
    }
    _counters.commands++;
    const uint64_t took = _platform.now() - _sentAt;
    if (_count != 0) {
        _chipUS += took;
    }
    if (took > _counters.longestAnswerUS) {
        _counters.longestAnswerUS = took;
        _counters.slowestCommand = said.command;
    }
    const bool taken = (asked.flags & bcdc::kFlagSet) != 0 && (said.flags & bcdc::kFlagError) == 0;
    const char *const letters = reinterpret_cast<const char *>(_command) + sizeof(bcdc::Header) + sizeof("country"); // of one that sets it
    if (taken && asked.command == bcdc::kSetVar && strcmp(nameOf({ _command, sizeof(bcdc::Header) + asked.length }), "country") == 0) {
        memcpy(_countrySet, letters, 2);
        _countryAsked = true;
        _counters.countriesSet += _countryTaken ? 0 : 1;
        _countryTaken = true;
    }
    if (taken && !_upSaid && asked.command == kUp) { // the radio goes on: from now on it follows a country's rules
        _upSaid = true;
        PiBasic("country: set in %u of %u starts of the chip", unsigned(_counters.countriesSet), unsigned(_counters.chipStarts));
    }
    if (flight == Flight::core && taken && asked.command == bcdc::kSetPowerSaving && asked.length >= 4) {
        _dozeOrder = _dozeSet = int32_t(load32(_command + sizeof(bcdc::Header)));
        _dozeAsked = awake == Awake::no; // the counter is to say what holds now
    }
    if (flight == Flight::core) {
        const size_t length = answer.length < sizeof(_answer) ? answer.length : sizeof(_answer);
        memcpy(_answer, answer.data, length);
        if ((said.flags & bcdc::kFlagError) != 0 && joins({ _command, sizeof(bcdc::Header) + asked.length })) {
            _order.refused();
        }
        if (asked.command == bcdc::kGetBssInfo && said.status == 0 && length > sizeof(said) + 4) { // of the network joined: its noise is missing as in a scan
            fillNoise(_answer + sizeof(said) + 4, length - sizeof(said) - 4);
            _floorWanted = _floorWanted || _floorMissing;
            _floorMissing = false;
        }
        finish({ _answer, length }, false);
        return;
    }
    const bool refused = (said.flags & bcdc::kFlagError) != 0;
    if (flight == Flight::sharing) { // not into the journal: every two seconds
        return takeSharing(answer.from(sizeof(said)), refused);
    }
    if (asked.command == bcdc::kSetVar && strcmp(nameOf({ _command, sizeof(bcdc::Header) + asked.length }), "wsec_key") == 0) {
        _supplicant.keyAnswered(refused ? said.status : 0);
    }
    _owner.noted(asked.command, (asked.flags & bcdc::kFlagSet) != 0, nameOf({ _command, sizeof(bcdc::Header) + asked.length }), refused ? said.status : 0, false);
    if (flight == Flight::home) {
        const Bytes value = answer.from(sizeof(said));
        const bool silent = refused || value.length < 4;
        fresh.band(silent ? 0 : load32(value.data), silent);
        return;
    }
    if (flight == Flight::join) {
        _supplicant.joinAnswered(_joinStep - 1, refused ? said.status : 0, answer.from(sizeof(said)));
    } else if (flight == Flight::exchange) {
        _supplicant.exchangeAnswered(answer.from(sizeof(said)), refused ? said.status : 0);
    } else if (flight == Flight::elements) {
        _supplicant.questionAnswered(answer.from(sizeof(said)), refused ? said.status : 0);
        takeEarly();
    }
    if (flight == Flight::again) {
        PiBasic("the chip has started anew: the country is set to %c%c again, status %d", letters[0], letters[1], refused ? said.status : 0);
        _countryAsked = !refused || memcmp(letters, _countrySet, 2) == 0; // else the one before goes out next
    } else if (flight == Flight::named) {
        PiDetail("the country is set to %c%c, as macOS says, status %d", letters[0], letters[1], refused ? said.status : 0);
    }
    if (flight == Flight::country && !refused && answer.length >= sizeof(said) + 12) {
        const uint8_t *has = answer.data + sizeof(said);
        const auto letter = [](uint8_t each) { return each >= 32 && each < 127 ? char(each) : '-'; };
        PiDetail("the chip's own country is %c%c, revision %d of %c%c", letter(has[0]), letter(has[1]), int32_t(load32(has + 4)), letter(has[8]), letter(has[9]));
    }
    if (flight == Flight::noise || flight == Flight::floor) {
        const int32_t noise = refused || answer.length < sizeof(said) + 4 ? 0 : int32_t(load32(answer.data + sizeof(said)));
        _floorAt = _platform.now(); // also after a refusal: not again at once
        if (noise < 0 && noise >= -127) {
            _floor = noise;
        }
        if (flight == Flight::noise) {
            _noise = noise;
            _radio = Radio::counters;
        }
    } else if (flight == Flight::radio) {
        _radio = Radio::quiet;
        if (!refused) {
            sayRadio(answer.from(sizeof(said)));
        }
    }
    if (flight == Flight::lock || flight == Flight::leave) {
        const bool lock = flight == Flight::lock;
        uint32_t &out = lock ? _farewell.lockOut : _farewell.leaveOut, &back = lock ? _farewell.locked : _farewell.left;
        if (_farewell.at != 0 && out == 0) {
            out = sinceGoodbye(_sentAt);
            back = sinceGoodbye(_platform.now());
        }
        if (lock && refused) {
            PiDetail("goodbye: the chip refuses roam_off; status %d", int(said.status));
        }
    }
    if (flight == Flight::look) {
        PiDetail("test %c: the chip is sent to look for another access point on channel %u; status %d", _look, _look == 't' ? 6 : 36, refused ? int(said.status) : 0);
        _look = 0;
    }
    if (flight == Flight::leave && _leaveLines < kMostLeaves) {
        _leaveLines++;
        PiDetail("goodbye: the link is ended from here, %s; status %d", atGoodbye == AtGoodbye::silent ? "as no handshake follows the chip's change" : "before the chip looks for another access point by itself", refused ? int(said.status) : 0);
    }
    if (flight == Flight::bundles) { // refused: they do not come, and nothing else depends on it
        PiDetail("several frames in one transfer: %s", refused ? "the chip refuses" : _bundles != 0 ? "on" : "off");
    }
    if (flight == Flight::heed && refused) {
        PiError("the chip refuses btc_mode %d: %d", int(_sharing), int(said.status));
    } else if (flight == Flight::heeds && !refused && answer.length >= sizeof(said) + 4) {
        _counters.sharing = load32(answer.data + sizeof(said));
        PiBasic("the chip shares the antenna with Bluetooth by its mode %u", unsigned(_counters.sharing));
    }
    if (flight == Flight::doze && refused) {
        PiError("the chip refuses to save power in the way %d: %d", int(_dozeSet), int(said.status));
    } else if (flight == Flight::dozes && !refused && answer.length >= sizeof(said) + 4) {
        _counters.dozes = load32(answer.data + sizeof(said));
        if (const Awake wish = awake; wish != Awake::pauses || wish != _dozeTold) {
            _dozeTold = wish;
            PiBasic("on %u GHz the chip %s now (%u)%s", fresh.gigahertz(), _counters.dozes == 0 ? "stays awake" : "dozes, as macOS orders,", unsigned(_counters.dozes), wish == Awake::pauses ? "; only in the pauses it is to stay awake" : "");
        }
    }
    if (flight == Flight::warmth) {
        _warmthRefused = refused;
        _counters.warmth = !refused && answer.length >= sizeof(said) + 4 ? load32(answer.data + sizeof(said)) : kNotAsked;
    }
    if (flight == Flight::burst) {
        takeBurst(answer.from(sizeof(said)), refused ? said.status : 0);
    } else if (flight == Flight::search) {
        saySearch(refused ? Bytes{} : answer.from(sizeof(said)));
    } else if (flight == Flight::question) {
        sayAnswer(answer.from(sizeof(said)), refused ? said.status : 0);
    } else if (flight == Flight::state) {
        sayState(answer.from(sizeof(said)), refused ? said.status : 0);
    }
    if (flight == Flight::counters && !refused) {
        uint8_t statistics[commands::kStatistics];
        const size_t length = commands::statisticsForApple(answer.data + sizeof(said), answer.length - sizeof(said), statistics);
        if (length != 0) {
            _owner.counted({ statistics, length });
        }
    }
    wipe(_command, sizeof(_command)); // it may have been a key
}

/// The access point's first frame, if it had to wait.
void Exchange::takeEarly()
{
    size_t length = 0;
    if (_supplicant.takeEarly(_eapol, sizeof(_eapol), length) && length != 0) {
        _eapolLength = length;
    }
}

/// A scan result with the noise filled in, if the chip left it out and it is known; else the event as it is.
Bytes Exchange::withNoise(Bytes event)
{
    const size_t start = commands::resultWithoutNoise(event.data, event.length);
    if (start == 0) {
        return event;
    }
    if (event.length > sizeof(_result)) {
        return event;
    }
    memcpy(_result, event.data, event.length);
    fillNoise(_result + start, event.length - start);
    return { _result, event.length };
}

/// In a network's description (wl_bss_info).
void Exchange::fillNoise(uint8_t *bss, size_t length)
{
    if (length < 126 || bss[80] != 0) {
        return;
    }
    _floorMissing = _floorMissing || _floorAt == 0 || _platform.now() - _floorAt >= kFloorUS;
    if (_floor == 0) {
        return;
    }
    bss[80] = uint8_t(int8_t(_floor));
    if (load16(bss + 124) == 0) { // signal to noise
        const int32_t above = int16_t(load16(bss + 78)) - _floor;
        const uint16_t ratio = uint16_t(above > 0 ? above : 0);
        memcpy(bss + 124, &ratio, sizeof(ratio));
    }
}

/// Times after a goodbye. True: the event is of a link that the chip has brought up by itself although it is being ended; neither the supplicant nor the core hears of it.
bool Exchange::noteFarewell(uint32_t type, uint32_t status, uint16_t flags)
{
    const uint64_t now = _platform.now();
    if ((type == bcdc::kDeauthByThem || type == bcdc::kDisassocByThem) && status == bcdc::kStatusSuccess && _linked) {
        sayFarewell();
        _farewell.at = now;
        _farewell.search = _scanAt == 0 ? 0 : now > _scanAt ? uint32_t(now - _scanAt) : 1;
        return false;
    }
    if (_farewell.at == 0 || now - _farewell.at >= kAfterGoodbyeUS) {
        return false;
    }
    const bool link = type == bcdc::kLink, up = link && (flags & bcdc::kLinkUp) != 0, roam = type == bcdc::kRoam, ours = endsAll() && _farewell.join == 0;
    if (link && !up) {
        const bool known = _farewell.down != 0;
        _farewell.down = known ? _farewell.down : sinceGoodbye(now);
        return ours && known && !_linked; // the end of a hidden one
    }
    if (up && _farewell.up == 0 && _farewell.join == 0) {
        _farewell.up = sinceGoodbye(now);
    }
    if (roam && _farewell.roam == 0 && _farewell.join == 0) { // after macOS's join it is of that one
        _farewell.roam = sinceGoodbye(now);
        _farewell.roamStatus = status;
    }
    if (!ours || !(up || (roam && status == bcdc::kStatusSuccess))) {
        return false;
    }
    _farewell.hidden += up ? 1 : 0;
    _leaves = _leaves || up;
    return true;
}

/// While the driver runs. The standing lock is set, or taken back, at once if a network is joined; else macOS sets roam_off itself at the next join.
void Exchange::setAtGoodbye(AtGoodbye wish)
{
    if ((wish == AtGoodbye::standing) != (atGoodbye == AtGoodbye::standing) && _linked) {
        _locks = true;
        _lock = wish == AtGoodbye::standing ? 1 : 0;
    }
    atGoodbye = wish;
}

void Exchange::sayFarewell()
{
    if (_farewell.at != 0 && _farewellLines < kMostLeaves) {
        _farewellLines++;
        const Farewell &f = _farewell;
        PiDetail("goodbye, us after it (0: never): search %u, lock %u to %u, leave %u to %u, down %u, up %u, event 19 %u (%u), join %u, links hidden %u, order 53 %u, kept %u",
            f.search, f.lockOut, f.locked, f.leaveOut, f.left, f.down, f.up, f.roam, f.roamStatus, f.join, f.hidden, f.order, f.kept);
    }
    _farewell = Farewell();
}

void Exchange::takeEvent(Bytes event)
{
    _counters.events++;
    {
        uint32_t type = 0, status = 0;
        uint16_t flags = 0;
        if (commands::readEvent(event.data, event.length, type, status, flags) && noteFarewell(type, status, flags)) {
            return;
        }
    }
    _supplicant.noteEvent(event.data, event.length); // at once: the access point's first frame may come before the core hears of the link
    takeEarly(); // or even before the link's event
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    if (commands::readEvent(event.data, event.length, type, status, flags) && Supplicant::isOurs(type)) {
        return;
    }
    if (atGoodbye != AtGoodbye::nothing && _linked && (type == bcdc::kDeauthByThem || type == bcdc::kDisassocByThem) && status == bcdc::kStatusSuccess) {
        _locks = atGoodbye == AtGoodbye::locked;
        _lock = 1;
        _leaves = endsAll() || atGoodbye == AtGoodbye::always || atGoodbye == AtGoodbye::withheld;
        _goodbyeAt = _platform.now();
    } else if (type == bcdc::kLink) {
        _leaves = _locks = false; // it is down already, or a new one: that is not to be ended
        if ((flags & bcdc::kLinkUp) == 0) {
            _silentAt = 0;
        } else if (atGoodbye == AtGoodbye::silent && _goodbyeAt != 0 && _platform.now() - _goodbyeAt < kAfterGoodbyeUS) { // no link down between: the chip's own change
            _silentAt = _platform.now() + kSilentUS; // a link that is told once more does not put it off or call it off
        }
        _goodbyeAt = 0;
    }
    if (_searching && type == bcdc::kEscanResult && status == bcdc::kStatusPartial) {
        countPoint(event);
    }
    if (type == bcdc::kEscanResult && status != bcdc::kStatusPartial) {
        _scanAt = 0;
    }
    if (searchTests && type == bcdc::kAuth && status != bcdc::kStatusSuccess) {
        _questions |= kLoginChannel | kLoginNoise | kLoginBusy;
    }
    event = withNoise(event);
    if (type == bcdc::kEscanResult && status != bcdc::kStatusPartial && _floorMissing) {
        _floorMissing = false;
        _floorWanted = true;
    }
    const uint8_t *frames[2];
    size_t lengths[2];
    const size_t count = _order.put(event.data, event.length, frames, lengths);
    for (size_t i = 0; i < count; i++) {
        const bool read = commands::readEvent(frames[i], lengths[i], type, status, flags);
        if (read && type == bcdc::kSetSsidEvent && _radio == Radio::quiet && _radioLines < kMostRadio) {
            if (++_radioLines == kMostRadio) {
                PiDetail("radio: %u joins: the chip's counters are not written any more", _radioLines);
            }
            _joinStatus = status;
            _radio = Radio::noise;
            _radioDue = _platform.now() + kRadioUS;
        }
        if (_searching && ((type == bcdc::kEscanResult && status != bcdc::kStatusPartial) || type == bcdc::kSetSsidEvent)) {
            _searchOver = true;
        }
        if (read && type == bcdc::kEscanResult && status != bcdc::kStatusPartial) {
            _lowAsked += _lowRuns; // one that was broken off too: the chip threw away of that one as well
            _searchOver = _searchOver || _lowAsked >= kLowChannels;
        }
        if (read && type == bcdc::kLink) {
            _linked = (flags & bcdc::kLinkUp) != 0;
            const uint64_t now = _platform.now();
            const Bytes name = _supplicant.joinName();
            fresh.link(_linked, now, name.data, name.length);
            _countersAt = now + kCountersUS / 4;
            _sharesAt = _platform.now() + kCountersUS / 4;
            _sharesLeft = 0;
            _sharesNew = true;
            if (searchTests && _linked) {
                _linkedAt = _platform.now();
            }
            _leaveAsked = false;
        }
        _owner.happened({ frames[i], lengths[i] });
    }
}

IOReturn Exchange::takeFrame(Bytes frame)
{
    size_t answerLength = 0;
    _counters.framesIn++;
    _counters.bytesIn += frame.length;
    if (!_supplicant.takeFrame(frame.data, frame.length, _eapol, sizeof(_eapol), answerLength)) {
        _owner.received(frame);
        return kIOReturnSuccess;
    }
    if (answerLength != 0) {
        _eapolLength = answerLength; // goes out in sendNext()
    }
    return kIOReturnSuccess;
}

/// Whether the chip's interrupt does what it should. If it stays away, everything would come late; if it comes for nothing, a processor would do nothing else.
void Exchange::judgeCall(bool called, bool found, bool spoke)
{
    if (called) {
        _counters.calls++;
        _counters.callsEmpty += spoke ? 0 : 1;
        _missed = 0;
        _empty = spoke ? 0 : _empty + 1;
    } else if (_armed && found) {
        _counters.callsMissed++;
        _missed++;
    }
    if (_believes && (_missed >= kMostMissed || _empty >= kMostEmpty)) {
        PiError("the chip's interrupt %s: from now on the chip is asked", _missed >= kMostMissed ? "does not come" : "comes for nothing");
        _believes = false;
    }
}

IOReturn Exchange::step(bool called)
{
    if (_port == nullptr) {
        // No chip: the core hears so of each command
        while (_count != 0) {
            const Waiting &head = _waiting[_first];
            if (commands::fromApple(head.bytes.data, head.bytes.length, _command, sizeof(_command)) == 0) {
                bzero(_command, sizeof(bcdc::Header));
            }
            finish({}, false);
        }
        return kIOReturnSuccess;
    }
    _gave = _roomless = _full = false;
    const uint64_t begun = _platform.now();
    if (_steppedAt != 0 && begun - _steppedAt > _gapUS) {
        _gapUS = begun - _steppedAt;
    }
    if (_gapUS > _counters.longestGapUS) {
        _counters.longestGapUS = _gapUS;
    }
    _steppedAt = 0;
    _counters.steps++;
    const uint64_t lastSent = _sentAt;
    judgeTransfer();
    IOReturn result = sendNext();
    const bool prompted = _sentAt != lastSent; // what the chip says now can be the answer already, before its call gets here
    uint64_t inPort = _platform.now() - begun;
    bool found = false, spoke = false, drained = false, left = false;
    _armed = _armed && !called;
    if (_gave && result == kIOReturnSuccess) {
        return result; // one answer in a step: what the core does after it comes before what the chip says next
    }
    if (result == kIOReturnNoResources) {
        result = kIOReturnSuccess; // once the chip has said more
    }
    unsigned taken = 0;
    for (; result == kIOReturnSuccess && taken < kAtOnce && _platform.now() >= _holdUntil; taken++) {
        ChipPort::Item item;
        const uint64_t asked = _platform.now();
        result = _port->next(item);
        inPort += _platform.now() - asked;
        spoke = spoke || item.spoke;
        if (_roomlessAt != 0 && _port->room()) {
            _roomAt = _platform.now();
            _counters.roomlessUS += _roomAt - _roomlessAt;
            _roomlessAt = 0;
        }
        if (result != kIOReturnSuccess || item.kind == ChipPort::Item::none) {
            drained = result == kIOReturnSuccess && !item.more;
            left = item.more;
            break;
        }
        found = true;
        _activeAt = _platform.now();
        if (item.kind == ChipPort::Item::answer) {
            takeAnswer(item.bytes);
        } else if (item.kind == ChipPort::Item::event) {
            takeEvent(item.bytes);
        } else {
            CYW_TRY(takeFrame(item.bytes));
        }
        if (_gave || _eapolLength != 0 || _supplicant.keysWaiting() || _supplicant.exchangeWaiting() || _supplicant.questionWaiting()) {
            break; // as above; and a handshake goes on at once, in the next step
        }
    }
    if (_port->lostAnswer() && _flight != Flight::none && ((headerOf({ _command, sizeof(_command) }).flags & bcdc::kFlagSet) == 0 || _flight == Flight::doze)) { // that one sets the same again, and in Awake::pauses it goes out all the time
        _againAt = _platform.now() + kLostUS;
    }
    _full = left || taken == kAtOnce;
    if (listens && (found || drained)) {
        judgeCall(called, found && !prompted, spoke);
    }
    if (found || left) {
        _armed = false; // what may still be in the chip was announced with this, and is not announced again
    }
    if (drained && trusts() && !_armed) {
        _armed = _believes = _port->listen();
        if (!_armed) {
            PiError("the chip's interrupt cannot be switched on: the chip is asked");
        }
    }
    _counters.idleSteps += found ? 0 : 1;
    _counters.roomSteps += !found && spoke ? 1 : 0;
    _counters.portUS += inPort;
    if (inPort > _counters.longestStepUS) {
        _counters.longestStepUS = inPort;
    }
    if (result == kIOReturnSuccess && (_flight != Flight::none || _starved) && _platform.now() - _sentAt > kAnswerUS) {
        _counters.unanswered++;
        PiError("%s command %u", _flight != Flight::none ? "no answer to" : "the chip does not take", headerOf({ _command, sizeof(_command) }).command);
        result = kIOReturnNotResponding;
    }
    if (result != kIOReturnSuccess) {
        lose(result);
    }
    return result;
}

/// Nothing is asked of the chip any more. The commands stay with the core, unanswered, and it starts the chip again for them; it may use them for something
/// else before that without telling us, so nothing here may point to them.
void Exchange::lose(IOReturn result)
{
    if (result == kIOReturnAborted) { // given up on purpose, and the line before it says why: no fault, and none for the user's log
        PiDetail("the chip is given up");
    } else {
        PiError("the chip does not work any more: %08x", unsigned(result));
    }
    drop();
    _port = nullptr;
    _lost = true;
}

bool Exchange::stillWorks()
{
    if (!working()) {
        return false;
    }
    sayLate("is still worked on");
    if (_platform.now() - _waiting[_first].givenAt >= kPatienceUS) {
        _counters.unanswered++;
        lose(kIOReturnTimeout);
    }
    return working();
}

uint32_t Exchange::pause()
{
    if (_port == nullptr) {
        return _count != 0 ? 1 : 0;
    }
    const uint64_t now = _platform.now();
    const bool toSend = _count != 0 || _locks || _leaves || _ownLength != 0 || _supplicant.keysWaiting() || _supplicant.exchangeWaiting() || _supplicant.questionWaiting();
    const bool flies = _flight != Flight::none, soon = now < _holdUntil || _eapolLength != 0 || _supplicant.eventWaiting() || _state == State::after || (_state == State::searches && _searching);
    if (trusts() && _armed) {
        // The chip calls. Only what we have to do ourselves needs a time; the rest is a net, should it not call
        const bool ours = soon || _starved || _roomless || (toSend && !flies);
        _steppedAt = ours ? now : 0;
        return ours ? 1 : flies ? 10 : awake == Awake::pauses && _transfers ? 20 : 100; // the end of a transfer is not called
    }
    const bool busy = toSend || flies || soon || now - _activeAt < kActiveUS || trusts();
    _steppedAt = busy ? now : 0;
    return busy ? 1 : 10;
}

uint32_t Exchange::pauseUS()
{
    const uint32_t milliseconds = pause();
    return _full && milliseconds != 0 ? kBreathUS : 1000 * milliseconds;
}

void Exchange::drop()
{
    _full = false;
    _roomlessAt = _roomAt = 0;
    if (_count != 0) {
        sayLate("is given up");
    }
    _gapUS = _chipUS = 0;
    _first = _count = 0;
    _flight = Flight::none;
    _againAt = 0;
    _ownLength = 0;
    _radio = Radio::quiet;
    _radioAt = 0; // a chip that starts again counts from 0
    _joinStep = 0;
    _burst = Burst::rest;
    _bursting = false;
    _burstAt = 0;
    _bundles = 0; // SDIOPort switches them off at each start
    _sharing = -1;
    _sharingAsked = true;
    _counters.sharing = _counters.dozes = _counters.warmth = kNotAsked;
    _dozeOrder = _dozeSet = kNoOrder;
    _dozeAsked = true;
    _dozeTold = Awake::no;
    _transfers = _warmthRefused = false;
    _warmthDue = 0;
    _countryAsked = false; // its firmware is loaded anew
    _restartAskedAt = 0;
    _measured = _searching = _searchOver = false;
    _lowRuns = _lowAsked = 0;
    _lowSent = _lowThrown = 0; // as the chip's own
    _questions = 0;
    _state = State::rest;
    _stateNext = _stateLines = 0;
    _stateListed = _stateWished = _stateDown = false;
    _linked = _locks = _leaves = _starved = _lost = false;
    _goodbyeAt = _silentAt = 0;
    _farewell = Farewell();
    _scanAt = 0;
    _look = 0;
    _sharesLeft = 0;
    _leaveAsked = false;
    fresh.halted();
    _floorMissing = _floorWanted = false;
    _floorAt = 0;
    _holdUntil = _steppedAt = 0;
    _order = commands::EventOrder();
    _supplicant.forget();
    wipe(_command, sizeof(_command));
    wipe(_answer, sizeof(_answer));
    wipe(_eapol, sizeof(_eapol));
    _eapolLength = 0;
}

} // namespace cyw
