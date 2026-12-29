// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Commands.hpp
//  InfineonCYW43455
//
//  Between Apple's driver and the chip's firmware: commands as the core writes them, made into BCDC as Cypress firmware reads it. Plain C++,
//  tested on the Mac.
//

#ifndef Commands_hpp
#define Commands_hpp

#include "ChipModel.hpp"

namespace commands {

/// The core's header holds two lengths in BCDC's length field (AppleBCMWLANCommand::prepare): the room for the answer in its low 16 bits and
/// the command's own data in its high 16. Cypress firmware reads one length, of a buffer that the command fills and the answer overwrites.
/// Writes the command into `out` with that one length, the larger of the two, its data padded with zeros; returns its length, 0 if the
/// command is malformed or does not fit.
size_t fromApple(const void *command, size_t length, void *out, size_t room);

/// An event's reason (why a link ended, 802.11's numbers), for the log; the frame is one that readEvent() took.
uint32_t eventReason(const uint8_t *frame);
/// Changes a command from fromApple(), in place, where the core's way is not known to work with 7.45.265, into one that is:
/// - a scan's channels, which the core lists as bare numbers: chanspecs, 20 MHz wide with their band (as in our own scans on a Pi 5);
/// - a join's access points, which the core puts into a list that only newer firmware is known to read: the address itself if there is one,
///   any address if there are more, and the channels as chanspecs of 20 MHz (as brcmfmac does);
/// - a scan's flag "also on channels that are not allowed" (4): off, as in Linux's scans (Documents/Design.md, "Searches");
/// - a scan's stay on a channel where it asks, if there is one of 5 GHz in the list: as long as where it only listens. The chip's questions get out
///   in the core's 20 ms too, but a beacon comes only every 102 ms (Documents/Design.md, "Searches"). Not with a network `joined`, whose traffic
///   waits meanwhile, unless the scan is for a name;
/// - `autocountry_default`, which this firmware does not know: `country` with the same two letters;
/// - `mfp`: the core's value is not used. Off for WPA2, whose element offers no protected management frames; for WPA3 the Supplicant sets it to "required".
void fit(uint8_t *command, size_t length, bool joined = false);
bool isScan(const uint8_t *command, size_t length);
/// Before fit(), for an `autocountry_default`: `given`, two letters or "", takes the place of the core's letters, which are only what the chip itself has
/// answered to WLC_GET_COUNTRY. false: no country is named (none, more than two letters, or one of those that stand for "unknown" and "world").
bool chooseCountry(uint8_t *command, size_t length, const char *given);
/// Whether these are two big letters and a zero that name a country, as chooseCountry() wants them.
bool namesCountry(const uint8_t *letters);
/// Two letters of either size that somebody has written, as big ones with a zero. False, and nothing taken, if they name no country.
bool takeCountry(char *to, const char *written);
/// Makes a command with a header into the one that sets the country, as fit() writes it, with the same number. It takes kCountryCommand bytes, which it returns.
size_t writeCountry(uint8_t *command, const char *letters);
constexpr size_t kCountryCommand = 16 + 8 + 12;

/// For finding out how the chip asks for networks, on one start: the digit N of a scan for the name "cywtest-N", else -1.
int searchTest(const uint8_t *command, size_t length);
/// The same for a letter. What each does is told where it is handled: a, b, k to r, t and u in Exchange::sendNext(), c to h and s in Exchange::testRadio, x and y in HeldBack.
/// For what differs from Linux on 2.4 GHz, or shares the antenna there: the letter of a scan for "cywtest-c" to "-h" (Exchange::testRadio),
/// "-n" (the chip gets its firmware anew), "-b" and "-a" (it
/// starts anew after joins on 5 GHz, or does not: FreshStart) or "-s" (its state is listed), else 0.
char radioTest(const uint8_t *command, size_t length);
/// Whether a join, as the core gives it, begins with a channel of 5 GHz. false too for one that names no channel.
bool joinsOn5GHz(const uint8_t *command, size_t length);
/// Whether the log may show what a command of the core's sets: how deep the chip sleeps, when it hears beacons, how often it repeats. Never a key, a name or an address.
bool shown(uint32_t command, const char *name);
/// What the chip is not to be told any more, to find the setting that does harm: a scan for "cywtest-x" with a setting's name behind it, or a command's
/// number ("cywtest-xrtsthresh", "cywtest-x34"), puts that on the list, "cywtest-y" empties it.
class HeldBack {
public:
    /// Whether this scan changed the list. A name with other characters than a-z, 0-9, _ and : is none, nor is one that has to do with a join or its protection.
    bool note(const uint8_t *command, size_t length);
    /// Whether this one is on the list. Questions never are.
    bool holds(const uint8_t *command, size_t length) const;
    /// The last one noted, "" after "cywtest-y".
    const char *last() const { return _count != 0 ? _names[_count - 1] : ""; }
    unsigned count() const { return _count; }

private:
    static constexpr unsigned kMost = 8, kLongest = 23; // a network's name has 32 characters at most
    char _names[kMost][kLongest + 1] = {};
    unsigned _count = 0;
};
/// What a chip under Linux gives a steady answer to, to compare: the settings by name first, then the commands, whose `name` is only for the
/// log. The first kStateSending have to do with sending. None is a network's name, an address or a key. The last three: how busy a channel was, for the last three seconds in which
/// the chip was there (as sayAnswer tells).
struct StateQuestion {
    uint32_t command;
    const char *name;
    const char *asks = nullptr; // the setting's name for the chip, if it is not `name`
    uint32_t argument = 0;
};
constexpr unsigned kStateSending = 8;
extern const unsigned kStateQuestions;
StateQuestion stateQuestion(unsigned index);
/// N's lower bits, a scan's stay where it asks: as fit() makes it; the core's 20 ms; the firmware's own (as Linux scans: 40 ms); 320 ms with 16
/// questions (as Linux joins). kOldJoin: a join stays command 26.
constexpr int kStay = 3, kCoresStay = 1, kFirmwaresStay = 2, kLongStay = 3, kOldJoin = 4;
void setStay(uint8_t *command, size_t length, int stay);
/// Command 26 from fit() made into the iovar "join" as brcmfmac sends it, in place: 320 ms on the channel, with 16 questions. Command 26 names no times, and
/// the chip did not find a hidden network with it. Returns the new length; the old one if it is something else, or `room` is too small.
size_t joinAsLinux(uint8_t *command, size_t length, size_t room);

/// The most of a command that goes to the chip, with its header: as brcmfmac (BRCMF_TX_IOCTL_MAX_MSG_SIZE, bcdc.c). The firmware does not answer
/// longer ones at all. The header still names the whole length, which is the room for the answer.
constexpr size_t kMostSent = 1518;
/// How much of a command from fromApple() to send. A set is made as long as that, header too, if only zeros are lost. 0: it has data
/// beyond, so that it cannot be sent.
size_t toSend(uint8_t *command, size_t length);

/// The room the core gave for the answer to `command`, as the core writes it; 0 if it is malformed.
uint32_t answerRoom(const void *command, size_t length);

/// The firmware's answer, made what the core expects: no longer than the room it gave (the firmware answers with the whole buffer, which
/// may be longer because of the command's own data). Returns the answer's new length.
size_t toApple(void *answer, size_t length, uint32_t room);

/// Adds the word "sae" to the chip's answer to `cap`, which makes the core offer WPA3 Personal: the firmware has only "sae_ext", SAE by its host.
/// `answer` has its header; nothing changes if it has not that word, or if `room` (of the whole answer) is too small. Returns the new length.
size_t offerSAE(uint8_t *answer, size_t length, size_t room);
/// The same with "cdef" where the chip has both bands: with it the core gives the chip the country that macOS finds out (command 84), without it never.
size_t offerCountry(uint8_t *answer, size_t length, size_t room);

/// The status of a command as the core may hear it. An error that the core does not list for the command makes it reset the chip
/// (AppleBCMWLANCommander::serviceCompletedQueue, macOS 26.5); "unsupported" never does, whatever the command. This firmware's other errors
/// become that, but for the few that the core lists and may understand. `name`: the iovar's, or "".
int32_t statusForApple(uint32_t command, const char *name, int32_t status);

/// The chip's statistics as the core reads them. It takes the count of the network's beacons, its sign that the access point is still there
/// (without it, it resets the chip after 60 s), only from a newer firmware's "ecounters". This makes such a record (the interface's container:
/// AppleBCMWLANCore::parseIFStatsContainer) of 7.45.265's "counters", version 10. Returns its length, 0 for another version.
constexpr size_t kStatistics = 8 + 4 + 184 + 4 + 12;
/// The 20 MHz of a chanspec in which the network's beacons are; what is not 20, 40 or 80 MHz wide stays.
uint16_t primary(uint16_t chanspec);
/// Where the network's description (wl_bss_info) begins in an event with a scan result that has no noise in it; 0 for anything else.
size_t resultWithoutNoise(const uint8_t *event, size_t length);
size_t statisticsForApple(const uint8_t *counters, size_t length, uint8_t out[kStatistics]);

/// The bus's own answers for iovars that Cypress firmware refuses but Apple's driver cannot start without (Documents/Design.md, "Commands that this firmware refuses").
/// A set is remembered and answered as done; a get answers what was set, or zeros. Only the iovars in the table; the rest go to the chip.
/// Two are refused here, whatever the chip would say, as the bus could not do its part: a second interface, and monitor mode switched on.
class StandIns {
public:
    /// The answer to `command` (BCDC, as fromApple() makes it) if it is one of ours: returns its length, else 0.
    size_t answer(const void *command, size_t length, void *out, size_t room);
    /// The name of the last iovar that was stood in for, for logs.
    const char *lastName() const { return _name; }

    static constexpr unsigned kRoom = 64; // the most of a value that is remembered

private:
    struct Value {
        uint32_t length = 0;
        uint8_t bytes[kRoom] = {};
    };
    Value _values[8];
    char _name[40] = {};
};

/// An event frame's type, status and flags (wl_event_msg_t, after BDC's header and its padding); false if it is no event.
bool readEvent(const uint8_t *frame, size_t length, uint32_t &type, uint32_t &status, uint16_t &flags);

/// Whether an event frame is whole: Broadcom's header as brcmfmac wants it, all its data there, and in a scan's result all of the network's description.
bool soundEvent(const uint8_t *frame, size_t length);

/// The order in which the core must see a join's events. The firmware sends the link's coming up (WLC_E_LINK) before the join's end
/// (WLC_E_SET_SSID). The core, on the link, asks for the network's details, and its answer may send the core's "connect complete" only if
/// the join's end was seen before: otherwise the system waits for it and leaves the network after 10 s. Apple's PCIe chips answer slowly
/// enough; ours, through the model or SDIO, may not. So a link coming up waits until the join's end, and follows it.
class EventOrder {
public:
    /// Takes one event frame; returns how many frames go to the core now, in order, in `frames` and `lengths` (pointing at `frame` or at
    /// a copy held from before).
    size_t put(const uint8_t *frame, size_t length, const uint8_t *frames[2], size_t lengths[2]);
    bool holding() const { return _heldLength != 0; }
    /// The chip gets a command that joins: only from now until the join's end is a link held. One that comes up by itself has no such end.
    void joins() { _joining = true; }
    /// It has refused the command: no end will come.
    void refused() { _joining = false; }
    bool joining() const { return _joining; }

private:
    uint8_t _held[512];
    size_t _heldLength = 0;
    bool _joining = false;
};

} // namespace commands

#endif /* Commands_hpp */
