// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Exchange.hpp
//  InfineonCYW43455
//
//  Everything between Apple's core and the chip that is not the kernel's: commands made into the firmware's BCDC and sent one at a time, the
//  answers that the bus gives itself (commands::StandIns), the firmware's supplicant that this firmware has not (Supplicant), the order of a
//  join's events (commands::EventOrder), and the statistics that the core takes from a newer firmware's "ecounters". The same for the model and
//  for the chip over SDIO. Plain C++; the owner lets in one caller at a time.
//

#ifndef Exchange_hpp
#define Exchange_hpp

#include "FreshStart.hpp"
#include "ChipPort.hpp"
#include "Commands.hpp"
#include "Supplicant.hpp"

namespace cyw {

class Exchange {
public:
    /// Who gets the results. Called from step() only, never from command() or transmit(). The bytes are valid until the call returns.
    class Owner {
    public:
        /// A command is done; an empty answer: the chip gave none.
        virtual void answered(void *command, Bytes answer) = 0;
        virtual void happened(Bytes event) = 0;
        virtual void received(Bytes frame) = 0;
        /// The chip's statistics as the core reads them (commands::statisticsForApple), every few seconds while a network is joined.
        virtual void counted(Bytes statistics) = 0;
        /// For the log: a command and how it went, without its data.
        virtual void noted(uint32_t command, bool set, const char *name, int32_t status, bool stoodIn) = 0;
        /// The same for one that sets a number or a table of numbers from commands::shown's list, with what it sets.
        virtual void ordered(uint32_t command, const char *name, Bytes value) { (void)command, (void)name, (void)value; }

    protected:
        ~Owner() = default;
    };

    Exchange(Platform &platform, Owner &owner) : _platform(platform), _owner(owner), _supplicant(platform) {}
    ~Exchange() { drop(); }

    /// The chip, once its firmware takes commands; null: none.
    void setPort(ChipPort *port)
    {
        _port = port;
        if (port != nullptr) {
            _counters.chipStarts++;
            _countryTaken = _upSaid = false;
        }
        _lost = _armed = false;
        _believes = true;
        _missed = _empty = 0;
    }

    /// After a sleep in which the chip had no power: it counts as given up, so that the core's next command makes it start the chip again.
    void wake()
    {
        fresh.slept();
        lose(kIOReturnAborted);
    }

    /// Queues a command of the core's, as the core wrote it. `bytes` must stay valid until answered() or drop(). False if there is no room.
    bool command(void *token, Bytes bytes);
    /// Sends an Ethernet frame. kIOReturnNoResources: again after the next step(). kIOReturnNotReady: there is no chip.
    IOReturn transmit(Bytes frame, uint8_t priority = 0);
    /// Sends what waits and takes what came, some of it. An error: the chip does not work any more, and nothing is asked of it until
    /// setPort(). `called`: the chip did (ChipPort::listen). Nor does the core get an answer to its commands any more: only from commands that stay it learns that it has to start the chip again.
    IOReturn step(bool called = false);
    /// Whether the chip still works on a command of the core's, or has yet to get it.
    bool working() const { return _port != nullptr && _count != 0; }
    /// The core asks about a command that has no answer yet: is it still worked on? If not, it starts the chip again. Not for ever: a chip that has had
    /// kPatienceUS counts as lost, and is not asked any more.
    bool stillWorks();
    /// In how many milliseconds step() should be called again; 0: no need.
    uint32_t pause();
    /// The same in microseconds, and a short one after a step that took all it may: more waits, and only others are to have their turn.
    uint32_t pauseUS();
    /// At a halt: forgets all commands without an answer, the handshake and what else was going on.
    void drop();

    /// Since the start, not since the last halt. Read without a lock: each number is right, but they need not belong to the same moment.
    static constexpr uint64_t kNotAsked = 255;
    struct Counters {
        uint64_t framesIn, bytesIn, framesOut, bytesOut;
        uint64_t framesClassed;    ///< of framesOut, those with a priority
        uint64_t framesLate;       ///< sent by the core again later, as the chip took none at that moment
        uint64_t framesLost;       ///< the port failed with them
        uint64_t framesUnlinked;   ///< macOS sent them while there was no link: not given to the chip
        uint64_t framesForeign;    ///< macOS sent them under another address than ours: not given to the chip
        uint64_t chipStarts;       ///< counted where the chip has its firmware, apart from the next one
        uint64_t countriesSet;     ///< starts of the chip in which it took a country, counted by its own answer: at most once a start
        uint64_t freshStarts;      ///< the chip was given up just after a join on 5 GHz, or as somebody asked for it (FreshStart)
        uint64_t freshAway;        ///< and macOS did not come back to the same network within a minute
        uint64_t freshLeft;        ///< it was not given up, as it was not quiet in time
        uint64_t heldBack;         ///< settings that a test keeps from the chip (commands::HeldBack)
        uint64_t events;           ///< also those that the core does not get
        uint64_t commands;         ///< the core's, and the bus's own, that the chip answered
        uint64_t unanswered;       ///< the chip was given up for each
        uint64_t sharing = kNotAsked; ///< btc_mode as the chip said last; kNotAsked before that
        uint64_t dozes = kNotAsked; ///< how the chip saves power, as it said last: 0 it is awake, 2 it dozes; kNotAsked before that
        uint64_t dozeOrders;       ///< of the bus's own about that
        uint64_t warmth = kNotAsked; ///< in degrees Celsius, as the chip said last
        uint64_t askedAgain;       ///< questions whose answer was lost on the wire
        uint64_t steps, idleSteps; ///< looks at the chip, and those that found nothing
        uint64_t roomSteps;        ///< of those, in which the chip said something all the same: mostly that it takes more frames
        uint64_t roomlessUS;       ///< a packet waited because the chip took none
        uint64_t roomUnusedUS;     ///< and then, until one went out although it did
        uint64_t portUS;           ///< spent with the port: registers and the wire
        uint64_t longestStepUS;    ///< the most of it in one step
        uint64_t longestAnswerUS;  ///< that a command took
        uint64_t longestGapUS;     ///< between two steps although there was something to do
        uint32_t slowestCommand;   ///< the number of the command that took longest
        uint64_t calls;            ///< of the chip, by its interrupt
        uint64_t callsEmpty;       ///< and it had nothing then
        uint64_t callsMissed;      ///< it had something although it should have called and did not
    };
    const Counters &counters() const { return _counters; }

    bool listens = false; // the chip can call, and whoever hears it says so to step()
    bool standIns = true; // off only to see what the core does without them
    bool offerSAE = false; // the core hears that the chip can do WPA3's password exchange: not before the bus can
    void guardWhereOffered(bool on) { _supplicant.guardsWhereOffered = on; } ///< Supplicant.hpp
    char country[3] = {};  // two letters: the radio's rules, in place of what the chip has by itself
    bool macCountry = false; // the country that macOS finds out reaches the chip, as delivered. Two letters in cywcountry win
    /// Whether the chip may send several bundles in one turn on the air, as brcmfmac has it from the start and the core never asks for: without it the upload is half as fast (measured: 77 and 122 Mbit/s). Set each time that the core has switched the
    /// radio on, and read back for the log. `turns`: every kBurstTurnUS the other way, to compare both in the same air.
    enum class Bursts : uint8_t { untouched, on, turns };
    Bursts bursts = Bursts::on;
    static constexpr uint64_t kBurstTurnUS = 10000000;
    /// The firmware's setting bus:txglom. 0: each frame by itself, as after a start of the chip. Anything else: several in one transfer, and how many is the firmware's choice. At any time.
    volatile uint32_t bundles = 0;

    /// How the chip shares its one antenna on 2.4 GHz with its Bluetooth half: its variable btc_mode. 0: the Wi-Fi half pays no heed to the other. 1: as the board's settings have it. -1: it is
    /// not told. At any time; it goes out once the radio is on, after each start of the chip anew, and the chip is asked what it has then.
    volatile int32_t sharing = -1;
    static constexpr int32_t kMostSharing = 5;
    /// The chip stays awake on 2.4 GHz. macOS orders it to doze between the access point's beacons (command 86, 2) after each join, on either band; on 2.4 GHz it may then miss an access point
    /// whose beacons do not come as they should, always while nothing is to be sent or received. macOS's order goes to the chip as it is, and this one behind it as soon as the band is known. On 5 GHz, and without the wish, macOS's order holds. At any time.
    ///   always  uploads get about a third slower within some minutes
    ///   pauses  while many frames go to and fro macOS's order holds, as it does not doze then anyway; it is told to stay awake before it can fall asleep after them
    enum class Awake : int32_t { no, always, pauses };
    volatile Awake awake = Awake::no;
    static constexpr uint64_t kPauseUS = 60000;     ///< so long no frame: a pause. macOS has the chip wait 200 ms for one more before it dozes (pm2_sleep_ret)
    static constexpr uint64_t kTransferUS = 500000; ///< a transfer goes on for so long without a pause, and is judged anew each time
    static constexpr uint64_t kTransferFrames = 250; ///< with at least so many frames in each of these: a ping each 10 ms and its answers bring 100
    /// The chip is asked each kWarmthUS how warm it is (phy_tempsense), while a network is joined. At any time.
    volatile bool feelsWarmth = false;
    static constexpr uint64_t kWarmthUS = 10000000;
    static constexpr uint32_t kUsualBundles = 8; ///< the firmware's own, which brcmfmac leaves. No limit: up to 15 frames came at once on a Pi
    bool searchTests = false; // a scan for "cywtest-N" changes how the chip asks for networks (commands::searchTest), and the log says for each search and join what was sent
    /// What the bus does at an access point's goodbye. macOS orders the chip to look for another access point (command 53) within 0.1 s after it, and waits up to 2 s for a new link
    /// (IO80211Family's WCLDeauthDisassoc::handleDeauthDisassocWithReAssoc). The chip then often finds the one that is just leaving: a link without a handshake, and with
    /// Bluetooth on, Wi-Fi is slow from then on. As delivered it is `nothing`; the others are for tests (boot argument cywleave):
    ///   silent    the link is ended if no handshake has begun kSilentUS after the chip's change, so that a quick change to an access point that is there stays
    ///   always    the link is ended at the goodbye, and macOS joins as it sees fit. Not enough alone: the order still reaches the chip
    ///   locked    as `always`, but first macOS's own lock on such changes (roam_off 1); a link that the chip brings up all the same is ended again. macOS takes the
    ///             lock back at its next finished join. It does not hold against an order
    ///   standing  as `locked`, with roam_off 1 all the time: the chip looks for no better access point by itself
    ///   withheld  the link is ended at the goodbye, and the order does not reach the chip
    ///   held      only the order is kept back; macOS then ends the link itself after its 2 s
    enum class AtGoodbye : uint8_t { nothing, silent, always, locked, standing, withheld, held };
    void setAtGoodbye(AtGoodbye wish);
    AtGoodbye atGoodbye = AtGoodbye::nothing;
    static constexpr uint64_t kSilentUS = 1000000, kAfterGoodbyeUS = 3000000;
    /// The chip started anew just after a join on 5 GHz that comes after a stay on 2.4 GHz (FreshStart.hpp). Unless it is on(), it only tells whether the link may be slow. Within the gate.
    FreshStart fresh;
    /// Somebody asks for such a start now: the next steps do it. kIOReturnNotReady: no network is joined, or the chip is not there yet. kIOReturnBusy: one is under way, or the last
    /// one is not long ago.
    IOReturn askRestart();
    const Supplicant &supplicant() const { return _supplicant; }

    static constexpr size_t kMostCommand = 16 + 2032;

private:
    struct Waiting {
        void *token;
        Bytes bytes;
        uint64_t givenAt;
        uint32_t number; // for the log, also when `bytes` is gone
        char name[24];
    };
    enum class Flight : uint8_t { none, core, own, join, exchange, elements, counters, noise, radio, floor, country, named, search, question, state, burst, bundles, heed, heeds, doze, dozes, warmth, leave, lock, look, sharing, home, again };

    IOReturn sendNext();
    void judgeTransfer();
    int32_t dozeWish() const;
    bool followsMac() const { return macCountry && country[0] == 0; }
    bool takeCountry(size_t &length);
    IOReturn sendOwn(size_t length, Flight kind);
    void saySearch(Bytes counters);
    void judgeLow(uint32_t broadcast, uint32_t turnedAway);
    void countPoint(Bytes event);
    void testRadio(char letter);
    void testLook(char letter);
    IOReturn askSharing();
    void takeSharing(Bytes answer, bool refused);
    static constexpr unsigned kShares = 3; // btc_dos_status, ampdu_rxaggr, btc_params 27
    static constexpr uint32_t kTaskParam = 27; // of btc_params: 9 while an inquiry of Bluetooth's runs, 0x15 at rest or beside an LE search (under Linux); ffffffff: refused
    uint64_t _linkedAt = 0;
    static constexpr uint64_t kRefusedShare = ~0ull;
    static constexpr unsigned kMostShares = 1000; // lines
    uint64_t _shares[kShares] = {}, _sharesSaid[kShares] = {}, _sharesAt = 0;
    unsigned _sharesLeft = 0, _sharesLines = 0;
    bool _sharesNew = false;   // nothing was said since this link came up
    bool _leaveAsked = false;  // the core's order to leave waits, or did, for a last look
    commands::HeldBack _heldBack; // stays over a halt: a test may want the chip fresh
    IOReturn askState();
    void sayTaken();
    void sayState(Bytes answer, int32_t status);
    IOReturn askQuestion();
    void takeBurst(Bytes answer, int32_t status);
    void sayAnswer(Bytes answer, int32_t status);
    size_t make(uint32_t command, bool set, const char *name, uint32_t value, size_t room);
    void starve(IOReturn result);
    void lose(IOReturn result);
    void takeAnswer(Bytes answer);
    IOReturn takeFrame(Bytes frame);
    void takeEvent(Bytes event);
    void takeEarly();
    void judgeCall(bool called, bool found, bool spoke);
    bool trusts() const { return listens && _believes; }
    Bytes withNoise(Bytes event);
    void fillNoise(uint8_t *bss, size_t length);
    void finish(Bytes answer, bool stoodIn);
    void sayLate(const char *how);
    IOReturn askAgain();
    IOReturn askCounters(Flight kind);
    bool startsAnew(uint64_t now);
    void judgeBack();
    void judgeLink();
    void sayRadio(Bytes counters);

    static constexpr unsigned kWaiting = 128; // the core's queue holds as many
    static constexpr uint64_t kAfterJoinUS = 20000, kCountersUS = 2000000, kActiveUS = 200000, kAnswerUS = 5000000, kLateUS = 1000000, kRadioUS = 300000;
    static constexpr uint64_t kLostUS = 300000; // so long an answer may still come after a frame was lost: it may have been another one
    static constexpr unsigned kMostLate = 32;
    static constexpr uint64_t kWithdrawnUS = 100000; // a packet that does not come again in that time, macOS has taken back
    static constexpr uint32_t kBreathUS = 100;
    static constexpr unsigned kMostMissed = 20, kMostEmpty = 100; // in a row: then the chip is asked, as if it could not call
    // Below the 5 s after which the core, while it changes the power, takes its commands back whatever we say, and without a halt
    static constexpr uint64_t kPatienceUS = 4400000;

    Platform &_platform;
    Owner &_owner;
    ChipPort *_port = nullptr;
    commands::StandIns _standIns;
    commands::EventOrder _order;
    Supplicant _supplicant;

    Waiting _waiting[kWaiting];
    unsigned _first = 0, _count = 0;
    Flight _flight = Flight::none; // whose command the chip has
    uint16_t _flightId = 0, _ownId = 0;
    size_t _ownLength = 0; // of the bus's own command in _command that the chip has not taken yet
    Flight _ownKind = Flight::none;
    uint64_t _sentAt = 0;
    size_t _flightLength = 0;      // of it, in _command
    uint64_t _againAt = 0;         // when to ask the same again, as the answer may have been lost on the wire; or 0
    unsigned _joinStep = 0;        // of the bus's own commands before the join at the queue's head: how many the firmware has had
    enum class Burst : uint8_t { rest, set, ask };
    Burst _burst = Burst::rest;    // what is to be sent of `bursts`
    bool _bursting = false;        // as set last
    uint32_t _bundles = 0;         // of `bundles`, what the chip was told last
    int32_t _sharing = -1;         // and of `sharing`; and whether it is to be asked
    bool _sharingAsked = true;
    static constexpr int32_t kNoOrder = -1;
    int32_t _dozeOrder = kNoOrder, _dozeSet = kNoOrder; // macOS's last order about saving power that the chip took, and what it was told last, by whomever
    bool _dozeAsked = true;
    Awake _dozeTold = Awake::no;   // of which wish the log has the chip's answer: in the pauses it changes all the time
    uint64_t _movedAt = 0, _transferAt = 0, _moved = 0, _transferFrom = 0; // when the last frame was seen to go or come, since when frames are counted, and how many there had been
    bool _transfers = false;
    uint64_t _warmthDue = 0;
    bool _warmthRefused = false;
    uint64_t _burstAt = 0;         // when, or 0: the radio is not on yet
    char _countrySet[2] = {};      // the last one given to the chip. The core orders it at its first start only: after that the bus gives it, before "up"
    char _countryWaits[2] = {};    // what macOS has named since, while a network is joined; stays over a halt too
    bool _countryTaken = false, _upSaid = false; // since this start of the chip
    bool _countryAsked = false;    // what the chip has before the core sets it, for the log
    int _searchTest = 0;           // stays over a halt
    // Of a search or join, for the log: read before it, it was sent, it is over
    static constexpr unsigned kMostPoints = 128;
    uint8_t _points[kMostPoints][6]; // the access points that the search has found so far; the log gets their number only
    unsigned _pointCount = 0, _lowPoints = 0; // all, and those on 2.4 GHz
    bool _measured = false, _searching = false, _searchOver = false;
    // Whether the chip can send on 2.4 GHz, of every search and without searchTests: see judgeLow()
    static constexpr unsigned kLowChannels = 11, kMostDisturbed = 10; // judged from so many channels on; so many lines at most
    unsigned _lowRuns = 0, _lowAsked = 0;  // channels on 2.4 GHz: of the search that runs, and of those that ended since the last judgement
    uint32_t _lowSent = 0, _lowThrown = 0; // the chip's counters then
    bool _disturbed = false;               // stays over a halt, as the next
    unsigned _disturbedLines = 0;
    uint8_t _questions = 0, _question = 0; // what the log wants to hear of the chip, one bit each; and which was asked
    char _setting = 0;                   // the letter of the test whose setting is still to be made
    uint32_t _loginChannel = 0;          // where the last failed login was, in a test
    char _look = 0;                      // a test: the chip is sent to look for another access point of the network, as macOS does it, on channel 6 (t) or 36 (u)
    uint64_t _lookDue = 0, _lookAgainAt = 0;
    static constexpr uint64_t kLookUS = 3000000, kLookAgainUS = 20000000;
    char _radioTest = 0;                 // stays over a halt
    static constexpr uint64_t kRenewUS = 60000000; // a search by name comes in a dozen parts, and may come again after the start
    static constexpr uint64_t kPatientUS = 2000000; // for the core's orders under way, before a restart that somebody asked for
    uint64_t _restartAskedAt = 0;
    bool _renewed = false;               // by cywtest-n; stays over a halt, as the next
    uint64_t _renewedAt = 0;
    // What the chip's firmware says of its radio, for the log (of searchTests; again with cywtest-s): all at rest, what has to do with sending while searches run, all after the first one
    static constexpr unsigned kMostStateLines = 300; // of those while searches run
    static constexpr uint64_t kStateAgainUS = 10000000;
    static constexpr uint64_t kStateUS = 2000;       // between two questions while a search runs
    enum class State : uint8_t { off, rest, searches, after, done } _state = State::rest; // from the start on: before macOS joins a network that it knows
    unsigned _stateNext = 0, _stateLines = 0;
    bool _stateDown = false;             // the chip has just said that it is not up: the list waits for the next search
    bool _stateListed = false;           // the list after a search was made
    bool _stateWished = false;           // by cywtest-s, since the last join: then also with a network joined
    uint64_t _stateDue = 0;
    uint64_t _stateAgainAt = 0;          // asked for again no sooner: a search by name comes in a dozen parts
    uint32_t _stateSeen[commands::kStateSending] = {}; // of each answer to do with sending, a checksum: only another one is told
    uint16_t _stateChannel = 0;          // the first of the search that runs
    bool _takesIn = false, _takenIn = false; // the next question of a search on 2.4 GHz is what the receiver takes in; the one that flies was
    uint16_t _taken[256] = {};           // how often each answer came in this search: dBm in a byte, 0 for none
    char _search[24] = {};
    uint32_t _broadcast = 0, _turnedAway = 0, _glitches[3] = {}; // the chip's counters at the last reading
    uint64_t _holdUntil = 0;       // no events before this: see step()
    bool _lost = false; // the chip does not work any more, and was not halted yet
    bool _linked = false;
    bool _leaves = false; // a goodbye has come: the link is to be ended before anything else
    uint64_t _goodbyeAt = 0, _silentAt = 0; // 0: none
    bool _locks = false;                    // roam_off is to be set to _lock, before the leave
    uint32_t _lock = 1;
    bool endsAll() const { return atGoodbye == AtGoodbye::locked || atGoodbye == AtGoodbye::standing; }
    uint64_t _scanAt = 0;                   // since when a search of the core's is under way; 0: none is
    /// The last goodbye and what came after it, in microseconds; 0: never. The log says it once, kAfterGoodbyeUS later, from one clock
    struct Farewell {
        uint64_t at = 0;
        uint32_t search = 0; // how long a search of macOS's has been under way at the goodbye: with one the chip does not look for another access point
        uint32_t lockOut = 0, locked = 0, leaveOut = 0, left = 0, down = 0, up = 0, roam = 0, roamStatus = 0, join = 0;
        uint32_t order = 0, kept = 0; // macOS's first order to look for another access point, and how many were kept from the chip
        unsigned hidden = 0; // links of the chip's own that were kept from the core
    } _farewell;
    uint32_t sinceGoodbye(uint64_t when) const { return when > _farewell.at ? uint32_t(when - _farewell.at) : 1; }
    bool noteFarewell(uint32_t type, uint32_t status, uint16_t flags);
    void sayFarewell();
    unsigned _leaveLines = 0, _farewellLines = 0;
    static constexpr unsigned kMostLeaves = 60; // at most so many lines about goodbyes
    bool _starved = false;         // the chip takes no more just now, and a command waits: no packet may go before it
    bool _gave = false;            // in this step the core got an answer of the bus's own
    bool _full = false;            // the last step ended although the chip has more
    bool _roomless = false;        // the chip took no packet since the last step
    bool _armed = false;           // the chip has nothing, and will call
    bool _believes = true;         // its calls come, and mean something
    unsigned _missed = 0, _empty = 0;
    uint64_t _countersAt = 0, _activeAt = 0;
    uint64_t _roomlessAt = 0, _roomAt = 0; // since when a packet waits for room, 0: none does; and since when there is some again
    Counters _counters = {};
    uint64_t _steppedAt = 0; // 0: nothing was to be done then
    uint64_t _gapUS = 0;     // the longest between two steps since the queue was last empty
    uint64_t _chipUS = 0;    // that the chip had commands since then, without the one it has now
    unsigned _late = 0;      // lines about late commands

    // How the radio did in a join, for the log: what the chip takes for noise, and which of its counters have moved since the last join
    static constexpr unsigned kRadioCounters = 212, kMostRadio = 1000; // at most so many joins are logged
    enum class Radio : uint8_t { quiet, noise, counters } _radio = Radio::quiet;
    uint64_t _radioDue = 0; // not at once: a handshake may go on
    uint32_t _joinStatus = 0;
    int32_t _noise = 0;
    unsigned _radioLines = 0;
    uint64_t _radioAt = 0; // of the last reading, 0: there was none
    uint32_t _lastCounters[kRadioCounters] = {};
    // 7.45.265 leaves the noise out of its scan results, and macOS then shows 0 dBm; it tells it when asked. So the bus asks after a scan, and fills it in
    static constexpr uint64_t kFloorUS = 60000000;
    int32_t _floor = 0;         // dBm, 0: not known yet
    bool _floorMissing = false; // a scan result came without it, and what is known is old
    bool _floorWanted = false;  // that scan is over: the chip may be asked
    uint64_t _floorAt = 0;
    uint8_t _result[2048];      // the scan result with it
    uint8_t _command[kMostCommand]; // the command in flight, as sent
    uint8_t _answer[kMostCommand];
    uint8_t _eapol[256];           // an answer of the handshake that the chip has not taken yet
    size_t _eapolLength = 0;
};

} // namespace cyw

#endif /* Exchange_hpp */
