// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ChipModel.hpp
//  InfineonCYW43455
//
//  A model of the CYW43455's firmware (7.45.265) as Apple's driver sees it through the bus: BCDC commands in, BCDC answers out. It answers
//  as the real firmware did on a Pi 5, refusals included, so that the bus's stand-in answers are tested against it.
//  In QEMU the bus uses it in place of the chip; on the Mac the tests do. Plain C++, no kernel headers.
//

#ifndef ChipModel_hpp
#define ChipModel_hpp

#include <stddef.h>
#include <stdint.h>

#include "ModelAuthenticator.hpp"
#include "ModelNetwork.hpp"
#include "SAE.hpp"

namespace bcdc {

constexpr uint32_t kGetVar = 262, kSetVar = 263, kGetVersion = 1, kGetRevInfo = 98, kGetBandList = 140, kGetPhyType = 39, kGetCountry = 83;
constexpr uint32_t kGetBssid = 23, kGetSsid = 25, kSetSsid = 26, kGetChannel = 29, kDisassociate = 52, kReassociate = 53, kGetRssi = 127, kGetPhyNoise = 135, kGetPowerSaving = 85, kSetPowerSaving = 86, kGetBssInfo = 136;
constexpr uint32_t kDeauthenticate = 201; // the name is ours: a leave with a reason and an address
constexpr uint32_t kSetUp = 2, kGetBursts = 218, kSetBursts = 219; // bursts: several bundles in one turn on the air
constexpr uint32_t kSetRadio = 38, kSetKey = 45, kSetRegulatory = 47, kSetCountry = 84, kGetCountryList = 261, kSetMonitor = 108;
constexpr uint32_t kFlagError = 1, kFlagSet = 2;
constexpr int32_t kUnsupported = -23, kBufferTooShort = -14, kBadArgument = -2, kNotAssociated = -17,
                  kNotAccessPoint = -6, kBadAddress = -21, kBadChannel = -20, kError = -1, kNotDown = -5, kNotUp = -4;

// Events, as SDIO firmware sends them: BDC's 4-byte header, then an Ethernet frame of type 0x886c with Broadcom's header and the event, big-endian
constexpr uint32_t kSetSsidEvent = 0, kAuth = 3, kDeauth = 5, kDeauthByThem = 6, kAssoc = 7, kDisassoc = 11, kDisassocByThem = 12, kLink = 16, kCountryChanged = 47, kEscanResult = 69;
constexpr uint32_t kStatusSuccess = 0, kStatusFail = 1, kStatusNoNetworks = 3, kStatusAborted = 4, kStatusPartial = 8;
constexpr uint16_t kLinkUp = 1; // in the event's flags
constexpr size_t kEventStart = 4 + 14 + 10; // where wl_event_msg_t begins in an event frame with no BDC padding
constexpr size_t kEventMessage = 48;        // its size

struct Header {
    uint32_t command, length, flags;
    int32_t status;
};
static_assert(sizeof(Header) == 16, "BCDC's header");

} // namespace bcdc

class ChipModel {
public:
    /// The firmware's own version line, as "ver" gives it, and the chip's address.
    void configure(const uint8_t address[6], const char *version);

    /// The answer to one BCDC command: its header and data into `out`. Returns the answer's length; 0 if the command is not BCDC.
    size_t answer(const void *command, size_t length, void *out, size_t room);

    /// The chip halted: no network, no events or frames waiting. The address and version stay.
    void reset();

    /// The name of the last iovar asked, for logs.
    const char *lastName() const { return _name; }
    /// How many commands were refused.
    unsigned refusals() const { return _refusals; }

    /// To find what Apple's core cannot bear: every set is refused from now on, but for those without which there is no radio at all, and those
    /// in `except` (names, or #number for an ioctl, with commas between them).
    void refuseSets(const char *except);
    /// The set refused last, as in `except`; empty if none since the last reset(). It stays readable until the next refusal.
    const char *lastRefusedSet() const { return _lastRefused; }

    /// True for the iovars that 7.45.265 refused to a get on a Pi 5.
    static bool refused(const char *name);
    /// Its answer to a set, as on a Pi 5: 0, or the error.
    static int32_t setAnswer(const char *name);

    /// The file with the regulations (clmload), joined from its pieces. The real firmware does not give it back, so only the model can say whether it came whole.
    struct Regulations {
        uint8_t bytes[4096]; ///< ours has 2676; of a longer one the beginning
        uint32_t length;
        unsigned pieces;
        uint16_t first, last; ///< the flags of the first and of the latest piece
        bool whole;           ///< the last piece has come
    };
    const Regulations &regulations() const { return _regulations; }

    /// The next event the firmware sends, a whole SDIO frame, into `out`; returns its length, 0 if there is none (or no room: it waits).
    size_t nextEvent(void *out, size_t room);
    /// How many events wait.
    unsigned pendingEvents() const { return _eventCount; }
    /// A data frame (Ethernet) from the host: to the joined network's router. False if it went nowhere.
    bool sendFrame(const uint8_t *frame, size_t length);
    /// The next data frame (Ethernet) to the host; its length, 0 if none waits.
    size_t nextFrame(uint8_t *out, size_t room);
    const ModelNetwork &network() const { return _network; }

    /// The protected network's key (PBKDF2 of its made-up passphrase and its name; Tests check it), and whether the handshake has ended
    /// and the chip was given the keys that it made.
    static const uint8_t kProtectedKey[32];
    static const char kProtectedPassphrase[];
    bool keyed() const { return _auth.done(); }
    bool keysInstalled() const { return _pairwiseInstalled && _groupHas[_groupTurn & 1].there; }
    /// A key that the chip had already came once more: its frame numbers begin anew, and that breaks the encryption.
    unsigned keysAgain = 0;
    unsigned broadcastsLost = 0; ///< with a number that the chip had already, or a key that it has not
    unsigned strays() const { return _auth.refused; } ///< key frames of the client's since the handshake began that did not fit

    /// What the firmware makes of the element that it was given for an association. It may send another one than it was
    /// given (seen on a Pi 5). How it differs is not known: the model goes through what the standard allows, join by join.
    enum class Altered : uint8_t { capabilities, withPMKID, withMore, no };
    Altered altered = Altered::capabilities; ///< at the next join; it changes with each

    /// WPA3: the access point first wants its token back; it is done with a client's password exchange and takes the key again by its name.
    uint8_t requestFlags = 0; ///< in EXT_AUTH_REQ, as 7.45.265 sends it (seen on a Pi 5)
    unsigned lateLooks = 0;  ///< 207 in act()
    bool fails = false;      ///< 208 in act()
    bool slow = false;       ///< 209 in act()
    /// The way to the password's element at its WPA3 access points, as hostapd's sae_pwe. On a Pi 5 one with `either` refused the
    /// association of a client that said it can do hash-to-element, and had not; its firmware says so by itself.
    enum class Element : uint8_t { hunting, either, hash } element = Element::either;
    int32_t firmwaresWay = 2; ///< extsae_pwe as it is before anybody sets it; -1: refused
    /// What keeps the firmware from asking for networks: then it only listens, and hears no hidden network's name. What decides it in the real
    /// one is not known; the model takes each of these three.
    struct Quiet {
        bool byFlag = true, byRegulatory = true, withoutCountry = true;
    } quiet;
    unsigned disturbed = 0;   ///< on so many of the channels of 2.4 GHz, from 1 on, no question leaves, as on a real board in its bad moments
    bool oldJoinSeesHidden = false;
    char ownCountry[4] = "US"; ///< what it answers until a country is set. What a fresh chip says is not known; 7.45.265 said US under Linux on a Pi 5
    bool asks(uint8_t scanFlags) const { return !(quiet.byFlag && (scanFlags & 4) != 0) && !(quiet.byRegulatory && _regulatory) && !(quiet.withoutCountry && !_countrySet && !knows()); }
    /// Its own country is one of the world's: a real one that says US by itself asks in its searches though nobody has set a country
    bool knows() const { const auto letter = [](char each) { return each >= 'A' && each <= 'Z'; };
        return letter(ownCountry[0]) && letter(ownCountry[1]) && ownCountry[2] == 0 && ownCountry[0] != 'X' && !(ownCountry[0] == 'Z' && ownCountry[1] == 'Z');
    }
    unsigned listened = 0;    ///< scans in which it did not ask
    uint32_t stayed = 0;      ///< the last scan's stay where it asks, in ms; ~0: the firmware's own
    bool timesBusy = false;   ///< knows cca_get_stats. Whether the real one does is not known
    static constexpr uint32_t kTakenIn[] = { 0, 0xb3, 0, 0xc2, 0xb3, ~0u };
    const uint32_t *takenIn = kTakenIn; ///< the answers to phy_rxiqest, one after the other, up to ~0. nullptr: does not know it
    bool notUp = false;       ///< refuses phy_ed_thresh, as the chip does just after its start; the real one can stop at the questions after that
    uint32_t heed = 1;        ///< btc_mode: how much it heeds its Bluetooth half; 1 as in the NVRAM
    int8_t rxAggregation = -1; ///< ampdu_rxaggr: -1 automatic, 1 on, as the real chip showed it before and after a stay on 2.4 GHz
    uint32_t bluetoothTask = 0x15; ///< btc_params 27: 9 while an inquiry of Bluetooth's runs, 0x15 at rest or beside an LE search
    uint32_t dosStatus = 1;   ///< btc_dos_status: 1 or 3, what it means is not known
    uint32_t narrow = 0;      ///< intol40: whether it refuses 40 MHz on 2.4 GHz
    uint32_t warmth = 0;      ///< in degrees; 0: it does not know phy_tempsense
    unsigned warmthAsked = 0;
    uint32_t dozes = 0;       ///< how it saves power: 0 not at all, 2 between the access point's beacons
    unsigned dozeSets = 0;    ///< and how often it was told
    uint32_t bursts = 0;      ///< whether it sends several bundles in one turn; 0 after its start is a guess
    bool knowsBursts = true;
    unsigned burstSets = 0;
    uint32_t lastRoom = 0;    ///< for the answer to the last question for a variable
    int32_t phyNoise = -91;   ///< dBm, what it answers when asked for the noise
    bool wantsToken = false, remembers = false;
    unsigned exchanges = 0; ///< that ended well
    bool stopsAtLateFrames = true; ///< a frame for an exchange that is over: the firmware stops, until the chip is halted
    unsigned lateFrames = 0;
    unsigned losesFrames = 0; ///< so many of the client's frames for the exchange are lost,
    bool saysLost = true;     ///< and the firmware notices
    bool managementInstalled() const { return _managementInstalled; }

    /// The network joined, or null.
    unsigned reassociations = 0; // orders to look for another access point
    uint32_t roamOff() const { return _roamOff; }
    const char *joined() const { return _joined >= 0 ? kNetworks[_joined].name : nullptr; }

    /// The networks the model's radio finds; made up, for QEMU and the tests.
    struct Network {
        const char *name;
        uint8_t bssid[6];
        uint16_t chanspec;
        int16_t rssi;
        enum class Security : uint8_t { none, wpa2, wpa3, both, login, loginSHA256, guards, mustGuard, pskSHA256 } security;
        bool wantsLogin() const { return security == Security::login || security == Security::loginSHA256; }
    };
    static const Network kNetworks[];
    /// The first ones are always there. Behind them, not there at first: a second access point each for the protected ones; hidden networks; one name with an
    /// access point of each kind; one access point with both kinds; and what the first of the two becomes when it changes to WPA3;
    /// two that want a login (WPA Enterprise), the second with SHA-256 and protected management frames; and a second access point of the first. Then WPA2 with a
    /// password and protected management frames: where they are offered, where they are required, and there with SHA-256 alone; and a second access point of the
    /// first of these that does not know them.
    static constexpr unsigned kNetworkCount = 18, kGuards = 14, kMustGuard = 15, kPSKSHA256 = 16, kGuardsNot = 17, kAlwaysThere = 3, kSecondWPA2 = 3, kSecondWPA3 = 4, kHiddenWPA2 = 5, kHiddenWPA3 = 6, kTwoWPA2 = 7, kTwoWPA3 = 8, kMixed = 9, kTwoChanged = 10, kLogin = 11, kLoginSHA256 = 12, kSecondLogin = 13;
    /// The login server is content, and the login gave this key: the access point says so and begins its handshake. The model only asks for the name before, and counts the answers.
    void loggedIn(const uint8_t key[32]);
    unsigned loginFrames = 0;
    static const uint8_t kHiddenKey[32], kTwoKey[32], kMixedKey[32], kGuardsKey[32], kMustGuardKey[32], kPSKSHA256Key[32]; ///< of those that take WPA2, with the same passphrase

    /// What happens in the air. In QEMU macOS can bring it about: an ARP request (a ping) for 192.168.77.201 to .222; act() in ChipModel.cpp has them all.
    void vanish(unsigned scans = 4);          ///< The access point joined goes silent, and is there again at the so-manyth scan
    void roam(bool toSecond);
    void lookOn(uint16_t channel);                 ///< The firmware goes over to the network's other access point (202), and back (203)
    void show(unsigned network) { _there |= 1u << network; } ///< 204: both hidden networks
    void change();                            ///< 212: the WPA2 one of the two takes only WPA3 from now on, or WPA2 again. 211 shows the two and the one with both, 213 only the first
    void whisper() { _whispers = true; }      ///< 210: no beacon is heard in a scan's short time, only answers
    void silence(unsigned network) { _silent |= 1u << network; } ///< It is heard, and answers nobody (206: the one joined, which also ends the link)
    void sendAway(uint32_t reason);           ///< The access point ends it, and is there (205)
    /// 214: it says goodbye, and the firmware associates by itself once more with one that begins no handshake any more (seen on a Pi 5).
    /// The change comes so many looks after the goodbye (some 0.3 s in QEMU), unless the host has ended the link by then
    void changeHalf(unsigned looks = 0);
    /// 221: the access point gives everybody a new group key, and a new one for management frames. 222 shows the networks that know protected management frames.
    void renewGroup();
    void look();
    unsigned joinedNumber() const { return unsigned(_joined); }

private:
    int32_t startScan(const uint8_t *parameters, uint32_t length);
    /// The most of a network's elements in the results of a scan.
    static constexpr size_t kElements = 96;
    /// Its RSN element and, for WPA3, the RSN extension (hash-to-element). Returns their length.
    size_t writeSecurity(Network::Security security, uint8_t *out) const;
    void beginHandshake(const Network &network, const uint8_t key[32]);
    void sendLogin(const uint8_t *message, size_t length);
    bool bySAE(const Network &network) const;
    bool fitsWay(const Network &network) const;
    bool takesPSK(const Network &network) const;
    uint8_t asksGuard() const;
    bool another(unsigned i, const uint8_t *ssid, uint32_t length) const;
    uint32_t writeBssInfo(const Network &network, uint8_t *bss, size_t room, bool nameless = false) const;
    void queueEvent(uint32_t type, uint32_t status, const uint8_t *data, uint32_t length, const uint8_t *address = nullptr, uint16_t flags = 0,
        uint32_t reason = 0);
    void join(const uint8_t *ssid, uint32_t length, bool oldWay); ///< `oldWay`: by command 26, not by the iovar
    void leave();
    int32_t get(const char *name, uint8_t *value, uint32_t room);
    int32_t getIOCtl(uint32_t command, uint8_t *value, uint32_t room);
    int32_t putChannelFlags(uint32_t chanspec, uint8_t *value) const;
    const char *country() const { return _countrySet ? _country : ownCountry; }
    bool allows(uint16_t chanspec) const;

    uint8_t _address[6] = {};
    char _version[160] = {};
    char _name[40] = {};
    unsigned _refusals = 0;
    bool _refusesSets = false;
    char _except[512] = {};
    char _lastRefused[40] = {};
    bool refusesSet(uint32_t command, const char *name);
    int _joined = -1; // which of kNetworks
    const uint8_t *_parameters = nullptr; // a get's, during answer()
    uint32_t _parametersLength = 0, _takenInNext = 0;
    ModelNetwork _network;
    ModelAuthenticator _auth;
    uint8_t _client[6] = {}; // our address, as the core sets it (cur_etheraddr)
    bool _pairwiseInstalled = false, _groupInstalled = false; // the second: any, for the network joined
    uint8_t _pairwiseHas[16] = {}, _managementHas[16] = {};
    struct GroupKey {
        bool there;
        uint8_t key[16];
        uint64_t number; // of the last frame that came with it
    };
    GroupKey _groupHas[2] = {}; // the chip's, by its place
    uint8_t _groupTurn = 0; // how often the key for all was renewed: gives the key and its place
    bool _renews = false; // and the client has not answered yet
    /// A new key's frames count from a lower number than those of the one before: who gives the chip the old number loses them.
    static constexpr uint64_t numberAt(uint8_t turn) { return 0x060504030201 - (uint64_t(turn) << 8); }
    uint64_t _groupNumber = 0x060504030201; // of the last frame that the access point sent with it
    void tellGroup(uint8_t turn, uint64_t number, bool guarded);
    void queueKeyFrame(uint8_t *frame, size_t length);
    bool broadcastArrives();
    void forgetKeys();
    uint8_t _element[64] = {}; // for the association (wpaie)
    uint32_t _elementLength = 0;
    uint8_t _request[2 + 32 + 10 + ModelAuthenticator::kMostElements] = {}; // the elements of the association
    uint32_t _requestLength = 0, _sentElements = 0; // the second: of which security, at its end
    void associate(const char *name);
    uint32_t _beacons = 0, _framesOut = 0, _framesIn = 0, _bytesOut = 0, _bytesIn = 0;
    uint32_t _looks = 0; // at the counters
    Regulations _regulations = {};
    int32_t takeRegulations(const uint8_t *piece, size_t length);
    int32_t takeKey(const uint8_t *key, size_t length);
    int32_t takeEvents(const uint8_t *value, size_t length);
    int32_t takeAuthentication(const uint8_t *value, size_t length);
    int32_t takeResult(const uint8_t *value, size_t length);
    void requestAuthentication(const Network &network);
    void beginExchange(const Network &network, bool byHash);
    void answerAuthentication(const uint8_t *body, size_t length);
    void enter(const Network &network);
    void act(const uint8_t *frame, size_t length);
    void lose(uint32_t type, uint32_t reason);

    /// The model's numbers need not be hard to guess.
    struct Numbers final : cyw::Platform {
        uint32_t read(uint32_t) override { return 0; }
        void write(uint32_t, uint32_t) override {}
        IOReturn drive(uint32_t, bool) override { return kIOReturnUnsupported; }
        IOReturn setPin(uint32_t, const char *, const char *) override { return kIOReturnUnsupported; }
        uint64_t now() override { return 0; }
        void delay(uint32_t) override {}
        void random(uint8_t *out, size_t length) override
        {
            while (length-- > 0) {
                *out++ = uint8_t((_seed = _seed * 1664525 + 1013904223) >> 24);
            }
        }
        uint32_t _seed = 0x43595734; // not the tests' board's: SAE refuses its own numbers from the other side
    };
    Numbers _numbers;
    cyw::SAE _sae { _numbers };     // the access point's side
    int _asking = -1;               // which of kNetworks waits for the password exchange
    uint8_t _confirm[cyw::SAE::kMostFrame] = {}; // the access point's, which it holds back until the client's is there
    size_t _confirmLength = 0;
    bool _tokenAsked = false;
    uint8_t _agreedKey[32] = {}, _agreedName[16] = {};
    bool _hasAgreed = false;        // with an exchange, and the firmware was told of it
    uint8_t _eventMask[24] = {};
    uint32_t _protects = 0;         // mfp
    bool _byHash = false;           // the client's last commit
    int32_t _elementWay = -1;       // extsae_pwe, once set
    uint32_t _way = 0;              // wpa_auth
    bool _managementInstalled = false;
    char _country[4] = {};
    uint32_t _questions = 0, _thrownAway = 0; // probe requests that went out, and those that did not
    bool _regulatory = false, _countrySet = false, _whispers = false;

    bool _goes = false; // 220
    uint32_t _there = (1u << kAlwaysThere) - 1; // a bit for each network in the air
    uint32_t _silent = 0;
    unsigned _silentTries = 0; // that an access point with WPA3 has still to leave without an answer
    int _back = -1;                 // the one that vanished
    unsigned _backAfter = 0;
    unsigned _halfLooks = 0, _stubborn = 0; // 1: a leave does not stop the half change, only roam_off does; 2: nor that
    bool _doomed = false;                   // the access point has said goodbye and is about to leave the air; told to look (53), the chip finds it once more
    int _left = -1;                         // where it goes back to then
    uint32_t _roamOff = 0;
    bool _byeAtJoin = false; // the next join gets a goodbye before its handshake is over
    bool _roams = false;            // the exchange or association is with another access point while the link to _joined holds

    static constexpr unsigned kEvents = 12;
    static constexpr size_t kEventRoom = 512;
    struct Event {
        uint32_t length;
        uint8_t frame[kEventRoom];
    };
    Event _events[kEvents];
    unsigned _eventFirst = 0, _eventCount = 0;
};

#endif /* ChipModel_hpp */
