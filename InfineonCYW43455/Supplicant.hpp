// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Supplicant.hpp
//  InfineonCYW43455
//
//  The firmware's supplicant, which Apple's driver expects (sup_wpa, WLC_SET_WSEC_PMK, WLC_E_PSK_SUP) and this firmware has not: the bus
//  does WPA2's handshake itself (Handshake.cpp) with what it sees pass. From the core's commands: the key (WLC_SET_WSEC_PMK, which the bus answers itself),
//  that it wants a supplicant (sup_wpa) and our address (cur_etheraddr). From the chip's events: each network's RSN element (escan
//  results) and the link. From the chip's data: the access point's EAPOL key frames, which never reach macOS. At the end, the keys go to the
//  chip (wsec_key) and the core hears WLC_E_PSK_SUP, "keyed", as from a firmware's supplicant. Plain C++.
//
//  For WPA3 the core gives the password itself. This firmware leaves the password exchange (SAE.cpp) to its host: during the join it says with an
//  event when to do it (EXT_AUTH_REQ), carries the frames (EXT_AUTH_FRAME_RX, iovar mgmt_frame), and associates once it is told that it went
//  well (iovar auth_status). As brcmfmac's cyw/core.c does it (ISC license). The exchange gives the key for the handshake.
//

#ifndef Supplicant_hpp
#define Supplicant_hpp

#include "Handshake.hpp"
#include "SAE.hpp"

namespace bcdc {
constexpr uint32_t kSetWsecPmk = 268, kRoam = 19, kPskSup = 46;
constexpr uint32_t kSupKeyed = 6;
constexpr uint32_t kExtAuthRequest = 187, kExtAuthFrame = 188, kFrameSent = 189, kFrameTimeOver = 190; // Cypress's own
} // namespace bcdc

class Supplicant {
public:
    explicit Supplicant(cyw::Platform &platform) : _platform(platform), _handshake(platform), _exchange(platform) {}

    /// WPA2 with a password: protected management frames also where the access point only offers them. Where it takes nobody without them they are always used.
    bool guardsWhereOffered = false;

    /// A command to the chip (BCDC, as commands::fromApple makes it). True if the bus answers it itself (the key).
    bool noteCommand(const uint8_t *command, size_t length);
    /// The chip has taken this address for ours.
    void addressTaken(const uint8_t address[6]);
    /// Whether a frame with this source address is one of ours. Before the chip has an address, every one is.
    bool ours(const uint8_t source[6]) const;
    /// An event frame on its way to the core.
    void noteEvent(const uint8_t *frame, size_t length);
    /// A data frame (Ethernet) from the chip. True for each of EAPOL's key frames: they never go to macOS, and if
    /// `answerLength` is not 0, `answer` (Ethernet) goes to the chip.
    bool takeFrame(const uint8_t *frame, size_t length, uint8_t *answer, size_t room, size_t &answerLength);

    /// Cuts the core's list of access points in a join down to the one to try.
    void choose(uint8_t *command, size_t length, bool first);
    /// Before the command that joins (WLC_SET_SSID or join): the bus's own commands, one after the other from `step` 0 on, until it returns 0.
    /// The first gives the firmware the security element for its association (iovar wpaie), as brcmfmac does; an empty one for a network without a
    /// key. For WPA3 there are more: its events, the way to the password element, protected management frames.
    size_t joinCommand(unsigned step, cyw::Bytes join, uint8_t *out, size_t room, uint16_t requestId);
    /// WPA3's password exchange: what the chip has to be told next. One at a time.
    bool exchangeWaiting() const { return _asked == Asked::nothing && (_frameWaits || _resultWaits); }
    /// The chip's answer to one of joinCommand()'s.
    void joinAnswered(unsigned step, int32_t status, cyw::Bytes value = {});
    /// To be called often: frames that get no answer go out again, and at last the exchange ends.
    void look();
    size_t exchangeCommand(uint8_t *out, size_t room, uint16_t requestId);
    /// The chip's answer to it, without its header.
    void exchangeAnswered(cyw::Bytes answer, int32_t status);
    /// The command made last belongs to an exchange that is over.
    bool exchangeStale() const { return _asked == Asked::old; }
    /// Events that only the bus asked for, and the core does not know.
    static bool isOurs(uint32_t event) { return event >= bcdc::kExtAuthRequest && event <= bcdc::kFrameTimeOver; }
    /// After takeFrame() ended a handshake, and its answer went out: the commands that give the chip its keys (iovar wsec_key), one at a
    /// time, 0 when there are no more; then the event for the core.
    size_t keyCommand(uint8_t *out, size_t room, uint16_t requestId);
    size_t keyedEvent(uint8_t *out, size_t room);
    /// After the link: the bus's own command (get assoc_req_ies) that asks the chip which elements its association had. The access point
    /// compares the second message with them and ends the link if one bit differs, and the firmware need not send what wpaie gave it. As
    /// brcmfmac does it. A first frame of the access point waits for the answer.
    /// Before that, if the firmware roamed to an access point that was in no scan: what that one has (WLC_GET_BSS_INFO).
    bool questionWaiting() const { return _question == Question::waits; }
    size_t question(uint8_t *out, size_t room, uint16_t requestId);
    /// The chip's answer to it, without its header; if the chip refuses (`status`), what we gave it has to do.
    void questionAnswered(cyw::Bytes elements, int32_t status);
    /// After noteEvent() and questionAnswered(): as takeFrame(), for a first frame that came too early. False if there is none, or if it still is.
    bool takeEarly(uint8_t *answer, size_t room, size_t &answerLength);
    /// The chip's answer to a keyCommand(). If it refuses one, the core must not hear "keyed": its join ends then, as with a wrong password.
    void keyAnswered(int32_t status);
    bool keysWaiting() const { return _keyCommands != 0; }
    /// Only for a link's first handshake: renewed keys are the chip's and ours alone.
    bool eventWaiting() const { return _eventWaiting; }
    /// The network that the core joins is WPA3's.
    bool sae() const { return _sae; }
    /// The name of the network that the core ordered last.
    cyw::Bytes joinName() const { return { _joinName, _joinNameLength }; }
    /// The chip halted: no network's key, no handshake. What was seen in scans stays.
    void forget();

    bool running() const { return _running; }
    /// A handshake is waited for, and the access point has not sent a frame of it
    bool unheard() const { return _running && !_heard; }
    unsigned handshakes = 0, refused = 0, exchanges = 0; // for logs and tests

private:
    static constexpr size_t kMostOurs = 31; // of the security element that we ask for, and its extension
    struct Seen;
    void begin(const uint8_t accessPoint[6]);
    void remember(cyw::Bytes info);
    void takeInfo(cyw::Bytes info);
    static unsigned offered(const Seen *point);
    void sayRefused(const uint8_t accessPoint[6], uint32_t status);
    bool isWPA2(cyw::Bytes name) const;
    const uint8_t *keyFor(const uint8_t accessPoint[6]) const;
    const Seen *seen(const uint8_t bssid[6]) const;
    /// A step of the handshake, for the log, with the time since the link: words and numbers, never an address, a name or a key. Few for each
    /// link: others can send frames.
    void say(const char *what, int32_t number = 0);
    void sayWrong(const char *what, int32_t number = 0);
    void sayElements();
    static cyw::Bytes nameIn(cyw::Bytes join);
    const Seen *joined(cyw::Bytes join) const;
    size_t ourElement(uint8_t out[kMostOurs]) const;
    void takeRequest(cyw::Bytes data);
    void takeAuthentication(const uint8_t from[6], cyw::Bytes data);
    void takeSent(cyw::Bytes data, bool acknowledged);
    void endExchange(bool good);
    void abandonExchange();
    void endExchangeSilently(); ///< no word to the chip. Only while it has no command of ours
    void takeWay(uint32_t way);
    /// What our element says to an access point beside the ciphers: the method, and whether management frames are protected. Not for WPA3, where both are given.
    enum class Guard : uint8_t { none, offered, required }; ///< the numbers of the iovar mfp
    struct Terms {
        bool bySHA256 = false;
        Guard guard = Guard::none;
        bool less(const Terms &than) const { return bySHA256 != than.bySHA256 ? than.bySHA256 : guard < than.guard; }
    };
    Terms termsOf(const Seen &point) const;
    void sayTerms(const Seen &point);
    void startExchange();
    bool sendAgain();

    cyw::Platform &_platform;
    cyw::Handshake _handshake;
    uint64_t _linkedAt = 0;
    static constexpr uint64_t kSameChangeUS = 500000;
    bool _linkSaid = false; // the last of a link's and a roam's events was a link that came up
    uint8_t _key[32] = {};
    bool _sameLink = false; // this link had a handshake already
    bool _hasKey = false, _wanted = false, _running = false, _eventWaiting = false, _told = false;
    bool _open = false; // the network that the core joins has no password. It wants the supplicant (sup_wpa) all the same
    bool protectedJoin() const { return _wanted && !_open; }
    uint8_t _us[6] = {}, _accessPoint[6] = {};
    struct Seen {
        uint8_t bssid[6];
        uint8_t nameLength;
        uint8_t name[32];
        uint8_t length; // of the element; 0: the place is free
        uint8_t element[64];
        uint8_t moreLength;
        uint8_t more[18]; // the RSN extension, whole
        bool byHash;      // it can do hash-to-element (or takes nothing else), and then we must, or it refuses the association
        uint16_t chanspec;
        bool asks;        // our frames did not arrive on the scan's channel
        uint8_t channel;  // the one that its beacons are on, whatever its width
        int16_t rssi;
        uint32_t when; // the last scan's result of it; the place of the oldest is taken for a new one
    };
    static constexpr unsigned kSeen = 64; // a block of flats has more than 16
    Seen _seen[kSeen] = {};
    uint32_t _seenClock = 0;
    uint8_t _early[256] = {};
    size_t _earlyLength = 0;
    enum class Question : uint8_t { none, waits, asked };
    Question _question = Question::none;
    bool _asksSecurity = false; // the question is not about our elements but about the access point's
    uint8_t _sent[cyw::Handshake::kMostElements] = {}; // the elements of the association that the second message repeats
    size_t _sentLength = 0;                            // 0: the chip did not say
    bool _saidElements = false;
    unsigned _said = 0, _wrong = 0;
    uint8_t _groupCipher = 4; // of the network being joined, for our element: 2 is TKIP, 4 CCMP
    cyw::NewKeys _keys;
    enum KeyCommand : uint8_t { kOwn = 1, kGroup = 2, kManagement = 4 };
    uint8_t _keyCommands = 0; // still to send, in this order
    uint8_t _lastKey = 0;     // what the chip has to answer

    // WPA Enterprise: macOS logs in after the link (802.1X), and the core then gives the key that came of it
    bool _login = false;
    bool _linkForLogin = false;    // the link is up, with this access point
    uint8_t _linkWith[6] = {};
    void takeLoginKey(bool another);
    uint8_t _renewal[sizeof(_early)] = {}; // a handshake's first frame that was answered with the key in use. If a new login's key comes now, it was meant for that
    size_t _renewalLength = 0;

    // Of the network that is joined, or was last
    Terms _terms;
    uint32_t _way = 0;             // wpa_auth, as the chip has it
    uint32_t _wayWanted = 0;       // what it has to be told, as the core does not know which method we take; 0: nothing
    bool _wayTold = false;         // the last setting was that, not mfp

    // WPA3
    cyw::SAE _exchange;
    bool _sae = false;
    bool _byHash = false;           // the exchange, by what the access point can do
    bool _saysHash = false;         // our element says that we can: if an access point of the network can
    int32_t _firmwaresWay = -1;     // extsae_pwe as the firmware had it at the start, -1 if it does not say
    bool _askedWay = false;
    static constexpr unsigned kOffersPSK = 1, kOffersSAE = 2, kOffersLogin = 4, kMostSaid = 24;
    uint16_t _given = 0, _chosen = 0; // the access points in the core's join, and which of them the chip got
    unsigned _givenOffer = 0;         // what they offer, taken together
    unsigned _tries = 0;              // joins of this network since the last one that got us in
    bool _arrived = false;
    bool _heard = false; // a key frame of _accessPoint since the link came up
    static constexpr unsigned kMostScans = 6;
    unsigned _saidScans = 0;
    uint8_t _joinName[32] = {};
    uint8_t _joinNameLength = 0;
    uint32_t _allowed = 0;          // by the core, for the join to come
    uint8_t _password[64] = {};
    size_t _passwordLength = 0;
    enum class Asked : uint8_t { nothing, channel, frame, result, old };
    Asked _asked = Asked::nothing;  // what the chip has to answer
    bool _frameWaits = false, _resultWaits = false; // to be sent, in this order
    bool _good = false;             // the result
    bool _going = false;            // from the firmware's request to the result
    bool _anew = false;             // begun a second time already
    bool _givenUp = false;          // the core has ended its join or its link, and has asked for no other since
    uint64_t _waitUntil = 0;        // for an answer to our frame
    uint8_t _peer[6] = {};          // whom the exchange is with
    uint8_t _name[32] = {};
    uint8_t _nameLength = 0;
    uint16_t _channel = 0;          // 0: the chip has to be asked for it
    bool _protected = false;        // the chip was told that management frames must be, or can
    uint8_t _events[24] = {};       // which the core wants to hear of
    uint8_t _frame[cyw::SAE::kMostFrame] = {}; // the last one of ours: it goes out again if nobody confirms that it arrived
    size_t _frameLength = 0;
    uint32_t _frameNumber = 0;
    unsigned _again = 0;
    /// Keys that were agreed on before: an access point can take one again, by its name, without a new exchange.
    struct Agreed {
        uint8_t peer[6];
        uint8_t keyName[16];
        uint8_t key[32];
        uint32_t when; // 0: the place is free
    };
    static constexpr unsigned kAgreed = 8;
    Agreed _agreed[kAgreed] = {};
    uint32_t _agreedClock = 0;
};

#endif /* Supplicant_hpp */
