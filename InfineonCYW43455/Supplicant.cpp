// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Supplicant.cpp
//  InfineonCYW43455
//

#include "Supplicant.hpp"

#include "ChipModel.hpp"
#include "Commands.hpp"
#include "Crypto.hpp"

#include <string.h>

namespace {

constexpr uint16_t kEapol = 0x888e;
constexpr uint8_t kKeyFrame = 3; // EAPOL's type; the others are 802.1X's, and macOS's own
constexpr uint32_t kTkip = 2, kAesCcm = 4;
constexpr uint32_t kGroupKey = 1 << 1; // a key's flag, WL_PRIMARY_KEY by name: brcmfmac sets it for the group's key, not for the pairwise one

constexpr uint8_t kSecurity = 48, kSecurityMore = 244; // the elements RSN and RSNX
constexpr uint8_t kCanHash = 0x20; // in the first byte of RSNX: hash-to-element
constexpr uint8_t kRates = 1, kMoreRates = 50, kOnlyByHash = 123; // the third stands among the rates
constexpr uint8_t kSetBits = 1, kResetBits = 2, kSetMask = 3; // what event_msgs_ext is to do
constexpr size_t kOldEvents = 16; // the bytes of event_msgs
constexpr uint32_t kPassphrase = 1; // a flag of wsec_pmk_t
constexpr uint32_t kSAE = 0x40000;  // in wpa_auth
constexpr uint32_t kWPA2 = 0x80, kWPA2SHA256 = 0x8000; // with a password
constexpr uint32_t kLogin = 0x40, kLoginSHA256 = 0x1000; // 802.1X
constexpr uint32_t kAuthSAE = 3; // of `auth`
constexpr uint32_t kSetWpaAuth = 165;
constexpr uint8_t kMethodLogin = 1, kMethodPSK = 2, kMethodLoginSHA256 = 5, kMethodPSKSHA256 = 6, kMethodSAE = 8; // the methods in the element RSN
constexpr uint8_t kGuards = 0x80, kMustGuard = 0x40; // in its capabilities: management frames can be protected, or must be
constexpr uint8_t kGuardCipher = 6; // AES-CMAC, for those to all: what an element without one means, and the only one that the chip gets a key for
constexpr uint16_t kMayUse = 263, kKeys = 264;     // types in wsec_info
constexpr uint32_t kMayPSK = 1 | 8, kMaySAE = 4 | 16; // bits of the first: what the core allows for this network

constexpr size_t kResult = 60;       // what auth_status takes and EXT_AUTH_REQ has: flags, 2; the access point; the name's length, 4; the name; the PMKID
constexpr uint16_t kAbort = 2, kFailed = 3, kDone = 4; // the flags. 1 is "start", but 7.45.265 asks with 0 (seen on a Pi 5)
constexpr size_t kFrameHead = 32;    // of mgmt_frame's value: version 4, time 4, length, kind, channel, receiver, access point, 2 of nothing, number 4
constexpr size_t kReceivedHead = 16, kManagementHead = 24; // before the body in EXT_AUTH_FRAME_RX: the radio's data, the 802.11 header
constexpr uint32_t kStayMS = 4000;   // on the channel after a frame, for the answer
constexpr unsigned kMostAgain = 3;
constexpr uint64_t kAnswerUS = 700000; // a small access point needs some 100 ms for its calculation

void put16(uint8_t *at, uint16_t value)
{
    memcpy(at, &value, 2);
}

/// A command that sets an iovar, its value still to be written at the returned place; null if there is no room.
uint8_t *putSet(uint8_t *out, size_t room, uint16_t requestId, const char *name, size_t valueLength, size_t &length)
{
    const size_t nameLength = strlen(name) + 1;
    length = sizeof(bcdc::Header) + nameLength + valueLength;
    if (length > room) {
        length = 0;
        return nullptr;
    }
    const bcdc::Header header = { bcdc::kSetVar, uint32_t(nameLength + valueLength), uint32_t(requestId) << 16 | bcdc::kFlagSet, 0 };
    memcpy(out, &header, sizeof(header));
    memcpy(out + sizeof(header), name, nameLength);
    memset(out + sizeof(header) + nameLength, 0, valueLength);
    return out + sizeof(header) + nameLength;
}

/// A command that asks for an iovar.
uint8_t *putGet(uint8_t *out, size_t room, uint16_t requestId, const char *name, size_t valueLength, size_t &length)
{
    uint8_t *value = putSet(out, room, requestId, name, valueLength, length);
    if (value != nullptr) {
        const bcdc::Header header = { bcdc::kGetVar, uint32_t(length - sizeof(bcdc::Header)), uint32_t(requestId) << 16, 0 };
        memcpy(out, &header, sizeof(header));
    }
    return value;
}

/// Whether an access point's security element offers this method.
bool offers(const uint8_t *element, size_t length, uint8_t method)
{
    if (length < 10) {
        return false;
    }
    const size_t list = 8 + 2 + 4u * cyw::load16(element + 8);
    if (list + 2 > length) {
        return false;
    }
    const size_t count = cyw::load16(element + list);
    for (size_t i = 0, at = list + 2; i < count && at + 4 <= length; i++, at += 4) {
        static const uint8_t standard[] = { 0x00, 0x0f, 0xac };
        if (memcmp(element + at, standard, sizeof(standard)) == 0 && element[at + 3] == method) {
            return true;
        }
    }
    return false;
}

/// Where an access point's capabilities stand, behind the lists of ciphers and methods; `length` if it has none.
size_t behindMethods(const uint8_t *element, size_t length)
{
    size_t at = 8;
    for (unsigned list = 0; list < 2; list++) {
        if (at + 2 > length) {
            return length;
        }
        at += 2 + 4u * cyw::load16(element + at);
    }
    return at < length ? at : length;
}

/// The first byte of its capabilities, 0 if it has none.
uint8_t capabilities(const uint8_t *element, size_t length)
{
    const size_t at = behindMethods(element, length);
    return at < length ? element[at] : 0;
}

/// The cipher of its management frames to all, behind the capabilities and a list of PMKIDs; 0 if what stands there makes no sense or is somebody's own.
uint8_t guardCipher(const uint8_t *element, size_t length)
{
    size_t at = behindMethods(element, length) + 2;
    if (at >= length) {
        return kGuardCipher;
    }
    if (at + 2 > length) {
        return 0;
    }
    at += 2 + 16u * cyw::load16(element + at);
    if (at == length) {
        return kGuardCipher;
    }
    static const uint8_t standard[] = { 0x00, 0x0f, 0xac };
    return at + 4 <= length && memcmp(element + at, standard, sizeof(standard)) == 0 ? element[at + 3] : 0;
}

/// For the log: an element in hex, but only the number of its PMKIDs, which belong to a key. `out` has room for 2 * 96 + 32 characters.
constexpr size_t kInHex = 2 * cyw::Handshake::kMostElements + 32;
void inHex(char out[kInHex], cyw::Bytes elements)
{
    // The security element: version, the group's cipher, a list of ciphers, a list of methods, capabilities, a list of PMKIDs
    size_t at = 8, hidden = 0, count = 0;
    const size_t end = elements.length >= 2 ? 2u + elements.data[1] : 0;
    if (elements.length > 0 && elements.data[0] == 48 && end <= elements.length) {
        for (unsigned list = 0; list < 2 && at + 2 <= end; list++) {
            at += 2 + 4u * cyw::load16(elements.data + at);
        }
        if (at + 4 <= end) {
            count = cyw::load16(elements.data + at + 2);
            hidden = at + 4 + 16 * count <= end ? 16 * count : end - at - 4;
        }
    }
    static const char digits[] = "0123456789abcdef";
    size_t used = 0;
    for (size_t i = 0; i < elements.length && used + 2 < kInHex; i++) {
        if (hidden != 0 && i == at + 4) {
            i += hidden - 1;
            const char what[] = { '(', count < 10 ? char('0' + count) : '+', ' ', 'P', 'M', 'K', 'I', 'D', ')' };
            for (size_t c = 0; c < sizeof(what) && used + 1 < kInHex; c++) {
                out[used++] = what[c];
            }
            continue;
        }
        out[used++] = digits[elements.data[i] >> 4];
        out[used++] = digits[elements.data[i] & 15];
    }
    out[used < kInHex ? used : kInHex - 1] = 0;
}

void put32(uint8_t *at, uint32_t value)
{
    memcpy(at, &value, 4);
}

} // namespace

bool Supplicant::noteCommand(const uint8_t *command, size_t length)
{
    bcdc::Header header;
    if (length < sizeof(header)) {
        return false;
    }
    memcpy(&header, command, sizeof(header));
    const uint8_t *data = command + sizeof(header);
    const size_t given = length - sizeof(header);
    if ((header.flags & bcdc::kFlagSet) == 0) {
        return false;
    }
    if (header.command == kSetWpaAuth && given >= 4) {
        takeWay(cyw::load32(data));
    }
    if (header.command == bcdc::kDisassociate) { // the core gives a join up, or leaves: nobody waits for the exchange's end
        _linkForLogin = false;
        endExchangeSilently();
        _givenUp = true;
    } else if (header.command == bcdc::kSetSsid || header.command == bcdc::kReassociate) {
        _givenUp = false;
    }
    if (header.command == bcdc::kSetWsecPmk) {
        // wsec_pmk_t: the key's length, flags (1: the password itself, for WPA3), the key
        uint16_t keyLength = 0, flags = 0;
        if (given >= 4 + 32) {
            memcpy(&keyLength, data, 2);
            memcpy(&flags, data + 2, 2);
        }
        if ((flags & kPassphrase) != 0) {
            _hasKey = false; // for WPA2 it may still come, in wsec_info
            cyw::wipe(_key, sizeof(_key));
            const bool usable = keyLength != 0 && keyLength <= sizeof(_password) && given >= 4u + keyLength;
            if (!usable || keyLength != _passwordLength || !cyw::same(data + 4, _password, keyLength)) {
                cyw::wipe(_agreed, sizeof(_agreed)); // another password: what was agreed on with the old one is no good
                cyw::wipe(_password, sizeof(_password));
                _passwordLength = 0;
            }
            if (usable) {
                memcpy(_password, data + 4, keyLength);
                _passwordLength = keyLength;
            }
            return true;
        }
        _hasKey = keyLength == sizeof(_key) || (_login && keyLength == 2 * sizeof(_key) && given >= 4u + keyLength); // a login may give more: the first half is the key
        if (_hasKey) {
            const bool another = !cyw::same(data + 4, _key, sizeof(_key));
            memcpy(_key, data + 4, sizeof(_key));
            takeLoginKey(another);
        }
        return true;
    }
    if (header.command == bcdc::kSetVar) {
        const size_t nameLength = strnlen(reinterpret_cast<const char *>(data), given);
        if (nameLength == given) {
            return false;
        }
        const char *name = reinterpret_cast<const char *>(data);
        const uint8_t *value = data + nameLength + 1;
        const size_t valueLength = given - nameLength - 1;
        if (strcmp(name, "join") == 0 || strcmp(name, "reassoc") == 0) {
            _givenUp = false;
        } else if (strcmp(name, "sup_wpa") == 0 && valueLength >= 4) {
            uint32_t on = 0;
            memcpy(&on, value, 4);
            _wanted = on != 0;
        } else if (strcmp(name, "wpa_auth") == 0 && valueLength >= 4) {
            takeWay(cyw::load32(value));
        } else if (strcmp(name, "wsec_info") == 0) {
            takeInfo({ value, valueLength });
        } else if (strcmp(name, "event_msgs") == 0) {
            memcpy(_events, value, valueLength < kOldEvents ? valueLength : kOldEvents);
        } else if (strcmp(name, "event_msgs_ext") == 0 && valueLength >= 4) { // version, what to do, the mask's length, 1 byte for gets; the mask
            for (size_t i = 0; i < sizeof(_events); i++) {
                const uint8_t mask = i < value[2] && i < valueLength - 4 ? value[4 + i] : 0;
                _events[i] = value[1] == kSetBits ? _events[i] | mask : value[1] == kResetBits ? _events[i] & uint8_t(~mask) : value[1] == kSetMask ? mask : _events[i];
            }
        }
    }
    return false;
}

/// wpa_auth, which the core sets in each join before it gives the key.
void Supplicant::takeWay(uint32_t way)
{
    _way = way;
    _sae = (way & kSAE) != 0;
    _linkForLogin = false; // a key that comes now is for the next link
    _allowed = 0;
    _open = way == 0;
    _login = !_sae && (way & kWPA2) == 0 && (way & (kLogin | kLoginSHA256)) != 0;
    if (_open || _login) { // the key of the one before is not for it, and an element with a cipher would keep us out of an open one
        _hasKey = false;
        cyw::wipe(_key, sizeof(_key));
    }
}

/// By what an access point sends around. SHA-256 only if it has nothing else. Protected management frames if it takes nobody without them, and with SHA-256 also if it
/// can. With a password and the older method, which is what most networks have, they are left out if they are only offered, unless guardsWhereOffered is set.
Supplicant::Terms Supplicant::termsOf(const Seen &point) const
{
    const uint8_t can = capabilities(point.element, point.length);
    const bool older = offers(point.element, point.length, _login ? kMethodLogin : kMethodPSK);
    const bool newer = offers(point.element, point.length, _login ? kMethodLoginSHA256 : kMethodPSKSHA256);
    const bool must = _login ? (can & kMustGuard) != 0 : (older || newer) && (can & kMustGuard) != 0 && (can & kGuards) != 0;
    Terms terms;
    terms.bySHA256 = !older && newer;
    if (must || (terms.bySHA256 && (can & kGuards) != 0)) {
        terms.guard = Guard::required;
    } else if (!_login && older && guardsWhereOffered && (can & kGuards) != 0 && guardCipher(point.element, point.length) == kGuardCipher) {
        terms.guard = Guard::offered;
    }
    return terms;
}

/// For the log, only where it is not as with most networks.
void Supplicant::sayTerms(const Seen &point)
{
    if (_terms.bySHA256) {
        say("WPA2 by its newer method, the only one that this access point has");
    }
    say("with protected management frames (1: this access point can, 2: they are required)", int32_t(_terms.guard));
    if (const uint8_t cipher = guardCipher(point.element, point.length); _terms.guard == Guard::required && cipher != kGuardCipher) {
        sayWrong("its management frames to all are protected with a cipher that this driver does not know", cipher);
    }
}

/// The core gives the key of a login. The access point begins its handshake when it ends the login, before or after this.
void Supplicant::takeLoginKey(bool another)
{
    if (_login && _linkForLogin && (another || !_running)) { // also later: when it wants a new login in the same link, a new handshake follows
        if (_renewalLength != 0) { // and its first frame was faster than the key
            memcpy(_early, _renewal, _renewalLength);
            _earlyLength = _renewalLength;
            _renewalLength = 0;
        }
        begin(_linkWith);
    }
}

void Supplicant::endExchangeSilently()
{
    _exchange.forget();
    _asked = Asked::nothing;
    _frameWaits = _resultWaits = _going = false;
}

/// The try that asked for it is over, and the firmware knows: nothing of it may go out any more. What is asked already is answered to nobody.
void Supplicant::abandonExchange()
{
    _frameWaits = _resultWaits = _going = false;
    _waitUntil = 0;
    if (_asked != Asked::nothing) {
        _asked = Asked::old;
    }
    _exchange.forget();
}

void Supplicant::addressTaken(const uint8_t address[6])
{
    memcpy(_us, address, 6);
}

bool Supplicant::ours(const uint8_t source[6]) const
{
    static constexpr uint8_t kNone[6] = {};
    return memcmp(_us, source, 6) == 0 || memcmp(_us, kNone, 6) == 0;
}

/// One wl_bss_info, from a scan or from the chip's answer: remembers its security by its BSSID.
void Supplicant::remember(cyw::Bytes info)
{
    const uint8_t *bss = info.data;
    if (info.length < 128) {
        return;
    }
    uint16_t ieOffset = 0;
    uint32_t ieLength = 0, bssLength = 0;
    memcpy(&bssLength, bss + 4, 4);
    memcpy(&ieOffset, bss + 116, 2);
    memcpy(&ieLength, bss + 120, 4);
    if (ieOffset < 124 || size_t(ieOffset) + ieLength > bssLength || bssLength > info.length) {
        return;
    }
    Seen *place = nullptr;
    bool byHash = false;
    for (const uint8_t *ie = bss + ieOffset; ie + 2 <= bss + ieOffset + ieLength && ie + 2 + ie[1] <= bss + ieOffset + ieLength;
         ie += 2 + ie[1]) {
        byHash = byHash || (ie[0] == kSecurityMore && ie[1] >= 1 && (ie[2] & kCanHash) != 0);
        if (ie[0] == kSecurityMore && place != nullptr && size_t(2 + ie[1]) <= sizeof(place->more)) {
            place->moreLength = uint8_t(2 + ie[1]);
            memcpy(place->more, ie, place->moreLength);
        }
        if (ie[0] == kRates || ie[0] == kMoreRates) {
            for (unsigned i = 0; i < ie[1]; i++) {
                byHash = byHash || (ie[2 + i] & 0x7f) == kOnlyByHash;
            }
        }
        if (ie[0] == 48 && size_t(2 + ie[1]) <= sizeof(Seen::element)) {
            Seen *slot = &_seen[0];
            for (Seen &each : _seen) {
                if (each.length != 0 && memcmp(each.bssid, bss + 8, 6) == 0) {
                    slot = &each;
                    break;
                }
                if (each.when < slot->when) {
                    slot = &each;
                }
            }
            slot->when = ++_seenClock;
            slot->moreLength = 0;
            place = slot;
            // A hidden network's beacon has no name, or zeros in its place; its answer to a scan for the name has it. Either may come last
            const uint8_t nameLength = bss[18] <= 32 ? bss[18] : 0;
            bool named = false;
            for (unsigned i = 0; i < nameLength; i++) {
                named = named || bss[19 + i] != 0;
            }
            if (named || slot->length == 0 || memcmp(slot->bssid, bss + 8, 6) != 0) {
                slot->nameLength = named ? nameLength : 0;
                memcpy(slot->name, bss + 19, slot->nameLength);
            }
            memcpy(slot->bssid, bss + 8, 6);
            slot->asks = false;
            slot->chanspec = cyw::load16(bss + 72);
            slot->channel = bss[88] != 0 ? bss[88] : uint8_t(commands::primary(slot->chanspec)); // as brcmfmac
            slot->rssi = int16_t(cyw::load16(bss + 78));
            if (_saidScans < kMostScans) { // 7.45.265 leaves the noise and the signal to noise at 0
                _saidScans++;
                PiDetail("scan: a network on channel %u with %d dBm, noise %d dBm, signal to noise %d", unsigned(slot->channel), int(slot->rssi), int(int8_t(bss[80])),
                    int(int16_t(cyw::load16(bss + 124))));
            }
            slot->length = uint8_t(2 + ie[1]);
            memcpy(slot->element, ie, slot->length);
        }
    }
    if (place != nullptr) {
        place->byHash = byHash;
    }
}

void Supplicant::noteEvent(const uint8_t *frame, size_t length)
{
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    if (!commands::readEvent(frame, length, type, status, flags)) {
        return;
    }
    const size_t start = 4 + size_t(frame[3]) * 4 + 24;
    const uint8_t *message = frame + start;
    const uint8_t *address = message + 24;
    if (isOurs(type)) {
        const size_t head = start + bcdc::kEventMessage, room = length > head ? length - head : 0, given = cyw::loadBig32(message + 20);
        const cyw::Bytes data = { frame + head, given < room ? given : room };
        if (type == bcdc::kExtAuthRequest) {
            takeRequest(data);
        } else if (type == bcdc::kExtAuthFrame) {
            takeAuthentication(address, data);
        } else if (type == bcdc::kFrameSent) {
            takeSent(data, status == bcdc::kStatusSuccess);
        }
        return;
    }
    if (type == bcdc::kEscanResult && status == bcdc::kStatusPartial) {
        if (length > start + bcdc::kEventMessage + 12) { // wl_escan_result, one wl_bss_info
            remember({ message + bcdc::kEventMessage + 12, length - start - bcdc::kEventMessage - 12 });
        }
        return;
    }
    // How soon tells why: at once, and the access point did not like our frame; after its repeats (seconds), and it never got it
    if ((type == bcdc::kDeauth || type == bcdc::kDeauthByThem || type == bcdc::kDisassoc || type == bcdc::kDisassocByThem) && _running && !_told) {
        sayWrong("ended without keys, for this reason", int32_t(commands::eventReason(frame)));
        sayElements();
    }
    if (type == bcdc::kAuth && status != bcdc::kStatusSuccess) {
        sayRefused(address, status);
        if (memcmp(address, _peer, sizeof(_peer)) == 0) {
            abandonExchange(); // the firmware begins the next one with a request
        }
    }
    if (type == bcdc::kSetSsidEvent && status != bcdc::kStatusSuccess) { // the join is over. A frame sent after this stopped the firmware
        abandonExchange();
    }
    if (type == bcdc::kLink && (flags & bcdc::kLinkUp) != 0 && !protectedJoin()) {
        _arrived = true;
    }
    const bool roamed = type == bcdc::kRoam && status == bcdc::kStatusSuccess; // to another access point, which begins a handshake of its own
    // The chip tells of its change twice: that the link is up, then that it has roamed (seen on a Pi 5). The handshake that the first of them began goes on
    const bool saidAlready = roamed && _linkSaid && memcmp(address, _accessPoint, sizeof(_accessPoint)) == 0 && _platform.now() - _linkedAt < kSameChangeUS;
    if (type == bcdc::kLink || roamed) {
        _linkSaid = !roamed && (flags & bcdc::kLinkUp) != 0;
    }
    if ((type == bcdc::kLink || roamed) && !saidAlready) {
        _running = _heard = _sameLink = false;
        _renewalLength = 0;
        _question = Question::none;
        _keyCommands = 0;
        _eventWaiting = _told = false;
        cyw::wipe(&_keys, sizeof(_keys));
        _said = _wrong = 0;
        _linkedAt = _platform.now();
        if (roamed || (flags & bcdc::kLinkUp) != 0) {
            _going = _resultWaits = _frameWaits = false;
            _waitUntil = 0;
        }
        const bool up = (roamed || (flags & bcdc::kLinkUp) != 0) && status == bcdc::kStatusSuccess && protectedJoin();
        _linkForLogin = up && _login;
        if (_linkForLogin) { // each access point wants a login of its own, and a new key comes of it
            memcpy(_linkWith, address, sizeof(_linkWith));
            _hasKey = false;
            cyw::wipe(_key, sizeof(_key));
            say("the link is up; macOS logs in now");
        }
        if (up && (_sae || _hasKey)) {
            begin(address);
        } else {
            _handshake.forget();
            _earlyLength = 0;
        }
    }
}

void Supplicant::forget()
{
    _handshake.forget();
    cyw::wipe(_key, sizeof(_key));
    cyw::wipe(&_keys, sizeof(_keys));
    cyw::wipe(_early, sizeof(_early));
    cyw::wipe(_renewal, sizeof(_renewal));
    _earlyLength = _renewalLength = 0;
    _question = Question::none;
    _hasKey = _wanted = _open = _running = _eventWaiting = _told = false;
    _login = _linkForLogin = _sameLink = false;
    _terms = {};
    _way = _wayWanted = 0;
    _keyCommands = 0;
    _exchange.forget();
    cyw::wipe(_password, sizeof(_password));
    cyw::wipe(_agreed, sizeof(_agreed));
    cyw::wipe(_frame, sizeof(_frame));
    _passwordLength = _frameLength = 0;
    _asked = Asked::nothing;
    _frameWaits = _resultWaits = _going = _givenUp = _protected = _sae = false;
    _allowed = 0;
    memset(_events, 0, sizeof(_events));
}

/// What the firmware is to send in its association: CCMP for us, and for all what the network has; WPA2 with a key or a login, or WPA3 with protected
/// management frames, which a login can have too. Returns its length.
size_t Supplicant::ourElement(uint8_t out[kMostOurs]) const
{
    const bool guarded = _sae || _terms.guard != Guard::none;
    const uint8_t method = _sae ? kMethodSAE : _login ? (_terms.bySHA256 ? kMethodLoginSHA256 : kMethodLogin) : _terms.bySHA256 ? kMethodPSKSHA256 : kMethodPSK;
    const uint8_t guard = !guarded ? 0 : !_sae && _terms.guard == Guard::offered ? kGuards : kGuards | kMustGuard;
    const uint8_t element[kMostOurs] = { 48, uint8_t(guarded ? 26 : 20), 1, 0, 0x00, 0x0f, 0xac, _groupCipher, 1, 0, 0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, method, guard, 0, 0, 0, 0x00, 0x0f, 0xac, 6,
        kSecurityMore, 1, kCanHash }; // as in Linux's join on a Pi 5
    memcpy(out, element, sizeof(element));
    return _sae && _saysHash ? sizeof(element) : 2u + element[1];
}

void Supplicant::say(const char *what, int32_t number)
{
    if (_said < kMostSaid) {
        _said++;
        PiDetail("handshake: %s (%d), %u ms after the link", what, int(number), unsigned((_platform.now() - _linkedAt) / 1000));
    }
}

/// The same for what ends a join: counted by itself, so that no number of harmless lines hides it.
void Supplicant::sayWrong(const char *what, int32_t number)
{
    if (_wrong < kMostSaid) {
        _wrong++;
        PiError("handshake: %s (%d), %u ms after the link", what, int(number), unsigned((_platform.now() - _linkedAt) / 1000));
    }
}

const Supplicant::Seen *Supplicant::seen(const uint8_t bssid[6]) const
{
    for (const Seen &each : _seen) {
        if (each.length != 0 && memcmp(each.bssid, bssid, 6) == 0) {
            return &each;
        }
    }
    return nullptr;
}

/// The access point that a join names, if a scan has found it. Only WLC_SET_SSID has its address here: `join` is laid out in another way.
const Supplicant::Seen *Supplicant::joined(cyw::Bytes join) const
{
    constexpr size_t kAddress = 36;
    bcdc::Header header;
    memcpy(&header, join.data, sizeof(header));
    const cyw::Bytes value = join.from(sizeof(header));
    return header.command == bcdc::kSetSsid && value.length >= kAddress + 6 ? seen(value.data + kAddress) : nullptr;
}

/// The name in a command that joins: it comes first in both of them, its length, then up to 32 bytes. Empty if there is none.
cyw::Bytes Supplicant::nameIn(cyw::Bytes join)
{
    bcdc::Header header;
    memcpy(&header, join.data, sizeof(header));
    cyw::Bytes data = join.from(sizeof(header));
    if (header.command == bcdc::kSetVar) {
        data = data.from(strnlen(reinterpret_cast<const char *>(data.data), data.length - 1) + 1);
    }
    const uint32_t length = data.length >= 4 ? cyw::load32(data.data) : 0;
    return length <= 32 && data.length >= 4 + length ? cyw::Bytes { data.data + 4, length } : cyw::Bytes {};
}

/// wsec_info (version, 2 bytes of nothing, how many; then type, length and value): Apple's firmware gets there, for a network that it is to
/// join with WPA3, the key for WPA2 as well, and what of the two is allowed.
void Supplicant::takeInfo(cyw::Bytes info)
{
    if (info.length < 8 || info.data[3] != 1) {
        return;
    }
    const uint16_t type = cyw::load16(info.data + 4), length = cyw::load16(info.data + 6);
    const cyw::Bytes value = info.from(8);
    if (length > value.length) {
        return;
    }
    if (type == kMayUse && length >= 4) {
        _allowed = cyw::load32(value.data);
    } else if (type == kKeys && length >= 32) { // the lengths and places of the key and the password
        const size_t keyLength = cyw::load16(value.data + 28), at = cyw::load16(value.data + 30);
        if (keyLength == sizeof(_key) && at >= 32 && at + keyLength <= length) {
            memcpy(_key, value.data + at, sizeof(_key));
            _hasKey = true;
        }
    }
}

/// WLC_SET_SSID as the core writes it can have a list of access points: at 36 an address, at 42 (u16) how many, at 44 (u32) the number of channels
/// given without them, at 48 each one's channel, then their addresses. This firmware takes one address or none, and with none it goes by the name
/// alone: it can end again and again at one that is heard but does not answer. So the chip gets one: the first in macOS's order that offers what we
/// join with, and after a join that came to nothing the next. `first` is false for the same command once more.
void Supplicant::choose(uint8_t *command, size_t length, bool first)
{
    constexpr size_t kPoints = 42, kChannels = 44, kList = 48;
    bcdc::Header header;
    if (length < sizeof(header) + kList) {
        return;
    }
    memcpy(&header, command, sizeof(header));
    uint8_t *value = command + sizeof(header);
    const size_t room = length - sizeof(header) - kList, count = cyw::load16(value + kPoints);
    if (header.command != bcdc::kSetSsid) {
        return;
    }
    if (first) {
        const cyw::Bytes name = nameIn({ command, length });
        const bool same = name.length == _joinNameLength && memcmp(name.data, _joinName, name.length) == 0;
        _tries = same && !_arrived ? _tries + 1 : 0;
        _arrived = false;
        _joinNameLength = uint8_t(name.length);
        memcpy(_joinName, name.data, name.length);
        _given = _chosen = 0;
    }
    if (count == 0 || cyw::load32(value + kChannels) != 0 || count > room / 8) {
        return;
    }
    const uint8_t *addresses = value + kList + 2 * count;
    if (first) {
        _given = uint16_t(count);
        unsigned psk = 0, sae = 0, both = 0, login = 0;
        for (size_t i = 0; i < count; i++) {
            const unsigned all = offered(seen(addresses + 6 * i)), what = all & (kOffersPSK | kOffersSAE);
            login += (all & kOffersLogin) != 0;
            psk += what == kOffersPSK, sae += what == kOffersSAE, both += what == (kOffersPSK | kOffersSAE);
        }
        _givenOffer = (psk + both != 0 ? kOffersPSK : 0) | (sae + both != 0 ? kOffersSAE : 0) | (login != 0 ? kOffersLogin : 0);
        const unsigned wanted = !protectedJoin() ? 0 : _login ? kOffersLogin : _sae && !isWPA2(nameIn({ command, length })) ? kOffersSAE : kOffersPSK;
        const auto usable = [&](size_t i) { return (_givenOffer & wanted) == 0 || (offered(seen(addresses + 6 * i)) & wanted) != 0; };
        unsigned many = 0;
        for (size_t i = 0; i < count; i++) {
            many += usable(i);
        }
        for (size_t i = 0, left = _tries % many; i < count; i++) { // many is not 0: if none offers it, all are usable
            if (usable(i) && left-- == 0) {
                _chosen = uint16_t(i);
                break;
            }
        }
        PiDetail("handshake: %u access points to join, %u with WPA2, %u with WPA3, %u with both, %u with a login; number %u is taken", unsigned(count), psk, sae, both, login, _chosen + 1u);
    }
    if (count > 1 && _chosen < count) {
        uint8_t one[8];
        memcpy(one, value + kList + 2 * _chosen, 2);
        memcpy(one + 2, addresses + 6 * _chosen, 6);
        memset(value + kList, 0, 8 * count);
        memcpy(value + kList, one, sizeof(one));
        put16(value + kPoints, 1);
    }
}

unsigned Supplicant::offered(const Seen *point)
{
    return point == nullptr ? 0 : (offers(point->element, point->length, kMethodPSK) || offers(point->element, point->length, kMethodPSKSHA256) ? kOffersPSK : 0) | (offers(point->element, point->length, kMethodSAE) ? kOffersSAE : 0)
        | (offers(point->element, point->length, kMethodLogin) || offers(point->element, point->length, kMethodLoginSHA256) ? kOffersLogin : 0);
}

/// An access point that is heard, and does not answer: which one it is, without its name or address.
void Supplicant::sayRefused(const uint8_t accessPoint[6], uint32_t status)
{
    if (_said >= kMostSaid) {
        return;
    }
    _said++;
    const Seen *point = seen(accessPoint);
    static const char *const kWhat[] = { "neither WPA2 nor WPA3", "WPA2", "WPA3", "WPA2 and WPA3" };
    PiError("handshake: the authentication fails (status %u) at an access point with %s, channel %u (%s GHz), %d dBm; it was try %u, with number %u of %u", unsigned(status),
        point == nullptr ? "unknown security" : (offered(point) & kOffersLogin) != 0 ? "a login" : kWhat[offered(point)], point == nullptr ? 0u : unsigned(point->channel),
        point == nullptr ? "?" : (point->chanspec & 0xc000) == 0xc000 ? "5" : "2.4", point == nullptr ? 0 : int(point->rssi),
        _tries + 1, _given != 0 ? _chosen + 1u : 0u, unsigned(_given));
}

/// The core asks for WPA3 (`wpa_auth`) for WPA2 networks too, once the chip can do WPA3, and leaves it to Apple's firmware to see what the access
/// point offers. This firmware would only refuse. So it is WPA2 where no access point of that name offers WPA3 — but only if the core
/// allows it: for a network that has to be WPA3 it does not, and a false access point must not get us to use its password with WPA2.
bool Supplicant::isWPA2(cyw::Bytes name) const
{
    if (_given != 0 && _givenOffer != 0) { // the core has said which access points it means
        return _hasKey && (_allowed & kMayPSK) != 0 && _givenOffer == kOffersPSK;
    }
    bool psk = false, sae = false, known = false;
    for (const Seen &each : _seen) {
        if (name.length != 0 && each.length != 0 && each.nameLength == name.length && memcmp(each.name, name.data, name.length) == 0) {
            known = true;
            psk = psk || (offered(&each) & kOffersPSK) != 0;
            sae = sae || (offered(&each) & kOffersSAE) != 0;
        }
    }
    return _hasKey && (_allowed & kMayPSK) != 0 && (known ? psk && !sae : (_allowed & kMaySAE) == 0);
}

size_t Supplicant::joinCommand(unsigned step, cyw::Bytes join, uint8_t *out, size_t room, uint16_t requestId)
{
    const bool instead = step == 0 && _sae && isWPA2(nameIn(join)); // the core has set WPA3
    _sae = _sae && !instead;
    const bool secured = protectedJoin() && (_login || (_sae ? _passwordLength != 0 : _hasKey));
    size_t length = 0;
    uint8_t *value;
    if (step == 0) {
        _earlyLength = _renewalLength = 0; // a frame from before this join is not for it
        _said = _wrong = 0;
        _linkedAt = _platform.now();
        endExchangeSilently();
        if (protectedJoin() && !secured) {
            sayWrong(_sae ? "the core gave no password: the access point will not take us" : "the core gave no key of 32 bytes: the access point will not take us");
        }
        if (_sae || instead) {
            say(instead ? "WPA2, which is all that this network offers; the core allows" : "WPA3; the core allows", int32_t(_allowed));
        }
        const cyw::Bytes name = nameIn(join);
        bool known = false, tkip = true;
        const Seen *decides = nullptr; // whose terms ours are
        _saysHash = _linkForLogin = false;
        _terms = {};
        for (const Seen &each : _seen) { // any of that name: what one of them has must not keep us from the others
            if (name.length != 0 && each.length >= 8 && each.nameLength == name.length && memcmp(each.name, name.data, name.length) == 0) {
                known = true;
                if (_login || (offered(&each) & kOffersPSK) != 0) { // with a password: the one that asks least. The others may be out of reach
                    const Terms terms = termsOf(each);
                    if (_login || decides == nullptr || terms.less(_terms)) {
                        _terms = terms;
                        decides = &each;
                    }
                }
                tkip = tkip && each.element[7] == kTkip;
                _saysHash = _saysHash || (each.byHash && offers(each.element, each.length, kMethodSAE)); // the firmware may roam to that one
            }
        }
        if (const Seen *chosen = joined(join); chosen != nullptr) {
            known = chosen->length >= 8;
            _terms = termsOf(*chosen);
            decides = chosen;
            tkip = known && chosen->element[7] == kTkip;
            _saysHash = _saysHash || chosen->byHash;
        }
        _groupCipher = known && tkip && !_sae ? uint8_t(kTkip) : uint8_t(kAesCcm);
        _byHash = _saysHash; // until it is known which access point it will be
        if (_sae || !secured) {
            _terms = {};
        }
        if (_terms.guard != Guard::none) { // told anew for each join: the core's own mfp, which is always 0 on its way to the chip, has gone out since
            _protected = false;
        }
        if (_login) {
            _wayWanted = _terms.bySHA256 ? kLoginSHA256 : 0;
        } else {
            const bool right = _terms.bySHA256 ? _way == kWPA2SHA256 : (_way & (kWPA2 | kWPA2SHA256)) != kWPA2SHA256;
            _wayWanted = instead || (secured && !_sae && !right) ? (_terms.bySHA256 ? kWPA2SHA256 : kWPA2) : 0;
        }
        if (!_login && decides != nullptr && (_terms.guard != Guard::none || _terms.bySHA256)) {
            sayTerms(*decides);
        }
        uint8_t ours[kMostOurs];
        const size_t ourLength = secured ? ourElement(ours) : 0;
        value = putSet(out, room, requestId, "wpaie", ourLength, length);
        if (value != nullptr) {
            memcpy(value, ours, ourLength);
        }
        return length;
    }
    if (!_sae && _terms.guard == Guard::none && _protected) { // what the last WPA3 network needed, this one may not have
        value = putSet(out, room, requestId, "mfp", 4, length);
        _protected = value == nullptr;
        return length;
    }
    if (_terms.guard != Guard::none && !_protected) {
        value = putSet(out, room, requestId, "mfp", 4, length);
        if (value != nullptr) {
            put32(value, uint32_t(_terms.guard)); // as our element says
            _protected = true;
            _wayTold = false;
        }
        return length;
    }
    if (_wayWanted != 0) {
        value = putSet(out, room, requestId, "wpa_auth", 4, length);
        if (value != nullptr) {
            put32(value, _wayWanted);
            _way = _wayWanted;
            _wayWanted = 0;
            _wayTold = true;
        }
        return length;
    }
    if (!secured || !_sae) {
        return 0;
    }
    switch (step) {
    case 1: // Its events for the exchange have numbers that only event_msgs_ext has room for. 7.45.265 does not tell its mask, and brcmfmac sets it
            // as a whole: what the core asked for, and ours
        value = putSet(out, room, requestId, "event_msgs_ext", 4 + sizeof(_events), length);
        if (value != nullptr) {
            value[0] = 1, value[1] = kSetMask, value[2] = sizeof(_events);
            memcpy(value + 4, _events, sizeof(_events));
            for (uint32_t event = bcdc::kExtAuthRequest; event <= bcdc::kFrameTimeOver; event++) {
                value[4 + event / 8] |= uint8_t(1 << event % 8);
            }
        }
        return length;
    case 2: // How the firmware has it before anybody set it: that is how Linux joins with hash-to-element, for it never sets it (recorded on a Pi 5)
        value = putGet(out, room, requestId, "extsae_pwe", 4, length);
        return length;
    case 3: // 0 is right for hunting and pecking (tried on a Pi 5); 2 means both, for a firmware that did not say
        value = putSet(out, room, requestId, "extsae_pwe", 4, length);
        if (value != nullptr) {
            put32(value, !_saysHash ? 0 : _firmwaresWay >= 0 ? uint32_t(_firmwaresWay) : 2);
        }
        return length;
    case 4: // WPA3 requires it; 2 is "required"
        value = putSet(out, room, requestId, "mfp", 4, length);
        if (value != nullptr) {
            put32(value, 2);
            _protected = true;
        }
        return length;
    case 5: // as Linux for a new exchange (recorded on a Pi 5); the core has set 0, and does so before each join
        value = putSet(out, room, requestId, "auth", 4, length);
        if (value != nullptr) {
            put32(value, kAuthSAE);
        }
        return length;
    default:
        return 0;
    }
}

void Supplicant::joinAnswered(unsigned step, int32_t status, cyw::Bytes value)
{
    if (_login && step != 0 && status != 0) {
        sayWrong("the chip does not take a setting that the login needs", status);
    } else if (!_sae && step != 0 && status != 0 && (_wayTold ? _terms.bySHA256 : _terms.guard != Guard::none)) {
        sayWrong(_wayTold ? "the chip does not take the newer method for a password" : "the chip does not protect management frames", status);
    }
    if (!_sae || step == 0) {
        return;
    }
    if (step == 2) { // no harm if it does not say
        if (!_askedWay) {
            _askedWay = true;
            _firmwaresWay = status == 0 && value.length >= 4 ? int32_t(cyw::load32(value.data) & 0xff) : -1;
            PiDetail("handshake: the firmware's own way to the password's element is %d (0 hunting, 1 hash, 2 both)", int(_firmwaresWay));
        }
        return;
    }
    if (status != 0) {
        sayWrong(step == 1 ? "the chip does not give its events for the password exchange" : step == 3 ? "the chip does not take the way to the password's element"
            : step == 4 ? "the chip does not protect management frames" : "the chip does not take SAE as the way to authenticate", status);
    }
}

#pragma mark - WPA3's password exchange

/// EXT_AUTH_REQ: the firmware wants to associate with this access point, and waits until the password exchange is done.
void Supplicant::takeRequest(cyw::Bytes data)
{
    if (data.length < kResult) {
        return;
    }
    const uint16_t flags = cyw::load16(data.data);
    const uint32_t given = cyw::load32(data.data + 8), nameLength = given < sizeof(_name) ? given : uint32_t(sizeof(_name)); // brcmfmac cuts it too
    abandonExchange();
    if (flags >= kAbort && flags <= kDone) {
        say("the chip ends the password exchange", flags);
        return;
    }
    if (_givenUp) { // asked before the chip heard of the end, such as when Wi-Fi is switched off within a join: the firmware stops at a frame for it
        say("the chip asks for a password exchange that macOS has given up: not begun");
        return;
    }
    memcpy(_peer, data.data + 2, sizeof(_peer));
    memcpy(_name, data.data + 12, nameLength);
    _nameLength = uint8_t(nameLength);
    const Seen *point = seen(_peer);
    _channel = point != nullptr && !point->asks ? point->channel : 0; // from the scan, as Linux does; else the chip is asked
    _byHash = point != nullptr ? point->byHash : _saysHash; // not known: as our element of the association says
    _anew = false;
    _going = true;
    startExchange();
}

void Supplicant::startExchange()
{
    _again = 0;
    _waitUntil = 0;
    const cyw::SAE::Parties parties = { { _password, _passwordLength }, { _name, _nameLength }, _us, _peer, _byHash };
    const IOReturn result = _sae ? _exchange.begin(parties) : kIOReturnNotReady;
    if (result != kIOReturnSuccess) {
        sayWrong("cannot begin the password exchange", result);
        endExchange(false);
        return;
    }
    say(_byHash ? "the password exchange begins, by hash-to-element" : "the password exchange begins, by hunting and pecking");
    _frameLength = _exchange.commit(_frame, sizeof(_frame));
    _frameWaits = true;
}

/// EXT_AUTH_FRAME_RX: an authentication frame.
void Supplicant::takeAuthentication(const uint8_t from[6], cyw::Bytes data)
{
    const bool wasDone = _exchange.done();
    if (data.length < kReceivedHead + kManagementHead || memcmp(from, _peer, sizeof(_peer)) != 0 || (!_going && !wasDone)) {
        return;
    }
    size_t length = 0;
    uint8_t answer[cyw::SAE::kMostFrame];
    const IOReturn result = _exchange.take(data.from(kReceivedHead + kManagementHead), answer, length);
    if (result == kIOReturnSuccess) {
        say(_exchange.remark(), _exchange.status());
    } else {
        sayWrong(_exchange.remark(), _exchange.status());
        endExchange(false);
        return;
    }
    if (length != 0) {
        memcpy(_frame, answer, length);
        _frameLength = length;
        _frameWaits = true;
        _again = 0;
    }
    if (_exchange.done() && !wasDone) {
        Agreed *place = &_agreed[0];
        for (Agreed &each : _agreed) {
            if (each.when != 0 && memcmp(each.peer, _peer, sizeof(_peer)) == 0) {
                place = &each;
                break;
            }
            place = each.when < place->when ? &each : place;
        }
        memcpy(place->peer, _peer, sizeof(_peer));
        memcpy(place->keyName, _exchange.keyName(), sizeof(place->keyName));
        memcpy(place->key, _exchange.key(), sizeof(place->key));
        place->when = ++_agreedClock;
        exchanges++;
        endExchange(true); // _exchange stays until the handshake: our confirm can still be lost
    }
}

/// MGMT_FRAME_TXS: whether the access point confirmed that our frame arrived.
void Supplicant::takeSent(cyw::Bytes data, bool acknowledged)
{
    if (data.length < 4 || cyw::load32(data.data) != _frameNumber || acknowledged || _frameWaits || (!_going && !_exchange.done())) {
        return;
    }
    if (sendAgain()) {
        say("our frame did not arrive: again", int32_t(_again));
    } else {
        sayWrong("our frames do not arrive");
        for (Seen &each : _seen) {
            if (each.length != 0 && memcmp(each.bssid, _peer, 6) == 0) {
                each.asks = !each.asks;
            }
        }
        endExchange(false);
    }
}

bool Supplicant::sendAgain()
{
    if (_again >= kMostAgain) {
        return false;
    }
    _again++;
    _frameLength = _exchange.again(_frame, sizeof(_frame));
    _frameWaits = _frameLength != 0;
    return _frameWaits;
}

void Supplicant::look()
{
    if (!_going || _waitUntil == 0 || _frameWaits || _asked != Asked::nothing || _platform.now() < _waitUntil) {
        return;
    }
    _waitUntil = 0;
    if (sendAgain()) {
        say("no answer from the access point: our frame again", int32_t(_again));
    } else if (!_anew) { // also if a stranger's commit came before the access point's
        _anew = true;
        say("no answer from the access point: from the beginning");
        startExchange();
    } else {
        sayWrong("no answer from the access point");
        endExchange(false);
    }
}

/// The firmware must hear of an end, once.
void Supplicant::endExchange(bool good)
{
    if (!_going) {
        return;
    }
    _going = false;
    _waitUntil = 0;
    _good = good;
    _resultWaits = true;
    if (!good) {
        _frameWaits = false;
        _exchange.forget();
    }
}

size_t Supplicant::exchangeCommand(uint8_t *out, size_t room, uint16_t requestId)
{
    if (!exchangeWaiting()) {
        return 0;
    }
    size_t length = 0;
    if (_frameWaits && _channel == 0) { // where the firmware is just now: that is where the access point is
        const bcdc::Header header = { bcdc::kGetChannel, 12, uint32_t(requestId) << 16, 0 };
        length = sizeof(header) + header.length;
        if (room < length) {
            return 0;
        }
        memset(out, 0, length);
        memcpy(out, &header, sizeof(header));
        _asked = Asked::channel;
        return length;
    }
    if (_frameWaits) {
        uint8_t *value = putSet(out, room, requestId, "mgmt_frame", kFrameHead + _frameLength, length);
        if (value != nullptr) {
            put32(value + 4, kStayMS);
            put16(value + 8, uint16_t(_frameLength));
            put16(value + 10, 0x00b0); // authentication
            put16(value + 12, _channel);
            memcpy(value + 14, _peer, sizeof(_peer));
            memcpy(value + 20, _peer, sizeof(_peer));
            put32(value + 28, ++_frameNumber);
            memcpy(value + kFrameHead, _frame, _frameLength);
            _asked = Asked::frame;
            _frameWaits = false;
        }
        return length;
    }
    uint8_t *value = putSet(out, room, requestId, "auth_status", kResult, length);
    if (value != nullptr) {
        put16(value, _good ? kDone : kFailed);
        memcpy(value + 2, _peer, sizeof(_peer));
        put32(value + 8, _nameLength);
        memcpy(value + 12, _name, _nameLength);
        for (const Agreed &each : _agreed) {
            if (_good && each.when != 0 && memcmp(each.peer, _peer, sizeof(_peer)) == 0) {
                memcpy(value + 44, each.keyName, sizeof(each.keyName));
            }
        }
        _asked = Asked::result;
        _resultWaits = false;
    }
    return length;
}

void Supplicant::exchangeAnswered(cyw::Bytes answer, int32_t status)
{
    const Asked asked = _asked;
    _asked = Asked::nothing;
    if (asked == Asked::old) {
        return;
    }
    if (asked == Asked::channel) {
        _channel = status == 0 && answer.length >= 2 ? cyw::load16(answer.data) : 0;
        if (_channel == 0) {
            status = status != 0 ? status : bcdc::kError;
        }
    }
    if (status != 0 && asked != Asked::nothing) {
        sayWrong(asked == Asked::channel ? "the chip does not say its channel" : asked == Asked::frame ? "the chip does not send our frame"
                                                                                                  : "the chip does not take the exchange's end", status);
        if (asked != Asked::result) {
            endExchange(false);
        }
    } else if (asked == Asked::frame && _going) {
        _waitUntil = _platform.now() + kAnswerUS;
    }
}

const uint8_t *Supplicant::keyFor(const uint8_t accessPoint[6]) const
{
    if (!_sae) {
        return _hasKey ? _key : nullptr;
    }
    for (const Agreed &each : _agreed) {
        if (each.when != 0 && memcmp(each.peer, accessPoint, 6) == 0) {
            return each.key;
        }
    }
    return nullptr;
}

#pragma mark - The handshake

void Supplicant::begin(const uint8_t accessPoint[6])
{
    const Seen *theirs = seen(accessPoint);
    const uint8_t *key = keyFor(accessPoint);
    if (key == nullptr) {
        sayWrong("cannot begin: no key was agreed on with this access point");
        return;
    }
    if (theirs == nullptr) { // the firmware roams by scans of its own, which nobody hears of; its first frame waits in _early
        say("this access point was not in a scan: the chip is asked");
        memcpy(_accessPoint, accessPoint, 6);
        _question = Question::waits;
        _asksSecurity = true;
        return;
    }
    _asksSecurity = false;
    _exchange.forget(); // the access point would not begin if it had not got our confirm
    _frameWaits = false;
    memcpy(_accessPoint, accessPoint, 6);
    uint8_t ours[kMostOurs];
    const size_t ourLength = ourElement(ours);
    const cyw::Handshake::Parties parties = { key, _us, _accessPoint, { ours, ourLength }, { theirs->element, theirs->length },
        _sae ? cyw::Handshake::Way::sae : _terms.bySHA256 ? cyw::Handshake::Way::sha256 : cyw::Handshake::Way::psk, { theirs->more, theirs->moreLength }, _sameLink };
    const IOReturn result = _handshake.begin(parties);
    _sameLink = true;
    _running = result == kIOReturnSuccess;
    _question = _running ? Question::waits : Question::none;
    _sentLength = 0;
    _saidElements = false;
    say(_running ? "begins; the access point's element has this many bytes" : "cannot begin", _running ? theirs->length : result);
}

bool Supplicant::takeFrame(const uint8_t *frame, size_t length, uint8_t *answer, size_t room, size_t &answerLength)
{
    answerLength = 0;
    if (length < 18 || (uint16_t(frame[12] << 8 | frame[13])) != kEapol || frame[15] != kKeyFrame) {
        return false;
    }
    _heard = _heard || (_running && memcmp(frame + 6, _accessPoint, 6) == 0);
    if (!_running && protectedJoin() && (_hasKey || _sae || _login) && length <= sizeof(_early)) {
        memcpy(_early, frame, length); // if the link's event is still behind it, or the login's key
        _earlyLength = length;
        say("a key frame before the link: kept");
    }
    if (_running && _question != Question::none && memcmp(frame + 6, _accessPoint, 6) == 0 && length <= sizeof(_early)) {
        memcpy(_early, frame, length); // until the chip has said what it associated with; a repeated frame takes the place of the older
        if (_earlyLength != 0) {
            say("a key frame again, and the chip has not said yet what it associated with", int32_t(length));
        }
        _earlyLength = length;
        return true;
    }
    if (_running && _question == Question::none && memcmp(frame + 6, _accessPoint, 6) != 0 && length <= sizeof(_early)) {
        memcpy(_early, frame, length); // of the access point that the firmware is roaming to, if that event is still behind it
        _earlyLength = length;
        say("a key frame of another access point than the link's: kept", int32_t(length));
        return true;
    }
    if (!_running || memcmp(frame + 6, _accessPoint, 6) != 0) {
        return true; // key frames are never for macOS here: Apple's driver expects the firmware to have them
    }
    if (_login && length <= sizeof(_renewal) && cyw::Handshake::isFirst({ frame + 14, length - 14 })) {
        memcpy(_renewal, frame, length); // answered with the key in use, which is right if the access point only wants new traffic keys
        _renewalLength = length;
    }
    uint8_t reply[cyw::Handshake::kMostAnswer];
    size_t replyLength = 0;
    const IOReturn result = _handshake.take({ frame + 14, length - 14 }, reply, replyLength, _keys);
    say(_handshake.remark(), int32_t(length));
    if (result != kIOReturnSuccess) {
        refused++;
        _running = false;
        _renewalLength = 0;
        return true;
    }
    if (replyLength != 0 && room >= 14 + replyLength) {
        memcpy(answer, _accessPoint, 6);
        memcpy(answer + 6, _us, 6);
        answer[12] = uint8_t(kEapol >> 8);
        answer[13] = uint8_t(kEapol);
        memcpy(answer + 14, reply, replyLength);
        answerLength = 14 + replyLength;
    }
    // Also a new key for all later on, without a new handshake
    _keyCommands = uint8_t((_keys.hasOwn ? kOwn : 0) | (_keys.groupLength != 0 ? kGroup : 0) | (_keys.hasManagement ? kManagement : 0));
    if (_keys.complete) {
        _keys.complete = false;
        _renewalLength = 0; // the key was the right one
        _arrived = true;
        _eventWaiting = !_told;
        _told = true;
        handshakes++;
    }
    cyw::wipe(reply, sizeof(reply));
    return true;
}

bool Supplicant::takeEarly(uint8_t *answer, size_t room, size_t &answerLength)
{
    answerLength = 0;
    if (!_running || _question != Question::none || _earlyLength == 0 || memcmp(_early + 6, _accessPoint, 6) != 0) {
        return false;
    }
    _heard = true;
    const size_t length = _earlyLength;
    _earlyLength = 0;
    return takeFrame(_early, length, answer, room, answerLength);
}

size_t Supplicant::question(uint8_t *out, size_t room, uint16_t requestId)
{
    constexpr uint32_t kRoom = 512; // as brcmfmac
    static const char kName[] = "assoc_req_ies";
    const bcdc::Header header = { bcdc::kGetVar, kRoom, uint32_t(requestId) << 16, 0 };
    if (_question != Question::waits) {
        return 0;
    }
    if (_asksSecurity) {
        constexpr uint32_t kBss = 2032; // the buffer's length in front, as brcmfmac; some access points tell of themselves at length
        const bcdc::Header ask = { bcdc::kGetBssInfo, kBss, uint32_t(requestId) << 16, 0 };
        if (room < commands::kMostSent) {
            return 0;
        }
        _question = Question::asked;
        memset(out, 0, commands::kMostSent);
        memcpy(out, &ask, sizeof(ask));
        put32(out + sizeof(ask), kBss);
        return commands::kMostSent; // the rest is only room for the answer
    }
    if (room < sizeof(header) + kRoom) {
        return 0;
    }
    _question = Question::asked;
    memcpy(out, &header, sizeof(header));
    memset(out + sizeof(header), 0, kRoom);
    memcpy(out + sizeof(header), kName, sizeof(kName));
    return sizeof(header) + kRoom;
}

void Supplicant::questionAnswered(cyw::Bytes elements, int32_t status)
{
    if (_question != Question::asked) {
        return; // about a link that is gone
    }
    _question = Question::none;
    if (_asksSecurity) {
        _asksSecurity = false;
        if (status == 0 && elements.length > 4) {
            remember(elements.from(4));
        }
        if (seen(_accessPoint) == nullptr) {
            sayWrong("cannot begin: the chip does not say what this access point has", status);
            return;
        }
        uint8_t accessPoint[6];
        memcpy(accessPoint, _accessPoint, 6);
        begin(accessPoint);
        return;
    }
    bool found = false, whole = true;
    // An element that is not in there ends the list for us: behind the list is what the buffer had before
    while (status == 0 && elements.length >= 2 && elements.data[0] + elements.data[1] != 0 && elements.length >= 2u + elements.data[1]) {
        const size_t length = 2u + elements.data[1];
        if (elements.data[0] == kSecurity ? !found : elements.data[0] == kSecurityMore && found) {
            if (_sentLength + length > sizeof(_sent)) {
                whole = false;
                break;
            }
            memcpy(_sent + _sentLength, elements.data, length);
            _sentLength += length;
            found = true;
            if (elements.data[0] == kSecurityMore) {
                break;
            }
        }
        elements = elements.from(length);
    }
    if (!found || !whole || !_handshake.setOurElements({ _sent, _sentLength })) {
        _sentLength = 0;
        sayWrong("the chip does not say what it associated with", status);
        return;
    }
    uint8_t ours[kMostOurs];
    const size_t ourLength = ourElement(ours);
    if (_sentLength != ourLength || memcmp(_sent, ours, ourLength) != 0) {
        sayElements();
    }
}

/// What the association had, and what we had asked for; once for a link.
void Supplicant::sayElements()
{
    if (_saidElements) {
        return;
    }
    _saidElements = true;
    uint8_t ours[kMostOurs];
    const size_t ourLength = ourElement(ours);
    char sent[kInHex], wanted[kInHex];
    inHex(sent, { _sent, _sentLength });
    inHex(wanted, { ours, ourLength });
    PiDetail("handshake: elements of the association %s, asked for %s", _sentLength != 0 ? sent : "unknown", wanted);
}

void Supplicant::keyAnswered(int32_t status)
{
    (this->*(status == 0 ? &Supplicant::say : &Supplicant::sayWrong))(_lastKey == kOwn ? "the chip answers to the pairwise key" : _lastKey == kGroup ? "the chip answers to the group's key" : "the chip answers to the key for management frames", status);
    if (status != 0) {
        _eventWaiting = false;
    }
}

size_t Supplicant::keyCommand(uint8_t *out, size_t room, uint16_t requestId)
{
    size_t length = 0;
    uint8_t *key = _keyCommands != 0 ? putSet(out, room, requestId, "wsec_key", 164, length) : nullptr; // wl_wsec_key
    if (key == nullptr) {
        return 0;
    }
    const uint8_t which = uint8_t(_keyCommands & -_keyCommands); // the lowest bit
    if (which == kOwn) {
        put32(key + 4, 16);
        memcpy(key + 8, _keys.own, 16);
        put32(key + 112, kAesCcm);
        memcpy(key + 156, _accessPoint, 6);
        _keys.hasOwn = false; // only once, even if another frame comes before the group's key has gone out
        cyw::wipe(_keys.own, sizeof(_keys.own));
    } else if (which == kManagement) { // as brcmfmac: the cipher's number is AES's, and the chip knows by the place what it is for
        put32(key, _keys.managementIndex);
        put32(key + 4, sizeof(_keys.management));
        memcpy(key + 8, _keys.management, sizeof(_keys.management));
        put32(key + 112, kAesCcm);
        put32(key + 116, kGroupKey);
        put32(key + 140, cyw::load32(_keys.managementCounter + 2));
        memcpy(key + 144, _keys.managementCounter, 2);
    } else {
        const bool old = _keys.groupLength == 32; // TKIP: the parts for sending and for receiving change places
        put32(key, _keys.groupIndex);
        put32(key + 4, _keys.groupLength);
        memcpy(key + 8, _keys.group, _keys.groupLength);
        if (old) {
            memcpy(key + 8 + 16, _keys.group + 24, 8);
            memcpy(key + 8 + 24, _keys.group + 16, 8);
        }
        put32(key + 112, old ? kTkip : kAesCcm);
        put32(key + 116, kGroupKey);
        put32(key + 140, cyw::load32(_keys.groupCounter + 2));
        memcpy(key + 144, _keys.groupCounter, 2);
    }
    put32(key + 132, 1); // the counter counts
    _keyCommands &= uint8_t(~which);
    _lastKey = which;
    // Each only once, even if another frame comes before the rest has gone out
    if (which == kGroup) {
        _keys.groupLength = 0;
        cyw::wipe(_keys.group, sizeof(_keys.group));
    } else if (which == kManagement) {
        _keys.hasManagement = false;
        cyw::wipe(_keys.management, sizeof(_keys.management));
    }
    if (_keyCommands == 0) {
        cyw::wipe(&_keys, sizeof(_keys)); // the caller wipes its command once sent
    }
    return length;
}

size_t Supplicant::keyedEvent(uint8_t *out, size_t room)
{
    constexpr size_t kLength = 4 + 14 + 10 + bcdc::kEventMessage;
    if (!_eventWaiting || room < kLength) {
        return 0;
    }
    _eventWaiting = false;
    memset(out, 0, kLength);
    out[0] = 2 << 4;
    uint8_t *ethernet = out + 4;
    memcpy(ethernet, _us, 6);
    memcpy(ethernet + 6, _accessPoint, 6);
    ethernet[12] = 0x88, ethernet[13] = 0x6c;
    uint8_t *broadcom = ethernet + 14;
    broadcom[0] = 0x80, broadcom[1] = 0x01;
    broadcom[3] = uint8_t(bcdc::kEventMessage + 6);
    broadcom[5] = 0x00, broadcom[6] = 0x10, broadcom[7] = 0x18;
    broadcom[9] = 1;
    uint8_t *message = out + 4 + 24;
    message[1] = 2; // version
    message[7] = uint8_t(bcdc::kPskSup);
    message[11] = uint8_t(bcdc::kSupKeyed);
    memcpy(message + 24, _accessPoint, 6);
    memcpy(message + 30, "wlan0", 5);
    return kLength;
}
