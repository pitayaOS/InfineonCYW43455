// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Commands.cpp
//  InfineonCYW43455
//

#include "Commands.hpp"

#include <string.h>

size_t commands::toSend(uint8_t *command, size_t length)
{
    if (length <= kMostSent) {
        return length;
    }
    for (size_t i = kMostSent; i < length; i++) {
        if (command[i] != 0) {
            return 0;
        }
    }
    bcdc::Header header;
    memcpy(&header, command, sizeof(header));
    if ((header.flags & bcdc::kFlagSet) != 0) {
        header.length = uint32_t(kMostSent - sizeof(header));
        memcpy(command, &header, sizeof(header));
    }
    return kMostSent;
}

uint32_t commands::answerRoom(const void *command, size_t length)
{
    bcdc::Header header;
    if (length < sizeof(header)) {
        return 0;
    }
    memcpy(&header, command, sizeof(header));
    return header.length & 0xffff;
}

size_t commands::toApple(void *answer, size_t length, uint32_t room)
{
    bcdc::Header header;
    if (length < sizeof(header)) {
        return length;
    }
    memcpy(&header, answer, sizeof(header));
    if (header.length > length - sizeof(header)) {
        header.length = uint32_t(length - sizeof(header));
    }
    if (header.length > room) {
        header.length = room;
    }
    memcpy(answer, &header, sizeof(header));
    return sizeof(header) + header.length;
}

/// Adds `word` to the answer to `cap` if `has` is in it; both end with a space.
static size_t offerWord(uint8_t *answer, size_t length, size_t room, const char *word, const char *has)
{
    const size_t wordLength = strlen(word), hasLength = strlen(has);
    bcdc::Header header;
    if (length <= sizeof(header)) {
        return length;
    }
    memcpy(&header, answer, sizeof(header));
    char *text = reinterpret_cast<char *>(answer) + sizeof(header);
    const size_t used = strnlen(text, length - sizeof(header)), end = sizeof(header) + used + wordLength + 1;
    bool found = false;
    for (size_t at = 0; at + hasLength <= used; at++) {
        found = found || (memcmp(text + at, has, hasLength) == 0 && (at == 0 || text[at - 1] == ' '));
    }
    if (!found || end > room) {
        return length;
    }
    // In front, where nothing depends on how the list ends
    memmove(text + wordLength, text, used);
    memcpy(text, word, wordLength);
    text[used + wordLength] = 0;
    if (length < end) {
        length = end;
        header.length = uint32_t(end - sizeof(header));
        memcpy(answer, &header, sizeof(header));
    }
    return length;
}

size_t commands::offerSAE(uint8_t *answer, size_t length, size_t room)
{
    return offerWord(answer, length, room, "sae ", "sae_ext ");
}

size_t commands::offerCountry(uint8_t *answer, size_t length, size_t room)
{
    return offerWord(answer, length, room, "cdef ", "dualband ");
}

int32_t commands::statusForApple(uint32_t command, const char *name, int32_t status)
{
    if (status == 0 || (command == bcdc::kGetBssid && status == bcdc::kNotAssociated)) {
        return status;
    }
    // The core's start-up or its join ends if one of these sets fails, "unsupported" included (Documents/Design.md; found with all sets refused by the
    // model, one after the other). None is worth that: power saving while idle, the country's default, active scans, a scan's times. 38 turns the radio on, which it
    // is after "up"; 47 is what the core tries when `autocountry` is refused. `passive_on_restricted` comes before a country of macOS's, which the core does not name after a refusal
    static const char *const kMustWork[] = { "mpc", "autocountry_default", "country", "scan_force_active", "scan_unassoc_time", "passive_on_restricted" };
    if (command == bcdc::kSetRadio || command == bcdc::kSetRegulatory) {
        return 0;
    }
    for (const char *each : kMustWork) {
        if (command == bcdc::kSetVar && strcmp(name, each) == 0) {
            return 0;
        }
    }
    // At its start the core asks for this without an address, only to learn whether the firmware has it, and takes "unsupported" as no for
    // good: then it knows no transmit rate. Exchange answers with zeros, whose version 0 says that there is nothing yet
    if (command == bcdc::kGetVar && strcmp(name, "sta_info") == 0 && status == bcdc::kBadAddress) {
        return 0;
    }
    if (command == bcdc::kSetVar && strcmp(name, "escan") == 0) {
        static const int32_t kListed[] = { -16, -26, -70, -73, -80 };
        for (int32_t each : kListed) {
            if (status == each) {
                return status;
            }
        }
    }
    return bcdc::kUnsupported;
}

uint16_t commands::primary(uint16_t chanspec)
{
    const int center = chanspec & 0xff, side = chanspec >> 8 & 7;
    int channel = center;
    if ((chanspec & 0x3800) == 0x1800) {
        channel = center - 2 + 4 * side;
    } else if ((chanspec & 0x3800) == 0x2000) {
        channel = center - 6 + 4 * side;
    } else {
        return chanspec;
    }
    return uint16_t((chanspec & 0xc000) | 0x1000 | (channel & 0xff));
}

size_t commands::statisticsForApple(const uint8_t *counters, size_t length, uint8_t out[kStatistics])
{
    uint16_t version = 0, size = 0;
    if (length >= 4) {
        memcpy(&version, counters, 2);
        memcpy(&size, counters + 2, 2);
    }
    if (version != 10 || size < 348 || length < size) {
        return 0;
    }
    const auto put16 = [](uint8_t *at, uint16_t value) { memcpy(at, &value, 2); };
    // Records of a kind, a length and the data, aligned to 4 bytes
    memset(out, 0, kStatistics);
    put16(out, 2); // which interface: 0, the infrastructure's
    put16(out + 2, 1);
    uint8_t *general = out + 8; // the interface's traffic, in 64 bits, version 1
    put16(general, 0x502);
    put16(general + 2, 184);
    put16(general + 4, 1);
    put16(general + 6, 184);
    // From the 32 bits of `counters`, whose places were checked on a Pi 5; the others stay 0
    static const struct {
        uint8_t from, to;
    } kPlaces[] = { { 4, 8 }, { 8, 16 }, { 16, 24 }, { 32, 32 }, { 64, 96 }, { 68, 104 }, { 72, 112 }, { 80, 120 }, { 12, 176 } };
    for (const auto &place : kPlaces) {
        memcpy(general + 4 + place.to, counters + place.from, 4);
    }
    uint8_t *own = general + 4 + 184; // of the network: the beacons received, and those that were due while the chip listened
    put16(own, 0x503);
    put16(own + 2, 12);
    put16(own + 4, 1);
    put16(own + 6, 12);
    memcpy(own + 8, counters + 344, 4);
    memcpy(own + 12, counters + 344, 4); // the firmware counts none that were due: as many
    return kStatistics;
}

namespace {

// The iovars stood in for, each with its place in StandIns::_values; why each is here is in Documents/Design.md
const char *const kStoodIn[] = {
    "ccode_pr_2g", // the core enables it with the country; this firmware keeps 2.4 GHz channels by its own CLM
    // The firmware's own supplicant, which this firmware has not: the bus is the supplicant (Supplicant.cpp), set up by these
    "sup_wpa", "sup_wpa2_eapver", "sup_wpa_tmo", "sup_m3sec_ok",
    // The table of power limits, for which Linux has no file here: the core's start-up fails without it, and what it loads is our placeholder.
    // The chip keeps to its CLM's limits
    "txcapload", "txcapload_status", "txcapver",
};
static_assert(sizeof(kStoodIn) / sizeof(kStoodIn[0]) <= 8, "a value for each");

} // namespace

size_t commands::StandIns::answer(const void *command, size_t length, void *out, size_t room)
{
    bcdc::Header header;
    if (length < sizeof(header) || room < sizeof(header)) {
        return 0;
    }
    memcpy(&header, command, sizeof(header));
    const char *data = static_cast<const char *>(command) + sizeof(header);
    const size_t given = length - sizeof(header);
    const auto refuse = [&] {
        header.status = bcdc::kUnsupported;
        header.flags |= bcdc::kFlagError;
        header.length = 0;
        memcpy(out, &header, sizeof(header));
        return sizeof(header);
    };
    // Monitor mode: a chip that takes it would send raw frames of the air, which the bus would give to macOS as Ethernet
    if (header.command == bcdc::kSetMonitor && (header.flags & bcdc::kFlagSet) != 0 && given >= 4 && cyw::load32(reinterpret_cast<const uint8_t *>(data)) != 0) {
        return refuse();
    }
    if (header.command != bcdc::kGetVar && header.command != bcdc::kSetVar) {
        return 0;
    }
    const size_t nameLength = strnlen(data, given);
    if (nameLength == given) {
        return 0;
    }
    // Internet Sharing's second interface: the bus carries one only. The core asks for it by the first name at a firmware of interface version 5 or more, else by the second; this one says 1.
    // It asks at all only if the device tree's node has wlan.tethering.enabled
    if (strcmp(data, "interface_create") == 0 || (header.command == bcdc::kSetVar && strcmp(data, "bsscfg:ssid") == 0)) {
        return refuse();
    }
    unsigned which = 0;
    while (which < sizeof(kStoodIn) / sizeof(kStoodIn[0]) && strcmp(kStoodIn[which], data) != 0) {
        which++;
    }
    if (which == sizeof(kStoodIn) / sizeof(kStoodIn[0])) {
        // wsec_info (version, 2 bytes of nothing, how many; then type, length and value) of type 263: with which kinds of security the firmware may roam.
        // The core sends it once `cap` has the word sae, and does not join if it is refused. This firmware does not know the command; that it
        // roams only within what wpa_auth says is assumed, not measured. The other types stay refused, as they are for things that this chip cannot do (262: 192-bit mode)
        const uint8_t *value = reinterpret_cast<const uint8_t *>(data) + nameLength + 1;
        if (header.command != bcdc::kSetVar || strcmp(data, "wsec_info") != 0 || given - nameLength - 1 < 8 || value[3] != 1 || cyw::load16(value + 4) != 263) {
            return 0;
        }
        strlcpy(_name, data, sizeof(_name));
        header.status = 0;
        header.length = 0;
        memcpy(out, &header, sizeof(header));
        return sizeof(header);
    }
    strlcpy(_name, data, sizeof(_name));
    Value &value = _values[which];
    const uint32_t answerLength = uint32_t(header.length < room - sizeof(header) ? header.length : room - sizeof(header));
    uint8_t *answer = static_cast<uint8_t *>(out) + sizeof(header);
    memset(answer, 0, answerLength);
    if (header.command == bcdc::kSetVar) {
        const size_t valueLength = given - nameLength - 1;
        value.length = uint32_t(valueLength < kRoom ? valueLength : kRoom);
        memcpy(value.bytes, data + nameLength + 1, value.length);
    } else {
        memcpy(answer, value.bytes, value.length < answerLength ? value.length : answerLength);
    }
    header.status = 0; // and no error in the flags: the core's commands carry none
    header.length = answerLength;
    memcpy(out, &header, sizeof(header));
    return sizeof(header) + answerLength;
}

bool commands::readEvent(const uint8_t *frame, size_t length, uint32_t &type, uint32_t &status, uint16_t &flags)
{
    if (length < 4) {
        return false;
    }
    const size_t start = 4 + size_t(frame[3]) * 4 + 14 + 10; // BDC, its padding, Ethernet, Broadcom's header
    if (length < start + bcdc::kEventMessage || frame[start - 24 + 12] != 0x88 || frame[start - 24 + 13] != 0x6c) {
        return false;
    }
    const uint8_t *message = frame + start;
    flags = uint16_t(message[2] << 8 | message[3]);
    type = uint32_t(message[4]) << 24 | uint32_t(message[5]) << 16 | uint32_t(message[6]) << 8 | message[7];
    status = uint32_t(message[8]) << 24 | uint32_t(message[9]) << 16 | uint32_t(message[10]) << 8 | message[11];
    return true;
}

bool commands::soundEvent(const uint8_t *frame, size_t length)
{
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    if (!readEvent(frame, length, type, status, flags)) {
        return false;
    }
    const uint8_t *message = frame + 4 + size_t(frame[3]) * 4 + 24, *data = message + bcdc::kEventMessage;
    static const uint8_t oui[3] = { 0x00, 0x10, 0x18 };
    const size_t room = length - size_t(data - frame), given = cyw::loadBig32(message + 20);
    if (memcmp(message - 5, oui, sizeof(oui)) != 0 || message[-2] != 0 || message[-1] != 1 || given > room) {
        return false;
    }
    constexpr size_t kHead = 12; // of wl_escan_result
    return type != bcdc::kEscanResult || status != bcdc::kStatusPartial || (given >= kHead + 128 && cyw::load32(data + kHead + 4) <= given - kHead);
}

uint32_t commands::eventReason(const uint8_t *frame)
{
    const uint8_t *at = frame + 4 + size_t(frame[3]) * 4 + 14 + 10 + 12;
    return uint32_t(at[0]) << 24 | uint32_t(at[1]) << 16 | uint32_t(at[2]) << 8 | at[3];
}

size_t commands::resultWithoutNoise(const uint8_t *event, size_t length)
{
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    if (!readEvent(event, length, type, status, flags) || type != bcdc::kEscanResult || status != bcdc::kStatusPartial) {
        return 0;
    }
    const size_t start = 4 + size_t(event[3]) * 4 + 24 + bcdc::kEventMessage + 12; // behind wl_escan_result's head
    return length >= start + 126 && event[start + 80] == 0 ? start : 0;
}

size_t commands::EventOrder::put(const uint8_t *frame, size_t length, const uint8_t *frames[2], size_t lengths[2])
{
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    const bool event = readEvent(frame, length, type, status, flags);
    if (event && type == bcdc::kLink && (flags & bcdc::kLinkUp) != 0 && status == bcdc::kStatusSuccess && length <= sizeof(_held) && _joining) {
        memcpy(_held, frame, length); // a newer one replaces one held
        _heldLength = length;
        return 0;
    }
    frames[0] = frame;
    lengths[0] = length;
    if (event && type == bcdc::kSetSsidEvent) {
        _joining = false;
    }
    if (event && type == bcdc::kSetSsidEvent && _heldLength != 0) {
        frames[1] = _held;
        lengths[1] = _heldLength;
        _heldLength = 0; // the caller uses the copy before the next put()
        return 2;
    }
    if (event && (type == bcdc::kLink || type == bcdc::kAuth)) {
        _heldLength = 0; // the link went down, or another join begins: one held is stale
    }
    return 1;
}

size_t commands::fromApple(const void *command, size_t length, void *out, size_t room)
{
    bcdc::Header header;
    if (length < sizeof(header)) {
        return 0;
    }
    memcpy(&header, command, sizeof(header));
    const uint32_t answerRoom = header.length & 0xffff, given = header.length >> 16;
    if (given > length - sizeof(header)) {
        return 0;
    }
    const uint32_t buffer = answerRoom > given ? answerRoom : given;
    if (sizeof(header) + buffer > room) {
        return 0;
    }
    header.length = buffer;
    header.status = 0;
    uint8_t *bytes = static_cast<uint8_t *>(out);
    memcpy(bytes, &header, sizeof(header));
    memcpy(bytes + sizeof(header), static_cast<const uint8_t *>(command) + sizeof(header), given);
    memset(bytes + sizeof(header) + given, 0, buffer - given);
    return sizeof(header) + buffer;
}

namespace {

// In wl_escan_params: the name's length and the name; the flags (scan_type); how many questions; the times on a channel where it asks, and where it only
// listens; the times between channels while a network is joined; how many channels
constexpr size_t kScanName = 8, kScanFlags = 8 + 43, kScanQuestions = 8 + 44, kScanAsks = 8 + 48, kScanListens = 8 + 52, kScanChannels = 8 + 60;
constexpr uint8_t kAlsoProhibited = 4;
constexpr int32_t kJoinAsks = 320, kJoinListens = 400, kJoinQuestions = 16; // brcmfmac's, seen in its commands to this chip as well

/// The value of a set of that name, null if it is something else.
uint8_t *valueOf(uint8_t *command, size_t length, const char *name, size_t &left)
{
    bcdc::Header header;
    const size_t head = sizeof(header) + strlen(name) + 1;
    if (length < head) {
        return nullptr;
    }
    memcpy(&header, command, sizeof(header));
    left = length - head;
    return header.command == bcdc::kSetVar && memcmp(command + sizeof(header), name, strlen(name) + 1) == 0 ? command + head : nullptr;
}

void fitScan(uint8_t *value, size_t length, bool joined)
{
    constexpr size_t kCount = 8 + 60, kList = kCount + 4; // after wl_escan_params' own header
    uint32_t version = 0;
    uint16_t count = 0;
    if (length < kList) {
        return;
    }
    memcpy(&version, value, 4);
    memcpy(&count, value + kCount, 2); // the upper half counts the names
    if (version != 1 || count > (length - kList) / 2) {
        return;
    }
    value[kScanFlags] &= uint8_t(~kAlsoProhibited);
    bool high = false; // a channel of 5 GHz
    for (size_t i = 0; i < count; i++) {
        uint8_t *at = value + kList + 2 * i;
        if (at[1] == 0 && at[0] != 0) {
            at[1] = at[0] <= 14 ? 0x10 : 0xd0;
        }
        high = high || (at[1] & 0xc0) == 0xc0;
    }
    const uint32_t asks = cyw::load32(value + kScanAsks), listens = cyw::load32(value + kScanListens);
    // With a network joined every stay is time taken from its traffic (30 % of a download, seen on a Pi 5). Only who asks for a name gets the long one
    const bool named = cyw::load32(value + kScanName) != 0 || (cyw::load32(value + kScanChannels) >> 16) != 0;
    if (high && asks < listens && listens <= 1000 && (named || !joined)) {
        memcpy(value + kScanAsks, &listens, 4);
    }
}

/// At 36 an address, at 42 (u16) a number of access points, at 44 (u32) a number of channels, at 48 the channels. If there are access points,
/// the number of channels is 0: each has its own, and their addresses follow the channels in the same order.
void fitJoin(uint8_t *value, size_t length)
{
    constexpr size_t kAddress = 36, kPoints = 42, kChannels = 44, kList = 48;
    uint16_t points = 0;
    uint32_t channels = 0;
    if (length < kList) {
        return;
    }
    memcpy(&points, value + kPoints, 2);
    memcpy(&channels, value + kChannels, 4);
    const size_t count = points != 0 ? points : channels, each = points != 0 ? 2 + 6 : 2;
    if ((points != 0 && channels != 0) || count > (length - kList) / each) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        uint16_t chanspec;
        memcpy(&chanspec, value + kList + 2 * i, 2);
        chanspec = commands::primary(chanspec);
        memcpy(value + kList + 2 * i, &chanspec, 2);
    }
    if (points == 0) {
        static const uint8_t nobody[6] = {};
        if (memcmp(value + kAddress, nobody, 6) == 0) {
            memset(value + kAddress, 0xff, 6); // any, as brcmfmac writes it
        }
        return;
    }
    const size_t addresses = kList + 2 * count;
    if (points == 1) {
        memcpy(value + kAddress, value + addresses, 6);
    } else {
        memset(value + kAddress, 0xff, 6);
    }
    memset(value + addresses, 0, 6 * count);
    channels = points;
    memcpy(value + kChannels, &channels, 4);
    memset(value + kPoints, 0, 2);
}

/// WLC_REASSOC. Apple's: at 6 (u16) a number of access points, at 8 (u32) a number of channels, at 12 the channels, at 26 the addresses. brcmfmac's
/// has nothing at 6 and one address, at 0. What this firmware makes of a list is not known.
void fitRoam(uint8_t *value, size_t length)
{
    constexpr size_t kPoints = 6, kAddresses = 26;
    const size_t points = length >= kAddresses ? cyw::load16(value + kPoints) : 0;
    if (points == 0 || points > (length - kAddresses) / 6) {
        return;
    }
    if (points == 1) {
        memcpy(value, value + kAddresses, 6);
    } else {
        memset(value, 0xff, 6);
    }
    memset(value + kAddresses, 0, 6 * points);
    memset(value + kPoints, 0, 2);
}

} // namespace

bool commands::isScan(const uint8_t *command, size_t length)
{
    size_t left;
    return valueOf(const_cast<uint8_t *>(command), length, "escan", left) != nullptr;
}

bool commands::chooseCountry(uint8_t *command, size_t length, const char *given)
{
    size_t left = 0;
    uint8_t *value = valueOf(command, length, "autocountry_default", left);
    if (value == nullptr || left < 4) {
        return false;
    }
    if (given[0] != 0) {
        memcpy(value, given, 2);
        value[2] = 0;
    }
    return namesCountry(value);
}

bool commands::namesCountry(const uint8_t *letters)
{
    const auto letter = [](uint8_t each) { return each >= 'A' && each <= 'Z'; };
    return letter(letters[0]) && letter(letters[1]) && letters[2] == 0 && letters[0] != 'X' && !(letters[0] == 'Z' && letters[1] == 'Z');
}

bool commands::takeCountry(char *to, const char *written)
{
    uint8_t big[3] = {};
    for (size_t i = 0; i < 2 && written[i] != 0; i++) {
        big[i] = uint8_t(written[i] >= 'a' && written[i] <= 'z' ? written[i] - 'a' + 'A' : written[i]);
    }
    if (big[1] == 0 || written[2] != 0 || !namesCountry(big)) {
        return false;
    }
    memcpy(to, big, sizeof(big));
    return true;
}

size_t commands::writeCountry(uint8_t *command, const char *letters)
{
    static const char kName[] = "country";
    bcdc::Header header;
    memcpy(&header, command, sizeof(header));
    header.command = bcdc::kSetVar;
    header.length = sizeof(kName) + 12;
    header.flags |= bcdc::kFlagSet;
    memcpy(command, &header, sizeof(header));
    uint8_t *data = command + sizeof(header), *value = data + sizeof(kName);
    memset(data, 0, header.length);
    memcpy(data, kName, sizeof(kName));
    memcpy(value, letters, 2);
    memcpy(value + 8, letters, 2);
    return sizeof(header) + header.length;
}

/// What follows `name` in the name that is searched for, if it is one character; else 0.
static char testNamed(const uint8_t *command, size_t length, const char *name = "cywtest-")
{
    const uint32_t whole = uint32_t(strlen(name)) + 1; // with the character
    size_t left = 0;
    const uint8_t *value = valueOf(const_cast<uint8_t *>(command), length, "escan", left);
    if (value == nullptr || left < kScanName + 4 + whole || cyw::load32(value + kScanName) != whole || memcmp(value + kScanName + 4, name, whole - 1) != 0) {
        return 0;
    }
    return char(value[kScanName + 4 + whole - 1]);
}

int commands::searchTest(const uint8_t *command, size_t length)
{
    const char digit = testNamed(command, length);
    return digit >= '0' && digit <= '7' ? digit - '0' : -1;
}

static const char *const kStateNames[] = {
    "phy_muted", "chanspec", "btc_mode", "phy_txswctrlmap", "txchain", "txcore", "phy_ed_thresh", "qtxpower", "phy_tempsense",
    "phy_tempcal_en", "phy_rssi_ant", "txpwr_target_max", "btc_flags", "btc_params", "btc_lescan_params", "btc_dos_status", "swdiv_timeout", "rxchain",
    "hw_rxchain", "hw_txchain", "spatial_policy", "num_stream", "stbc_tx", "stbc_rx", "txbf", "antennas", "sd_drivestrength", "mpc", "mpc_dur",
    "deepsleep", "lp_mode", "radio_pwrsave_enable", "pm2_sleep_ret", "pm2_radio_shutoff_dly", "bus:txglom", "bus:rxglom", "bus:txglomalign", "country",
    "autocountry", "country_abbrev_override", "clmload_status", "passive_on_restricted", "dfs_status", "mimo_bw_cap", "band_range", "intol40", "obss_coex",
    "obss_prot", "obss_dyn_bw", "dyn_bwsw_params", "nmode", "vhtmode", "vht_features", "ampdu", "ampdu_rx_ba_wsize", "ampdu_rx_factor", "ampdu_rx_density",
    "ampdu_tid", "ampdu_mpdu", "ampdu_rxaggr", "ampdu_tx_ba_window_cfg", "ampdu_rx_ba_window_cfg", "rx_amsdu_in_ampdu", "amsdu", "apsta", "wme", "rtsthresh", "fragthresh",
    "nrate", "2g_rate", "5g_rate", "2g_mrate", "cur_rateset", "scan_force_active", "scan_passive_time", "scan_unassoc_time", "scan_assoc_time",
    "scan_home_time", "scan_nprobes", "scan_home_away_time", "scancache", "scanresults_minrssi", "roam_off", "allmulti", "arp_ol", "rssi_win", "snr_win",
    "customvar1", "customvar2", "chanim_enab",
};
static const commands::StateQuestion kStateCommands[] = {
    { 19, "command 19, infra" }, { 29, "command 29, channel" }, { 37, "command 37, radio off" }, { 39, "command 39, phy kind" }, { 46, "command 46, regulatory" }, { 75, "command 75, beacon period" }, { 85, "command 85, power saving" },
    { 107, "command 107, monitor" }, { 117, "command 117, access point" }, { 135, "command 135, noise" }, { 140, "command 140, bands" }, { 180, "command 180, phys" }, { 218, "command 218, frame bursts" },
    { bcdc::kGetVar, "busy:1", "cca_get_stats", 0x1001 | 3 << 16 }, { bcdc::kGetVar, "busy:6", "cca_get_stats", 0x1006 | 3 << 16 }, { bcdc::kGetVar, "busy:11", "cca_get_stats", 0x100b | 3 << 16 }
};
static constexpr unsigned kStateNamed = sizeof(kStateNames) / sizeof(kStateNames[0]);
const unsigned commands::kStateQuestions = kStateNamed + sizeof(kStateCommands) / sizeof(kStateCommands[0]);

commands::StateQuestion commands::stateQuestion(unsigned index)
{
    return index < kStateNamed ? StateQuestion{ bcdc::kGetVar, kStateNames[index] } : kStateCommands[index - kStateNamed];
}

bool commands::HeldBack::note(const uint8_t *command, size_t length)
{
    static const char kName[] = "cywtest-";
    constexpr size_t kBefore = sizeof(kName) - 1;
    size_t left = 0;
    const uint8_t *value = valueOf(const_cast<uint8_t *>(command), length, "escan", left);
    if (value == nullptr || left < kScanName + 4 + 32) {
        return false;
    }
    const size_t all = cyw::load32(value + kScanName);
    const char *name = reinterpret_cast<const char *>(value + kScanName + 4);
    if (all <= kBefore || all > 32 || memcmp(name, kName, kBefore) != 0) {
        return false;
    }
    if (name[kBefore] == 'y' && all == kBefore + 1) {
        const bool some = _count != 0;
        _count = 0;
        return some;
    }
    const size_t own = all - kBefore - 1;
    if (name[kBefore] != 'x' || own == 0 || own > kLongest || _count == kMost) {
        return false;
    }
    char wanted[kLongest + 1] = {};
    memcpy(wanted, name + kBefore + 1, own);
    for (size_t i = 0; i < own; i++) {
        const char each = wanted[i];
        if (!((each >= 'a' && each <= 'z') || (each >= '0' && each <= '9') || each == '_' || each == ':')) {
            return false;
        }
    }
    // Without one of these a link could come about that is not protected as macOS believes, or none at all
    static const char *const kNever[] = { "join", "wsec", "wpa", "sup_", "mfp", "sae", "auth", "escan", "event_msgs", "country", "bsscfg:", "26", "134", "165", "268", "2", "3", "20", "22", "45", "52", "263" };
    for (const char *never : kNever) {
        const bool number = never[0] <= '9';
        if (number ? strcmp(wanted, never) == 0 : strncmp(wanted, never, strlen(never)) == 0) {
            return false;
        }
    }
    for (unsigned i = 0; i < _count; i++) {
        if (strcmp(_names[i], wanted) == 0) {
            return false;
        }
    }
    memcpy(_names[_count++], wanted, sizeof(wanted));
    return true;
}

bool commands::HeldBack::holds(const uint8_t *command, size_t length) const
{
    if (_count == 0 || length < sizeof(bcdc::Header)) {
        return false;
    }
    bcdc::Header header;
    memcpy(&header, command, sizeof(header));
    if ((header.flags & bcdc::kFlagSet) == 0) {
        return false;
    }
    char is[kLongest + 1] = {};
    if (header.command == bcdc::kSetVar) {
        const size_t most = length - sizeof(header) < sizeof(is) ? length - sizeof(header) : sizeof(is);
        memcpy(is, command + sizeof(header), most);
        if (is[sizeof(is) - 1] != 0) {
            return false; // longer than any on the list
        }
    } else {
        unsigned digits = 1;
        for (uint32_t rest = header.command; rest >= 10; rest /= 10) {
            digits++;
        }
        for (uint32_t rest = header.command; digits-- != 0; rest /= 10) {
            is[digits] = char('0' + rest % 10);
        }
    }
    for (unsigned i = 0; i < _count; i++) {
        if (strcmp(_names[i], is) == 0) {
            return true;
        }
    }
    return false;
}

char commands::radioTest(const uint8_t *command, size_t length)
{
    const char letter = testNamed(command, length);
    return (letter >= 'a' && letter <= 'h') || (letter >= 'k' && letter <= 'u') ? letter : 0;
}

bool commands::joinsOn5GHz(const uint8_t *command, size_t length)
{
    constexpr size_t kPoints = 42, kChannels = 44, kList = 48; // as in fitJoin()
    bcdc::Header header;
    if (length < sizeof(header) + kList + 2) {
        return false;
    }
    memcpy(&header, command, sizeof(header));
    const uint8_t *value = command + sizeof(header);
    uint16_t points = 0, chanspec = 0;
    memcpy(&points, value + kPoints, 2);
    memcpy(&chanspec, value + kList, 2);
    return header.command == bcdc::kSetSsid && (header.flags & bcdc::kFlagSet) != 0 && (points != 0 || cyw::load32(value + kChannels) != 0) && (primary(chanspec) & 0xc000) == 0xc000;
}

bool commands::shown(uint32_t command, const char *name)
{
    static const char *const kNames[] = { "bcn_li_bcn", "bcn_li_dtim", "pm2_sleep_ret", "pm2_sleep_ret_ext", "pm2_bcn_sleep_ret", "pm_bcmc_wait", "pm_bcmc_moredata_wait",
        "roam_prof", "lpc", "scan_home_away_time", "wme_ac_sta", "rtsthresh" };
    if (command != bcdc::kSetVar) {
        return command == 32 || command == 34 || command == 86; // how often a frame is repeated, and saving power
    }
    for (const char *each : kNames) {
        if (strcmp(each, name) == 0) {
            return true;
        }
    }
    return false;
}

void commands::setStay(uint8_t *command, size_t length, int stay)
{
    size_t left = 0;
    uint8_t *value = valueOf(command, length, "escan", left);
    if (value == nullptr || left < kScanChannels || (stay & kStay) == 0) {
        return;
    }
    stay &= kStay;
    const int32_t asks = stay == kCoresStay ? 20 : stay == kLongStay ? kJoinAsks : -1, questions = stay == kLongStay ? kJoinQuestions : -1;
    memcpy(value + kScanAsks, &asks, 4);
    memcpy(value + kScanQuestions, &questions, 4);
}

size_t commands::joinAsLinux(uint8_t *command, size_t length, size_t room)
{
    // wlc_ssid; of the search: its kind, how many questions, the times where it asks, where it listens, at home; then as in 26 the address, how many
    // channels, the channels
    static const char kName[] = "join";
    constexpr size_t kSSID = 36, kSearch = 20, kAssociation = 12, kLeast = kSSID + kSearch + kAssociation;
    bcdc::Header header;
    if (length < sizeof(header) + 4) {
        return length;
    }
    memcpy(&header, command, sizeof(header));
    const size_t given = length - sizeof(header);
    if (header.command != bcdc::kSetSsid || (header.flags & bcdc::kFlagSet) == 0) {
        return length;
    }
    size_t used = given >= kSSID + kAssociation ? kSSID + kAssociation + 2 * size_t(cyw::load32(command + sizeof(header) + kSSID + 8) & 0xffff) : 0;
    used = used < kSSID + kAssociation ? kSSID + kAssociation : used;
    const size_t value = used + kSearch, whole = sizeof(header) + sizeof(kName) + value;
    if (whole > room || (given >= kSSID + kAssociation && used > given)) {
        return length;
    }
    uint8_t *data = command + sizeof(header), *out = data + sizeof(kName);
    if (given < used) {
        memset(command + length, 0, sizeof(header) + used - length);
    }
    if (given < kSSID + 6) {
        memset(data + kSSID, 0xff, 6); // only a name: any access point
    }
    const bool channels = cyw::load32(data + kSSID + 8) != 0;
    memmove(out + kSSID + kSearch, data + kSSID, used - kSSID);
    memmove(out, data, kSSID);
    memcpy(data, kName, sizeof(kName));
    const int32_t search[kSearch / 4] = { 0xff, channels ? kJoinQuestions : -1, channels ? kJoinAsks : -1, channels ? kJoinListens : -1, -1 };
    memcpy(out + kSSID, search, kSearch);
    static_assert(kLeast == 68, "and two for each channel");
    header.command = bcdc::kSetVar;
    header.length = uint32_t(whole - sizeof(header));
    memcpy(command, &header, sizeof(header));
    return whole;
}

void commands::fit(uint8_t *command, size_t length, bool joined)
{
    bcdc::Header header;
    if (length < sizeof(header)) {
        return;
    }
    memcpy(&header, command, sizeof(header));
    uint8_t *data = command + sizeof(header);
    length -= sizeof(header);
    if (header.command == bcdc::kSetSsid && (header.flags & bcdc::kFlagSet) != 0) {
        fitJoin(data, length);
    } else if (header.command == bcdc::kReassociate && (header.flags & bcdc::kFlagSet) != 0) {
        fitRoam(data, length);
    } else if (header.command == bcdc::kSetVar) {
        const size_t name = strnlen(reinterpret_cast<const char *>(data), length) + 1;
        if (name <= length && strcmp(reinterpret_cast<const char *>(data), "escan") == 0) {
            fitScan(data + name, length - name, joined);
        } else if (name <= length && strcmp(reinterpret_cast<const char *>(data), "mfp") == 0) {
            memset(data + name, 0, length - name);
        } else if (name + 4 <= length && strcmp(reinterpret_cast<const char *>(data), "autocountry_default") == 0) {
            static const char kCountry[] = "country";
            const uint8_t letters[2] = { data[name], data[name + 1] };
            uint8_t *value = data + sizeof(kCountry); // wl_country: the letters for others, a revision, the name of the firmware's own rules
            memset(data, 0, length);
            memcpy(data, kCountry, sizeof(kCountry));
            memcpy(value, letters, 2);
            memcpy(value + 8, letters, 2);
        }
    }
}
