// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  ChipModel.cpp
//  InfineonCYW43455
//

#include "ChipModel.hpp"

#include <string.h>

namespace {

// Refused by 7.45.265 on a Pi 5 with -23, whatever the buffer's size. escan, clmload and
// others that can only be set are refused by a get as well, but not listed: that refusal says nothing of a set.
const char *const kRefused[] = {
    "event_log_max_sets", "event_log_set_expand", "event_log_set_init", "event_log_tag_control", "sku_override", "tpc_options", "he",
    "bus:h2dindx_w_d2hdma", "bus:fl_prio_map", "calload_chkver", "calload_status", "dngl:capext", "hp2p", "ccode_pr_2g", "event_msgs_ext",
    "lq_wa_params", "mpc_threshold", "sup_wpa", "sup_wpa2_eapver", "sup_wpa_tmo", "sup_m3sec_ok", "bssload_report", "cca_get_stats_ext",
    "disassoc_dly", "ecounters", "hs20_ie", "icmp", "per_chan_iqemu", "roam_cache", "txcapload", "txcapload_status", "txcapver", "wsec_info",
};

// What the same firmware on a Pi 5 answered to the core's sets, where that is not what
// kRefused says or not 0. A get's answer says nothing of a set
const struct {
    const char *name;
    int32_t status;
} kSetAnswers[] = {
    { "autocountry_default", bcdc::kUnsupported }, { "autocountry", bcdc::kUnsupported }, { "event_log_set_shrink", bcdc::kUnsupported },
    { "event_msgs_ext", 0 }, { "hs20_ie", 0 }, { "lpc", bcdc::kNotDown }, { "pkt_filter_delete", bcdc::kBadArgument }, // no filter was there
};
const uint8_t kPreferenceRefused[] = { 0, 8, 1, 1 }; // the second join_pref that the core sends, after its first join's scan

// What 7.45.265 reported on a Pi 5
const char kCapabilities[] = "ap sta wme 802.11d 802.11h rm cqa cac dualband ampdu ampdu_tx ampdu_rx amsdurx radio_pwrsave btamp p2p "
                             "proptxstatus mchan p2po anqpo vht-prop-rates dfrts txpwrcache stbc-tx stbc-rx-1ss epno pfnx wnm bsstrans mfp "
                             "sae_ext fbt ";
const uint8_t kFirmwareVersion[] = { 1, 0, 16, 0, 7, 0, 45, 0, 9, 1, 0, 0, 1, 0 }; // wlc_ver: 7.45.265

constexpr uint32_t kCounters = 848, kWmeCounters = 196, kStaInfo = 200; // the sizes of their structures
constexpr uint32_t kSendRate = 433300, kReceiveRate = 390000; // kbit/s, in sta_info
constexpr uint32_t kPrimaryKey = 1 << 1;                               // a key's flag: brcmfmac sets it for the group's key
constexpr uint32_t kBeaconsPerLook = 7;                                // the model has no clock: so many beacons between two gets of the counters

void put32(uint8_t *at, uint32_t value)
{
    memcpy(at, &value, 4);
}

void put16(uint8_t *at, uint16_t value)
{
    memcpy(at, &value, 2);
}

void putBig32(uint8_t *at, uint32_t value)
{
    const uint8_t bytes[4] = { uint8_t(value >> 24), uint8_t(value >> 16), uint8_t(value >> 8), uint8_t(value) };
    memcpy(at, bytes, 4);
}

void putBig16(uint8_t *at, uint16_t value)
{
    at[0] = uint8_t(value >> 8);
    at[1] = uint8_t(value);
}

// The countries that the model tells apart. Whatever else is set has the channels of the first
const char kCountries[][4] = { "US", "DE" };

// The channels and widths of a Pi 5's chip with its CLM and "US" (chanspecs): 20 MHz, then 40 in both ways, then 80 in all four. And 12 and 13, which allows() keeps for "DE"
const uint16_t kChanspecs[] = {
    0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006, 0x1007, 0x1008, 0x1009, 0x100a, 0x100b, 0x100c, 0x100d, 0xd024, 0xd028, 0xd02c, 0xd030, 0xd034, 0xd038,
    0xd03c, 0xd040, 0xd064, 0xd068, 0xd06c, 0xd070, 0xd074, 0xd078, 0xd07c, 0xd080, 0xd084, 0xd088, 0xd08c, 0xd090, 0xd095, 0xd099, 0xd09d,
    0xd0a1, 0xd0a5, 0xd926, 0xd92e, 0xd936, 0xd93e, 0xd966, 0xd96e, 0xd976, 0xd97e, 0xd986, 0xd98e, 0xd997, 0xd99f, 0xd826, 0xd82e, 0xd836,
    0xd83e, 0xd866, 0xd86e, 0xd876, 0xd87e, 0xd886, 0xd88e, 0xd897, 0xd89f, 0xe02a, 0xe03a, 0xe06a, 0xe07a, 0xe08a, 0xe09b, 0xe12a, 0xe13a,
    0xe16a, 0xe17a, 0xe18a, 0xe19b, 0xe22a, 0xe23a, 0xe26a, 0xe27a, 0xe28a, 0xe29b, 0xe32a, 0xe33a, 0xe36a, 0xe37a, 0xe38a, 0xe39b,
};

const uint8_t kGroupKey[16] = { 0x67, 0x72, 0x6f, 0x75, 0x70, 0x20, 0x6b, 0x65, 0x79, 0x20, 0x6f, 0x66, 0x20, 0x6d, 0x6f, 0x64 };

const uint8_t kManagementKey[16] = { 0x6d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x6d, 0x65, 0x6e, 0x74, 0x20, 0x6b, 0x65, 0x79, 0x21, 0x21 };
constexpr uint32_t kAuthRequest = 187, kAuthFrame = 188, kFrameSent = 189; // events, Cypress's own
constexpr uint32_t kReassoc = 9, kRoamEvent = 19, kStatusTimeout = 2;
constexpr uint32_t kSetWpaAuth = 165;

/// What an access point says of protected management frames in its element: 0x80, it can; 0x40, and it takes nobody without.
uint8_t guardsOf(ChipModel::Network::Security security)
{
    using Security = ChipModel::Network::Security;
    switch (security) {
    case Security::both:
    case Security::guards: return 0x80;
    case Security::wpa3:
    case Security::loginSHA256:
    case Security::mustGuard:
    case Security::pskSHA256: return 0xc0;
    default: return 0;
    }
}

constexpr uint32_t kBssInfoVersion = 109, kBssInfoSize = 128;

int32_t putString(const char *text, uint8_t *value, uint32_t room)
{
    const size_t length = strlen(text) + 1;
    if (length > room) {
        return bcdc::kBufferTooShort;
    }
    memcpy(value, text, length);
    return 0;
}

} // namespace

const ChipModel::Network ChipModel::kNetworks[] = {
    { "cyw43455-model-open", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01 }, 0x1006, -48, Network::Security::none },
    { "cyw43455-model-wpa2", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x02 }, 0xd024, -61, Network::Security::wpa2 },
    { "cyw43455-model-wpa3", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x03 }, 0xd028, -58, Network::Security::wpa3 },
    { "cyw43455-model-wpa2", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x04 }, 0x100b, -52, Network::Security::wpa2 },
    { "cyw43455-model-wpa3", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x05 }, 0x1001, -50, Network::Security::wpa3 },
    { "cyw43455-model-hide2", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x06 }, 0x1006, -55, Network::Security::wpa2 },
    { "cyw43455-model-hide3", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x07 }, 0xd024, -57, Network::Security::wpa3 },
    { "cyw43455-model-two", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x08 }, 0xd024, -62, Network::Security::wpa2 },
    { "cyw43455-model-two", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x09 }, 0x1006, -47, Network::Security::wpa3 },
    { "cyw43455-model-mix", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x0a }, 0xd028, -60, Network::Security::both },
    { "cyw43455-model-two", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x08 }, 0xd024, -62, Network::Security::wpa3 },
    { "cyw43455-model-login", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x0b }, 0xd024, -56, Network::Security::login },
    { "cyw43455-model-login5", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x0c }, 0xd028, -56, Network::Security::loginSHA256 },
    { "cyw43455-model-login", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x0d }, 0x1006, -50, Network::Security::login },
    { "cyw43455-model-can", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x0e }, 0xd024, -53, Network::Security::guards },
    { "cyw43455-model-must", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x0f }, 0xd028, -54, Network::Security::mustGuard },
    { "cyw43455-model-sha", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x10 }, 0xd024, -55, Network::Security::pskSHA256 },
    { "cyw43455-model-can", { 0x02, 0x00, 0x5e, 0x00, 0x00, 0x11 }, 0x1006, -59, Network::Security::wpa2 },
};
static_assert(sizeof(ChipModel::kNetworks) / sizeof(ChipModel::kNetworks[0]) == ChipModel::kNetworkCount, "the numbers of the networks");
const uint8_t ChipModel::kHiddenKey[32] = { 0x0c, 0x3d, 0xaa, 0x93, 0xa4, 0x8b, 0xb2, 0x60, 0xef, 0x96, 0x51, 0x5a, 0x1d, 0x22, 0x7a, 0x23,
    0x06, 0x89, 0x41, 0x8f, 0xb5, 0x2a, 0x97, 0xdf, 0x64, 0x0d, 0xac, 0xd9, 0x77, 0xcf, 0x26, 0x28 };

const uint8_t ChipModel::kTwoKey[32] = { 0x98, 0x70, 0x60, 0xc1, 0x46, 0xa0, 0xff, 0xf1, 0x51, 0xbe, 0x12, 0x4f, 0xa9, 0xf0, 0x5c, 0x6a,
    0xea, 0xf7, 0x37, 0xdb, 0x8c, 0xdf, 0xf2, 0x39, 0xa4, 0xff, 0x54, 0x7e, 0x1e, 0x10, 0xec, 0xf2 };
const uint8_t ChipModel::kMixedKey[32] = { 0x33, 0xd6, 0x11, 0x5d, 0xb4, 0xb3, 0xdf, 0x1e, 0x80, 0x67, 0x90, 0x94, 0xb7, 0x85, 0x50, 0xf1,
    0x41, 0x33, 0x5c, 0x9a, 0x97, 0x68, 0x00, 0x8f, 0xb5, 0xbc, 0xde, 0xf5, 0x7d, 0x42, 0x22, 0xbe };
const uint8_t ChipModel::kGuardsKey[32] = { 0x98, 0x69, 0x4f, 0xef, 0x42, 0xad, 0x1f, 0x4b, 0x35, 0x2f, 0x72, 0x53, 0x74, 0x3e, 0xd1, 0x6d,
    0x1b, 0x06, 0x8d, 0x3b, 0x28, 0x19, 0x0e, 0x1b, 0x43, 0xf8, 0x2f, 0x05, 0xce, 0x0f, 0x09, 0x43 };
const uint8_t ChipModel::kMustGuardKey[32] = { 0x60, 0xf5, 0x0b, 0xc5, 0xcc, 0xff, 0x39, 0x59, 0x63, 0x6b, 0x80, 0xa7, 0x5c, 0xad, 0x1b, 0x11,
    0x0d, 0xd5, 0xa1, 0x8d, 0x50, 0x40, 0x11, 0x6f, 0x2e, 0x96, 0x98, 0x4e, 0x01, 0x15, 0x93, 0x40 };
const uint8_t ChipModel::kPSKSHA256Key[32] = { 0x59, 0x92, 0x79, 0x7c, 0x1b, 0x8d, 0xa8, 0x80, 0x3a, 0x4d, 0x45, 0x12, 0xf8, 0x4f, 0x41, 0x46,
    0x67, 0x8f, 0x54, 0xb5, 0xa1, 0xae, 0xa4, 0xea, 0xcd, 0x36, 0x1b, 0xb2, 0xe1, 0xe3, 0x5f, 0xad };

// Made up, for the made-up protected network only
const char ChipModel::kProtectedPassphrase[] = "cyw43455-model-pass";
const uint8_t ChipModel::kProtectedKey[32] = { 0x53, 0x8e, 0x27, 0xe1, 0xbe, 0xbe, 0x1b, 0x32, 0x9b, 0x40, 0x5f, 0xd6, 0x2f, 0xd8, 0xa4, 0xbe,
    0xd6, 0xc6, 0xf5, 0xa4, 0xa0, 0x7d, 0x0d, 0x47, 0x59, 0xdd, 0x5c, 0xa6, 0x88, 0xc8, 0xb2, 0xa0 };

bool ChipModel::refused(const char *name)
{
    for (const char *each : kRefused) {
        if (strcmp(each, name) == 0) {
            return true;
        }
    }
    return false;
}

int32_t ChipModel::setAnswer(const char *name)
{
    for (const auto &each : kSetAnswers) {
        if (strcmp(each.name, name) == 0) {
            return each.status;
        }
    }
    return refused(name) ? bcdc::kUnsupported : 0;
}

void ChipModel::refuseSets(const char *except)
{
    _refusesSets = true;
    strlcpy(_except, except, sizeof(_except));
}

bool ChipModel::refusesSet(uint32_t command, const char *name)
{
    if (!_refusesSets) {
        return false;
    }
    // brcmfmac sets these on the same firmware: clmload, up, the address, scans, joins and keys
    static const char *const kNeeded[] = { "clmload", "#2", "cur_etheraddr", "escan", "join", "#26", "#52", "wpaie", "wsec_key" };
    char key[40];
    if (command == bcdc::kSetVar) {
        strlcpy(key, name, sizeof(key));
    } else {
        char digits[10];
        unsigned count = 0;
        for (uint32_t rest = command; rest != 0 || count == 0; rest /= 10) {
            digits[count++] = char('0' + rest % 10);
        }
        key[0] = '#';
        for (unsigned i = 0; i < count; i++) {
            key[1 + i] = digits[count - 1 - i];
        }
        key[1 + count] = 0;
    }
    for (const char *each : kNeeded) {
        if (strcmp(each, key) == 0) {
            return false;
        }
    }
    const size_t length = strlen(key);
    for (const char *at = _except; *at != 0;) {
        size_t word = 0;
        while (at[word] != 0 && at[word] != ',') {
            word++;
        }
        if (word == length && memcmp(at, key, length) == 0) {
            return false;
        }
        at += word + (at[word] == ',' ? 1 : 0);
    }
    strlcpy(_lastRefused, key, sizeof(_lastRefused));
    return true;
}

void ChipModel::configure(const uint8_t address[6], const char *version)
{
    memcpy(_address, address, 6);
    strlcpy(_version, version, sizeof(_version));
}

size_t ChipModel::answer(const void *command, size_t length, void *out, size_t room)
{
    if (length < sizeof(bcdc::Header) || room < sizeof(bcdc::Header)) {
        return 0;
    }
    bcdc::Header header;
    memcpy(&header, command, sizeof(header));
    const uint8_t *data = static_cast<const uint8_t *>(command) + sizeof(header);
    const uint32_t given = uint32_t(length - sizeof(header));
    uint8_t *value = static_cast<uint8_t *>(out) + sizeof(header);
    const uint32_t valueRoom = uint32_t(room - sizeof(header));
    // The firmware answers with the buffer as long as the request's; the core's request may announce more than it sent
    uint32_t answerLength = header.length < valueRoom ? header.length : valueRoom;
    memset(value, 0, answerLength);
    memcpy(value, data, given < answerLength ? given : answerLength);
    _name[0] = 0;

    int32_t status = 0;
    if (header.command == bcdc::kGetVar || header.command == bcdc::kSetVar) {
        const size_t nameLength = strnlen(reinterpret_cast<const char *>(data), given);
        if (nameLength == 0 || nameLength == given) {
            status = bcdc::kBadArgument;
        } else {
            strlcpy(_name, reinterpret_cast<const char *>(data), sizeof(_name));
            const bool set = header.command == bcdc::kSetVar;
            status = set && refusesSet(header.command, _name) ? bcdc::kUnsupported : set ? setAnswer(_name) : refused(_name) ? bcdc::kUnsupported : 0;
            if (status == 0 && set && strcmp(_name, "join_pref") == 0 && given - nameLength - 1 == sizeof(kPreferenceRefused) &&
                memcmp(data + nameLength + 1, kPreferenceRefused, sizeof(kPreferenceRefused)) == 0) {
                status = bcdc::kError;
            }
            if (status != 0) {
                // that was it
            } else if (header.command == bcdc::kGetVar) {
                _parameters = data + nameLength + 1; // what follows the name in the command, as some gets take
                _parametersLength = uint32_t(given - nameLength - 1);
                lastRoom = header.length;
                memset(value, 0, answerLength);
                status = get(_name, value, answerLength);
            } else if (strcmp(_name, "escan") == 0) {
                status = startScan(data + nameLength + 1, uint32_t(given - nameLength - 1));
            } else if (strcmp(_name, "clmload") == 0) {
                status = takeRegulations(data + nameLength + 1, given - nameLength - 1);
            } else if (strcmp(_name, "cur_etheraddr") == 0 && given - nameLength - 1 >= 6) {
                memcpy(_client, data + nameLength + 1, 6);
            } else if (strcmp(_name, "join") == 0) {
                // wl_extjoin_params: the name, 20 bytes about the search, then the address and the channels as SET_SSID has them behind the name
                const uint8_t *value = data + nameLength + 1;
                const size_t length = given - nameLength - 1, rest = length > 56 ? length - 56 : 0;
                uint8_t plain[128] = {};
                memcpy(plain, value, length < 36 ? length : 36);
                memcpy(plain + 36, value + 56, rest < sizeof(plain) - 36 ? rest : sizeof(plain) - 36);
                join(plain, uint32_t(length < 36 ? length : 36 + rest < sizeof(plain) ? 36 + rest : sizeof(plain)), false);
            } else if (strcmp(_name, "wpaie") == 0) {
                const uint32_t elementLength = header.length - uint32_t(nameLength) - 1;
                _elementLength = elementLength <= sizeof(_element) && nameLength + 1 + elementLength <= given ? elementLength : 0;
                memcpy(_element, data + nameLength + 1, _elementLength);
            } else if (strcmp(_name, "wsec_key") == 0) {
                status = takeKey(data + nameLength + 1, given - nameLength - 1);
            } else if (strcmp(_name, "event_msgs_ext") == 0) {
                status = takeEvents(data + nameLength + 1, given - nameLength - 1);
            } else if (strcmp(_name, "mgmt_frame") == 0) {
                status = takeAuthentication(data + nameLength + 1, given - nameLength - 1);
            } else if (strcmp(_name, "auth_status") == 0) {
                status = takeResult(data + nameLength + 1, given - nameLength - 1);
            } else if (strcmp(_name, "roam_off") == 0 && given - nameLength - 1 >= 4) {
                memcpy(&_roamOff, data + nameLength + 1, 4);
            } else if (strcmp(_name, "mfp") == 0 && given - nameLength - 1 >= 4) {
                memcpy(&_protects, data + nameLength + 1, 4);
            } else if (strcmp(_name, "extsae_pwe") == 0 && given - nameLength - 1 >= 4) {
                memcpy(&_elementWay, data + nameLength + 1, 4);
            } else if (strcmp(_name, "country") == 0 && given - nameLength - 1 >= 4) {
                const bool another = memcmp(country(), data + nameLength + 1, 3) != 0;
                _countrySet = true;
                memcpy(_country, data + nameLength + 1, 3);
                if (another) { // whether the real one says so was not seen
                    queueEvent(bcdc::kCountryChanged, bcdc::kStatusSuccess, reinterpret_cast<const uint8_t *>(_country), sizeof(_country));
                }
            } else if (strcmp(_name, "btc_mode") == 0 && given - nameLength - 1 >= 4) {
                memcpy(&heed, data + nameLength + 1, 4);
            } else if (strcmp(_name, "intol40") == 0 && given - nameLength - 1 >= 4) {
                memcpy(&narrow, data + nameLength + 1, 4);
            } else if (strcmp(_name, "wpa_auth") == 0 && given - nameLength - 1 >= 4) {
                memcpy(&_way, data + nameLength + 1, 4);
            }
        }
    } else if ((header.flags & bcdc::kFlagSet) != 0) {
        if (refusesSet(header.command, "")) {
            status = bcdc::kUnsupported;
        } else if (header.command == bcdc::kSetRegulatory && given >= 4) { // taken by the real one
            _regulatory = cyw::load32(data) != 0;
        } else if (header.command == bcdc::kSetSsid) {
            join(data, given, true);
        } else if (header.command == kSetWpaAuth && given >= 4) {
            memcpy(&_way, data, 4);
        } else if (header.command == bcdc::kDisassociate) {
            leave();
        } else if (header.command == bcdc::kReassociate) {
            reassociations++;
            if (_doomed && (_joined >= 0 || _left >= 0)) { // also when the link has just been ended, and whatever roam_off says
                _doomed = false;
                _halfLooks = 171;
                _stubborn = 2;
            } else if (given >= 14 && data[8] == 1) {
                lookOn(uint16_t(data[12] | data[13] << 8));
            }
        } else if (header.command == bcdc::kSetPowerSaving && given >= 4) {
            dozes = cyw::load32(data);
            dozeSets++;
        } else if (header.command == bcdc::kSetBursts && given >= 4) {
            burstSets++;
            if (knowsBursts) {
                bursts = cyw::load32(data);
            } else {
                status = bcdc::kUnsupported;
            }
        }
    } else {
        memset(value, 0, answerLength);
        status = getIOCtl(header.command, value, answerLength);
    }
    if (status != 0) {
        _refusals++;
    }
    header.flags = (header.flags & ~bcdc::kFlagError) | (status != 0 ? bcdc::kFlagError : 0);
    header.status = status;
    header.length = answerLength;
    memcpy(out, &header, sizeof(header));
    return sizeof(header) + answerLength;
}

/// Germany has 1 to 13 and ends at 140 (EN 300 328, EN 301 893). What the real chip's CLM allows there was not asked.
bool ChipModel::allows(uint16_t chanspec) const
{
    const bool german = strcmp(country(), "DE") == 0;
    const unsigned center = chanspec & 0xff, width = chanspec & 0x3800;
    if ((chanspec & 0xc000) != 0xc000) {
        return german || center <= 11;
    }
    return !german || center + (width == 0x1800 ? 2 : width == 0x2000 ? 6 : 0) <= 140; // its highest 20 MHz
}

int32_t ChipModel::putChannelFlags(uint32_t chanspec, uint8_t *value) const
{
    constexpr uint32_t kValidHardware = 1 << 0, kValidSoftware = 1 << 1, kBand5GHz = 1 << 2, kRadar = 1 << 3, kPassive = 1 << 5;
    const unsigned channel = chanspec & 0xff;
    const bool high = (chanspec & 0xc000) == 0xc000;
    bool known = false;
    for (uint16_t each : kChanspecs) {
        known = known || ((each & 0x38ff) == (chanspec & 0x38ff) && allows(each)); // the channel and the width
    }
    uint32_t flags = 0;
    if (known) {
        flags = kValidHardware | kValidSoftware | (high ? kBand5GHz : 0) | (high && channel >= 52 && channel <= 144 ? kRadar | kPassive : 0);
    }
    put32(value, flags);
    return 0;
}

int32_t ChipModel::get(const char *name, uint8_t *value, uint32_t room)
{
    if (strcmp(name, "ver") == 0) {
        return putString(_version, value, room);
    }
    if (strcmp(name, "extsae_pwe") == 0) {
        if (room < 4) {
            return bcdc::kBufferTooShort;
        }
        if (_elementWay < 0 && firmwaresWay < 0) {
            return bcdc::kUnsupported;
        }
        put32(value, uint32_t(_elementWay >= 0 ? _elementWay : firmwaresWay));
        return 0;
    }
    if (strcmp(name, "cap") == 0) {
        return putString(kCapabilities, value, room);
    }
    if (strcmp(name, "clmver") == 0) {
        return putString("API: 12.2\nData: RPi.4\n", value, room);
    }
    if (strcmp(name, "cur_etheraddr") == 0 || strcmp(name, "perm_etheraddr") == 0) {
        if (room < 6) {
            return bcdc::kBufferTooShort;
        }
        memcpy(value, _address, 6);
        return 0;
    }
    if (strcmp(name, "chanspecs") == 0) {
        // wl_uint32_list: a count, then the chanspecs, each in 32 bits
        uint32_t count = 0;
        for (uint16_t each : kChanspecs) {
            if (!allows(each)) {
                continue;
            }
            if (room < 4 + 4 * (count + 1)) {
                return bcdc::kBufferTooShort;
            }
            put32(value + 4 + 4 * count++, each);
        }
        put32(value, count);
        return 0;
    }
    if (strcmp(name, "per_chan_info") == 0) {
        // The chanspec asked for (after the name) and its flags (WL_CHAN_* in the wlioctl.h of Linux's brcm80211, see CREDITS.md): valid in hardware and software, 5 GHz, and for
        // DFS channels radar and passive. Zeros make the core ask again and again.
        if (room < 4) {
            return bcdc::kBufferTooShort;
        }
        uint32_t chanspec = 0;
        if (_parametersLength < 4) {
            return bcdc::kBadArgument;
        }
        memcpy(&chanspec, _parameters, 4);
        return putChannelFlags(chanspec, value);
    }
    if (strcmp(name, "cca_get_stats") == 0) { // a channel, for how many seconds, and for each five numbers
        if (!timesBusy) {
            return bcdc::kUnsupported;
        }
        const uint32_t seconds = _parametersLength < 4 ? 0 : cyw::load16(_parameters + 2);
        if (seconds == 0 || seconds > 5 || room < 4 + seconds * 20) {
            return bcdc::kBufferTooShort;
        }
        memcpy(value, _parameters, 4);
        for (uint32_t i = 0; i < 5 * seconds; i++) {
            put32(value + 4 + 4 * i, 0x100 + i);
        }
        return 0;
    }
    if (strcmp(name, "phy_ed_thresh") == 0 && notUp) {
        return bcdc::kNotUp;
    }
    if (strcmp(name, "phy_rxiqest") == 0 && takenIn != nullptr) { // dBm in the lowest byte, and often 0
        if (room < 4) {
            return bcdc::kBufferTooShort;
        }
        put32(value, takenIn[_takenInNext]);
        _takenInNext = takenIn[_takenInNext + 1] == ~0u ? 0 : _takenInNext + 1;
        return 0;
    }
    if (strcmp(name, "phy_tempsense") == 0) {
        warmthAsked++;
        if (warmth == 0) {
            return bcdc::kUnsupported;
        }
        put32(value, warmth);
        return 0;
    }
    if (strcmp(name, "btc_mode") == 0 || strcmp(name, "intol40") == 0) {
        if (room >= 4) {
            put32(value, name[0] == 'b' ? heed : narrow);
        }
        return 0;
    }
    if (strcmp(name, "btc_params") == 0) { // which one comes after the name
        uint32_t which = 0;
        if (_parametersLength < 4 || room < 4) {
            return bcdc::kBadArgument;
        }
        memcpy(&which, _parameters, 4);
        put32(value, which == 27 ? bluetoothTask : 0);
        return 0;
    }
    if (strcmp(name, "btc_dos_status") == 0) {
        if (room >= 4) {
            put32(value, dosStatus);
        }
        return 0;
    }
    if (strcmp(name, "ampdu_rxaggr") == 0) {
        if (room >= 6) {
            const uint8_t is[6] = { uint8_t(rxAggregation), 0, 0, 0, 0xff, 0 }; // the setting, and a bit for each kind of traffic
            memcpy(value, is, sizeof(is));
        }
        return 0;
    }
    if (strcmp(name, "chanspec") == 0) {
        // The radio's channel: the network's, else where the firmware rests (its first, 2.4 GHz channel 1)
        if (room >= 4) {
            put32(value, _joined >= 0 ? kNetworks[_joined].chanspec : 0x1001u);
        }
        return 0;
    }
    if (strcmp(name, "country") == 0) {
        // wl_country: the abbreviation, the revision, the code; what 7.45.265 answered on a Pi 5
        if (room < 12) {
            return bcdc::kBufferTooShort;
        }
        memset(value, 0, 12);
        memcpy(value, country(), 4);
        memcpy(value + 8, country(), 4);
        return 0;
    }
    if (strcmp(name, "wlc_ver") == 0) {
        return room < sizeof(kFirmwareVersion) ? bcdc::kBufferTooShort : (memcpy(value, kFirmwareVersion, sizeof(kFirmwareVersion)), 0);
    }
    if (strcmp(name, "wpaie") == 0) { // what the association carried
        if (_joined < 0 || _elementLength == 0) {
            return bcdc::kNotAccessPoint;
        }
        return room < _elementLength ? bcdc::kBufferTooShort : (memcpy(value, _element, _elementLength), 0);
    }
    if (strcmp(name, "assoc_req_ies") == 0) {
        return room < _requestLength ? bcdc::kBufferTooShort : (memcpy(value, _request, _requestLength), 0);
    }
    if (strcmp(name, "counters") == 0) { // wl_cnt_t of the same wlioctl.h, but version 10: its size and places as on a Pi 5, with what the model can count
        if (room < kCounters) {
            return bcdc::kBufferTooShort;
        }
        _beacons += _joined >= 0 ? kBeaconsPerLook : 0;
        put16(value, 10);
        put16(value + 2, uint16_t(kCounters));
        put32(value + 4, _framesOut);
        put32(value + 8, _bytesOut);
        put32(value + 64, _framesIn);
        put32(value + 68, _bytesIn);
        _looks++; // some noise between two looks
        put32(value + 276, _looks);
        put32(value + 280, 10 * _looks);
        put32(value + 344, _beacons);
        put32(value + 428, _questions);
        put32(value + 528, _thrownAway);
        put32(value + 664, 3 * _looks);
        return 0;
    }
    if (strcmp(name, "wme_counters") == 0) { // version, length, then packets and bytes of each kind: sent, sent and failed, received...
        if (room < kWmeCounters) {
            return bcdc::kBufferTooShort;
        }
        put16(value, 1);
        put16(value + 2, uint16_t(kWmeCounters));
        put32(value + 4, _framesOut);
        put32(value + 8, _bytesOut);
        put32(value + 68, _framesIn);
        put32(value + 72, _bytesIn);
        return 0;
    }
    if (strcmp(name, "sta_info") == 0) { // of the access point whose address the get gives; refused without
        if (_joined < 0 || _parametersLength < 6 || memcmp(_parameters, kNetworks[_joined].bssid, 6) != 0) {
            return bcdc::kBadAddress;
        }
        if (room < kStaInfo) {
            return bcdc::kBufferTooShort;
        }
        put16(value, 4);
        put16(value + 2, uint16_t(kStaInfo));
        put32(value + 8, 0x10e03a); // the flags on a Pi 5
        memcpy(value + 16, kNetworks[_joined].bssid, 6);
        put32(value + 52, _framesOut);
        put32(value + 60, _framesIn);
        put32(value + 68, kSendRate);
        put32(value + 72, kReceiveRate);
        put32(value + 96, _bytesOut);
        put32(value + 104, _bytesIn);
        return 0;
    }
    return 0; // the rest: zeros, as a fresh firmware has most of its settings
}

size_t ChipModel::writeSecurity(Network::Security security, uint8_t *out) const
{
    static const uint8_t wpa2[] = { 48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
    // SAE alone, protected management frames required, no PMKID, AES-CMAC for those to all; then hash-to-element
    static const uint8_t wpa3[] = { 48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0, 0, 0,
        0x00, 0x0f, 0xac, 6, 244, 1, 0x20 };
    // The key from the password, and SAE; protected management frames for who can
    static const uint8_t both[] = { 48, 30, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0, 0, 0,
        0x00, 0x0f, 0xac, 6, 244, 1, 0x20 };
    if (security == Network::Security::none) {
        return 0;
    }
    if (security == Network::Security::login || security == Network::Security::loginSHA256) {
        const bool more = security == Network::Security::loginSHA256;
        const size_t length = more ? sizeof(wpa3) - 3 : sizeof(wpa2);
        memcpy(out, more ? wpa3 : wpa2, length);
        out[19] = more ? 5 : 1;
        return length;
    }
    if (security == Network::Security::guards || security == Network::Security::mustGuard || security == Network::Security::pskSHA256) {
        memcpy(out, wpa3, sizeof(wpa3) - 3);
        out[19] = security == Network::Security::pskSHA256 ? 6 : 2;
        out[20] = guardsOf(security);
        return sizeof(wpa3) - 3;
    }
    const bool plain = security == Network::Security::wpa2, mixed = security == Network::Security::both;
    const size_t length = plain ? sizeof(wpa2) : (mixed ? sizeof(both) : sizeof(wpa3)) - (element == Element::hunting ? 3 : 0);
    memcpy(out, plain ? wpa2 : mixed ? both : wpa3, length);
    return length;
}

/// Whether this client gets in with SAE: where both are offered, its element says it.
bool ChipModel::bySAE(const Network &network) const
{
    return network.security == Network::Security::wpa3 || (network.security == Network::Security::both && _elementLength >= 20 && _element[19] == 8);
}

/// wl_bss_info, version 109, for `network`, with its elements after 128 bytes: the name, the rates, the channel, and those of its security.
/// Returns its length, 0 if `room` is too small.
uint32_t ChipModel::writeBssInfo(const Network &network, uint8_t *bss, size_t room, bool nameless) const
{
    if (room < kBssInfoSize + kElements) {
        return 0;
    }
    memset(bss, 0, kBssInfoSize + kElements);
    uint8_t *ie = bss + kBssInfoSize;
    const size_t nameLength = nameless ? 0 : strlen(network.name);
    ie[0] = 0;
    ie[1] = uint8_t(nameLength);
    memcpy(ie + 2, network.name, nameLength);
    ie += 2 + nameLength;
    const uint8_t rates[] = { 1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, uint8_t(element == Element::hash && network.security == Network::Security::wpa3 ? 0xfb : 0x24) };
    memcpy(ie, rates, sizeof(rates));
    ie += sizeof(rates);
    ie[0] = 3;
    ie[1] = 1;
    ie[2] = uint8_t(network.chanspec & 0xff);
    ie += 3;
    ie += writeSecurity(network.security, ie);
    const uint32_t ieLength = uint32_t(ie - (bss + kBssInfoSize));
    const uint32_t bssLength = kBssInfoSize + ieLength;
    // wl_bss_info, version 109
    put32(bss + 0, kBssInfoVersion);
    put32(bss + 4, bssLength);
    memcpy(bss + 8, network.bssid, 6);
    put16(bss + 14, 100);                                     // beacon period
    put16(bss + 16, network.security != Network::Security::none ? 0x0411 : 0x0401); // ESS, short slot, and privacy
    bss[18] = uint8_t(nameLength);
    memcpy(bss + 19, network.name, nameLength);
    put32(bss + 52, 8);
    memcpy(bss + 56, rates + 2, 8);
    put16(bss + 72, network.chanspec);
    bss[76] = 1;                                              // DTIM period
    put16(bss + 78, uint16_t(network.rssi));
    bss[80] = 0;                                              // noise: 7.45.265 leaves it out, and the SNR at 124 (seen on a Pi 5)
    bss[88] = uint8_t(network.chanspec & 0xff);               // control channel
    put16(bss + 116, uint16_t(kBssInfoSize));                 // where the elements begin
    put32(bss + 120, ieLength);
    put16(bss + 124, 0);
    return bssLength;
}

/// wl_escan_params: version, action (1 start, 3 abort), the scan's number, then wl_scan_params. Each network found is an event of its own, then
/// one that says the scan is done; brcmfmac's escan handler reads them so.
/// Whether the firmware takes bare channel numbers is not known; the model does not, and finds networks only on the channels listed.
int32_t ChipModel::startScan(const uint8_t *parameters, uint32_t length)
{
    if (length < 8) {
        return bcdc::kBadArgument;
    }
    constexpr uint32_t kCount = 8 + 60, kList = kCount + 4;
    uint16_t count = 0;
    if (length >= kList) {
        memcpy(&count, parameters + kCount, 2);
        count = count <= (length - kList) / 2 ? count : 0;
    }
    const auto listed = [&](uint16_t chanspec) {
        for (uint32_t i = 0; i < count; i++) {
            if (memcmp(parameters + kList + 2 * i, &chanspec, 2) == 0) {
                return true;
            }
        }
        return count == 0;
    };
    for (uint32_t i = 0; i < count; i++) {
        uint16_t each;
        memcpy(&each, parameters + kList + 2 * i, 2);
        bool known = false;
        for (uint16_t chanspec : kChanspecs) {
            known = known || (chanspec == each && allows(each));
        }
        if (!known) {
            return bcdc::kBadChannel;
        }
    }
    uint16_t action, scan;
    memcpy(&action, parameters + 4, 2);
    memcpy(&scan, parameters + 6, 2);
    if (action == 1 && _back >= 0 && --_backAfter == 0) {
        _there |= 1u << _back;
        _back = -1;
    }
    // The names asked for: one before the channels, more behind them (from the next 4 bytes on), each with its length, 36 bytes
    uint16_t names = 0;
    if (length >= kList) {
        memcpy(&names, parameters + kCount + 2, 2);
    }
    const auto named = [&](const char *name) {
        const auto same = [&](const uint8_t *ssid) { return cyw::load32(ssid) == strlen(name) && memcmp(ssid + 4, name, strlen(name)) == 0; };
        const size_t list = kList + ((2u * count + 3) & ~3u);
        for (size_t i = 0; i < names && list + 36 * (i + 1) <= length; i++) {
            if (same(parameters + list + 36 * i)) {
                return true;
            }
        }
        return length >= 8 + 36 && same(parameters + 8);
    };
    uint8_t result[12 + kBssInfoSize + kElements];
    const bool asking = asks(length > 8 + 43 ? parameters[8 + 43] : uint8_t(0));
    const auto leaves = [&](uint16_t chanspec) { return (chanspec & 0xc000) == 0xc000 || (chanspec & 0xff) > disturbed; }; // a question: on 5 GHz each did on a Pi 5, also in the core's 20 ms
    if (action == 1) {
        listened += !asking;
        stayed = length >= kList ? cyw::load32(parameters + 8 + 48) : ~0u;
        for (uint32_t i = 0; asking && i < count; i++) {
            const uint16_t each = cyw::load16(parameters + kList + 2 * i);
            const unsigned channel = each & 0xff;
            if (channel < 52 || channel > 144) { // else only to listen
                (leaves(each) ? _questions : _thrownAway) += 2;
            }
        }
        for (unsigned i = 0; i < kNetworkCount; i++) {
            const Network &network = kNetworks[i];
            if ((_there >> i & 1) == 0 || !listed(network.chanspec) || (_whispers && !(asking && leaves(network.chanspec)))) {
                continue;
            }
            memset(result, 0, sizeof(result));
            const bool hidden = i == kHiddenWPA2 || i == kHiddenWPA3; // says its name only to those who know it
            const uint32_t bssLength = writeBssInfo(network, result + 12, sizeof(result) - 12, hidden && !(asking && leaves(network.chanspec) && named(network.name)));
            // wl_escan_result: its length, the version, the scan's number, one network
            put32(result, 12 + bssLength);
            put32(result + 4, kBssInfoVersion);
            put16(result + 8, scan);
            put16(result + 10, 1);
            queueEvent(bcdc::kEscanResult, bcdc::kStatusPartial, result, 12 + bssLength);
        }
    }
    memset(result, 0, 12);
    put32(result, 12);
    put32(result + 4, kBssInfoVersion);
    put16(result + 8, scan);
    queueEvent(bcdc::kEscanResult, action == 1 ? bcdc::kStatusSuccess : bcdc::kStatusAborted, result, 12);
    return 0;
}

/// The network of that name (wlc_ssid: its length, then up to 32 bytes), as the firmware joins an open one: authenticated, associated, the link
/// up, then SET_SSID's event, which brcmfmac and the core take as the join's end. A network it does not know: SET_SSID's event says so.
void ChipModel::join(const uint8_t *ssid, uint32_t length, bool oldWay)
{
    uint32_t nameLength = 0;
    if (length >= 4) {
        memcpy(&nameLength, ssid, 4);
    }
    if (nameLength > 32 || 4 + nameLength > length) {
        queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, nullptr, 0);
        return;
    }
    leave();
    for (unsigned i = 0; i < kNetworkCount; i++) {
        if ((_there >> i & 1) != 0 && strlen(kNetworks[i].name) == nameLength && memcmp(kNetworks[i].name, ssid + 4, nameLength) == 0) {
            const Network &network = kNetworks[i];
            if (oldWay && !oldJoinSeesHidden && (i == kHiddenWPA2 || i == kHiddenWPA3)) {
                continue;
            }
            // Whether 7.45.265 reads a list of addresses is not known: the model does not. It looks for the address given, or any if that is
            // all ones, on the channels given, as brcmfmac sends them
            uint16_t addresses = 0;
            uint32_t channels = 0;
            bool found = length < 48;
            if (!found) {
                memcpy(&addresses, ssid + 42, 2);
                memcpy(&channels, ssid + 44, 4);
                found = channels == 0;
                for (uint32_t c = 0; c < channels && 48 + 2 * c + 2 <= length; c++) {
                    found = found || memcmp(ssid + 48 + 2 * c, &network.chanspec, 2) == 0;
                }
                static const uint8_t any[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
                found = found && addresses == 0 && (memcmp(ssid + 36, network.bssid, 6) == 0 || memcmp(ssid + 36, any, 6) == 0);
            }
            if (!found) {
                continue; // perhaps its other access point
            }
            if (network.security != Network::Security::none && !fitsWay(network) && another(i, ssid, length)) {
                continue; // and that one may be of the kind asked for. That the firmware passes over the others is assumed
            }
            if ((_silent >> i & 1) != 0 && bySAE(network)) {
                _asking = int(i);
                _silentTries = 5;
                requestAuthentication(network);
                return;
            }
            if ((_silent >> i & 1) != 0) {
                for (unsigned times = 0; times < 5; times++) { // as counted on the real one
                    queueEvent(bcdc::kAuth, kStatusTimeout, nullptr, 0, network.bssid);
                }
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, ssid + 4, nameLength);
                return;
            }
            const bool secured = network.security != Network::Security::none;
            if (secured && (_elementLength < 8 || _element[0] != 48)) {
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, ssid + 4, nameLength); // the access point takes nobody without the element
                return;
            }
            if (!secured && _elementLength != 0) {
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, ssid + 4, nameLength); // an open one knows no ciphers. Some would take us all the same
                return;
            }
            if (bySAE(network) && (_element[19] != 8 || _elementLength < 28 || (_element[20] & 0xc0) != 0xc0 || _protects == 0)) {
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, ssid + 4, nameLength); // nobody without SAE and protected management frames
                return;
            }
            if (network.wantsLogin() && (_element[19] != (network.security == Network::Security::login ? 1 : 5) || (network.security == Network::Security::loginSHA256 && ((_element[20] & 0xc0) != 0xc0 || _protects == 0)))) {
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, ssid + 4, nameLength); // another method, or no protected management frames
                return;
            }
            if (secured && !fitsWay(network)) {
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusNoNetworks, ssid + 4, nameLength); // the firmware passes it over
                return;
            }
            if (network.security == Network::Security::login ? _protects == 2 : secured && !bySAE(network) && !network.wantsLogin() && !takesPSK(network)) {
                queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, ssid + 4, nameLength); // the firmware must have what this network does not, or the other way round
                return;
            }
            _asking = int(i);
            if (bySAE(network) && !(remembers && _hasAgreed)) {
                requestAuthentication(network);
                return;
            }
            enter(network);
            return;
        }
    }
    queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusNoNetworks, ssid + 4, nameLength);
}

/// Whether wpa_auth allows what this client's element asks this access point for.
bool ChipModel::fitsWay(const Network &network) const
{
    return (_way & (bySAE(network) ? 0x40000 : network.security == Network::Security::login ? 0x40 : network.security == Network::Security::loginSHA256 ? 0x1000 : network.security == Network::Security::pskSHA256 ? 0x8000 : 0x80)) != 0;
}

/// What the client's element says of protected management frames, as guardsOf().
uint8_t ChipModel::asksGuard() const
{
    return _elementLength > 20 ? _element[20] & 0xc0 : 0;
}

/// A client with a password and WPA2: its method, and whether both sides agree on protected management frames. A firmware that was told something else (mfp) than
/// its element says gets nobody in here; what the real one does with that is not known.
bool ChipModel::takesPSK(const Network &network) const
{
    const uint8_t has = guardsOf(network.security), asks = asksGuard();
    return _elementLength >= 22 && _element[19] == (network.security == Network::Security::pskSHA256 ? 6 : 2) && _protects == (asks == 0xc0 ? 2u : asks == 0x80 ? 1u : 0u)
        && ((asks & 0x40) == 0 || has != 0) && ((has & 0x40) == 0 || asks != 0);
}

/// Whether one more access point behind number `i` has the name, on one of the channels and with the address that the join allows.
bool ChipModel::another(unsigned i, const uint8_t *ssid, uint32_t length) const
{
    static const uint8_t any[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    if (length >= 48 && memcmp(ssid + 36, any, 6) != 0) {
        return false;
    }
    for (unsigned j = i + 1; j < kNetworkCount; j++) {
        if ((_there >> j & 1) != 0 && strcmp(kNetworks[j].name, kNetworks[i].name) == 0) {
            return true;
        }
    }
    return false;
}

/// The association, and the access point's first frame.
void ChipModel::enter(const Network &network)
{
    _joined = _asking;
    _asking = -1;
    _doomed = false;
    associate(network.name);
    queueEvent(bcdc::kAuth, bcdc::kStatusSuccess, nullptr, 0, network.bssid, 0, 122945540); // 7.45.265 leaves the reason of this event unset: a value that it sent
    if (_roams) { // the link stays up; the router behind both access points is the same
        queueEvent(kReassoc, bcdc::kStatusSuccess, nullptr, 0, network.bssid);
        queueEvent(kRoamEvent, bcdc::kStatusSuccess, nullptr, 0, network.bssid);
        _roams = false;
    } else {
        _network.setAddress(network.bssid);
        queueEvent(bcdc::kAssoc, bcdc::kStatusSuccess, nullptr, 0, network.bssid);
        queueEvent(bcdc::kLink, bcdc::kStatusSuccess, nullptr, 0, network.bssid, bcdc::kLinkUp);
        queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusSuccess, reinterpret_cast<const uint8_t *>(network.name), uint32_t(strlen(network.name)), network.bssid);
        if (_byeAtJoin && network.security != Network::Security::none) {
            _byeAtJoin = false;
            changeHalf(170);
            _stubborn = 1;
            return;
        }
    }
    forgetKeys();
    _auth = {}; // a new association: its frames count from the beginning
    if (network.wantsLogin()) {
        static const uint8_t question[] = { 1, 1, 0, 5, 1 }; // EAP: who is there?
        sendLogin(question, sizeof(question));
    } else if (network.security != Network::Security::none) {
        const uint8_t *const own = &network == &kNetworks[kHiddenWPA2] ? kHiddenKey : &network == &kNetworks[kTwoWPA2] ? kTwoKey : &network == &kNetworks[kMixed] ? kMixedKey
            : &network == &kNetworks[kGuards] || &network == &kNetworks[kGuardsNot] ? kGuardsKey : &network == &kNetworks[kMustGuard] ? kMustGuardKey : &network == &kNetworks[kPSKSHA256] ? kPSKSHA256Key : kProtectedKey;
        beginHandshake(network, bySAE(network) ? _agreedKey : own);
    }
}

void ChipModel::sendLogin(const uint8_t *message, size_t length)
{
    uint8_t frame[14 + 4 + 16] = {};
    if (length > 16) {
        return;
    }
    memcpy(frame, _client, 6);
    memcpy(frame + 6, kNetworks[_joined].bssid, 6);
    frame[12] = 0x88, frame[13] = 0x8e, frame[14] = 2, frame[17] = uint8_t(length);
    memcpy(frame + 18, message, length);
    _network.queue(frame, 18 + length);
}

void ChipModel::loggedIn(const uint8_t key[32])
{
    if (_joined < 0 || !kNetworks[_joined].wantsLogin()) {
        return;
    }
    static const uint8_t yes[] = { 3, 1, 0, 4 };
    sendLogin(yes, sizeof(yes));
    beginHandshake(kNetworks[_joined], key);
}

/// The access point's first frame.
void ChipModel::beginHandshake(const Network &network, const uint8_t key[32])
{
    static const uint8_t number[32] = { 0x6d, 0x6f, 0x64, 0x65, 0x6c, 0x20, 0x41, 0x4e, 0x6f, 0x6e, 0x63, 0x65 }; // "model ANonce"
    const bool sae = bySAE(network);
    uint8_t element[kElements];
    const size_t elementLength = writeSecurity(network.security, element);
    _auth.begin(key, network.bssid, _client, element, elementLength, number, kGroupKey);
    if (sae) {
        _auth.asSAE();
    } else if (network.security == Network::Security::loginSHA256 || network.security == Network::Security::pskSHA256) {
        _auth.asSHA256();
    }
    _renews = false;
    tellGroup(_groupTurn, _groupNumber, guardsOf(network.security) != 0 && asksGuard() != 0);
    _auth.associated(_request + _requestLength - _sentElements, _sentElements);
    uint8_t frame[14 + ModelAuthenticator::kMostFrame];
    queueKeyFrame(frame, _auth.first(frame + 14, sizeof(frame) - 14));
}

/// `frame` has room for its Ethernet header in front.
void ChipModel::queueKeyFrame(uint8_t *frame, size_t length)
{
    if (length == 0) {
        return;
    }
    memcpy(frame, _client, 6);
    memcpy(frame + 6, kNetworks[_joined].bssid, 6);
    frame[12] = 0x88, frame[13] = 0x8e;
    _network.queue(frame, 14 + length);
}

/// The keys for all after so many renewals, in their two places in turn; for management frames only to a client that asked for that.
void ChipModel::tellGroup(uint8_t turn, uint64_t number, bool guarded)
{
    uint8_t key[16];
    memcpy(key, kGroupKey, sizeof(key));
    key[15] ^= turn;
    _auth.withGroup(key, uint8_t(1 + (turn & 1)), number);
    if (guarded) {
        memcpy(key, kManagementKey, sizeof(key));
        key[15] ^= turn;
        _auth.guarded(key, uint8_t(4 + (turn & 1)), uint8_t(7 + turn));
    }
}

/// It sends with the new key once the client has answered.
void ChipModel::renewGroup()
{
    if (_joined < 0 || kNetworks[_joined].security == Network::Security::none || !_auth.done()) {
        return;
    }
    const uint8_t next = uint8_t(_groupTurn + 1);
    tellGroup(next, numberAt(next), guardsOf(kNetworks[_joined].security) != 0 && asksGuard() != 0);
    uint8_t frame[14 + ModelAuthenticator::kMostFrame];
    _renews = true;
    queueKeyFrame(frame, _auth.renew(frame + 14, sizeof(frame) - 14));
}

/// The next frame to all: whether the chip can read it, and has not had a frame with its number.
bool ChipModel::broadcastArrives()
{
    GroupKey &has = _groupHas[_groupTurn & 1];
    _groupNumber++;
    if (!has.there || _groupNumber <= has.number) {
        broadcastsLost++;
        return false;
    }
    has.number = _groupNumber;
    return true;
}

void ChipModel::forgetKeys()
{
    _pairwiseInstalled = _groupInstalled = _managementInstalled = false;
    memset(_groupHas, 0, sizeof(_groupHas));
}

/// "extsae": the host does the password exchange. The firmware asks for it with an event that has to be asked for.
void ChipModel::requestAuthentication(const Network &network)
{
    uint8_t request[60] = { requestFlags }; // the real one sends 0, although 1 is called "start"
    const size_t nameLength = strlen(network.name);
    memcpy(request + 2, network.bssid, 6);
    put32(request + 8, uint32_t(nameLength));
    memcpy(request + 12, network.name, nameLength);
    memset(request + 12 + nameLength, 0xe0, sizeof(request) - 12 - nameLength); // behind the name, the key's name too: what lay in the firmware's memory
    beginExchange(network, element != Element::hunting);
    _confirmLength = 0;
    _tokenAsked = _hasAgreed = false;
    queueEvent(kAuthRequest, bcdc::kStatusSuccess, request, sizeof(request), network.bssid);
}

void ChipModel::beginExchange(const Network &network, bool byHash)
{
    _byHash = byHash;
    const cyw::SAE::Parties parties = { { reinterpret_cast<const uint8_t *>(kProtectedPassphrase), strlen(kProtectedPassphrase) },
        { reinterpret_cast<const uint8_t *>(network.name), strlen(network.name) }, network.bssid, _client, byHash };
    _sae.begin(parties);
}

int32_t ChipModel::takeEvents(const uint8_t *value, size_t length)
{
    if (length < 4 || value[0] != 1 || value[2] > length - 4) {
        return bcdc::kBadArgument;
    }
    for (size_t i = 0; i < sizeof(_eventMask); i++) {
        const uint8_t given = i < value[2] ? value[4 + i] : 0;
        _eventMask[i] = value[1] == 1 ? _eventMask[i] | given : value[1] == 2 ? _eventMask[i] & uint8_t(~given) : value[1] == 3 ? given : _eventMask[i];
    }
    return 0;
}

/// mgmt_frame: version, time on the channel, 4 bytes each; length, kind, channel, 2 each; the receiver, the access point; 2 of nothing; the frame's
/// number, 4; then the frame's body.
int32_t ChipModel::takeAuthentication(const uint8_t *value, size_t length)
{
    if (length >= 32 && _asking < 0) { // nobody asked for it: the real firmware stopped about then (700 ms after the join's end)
        fails = stopsAtLateFrames;
        lateFrames++;
    }
    if (length < 32 || _asking < 0) {
        return bcdc::kBadArgument;
    }
    const Network &network = kNetworks[_asking];
    const uint16_t bodyLength = cyw::load16(value + 8);
    if (bodyLength > length - 32 || cyw::load16(value + 10) != 0x00b0 || cyw::load16(value + 12) != (network.chanspec & 0xff)
        || memcmp(value + 14, network.bssid, 6) != 0 || memcmp(value + 20, network.bssid, 6) != 0) {
        return bcdc::kBadArgument;
    }
    const uint8_t *body = value + 32;
    if (_silentTries != 0) { // the firmware gives each try 350 ms, five in all
        queueEvent(bcdc::kAuth, kStatusTimeout, nullptr, 0, network.bssid);
        if (--_silentTries != 0) {
            requestAuthentication(network);
        } else {
            _asking = -1;
            queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, reinterpret_cast<const uint8_t *>(network.name), uint32_t(strlen(network.name)));
        }
        return 0;
    }
    if (losesFrames != 0) { // they arrive nowhere
        losesFrames--;
        queueEvent(kFrameSent, saysLost ? bcdc::kStatusFail : bcdc::kStatusSuccess, value + 28, 4, network.bssid);
        return 0;
    }
    queueEvent(kFrameSent, bcdc::kStatusSuccess, value + 28, 4, network.bssid);
    if (bodyLength >= 6 && body[2] == 1) { // a commit; its status says which way the client has gone
        const bool byHash = cyw::load16(body + 4) == 126;
        if (element == (byHash ? Element::hunting : Element::hash)) {
            static const uint8_t no[] = { 3, 0, 1, 0, 1, 0 };
            answerAuthentication(no, sizeof(no));
            return 0;
        }
        if (byHash != _byHash) {
            beginExchange(network, byHash);
        }
    }
    if (wantsToken && !_tokenAsked && bodyLength >= 6 && body[2] == 1) {
        static const uint8_t token[] = { 3, 0, 1, 0, 76, 0, 19, 0, 't', 'o', 'k', 'e', 'n' };
        static const uint8_t inElement[] = { 3, 0, 1, 0, 76, 0, 19, 0, 255, 6, 93, 't', 'o', 'k', 'e', 'n' };
        _tokenAsked = true;
        answerAuthentication(_byHash ? inElement : token, _byHash ? sizeof(inElement) : sizeof(token));
        return 0;
    }
    uint8_t answer[cyw::SAE::kMostFrame];
    size_t answerLength = 0;
    if (_tokenAsked && _confirmLength == 0 && _byHash) { // the token comes back in an element behind the numbers
        static const uint8_t back[] = { 255, 6, 93, 't', 'o', 'k', 'e', 'n' };
        if (bodyLength != 104 + sizeof(back) || memcmp(body + 104, back, sizeof(back)) != 0) {
            return 0; // no answer
        }
        _sae.take({ body, 104 }, answer, answerLength);
    } else if (_tokenAsked && _confirmLength == 0 && bodyLength > 13) { // the token comes back between the group and the numbers, which SAE does not expect
        uint8_t without[cyw::SAE::kMostFrame];
        const size_t rest = bodyLength - 13u;
        if (memcmp(body + 8, "token", 5) != 0 || rest > sizeof(without) - 8) {
            return 0; // no answer
        }
        memcpy(without, body, 8);
        memcpy(without + 8, body + 13, rest);
        _sae.take({ without, 8 + rest }, answer, answerLength);
    } else {
        _sae.take({ body, bodyLength }, answer, answerLength);
    }
    if (answerLength != 0) { // the client's commit: ours goes out, and our confirm waits for the client's
        memcpy(_confirm, answer, answerLength);
        _confirmLength = answerLength;
        const size_t commit = _sae.commit(answer, sizeof(answer));
        answerAuthentication(answer, commit);
    } else if (_sae.done()) {
        answerAuthentication(_confirm, _confirmLength);
    } else if (body[2] == 2) { // another password
        static const uint8_t no[] = { 3, 0, 2, 0, 15, 0 };
        answerAuthentication(no, sizeof(no));
    }
    return 0;
}

/// EXT_AUTH_FRAME_RX: what the radio has to say, 16 bytes; the frame's header, 24, and its body.
void ChipModel::answerAuthentication(const uint8_t *body, size_t length)
{
    const Network &network = kNetworks[_asking];
    uint8_t data[16 + 24 + cyw::SAE::kMostFrame] = {};
    putBig16(data + 2, network.chanspec);
    data[16] = 0xb0;
    memcpy(data + 20, _client, 6);
    memcpy(data + 26, network.bssid, 6);
    memcpy(data + 32, network.bssid, 6);
    memcpy(data + 40, body, length);
    queueEvent(kAuthFrame, bcdc::kStatusSuccess, data, uint32_t(40 + length), network.bssid);
}

/// auth_status: the firmware associates, if the host says that it went well. The access point takes the client only if it says so too.
int32_t ChipModel::takeResult(const uint8_t *value, size_t length)
{
    if (length < 60 || _asking < 0 || memcmp(value + 2, kNetworks[_asking].bssid, 6) != 0) {
        return bcdc::kBadArgument;
    }
    const Network &network = kNetworks[_asking];
    const bool good = cyw::load16(value) == 4 && _sae.done() && memcmp(value + 44, _sae.keyName(), 16) == 0;
    // The firmware's association says that we can do hash-to-element. Not to have done it then is what somebody in between would bring about
    const bool refused = good && element == Element::either && !_byHash;
    if (refused && !_roams) {
        queueEvent(bcdc::kAssoc, bcdc::kStatusFail, nullptr, 0, network.bssid, 0, 1);
    }
    if (!good || refused) {
        _sae.forget();
        _asking = -1;
        if (_roams) { // it stays where it is
            _roams = false;
            queueEvent(kRoamEvent, bcdc::kStatusFail, nullptr, 0, network.bssid);
            return 0;
        }
        queueEvent(bcdc::kSetSsidEvent, bcdc::kStatusFail, reinterpret_cast<const uint8_t *>(network.name), uint32_t(strlen(network.name)));
        return 0;
    }
    memcpy(_agreedKey, _sae.key(), sizeof(_agreedKey));
    memcpy(_agreedName, _sae.keyName(), sizeof(_agreedName));
    _hasAgreed = true;
    exchanges++;
    _sae.forget();
    enter(network);
    return 0;
}

/// The association's elements: the name, the rates, and what the firmware makes of the security element.
void ChipModel::associate(const char *name)
{
    const bool sae = bySAE(kNetworks[_joined]);
    static const uint8_t rates[10] = { 1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };
    const uint8_t nameLength = uint8_t(strlen(name));
    _request[0] = 0, _request[1] = nameLength;
    memcpy(_request + 2, name, nameLength);
    memcpy(_request + 2 + nameLength, rates, sizeof(rates));
    uint8_t *element = _request + 2 + nameLength + sizeof(rates);
    memcpy(element, _element, _elementLength);
    _sentElements = _elementLength;
    const bool longer = _elementLength >= 28 && _element[1] == 26; // with protected management frames
    const uint32_t plain = longer ? 28 : 22, more = _elementLength - plain; // RSNX, if it was given
    if (_elementLength == plain || (sae && more == 3)) {
        if (altered == Altered::capabilities) {
            element[20] |= 0x0c; // 16 counters against repeated frames
        } else if (altered == Altered::withPMKID) {
            if (longer) { // it has a place for their number, and behind it the cipher for management frames
                memcpy(element + 40, _element + 24, 4 + more);
                element[1] = 26 + 16;
                _sentElements += 16;
            } else {
                element[1] = 20 + 2 + 16;
                _sentElements += 18;
            }
            element[22] = 1, element[23] = 0;
            if (sae) {
                memcpy(element + 24, _agreedName, 16);
            } else {
                memset(element + 24, 0xa5, 16);
            }
        }
        if (more == 0 && (sae || altered == Altered::withMore)) { // for WPA3 7.45.265 adds it by itself (seen on a Pi 5)
            uint8_t *behind = element + _sentElements;
            behind[0] = 244, behind[1] = 1, behind[2] = 0x20;
            _sentElements += 3;
        }
        altered = altered == Altered::no ? Altered::capabilities : Altered(uint8_t(altered) + 1);
    }
    _requestLength = uint32_t(element - _request) + _sentElements;
}

bool ChipModel::sendFrame(const uint8_t *frame, size_t length)
{
    if (_joined < 0) {
        return false;
    }
    if (kNetworks[_joined].security != Network::Security::none) {
        if (length >= 18 && frame[12] == 0x88 && frame[13] == 0x8e && frame[15] != 3 && kNetworks[_joined].wantsLogin()) {
            loginFrames++;
            return true;
        }
        if (length >= 14 && frame[12] == 0x88 && frame[13] == 0x8e) {
            uint8_t answer[14 + ModelAuthenticator::kMostFrame];
            queueKeyFrame(answer, _auth.take(frame + 14, length - 14, answer + 14, sizeof(answer) - 14));
            if (_renews && _auth.renewed()) {
                _renews = false;
                _groupTurn++;
                _groupNumber = numberAt(_groupTurn);
            }
            if (_auth.contradicted()) {
                const uint8_t *bssid = kNetworks[_joined].bssid;
                _joined = -1;
                queueEvent(bcdc::kDeauthByThem, bcdc::kStatusSuccess, nullptr, 0, bssid, 0, 2);
                queueEvent(bcdc::kLink, bcdc::kStatusSuccess, nullptr, 0, bssid, 0, 2);
            }
            return true;
        }
        if (!_auth.done() || !_pairwiseInstalled || !_groupInstalled) {
            return false; // nothing passes before the keys
        }
    }
    act(frame, length);
    if (_joined < 0) {
        return true;
    }
    _framesOut++;
    _bytesOut += uint32_t(length);
    return _network.take(frame, length);
}

size_t ChipModel::nextFrame(uint8_t *out, size_t room)
{
    size_t length = _joined >= 0 ? _network.next(out, room) : 0;
    while (length != 0 && (out[0] & 1) != 0 && kNetworks[_joined].security != Network::Security::none && !broadcastArrives()) {
        length = _network.next(out, room);
    }
    _framesIn += length != 0 ? 1 : 0;
    _bytesIn += uint32_t(length);
    return length;
}

/// As brcmfmac writes a piece (struct brcmf_dload_data_le): its flags, the kind of file, its length, a checksum that nobody gives, then its bytes. Zeros may follow. What the
/// real firmware says to a piece out of turn is not known; the model refuses it, so that Apple's core and the tests hear of it.
int32_t ChipModel::takeRegulations(const uint8_t *piece, size_t length)
{
    constexpr uint16_t kVersion = 0x1000, kFirst = 2, kLast = 4, kKind = 2;
    if (length < 12) {
        return bcdc::kBadArgument;
    }
    const uint16_t flags = cyw::load16(piece);
    const uint32_t bytes = cyw::load32(piece + 4), before = (flags & kFirst) != 0 ? 0 : _regulations.length;
    const bool goesOn = _regulations.pieces != 0 && !_regulations.whole;
    if ((flags & ~(kFirst | kLast)) != kVersion || cyw::load16(piece + 2) != kKind || (!goesOn && (flags & kFirst) == 0) || bytes == 0 || bytes > length - 12) {
        return bcdc::kBadArgument;
    }
    if ((flags & kFirst) != 0) {
        memset(&_regulations, 0, sizeof(_regulations)); // not by "= {}": that may go over the kernel's stack
        _regulations.first = flags;
    }
    if (before < sizeof(_regulations.bytes)) {
        const size_t room = sizeof(_regulations.bytes) - before;
        memcpy(_regulations.bytes + before, piece + 12, bytes < room ? bytes : room);
    }
    _regulations.length = before + bytes;
    _regulations.pieces++;
    _regulations.last = flags;
    _regulations.whole = (flags & kLast) != 0;
    return 0;
}

/// wl_wsec_key: the pairwise key (for the access point's address) must be the one that the handshake made, and the group's the one that the access
/// point gave; each with its flags as brcmfmac sets them. The real firmware takes any and then cannot decrypt; the model refuses.
int32_t ChipModel::takeKey(const uint8_t *key, size_t length)
{
    if (length < 164 || _joined < 0 || !_auth.done()) {
        return bcdc::kBadArgument;
    }
    uint32_t index = 0, keyLength = 0, cipher = 0, flags = 0;
    memcpy(&index, key, 4);
    memcpy(&keyLength, key + 4, 4);
    memcpy(&cipher, key + 112, 4);
    memcpy(&flags, key + 116, 4);
    static const uint8_t nobody[6] = {};
    const bool pairwise = memcmp(key + 156, nobody, 6) != 0;
    const bool management = !pairwise && (index == 4 || index == 5);
    uint8_t right[16];
    memcpy(right, pairwise ? _auth.temporalKey() : management ? kManagementKey : kGroupKey, sizeof(right));
    right[15] ^= pairwise ? 0 : _groupTurn;
    const uint64_t number = uint64_t(cyw::load32(key + 140)) << 16 | cyw::load16(key + 144); // of the last frame
    if (keyLength != 16 || cipher != 4 || memcmp(key + 8, right, 16) != 0) {
        return bcdc::kBadArgument;
    }
    if (pairwise && index == 0 && (flags & kPrimaryKey) == 0 && memcmp(key + 156, kNetworks[_joined].bssid, 6) == 0) {
        keysAgain += _pairwiseInstalled && memcmp(_pairwiseHas, right, 16) == 0;
        memcpy(_pairwiseHas, right, 16);
        _pairwiseInstalled = true;
        return 0;
    }
    if (management && index == 4u + (_groupTurn & 1) && (flags & kPrimaryKey) != 0 && number == uint8_t(7 + _groupTurn)) {
        keysAgain += _managementInstalled && memcmp(_managementHas, right, 16) == 0;
        memcpy(_managementHas, right, 16);
        _managementInstalled = true;
        return 0;
    }
    if (!pairwise && index == 1u + (_groupTurn & 1) && (flags & kPrimaryKey) != 0) {
        GroupKey &has = _groupHas[_groupTurn & 1];
        keysAgain += has.there && memcmp(has.key, right, 16) == 0;
        has.there = _groupInstalled = true;
        memcpy(has.key, right, 16);
        has.number = number; // what comes with this number or a lower one is an old frame to it
        return 0;
    }
    return bcdc::kBadArgument;
}

void ChipModel::reset()
{
    if (_goes && _joined >= 0) {
        _back = _joined;
        _backAfter = 1000;
        _there &= ~(1u << _joined);
    }
    _goes = false;
    _joined = _left = -1;
    _halfLooks = 0;
    _roamOff = 0;
    _roams = false;
    _eventFirst = _eventCount = 0;
    _elementWay = -1;
    forgetKeys();
    _hasAgreed = false;
    _elementWay = -1;
    _asking = -1;
    _protects = 0;
    _way = 0;
    _silent = 0;
    _silentTries = 0;
    _regulatory = _countrySet = _whispers = false;
    bursts = 0;
    dozes = 0;
    _questions = _thrownAway = 0;
    memset(_eventMask, 0, sizeof(_eventMask));
    memset(&_regulations, 0, sizeof(_regulations));
    _sae.forget();
    _elementLength = _requestLength = _sentElements = 0;
    _beacons = _framesOut = _framesIn = _bytesOut = _bytesIn = 0;
    _network.setAddress(_address); // which also drops its frames
}

/// ARP requests for addresses that no router has are orders to the model.
void ChipModel::act(const uint8_t *frame, size_t length)
{
    static const uint8_t request[] = { 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1 };
    if (length < 14 + 28 || memcmp(frame + 12, request, sizeof(request)) != 0 || memcmp(frame + 14 + 24, ModelNetwork::kRouter, 3) != 0) {
        return;
    }
    switch (frame[14 + 27]) {
    case 201: vanish(); break;
    case 202: roam(true); break;
    case 203: roam(false); break;
    case 204: show(kHiddenWPA2), show(kHiddenWPA3); break;
    case 206:
        if (_joined >= 0) {
            silence(unsigned(_joined));
            sendAway(7);
        }
        break;
    case 207: lateLooks = 1700; break; // the answer to the next command comes after so many looks, 2 to 4 s
    case 209: slow = !slow; break;     // the air, until the chip is halted
    case 210: whisper(); break;
    case 211: show(kTwoWPA2), show(kTwoWPA3), show(kMixed); break;
    case 212: change(); break;
    case 213: show(kTwoWPA2); break;
    case 214: changeHalf(170); break;
    case 216: changeHalf(170), _stubborn = 1; break; // as on the real chip: the host's leave does not stop it
    case 217: changeHalf(170), _stubborn = 2; break;
    case 218: _byeAtJoin = true; break;
    case 219: // the real one's goodbye: the chip does nothing until macOS sends it to look
        if (_joined >= 0 && kNetworks[_joined].security != Network::Security::none) {
            forgetKeys();
            _halfLooks = 0;
            _doomed = true;
            queueEvent(bcdc::kDeauthByThem, bcdc::kStatusSuccess, nullptr, 0, kNetworks[_joined].bssid, 0, 3);
        }
        break;
    case 215: // a goodbye, and the firmware goes over to the network's other access point, which is there
        if (_joined >= 0) {
            queueEvent(bcdc::kDeauthByThem, bcdc::kStatusSuccess, nullptr, 0, kNetworks[_joined].bssid, 0, 3);
            roam(true);
        }
        break;
    case 208: fails = true; break;     // the wire: until the chip is halted
    case 220: _goes = true; break;     // the access point joined is away for good once the chip starts anew
    case 221: renewGroup(); break;
    case 222: show(kGuards), show(kMustGuard), show(kPSKSHA256); break;
    case 205: sendAway(7); break; // "a frame from a station that is not associated": as after the access point has started anew
    default: break;
    }
}

void ChipModel::lose(uint32_t type, uint32_t reason)
{
    const uint8_t *bssid = kNetworks[_joined].bssid;
    _joined = _asking = -1;
    _roams = false;
    if (type != 0) {
        queueEvent(type, bcdc::kStatusSuccess, nullptr, 0, bssid, 0, reason);
    }
    queueEvent(bcdc::kLink, bcdc::kStatusSuccess, nullptr, 0, bssid, 0, reason);
}

void ChipModel::vanish(unsigned scans)
{
    if (_joined >= 0) {
        _back = _joined;
        _backAfter = scans;
        _there &= ~(1u << _joined);
        lose(0, 1); // WLC_E_LINK_BCN_LOSS: no beacons any more
    }
}

void ChipModel::sendAway(uint32_t reason)
{
    if (_joined >= 0) {
        lose(bcdc::kDeauthByThem, reason);
    }
}

void ChipModel::changeHalf(unsigned looks)
{
    if (_joined < 0 || kNetworks[_joined].security == Network::Security::none) {
        return;
    }
    const uint8_t *bssid = kNetworks[_joined].bssid;
    forgetKeys();
    queueEvent(bcdc::kDeauthByThem, bcdc::kStatusSuccess, nullptr, 0, bssid, 0, 3);
    _stubborn = 0;
    if (_roamOff != 0) { // locked beforehand: it does not look for another one, the link is over
        _halfLooks = 0;
        _joined = -1;
        queueEvent(bcdc::kLink, bcdc::kStatusSuccess, nullptr, 0, bssid, 0, 2);
        return;
    }
    _halfLooks = looks + 1;
}

void ChipModel::look()
{
    if (_halfLooks == 0 || --_halfLooks != 0) {
        return;
    }
    if (_joined < 0 && _asking < 0) {
        _joined = _left;
    }
    _left = -1;
    if (_joined < 0) {
        return;
    }
    const uint8_t *bssid = kNetworks[_joined].bssid;
    queueEvent(bcdc::kLink, bcdc::kStatusSuccess, nullptr, 0, bssid, bcdc::kLinkUp);
    queueEvent(kRoamEvent, bcdc::kStatusSuccess, nullptr, 0, bssid);
}

/// Told to look on one channel: it changes to the network's other access point if that one is there, else it says that there was nobody.
void ChipModel::lookOn(uint16_t channel)
{
    const bool second = _joined == int(kSecondWPA2) || _joined == int(kSecondWPA3);
    if (_joined < 0 || _asking >= 0) {
        return;
    }
    const int other = _joined == 1 ? int(kSecondWPA2) : _joined == 2 ? int(kSecondWPA3) : _joined == int(kSecondWPA2) ? 1 : _joined == int(kSecondWPA3) ? 2 : -1;
    if (other >= 0 && (_there >> other & 1) != 0 && (kNetworks[other].chanspec & 0xff) == (channel & 0xff)) {
        roam(!second);
    } else {
        queueEvent(kRoamEvent, 3, nullptr, 0, kNetworks[_joined].bssid);
    }
}

void ChipModel::roam(bool toSecond)
{
    static const int kPairs[][2] = { { 1, int(kSecondWPA2) }, { 2, int(kSecondWPA3) }, { int(kLogin), int(kSecondLogin) }, { int(kGuards), int(kGuardsNot) } };
    int to = _joined;
    for (const auto &pair : kPairs) {
        to = _joined >= 0 && (pair[0] == _joined || pair[1] == _joined) ? pair[toSecond ? 1 : 0] : to;
    }
    if (to == _joined || _asking >= 0) {
        return;
    }
    _there |= 1u << to;
    _asking = to;
    _roams = true;
    if (kNetworks[to].security == Network::Security::wpa3) {
        requestAuthentication(kNetworks[to]);
    } else {
        enter(kNetworks[to]);
    }
}

/// The access point's owner sets another kind of security: the same name and address.
void ChipModel::change()
{
    if (_joined == int(kTwoWPA2) || _joined == int(kTwoChanged)) {
        sendAway(3); // it is leaving
    }
    const bool changed = (_there >> kTwoChanged & 1) != 0;
    _there &= ~(1u << kTwoWPA2 | 1u << kTwoChanged);
    _there |= 1u << (changed ? kTwoWPA2 : kTwoChanged);
}

void ChipModel::leave()
{
    _asking = -1;
    _roams = false;
    if (_joined < 0) {
        return;
    }
    if (_halfLooks != 0 && (_stubborn == 2 || (_stubborn == 1 && _roamOff == 0))) {
        _left = _joined;
    } else if (_doomed) {
        _left = _joined;
        _halfLooks = 0;
    } else {
        _halfLooks = 0;
    }
    const uint8_t *bssid = kNetworks[_joined].bssid;
    _joined = -1;
    queueEvent(bcdc::kLink, bcdc::kStatusSuccess, nullptr, 0, bssid, 0);
    queueEvent(bcdc::kDisassoc, bcdc::kStatusSuccess, nullptr, 0, bssid);
}

void ChipModel::queueEvent(uint32_t type, uint32_t status, const uint8_t *data, uint32_t length, const uint8_t *address, uint16_t flags,
    uint32_t reason)
{
    if (type >= kAuthRequest && type / 8 < sizeof(_eventMask) && (_eventMask[type / 8] >> type % 8 & 1) == 0) {
        return; // the host has not asked for it
    }
    if (_eventCount == kEvents || bcdc::kEventStart + bcdc::kEventMessage + length > kEventRoom) {
        return; // as firmware whose host does not read: events are lost
    }
    Event &event = _events[(_eventFirst + _eventCount++) % kEvents];
    uint8_t *frame = event.frame;
    memset(frame, 0, bcdc::kEventStart + bcdc::kEventMessage);
    frame[0] = 2 << 4; // BDC version 2, no padding (data offset 0), interface 0
    uint8_t *ethernet = frame + 4;
    memcpy(ethernet, _address, 6);
    memcpy(ethernet + 6, _address, 6);
    putBig16(ethernet + 12, 0x886c);
    uint8_t *broadcom = ethernet + 14;
    putBig16(broadcom, 0x8001);
    putBig16(broadcom + 2, uint16_t(bcdc::kEventMessage + length + 6));
    broadcom[4] = 0;
    broadcom[5] = 0x00, broadcom[6] = 0x10, broadcom[7] = 0x18; // Broadcom's OUI
    putBig16(broadcom + 8, 1);                                  // an event
    uint8_t *message = frame + bcdc::kEventStart;
    putBig16(message, 2); // version
    putBig16(message + 2, flags);
    putBig32(message + 4, type);
    putBig32(message + 8, status);
    putBig32(message + 12, reason);
    putBig32(message + 20, length);
    if (address != nullptr) {
        memcpy(message + 24, address, 6);
    }
    memcpy(message + 30, "wlan0", 5);
    if (length != 0) {
        memcpy(message + bcdc::kEventMessage, data, length);
    }
    event.length = uint32_t(bcdc::kEventStart + bcdc::kEventMessage + length);
}

size_t ChipModel::nextEvent(void *out, size_t room)
{
    if (_eventCount == 0 || _events[_eventFirst].length > room) {
        return 0;
    }
    const Event &event = _events[_eventFirst];
    memcpy(out, event.frame, event.length);
    _eventFirst = (_eventFirst + 1) % kEvents;
    _eventCount--;
    return event.length;
}

int32_t ChipModel::getIOCtl(uint32_t command, uint8_t *value, uint32_t room)
{
    switch (command) {
    case bcdc::kGetVersion:
        if (room >= 4) {
            put32(value, 2); // WLC_IOCTL_VERSION of this firmware
        }
        return 0;
    case bcdc::kGetRevInfo: {
        // wlc_rev_info: vendor, device, radio, chip revision, core revision, board, its vendor and revision, driver, ucode, bus, chip, PHY
        // type, PHY revision, analog revision, package, NVRAM revision; as on a Pi 5
        const uint32_t info[] = { 0x14e4, 0x43ab, 0x0358000b, 6, 0x36, 0x06e4, 0x14e4, 0x1304, 0x072d1090, 0x0413087a, 0, 0x4345, 11, 0x14, 0, 2, 0x079ac5 };
        memcpy(value, info, sizeof(info) < room ? sizeof(info) : room);
        return 0;
    }
    case bcdc::kGetBandList:
        if (room >= 12) {
            put32(value, 2);
            put32(value + 4, 1); // 5 GHz
            put32(value + 8, 2); // 2.4 GHz
        }
        return 0;
    case bcdc::kGetPhyNoise: // of the channel the radio is on, joined or not
        if (room < 4) {
            return bcdc::kBufferTooShort;
        }
        put32(value, uint32_t(phyNoise));
        return 0;
    case bcdc::kGetBssid:
    case bcdc::kGetSsid:
    case bcdc::kGetChannel:
    case bcdc::kGetRssi:
    case bcdc::kGetBssInfo: {
        if (command == bcdc::kGetChannel && _asking >= 0 && room >= 12) { // where the exchange goes on
            put32(value, kNetworks[_asking].chanspec & 0xff);
            put32(value + 4, kNetworks[_asking].chanspec & 0xff);
            return 0;
        }
        if (_joined < 0) {
            return bcdc::kNotAssociated;
        }
        const Network &network = kNetworks[_joined];
        if (command == bcdc::kGetBssid && room >= 6) {
            memcpy(value, network.bssid, 6);
        } else if (command == bcdc::kGetSsid && room >= 36) {
            put32(value, uint32_t(strlen(network.name))); // wlc_ssid
            memcpy(value + 4, network.name, strlen(network.name));
        } else if (command == bcdc::kGetChannel && room >= 12) {
            put32(value, network.chanspec & 0xff); // channel_info: the radio's, the target, the scan's
            put32(value + 4, network.chanspec & 0xff);
        } else if (command == bcdc::kGetRssi && room >= 4) {
            put32(value, uint32_t(int32_t(network.rssi)));
        } else if (command == bcdc::kGetBssInfo && room >= 4 + kBssInfoSize + kElements) {
            put32(value, room); // the buffer's length, then wl_bss_info
            writeBssInfo(network, value + 4, room - 4);
        } else {
            return bcdc::kBufferTooShort;
        }
        return 0;
    }
    case bcdc::kGetCountry:
        if (room >= 4) {
            memcpy(value, country(), 4);
        }
        return 0;
    case bcdc::kGetCountryList: { // wl_country_list: its length, two numbers about bands, how many, then each in 4 bytes. The real one's answer was not seen
        const uint32_t count = sizeof(kCountries) / sizeof(kCountries[0]);
        if (room < 16 + sizeof(kCountries)) {
            return bcdc::kBufferTooShort;
        }
        put32(value, room);
        put32(value + 12, count);
        memcpy(value + 16, kCountries, sizeof(kCountries));
        return 0;
    }
    case bcdc::kGetPowerSaving:
        if (room >= 4) {
            put32(value, dozes);
        }
        return 0;
    case bcdc::kGetBursts:
        if (room >= 4) {
            put32(value, bursts);
        }
        return 0;
    case bcdc::kGetPhyType:
        if (room >= 4) {
            put32(value, 11); // AC
        }
        return 0;
    default:
        return 0;
    }
}
