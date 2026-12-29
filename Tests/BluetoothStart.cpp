// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  BluetoothStart.cpp
//  Tests
//
//  The start of the chip's Bluetooth half, against the model. The patch files here are made up; the real one is not ours to keep.
//

#include "BluetoothModel.hpp"
#include "BluetoothSending.hpp"
#include "BluetoothStart.hpp"
#include "Test.hpp"

namespace {

using Result = BluetoothStart::Result;

/// A Write_RAM command as it lies in the file.
Data write(uint32_t address, const Data &data)
{
    Data out = { 0x4c, 0xfc, uint8_t(4 + data.size()), uint8_t(address), uint8_t(address >> 8), uint8_t(address >> 16), uint8_t(address >> 24) };
    out.insert(out.end(), data.begin(), data.end());
    return out;
}
const Data kLaunch = { 0x4e, 0xfc, 4, 0xff, 0xff, 0xff, 0xff };

Data operator+(Data a, const Data &b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

Data patches()
{
    Data all;
    for (uint32_t i = 0; i < 40; i++) {
        all = all + write(0x210000 + i * 251, noise(i % 3 == 0 ? 251 : 1 + i));
    }
    return all + kLaunch;
}

struct Line final : BluetoothPort {
    BluetoothModel model;
    uint32_t portRate = 0, milliseconds = 0;
    bool on = false;
    int resets = 0, deafResets = 0, commands = 0, sends = 0;
    int silentAt = -1, refuseAt = -1, failSendAt = -1; ///< the nth command
    uint32_t badRate = 0;
    uint16_t silentTo = 0, refuses = 0; ///< a command that is never answered, or always refused
    int resetLoses = 0;                 ///< a Reset at the fast rate loses: 1 the rate, 2 the address
    bool deadPatches = false;           ///< the chip takes them, and they do nothing
    uint32_t offFor = 0, heldFor = 0;
    bool canHold = true, letsGo = true, held = false, heldAtPower = false; ///< our RTS
    bool minds = true;         ///< as the real chip: with our RTS on while BT_ON rises it answers a Reset, and nothing more
    bool noPowerOn = false, noPowerOff = false, twoBytes = false, stray = false, statusRefusal = false, wrongAddress = false,
         shortAddress = false, doubled = false;
    int babble = -1;           ///< the byte that the line says without end
    uint32_t babbled = 0;
    uint32_t due = 0;          ///< the wait that the chip needs before it hears again
    bool changes = false;      ///< the chip was told a new rate, and the port has the old one
    bool staysSlow = false;    ///< the chip says that it takes the new rate, and does not
    std::vector<std::pair<uint16_t, uint32_t>> said; ///< the commands, and the port's rate at each
    Data extra; ///< goes out before what the model says

    Line()
    {
        const uint8_t address[6] = { 1, 2, 3, 4, 5, 6 };
        model.configure(address);
    }
    bool power(bool wanted) override
    {
        if (wanted ? noPowerOn : noPowerOff) {
            return false;
        }
        on = wanted;
        due = 0;
        changes = false;
        if (on) {
            model.powerOn();
            offFor = milliseconds - offSince;
            heldAtPower = held;
        }
        offSince = milliseconds;
        extra.clear();
        return true;
    }
    bool hold(bool wanted) override
    {
        if (wanted ? !canHold : !letsGo) {
            return false;
        }
        heldFor = !wanted && on ? milliseconds - offSince : heldFor;
        held = wanted;
        return true;
    }
    bool setRate(uint32_t rate) override
    {
        CHECK(!changes || due == 0); // the chip's answer comes first, and then the chip needs its time
        changes = false;
        if (rate != badRate) {
            due = rate != portRate && on ? std::max(due, 100u) : due;
            portRate = rate;
        }
        return rate != badRate;
    }
    bool send(const uint8_t *data, size_t length) override
    {
        const int n = commands++;
        const uint16_t command = uint16_t(data[1] | data[2] << 8);
        said.push_back({ command, portRate });
        if (n == failSendAt) {
            return false;
        }
        if (on && command == 0xfc2e && (n == silentAt || silentTo == command)) { // it does it, and does not say so
            model.take(data, length, portRate);
            uint8_t lost[16];
            CHECK(model.give(lost, sizeof(lost)) == 7);
            due = 200;
            return true;
        }
        if (!on || n == silentAt || command == silentTo || (command == 0x0c03 && resets++ < deafResets)) {
            return true;
        }
        CHECK(due == 0 && !held); // else no answer could come
        if (minds && !heldAtPower && command != 0x0c03) {
            return true;
        }
        due = command == 0xfc2e ? 200 : command == 0xfc4e ? 500 : command == 0xfc18 ? 100 : 0;
        changes = command == 0xfc18;
        if (doubled && command == 0xfc4c) { // a second answer right behind the first, which is no answer to the next command
            extra = extra + Data{ 4, 0x0e, 4, 1, 0x4c, 0xfc, 0, 4, 0x0e, 4, 1, 0x4c, 0xfc, 9 };
        }
        if (shortAddress && command == 0x1009) {
            extra = extra + Data{ 4, 0x0e, 4, 1, 0x09, 0x10, 0 };
        }
        if (stray) { // another event, an answer and a refusal to another command, and a status that says only: taken
            extra = extra + Data{ 0, 4, 0xff, 2, 4, 0x0e, 4, 0x0e, 4, 1, 0x77, 0xfc, 9, 4, 0x0f, 4, 9, 1, 0x77, 0xfc, 4, 0x0f, 4, 0, 1, data[1], data[2] };
        }
        if (n == refuseAt || command == refuses) {
            extra = extra + (statusRefusal ? Data{ 4, 0x0f, 4, 0x0c, 1, data[1], data[2] } : Data{ 4, 0x0e, 4, 1, data[1], data[2], 0x0c });
            return true;
        }
        if (staysSlow && command == 0xfc18) {
            extra = extra + Data{ 4, 0x0e, 4, 1, 0x18, 0xfc, 0 };
            return true;
        }
        if (wrongAddress && command == 0xfc01) {
            extra = extra + Data{ 4, 0x0e, 4, 1, 0x01, 0xfc, 0 };
            return true;
        }
        if (deadPatches && command == 0x1001 && portRate == 3000000) {
            extra = extra + Data{ 4, 0x0e, 12, 1, 0x01, 0x10, 0, 8, 0, 0, 8, 0x0f, 0, 0x19, 0x61 };
            return true;
        }
        model.take(data, length, portRate);
        if (command == 0x0c03 && portRate == 3000000 && resetLoses != 0) {
            const uint8_t other[6] = { 9, 9, 9, 9, 9, 9 };
            resetLoses == 1 ? model.powerOn() : model.configure(other);
        }
        if (twoBytes && command == 0xfc2e) {
            late = { 4, 0x0e };
        }
        return true;
    }
    uint32_t offSince = 0;
    Data late; ///< arrives with the next wait
    size_t receive(uint8_t *out, size_t room, uint32_t time) override
    {
        if (babble >= 0) {
            memset(out, babble, room);
            babbled += uint32_t(room);
            return room;
        }
        if (!extra.empty()) {
            const size_t count = std::min(room, extra.size());
            memcpy(out, extra.data(), count);
            extra.erase(extra.begin(), extra.begin() + long(count));
            return count;
        }
        if (on && portRate == model.rate() && model.waiting() != 0) {
            return model.give(out, std::min<size_t>(room, 5)); // in pieces, as a line has them
        }
        milliseconds += time;
        return 0;
    }
    void wait(uint32_t time) override
    {
        milliseconds += time;
        due -= std::min(due, time);
        extra = extra + late;
        late.clear();
    }
};

const uint8_t kBoard[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };

Result run(Line &line, const Data &file, uint32_t *taken = nullptr)
{
    BluetoothStart start(line);
    const Result result = start.start(file.data(), file.size(), kBoard);
    if (taken != nullptr) {
        *taken = start.taken();
    }
    return result;
}

} // namespace

TEST(bluetooth_starts_with_its_patches_the_fast_rate_and_the_boards_address)
{
    const Data file = patches();
    uint32_t count = 0, sum = 0, taken = 0;
    for (size_t at = 0; at < file.size() - kLaunch.size(); at += 3u + file[at + 2]) {
        for (int i = 4; i < file[at + 2]; i++) {
            count++;
            sum += file[at + 3 + size_t(i)] * (file[at + 3] + uint32_t(file[at + 4]) * 256 + uint32_t(i) - 3);
        }
    }
    for (int how = 0; how < 5; how++) {
        Line line;
        line.doubled = how == 4;
        line.deafResets = how == 1 ? 3 : 0;
        line.twoBytes = how == 2;
        line.stray = how == 3;
        CHECK(run(line, file, &taken) == Result::done);
        CHECK(taken == 41 && line.on && line.model.patched() && line.model.written() == count && line.model.sum() == sum);
        CHECK(line.portRate == 3000000 && line.model.rate() == 3000000 && line.model.noise() == 0);
        CHECK(line.commands == 3 + 41 + 9 + line.deafResets);
        CHECK(line.offFor == 300 && line.model.neverSleeps() && line.model.voiceIsHere());
        // macOS finds the chip as the model without a start has it
        const Data ask = { 1, 0x09, 0x10, 0 };
        line.model.take(ask.data(), ask.size(), 3000000);
        uint8_t out[32];
        CHECK(line.model.give(out, sizeof(out)) == 13 && (Data(out + 7, out + 13) == Data{ 0x55, 0x44, 0x33, 0x22, 0x11, 0x02 }));
    }
}

TEST(bluetooth_a_patch_file_that_is_not_one_is_refused_before_the_chip_is_touched)
{
    const Data one = write(0x210000, { 1, 2, 3 });
    const auto good = [](const Data &file) { return BluetoothStart::patchesAreGood(file.data(), file.size()); };
    CHECK(good(one + kLaunch) && good(write(0xfeffffff, { 1 }) + kLaunch));
    const std::vector<Data> bad = { {}, one, kLaunch + one, one + kLaunch + Data{ 0 }, one + kLaunch + kLaunch, write(0x210000, {}) + kLaunch,
        write(0xff000000, { 1 }) + kLaunch, one + Data{ 0x03, 0x0c, 0 } + kLaunch, one + Data{ 0x4e, 0xfc, 3, 0xff, 0xff, 0xff },
        one + Data{ 0x4e, 0xfc }, one + Data{ 0x4c, 0xfc, 200, 0, 0, 0, 0, 1 } };
    for (const Data &file : bad) {
        Line line;
        CHECK(!good(file) && run(line, file) == Result::badPatches);
        CHECK(!line.on && line.commands == 0 && line.portRate == 0);
    }
    const Data whole = one + kLaunch;
    for (size_t length = 0; length < whole.size(); length++) {
        CHECK(!good(Data(whole.begin(), whole.begin() + long(length))));
    }
}

TEST(bluetooth_a_start_that_fails_says_where_and_leaves_the_chip_off)
{
    const Data file = write(0x210000, { 1, 2, 3 }) + kLaunch;
    // Reset, version, Download_Minidriver, Write_RAM, Launch_RAM, Reset, rate, address, sleep, voice, Reset, version, voice, read address
    const uint16_t order[] = { 0x0c03, 0x1001, 0xfc2e, 0xfc4c, 0xfc4e, 0x0c03, 0xfc18, 0xfc01, 0xfc27, 0xfc1c, 0x0c03, 0x1001, 0xfc1d, 0x1009 };
    for (int n = 0; n < 14; n++) {
        const bool helps = order[n] == 0x1001 || order[n] == 0xfc27 || order[n] == 0xfc1c || order[n] == 0xfc1d; // the chip runs without it
        for (int how = 0; how < 4; how++) {
            Line line;
            (how == 0 ? line.silentAt : how == 3 ? line.failSendAt : line.refuseAt) = n;
            line.statusRefusal = how == 2;
            BluetoothStart start(line);
            const Result result = start.start(file.data(), file.size(), kBoard);
            if (how == 0 && order[n] == 0x0c03) {
                CHECK(result == Result::done); // Reset is asked again
                continue;
            }
            if (how != 3 && (helps || (how == 0 && order[n] == 0xfc2e))) {
                CHECK(result == Result::done && line.on && line.commands == 14);
                continue;
            }
            CHECK(result == (how == 0 ? Result::noAnswer : how == 3 ? Result::portFails : Result::refused));
            CHECK(start.command() == order[n] && !line.on && line.commands == n + 1);
            CHECK(start.status() == (how == 1 || how == 2 ? 0x0c : 0));
            CHECK(start.fast() == (n >= 7));
            CHECK(line.milliseconds < 5000);
        }
    }
}

TEST(bluetooth_the_patches_may_go_over_at_the_fast_rate)
{
    const Data file = patches();
    Line usual, quick;
    CHECK(run(usual, file) == Result::done);
    BluetoothStart start(quick);
    CHECK(start.start(file.data(), file.size(), kBoard, 0, true) == Result::done && start.found().quick && start.fast() && start.taken() == 41);
    CHECK(quick.model.written() == usual.model.written() && quick.model.sum() == usual.model.sum() && quick.model.noise() == 0);
    CHECK(quick.portRate == 3000000 && quick.model.rate() == 3000000 && quick.commands == usual.commands + 1);
    int changes = 0;
    bool launched = false;
    for (const auto &[command, rate] : quick.said) { // fast from the first change to the launch, and after the second change
        CHECK(rate == (changes == (launched ? 2 : 1) ? 3000000 : 115200));
        CHECK((command != 0xfc2e && command != 0xfc4c && command != 0xfc4e) || rate == 3000000);
        changes += command == 0xfc18;
        launched = launched || command == 0xfc4e;
    }
    CHECK(changes == 2 && launched);
    for (const auto &[command, rate] : usual.said) {
        CHECK((command != 0xfc4c && command != 0xfc4e) || rate == 115200);
    }

    Line untouched;
    CHECK(BluetoothStart(untouched).start(file.data(), file.size() - 1, kBoard, 0, true) == Result::badPatches && untouched.commands == 0);
}

TEST(bluetooth_a_quick_start_that_fails_is_followed_by_one_at_the_old_rate)
{
    const Data file = write(0x210000, { 1, 2, 3 }) + write(0x210003, { 4, 5 }) + kLaunch;
    const uint16_t order[] = { 0x0c03, 0x1001, 0xfc18, 0xfc2e, 0xfc4c, 0xfc4c, 0xfc4e, 0x0c03, 0xfc18, 0xfc01, 0xfc27, 0xfc1c, 0x0c03, 0x1001, 0xfc1d, 0x1009 };
    const auto oldWay = [&](Line &line) {
        line.silentAt = line.refuseAt = line.failSendAt = -1;
        line.badRate = 0;
        line.staysSlow = line.deadPatches = false;
        line.said.clear();
        BluetoothStart start(line);
        CHECK(start.start(file.data(), file.size(), kBoard, 1, true) == Result::done && !start.found().quick && line.on && line.model.patched());
        for (const auto &[command, rate] : line.said) {
            CHECK((command != 0xfc2e && command != 0xfc4c && command != 0xfc4e) || rate == 115200);
        }
    };
    for (int n = 0; n < 16; n++) {
        const bool helps = n == 1 || order[n] == 0xfc27 || order[n] == 0xfc1c || order[n] == 0xfc1d; // the chip runs without it
        for (int how = 0; how < 3; how++) {
            Line line;
            (how == 0 ? line.silentAt : how == 1 ? line.refuseAt : line.failSendAt) = n;
            BluetoothStart start(line);
            const Result result = start.start(file.data(), file.size(), kBoard, 0, true);
            if (how != 2 && (helps || (how == 0 && order[n] == 0x0c03))) {
                CHECK(result == Result::done && line.on);
                CHECK(start.found().quick == (n != 1)); // without the first version nobody could tell at the end whether the patches do anything
                continue;
            }
            CHECK(result == (how == 0 ? Result::noAnswer : how == 1 ? Result::refused : Result::portFails)); // also silence at Download_Minidriver
            CHECK(start.command() == order[n] && line.commands == n + 1 && !line.on);
            CHECK(start.fast() == ((n > 2 && n < 7) || n > 8) && start.found().quick == (n > 2));
            oldWay(line);
        }
    }
    const auto quick = [&](Line &line, Result wanted, uint16_t command, bool fast) {
        BluetoothStart start(line);
        CHECK(start.start(file.data(), file.size(), kBoard, 0, true) == wanted && start.command() == command && start.fast() == fast && !line.on);
        oldWay(line);
    };
    Line noRate, slow, dead;
    noRate.badRate = 3000000;
    quick(noRate, Result::portFails, 0xfc18, false);
    slow.staysSlow = true;
    quick(slow, Result::noAnswer, 0xfc2e, true);
    dead.deadPatches = true; // every patch was answered, and none does anything
    quick(dead, Result::deadPatches, 0x1001, true);
}

TEST(bluetooth_a_start_tells_what_the_chip_made_of_it)
{
    const Data file = write(0x210000, { 1, 2, 3 }) + kLaunch;
    const auto found = [&](Line &line, Result wanted = Result::done, int failed = 0) {
        BluetoothStart start(line);
        CHECK(start.start(file.data(), file.size(), kBoard, failed) == wanted);
        return start.found();
    };
    Line good, dead, silent, sleepy, mute, unknown;
    const auto well = found(good, Result::done, 1);
    CHECK(good.offFor == 1000 && well.before == 0 && well.after == 0x017e && well.maker == 0x0131);
    CHECK(well.voice == 1 && !well.maySleep && !well.silentDownload);
    dead.deadPatches = true; // taken, and without effect: only the revision tells
    const auto none = found(dead);
    CHECK(none.before == none.after && none.maker == 0x000f);
    silent.silentTo = 0xfc2e;
    CHECK(found(silent).silentDownload && silent.on && silent.model.patched());
    sleepy.refuses = 0xfc27;
    CHECK(found(sleepy).maySleep && sleepy.on);
    mute.refuses = 0xfc1c;
    CHECK(found(mute).voice == 0 && mute.on);
    unknown.refuses = 0xfc1d;
    CHECK(found(unknown).voice == 0xff && unknown.on);

    Line rate, address; // what a Reset must not take away, as macOS begins with one
    rate.resetLoses = 1;
    BluetoothStart start(rate);
    CHECK(start.start(file.data(), file.size(), kBoard) == Result::noAnswer && start.fast() && !rate.on);
    address.resetLoses = 2;
    CHECK(run(address, file) == Result::otherAddress && !address.on);
}

namespace {
/// A chip that is started and answers in order, each command so long after it was sent.
struct Late final : BluetoothPort {
    BluetoothModel model;
    uint32_t now = 0, after = 0;
    int loses = 0, resets = 0; ///< so many commands are not heard
    bool deaf = false;
    std::vector<std::pair<uint32_t, Data>> coming;
    bool power(bool) override { return true; }
    bool hold(bool) override { return true; }
    bool setRate(uint32_t) override { return true; }
    void wait(uint32_t time) override { now += time; }
    bool send(const uint8_t *data, size_t length) override
    {
        resets += data[1] == 0x03 && data[2] == 0x0c;
        if (deaf || loses-- > 0) {
            return true;
        }
        model.take(data, length, model.rate());
        Data answer(64);
        answer.resize(model.give(answer.data(), answer.size()));
        coming.push_back({ now + after, answer });
        return true;
    }
    size_t receive(uint8_t *out, size_t room, uint32_t time) override
    {
        if (coming.empty() || coming[0].first > now + time) {
            now += time;
            return 0;
        }
        now = std::max(now, coming[0].first);
        const Data answer = coming[0].second;
        CHECK(answer.size() <= room);
        coming.erase(coming.begin());
        memcpy(out, answer.data(), answer.size());
        return answer.size();
    }
};
} // namespace

TEST(bluetooth_rts_is_off_while_the_chip_gets_power)
{
    const Data file = write(0x210000, { 1, 2, 3 }) + kLaunch;
    const auto start = [&](Line &line, int failed) {
        BluetoothStart us(line);
        const Result result = us.start(file.data(), file.size(), kBoard, failed);
        CHECK(us.found().held == line.heldAtPower && (!line.held || !line.letsGo));
        return result;
    };
    for (int failed = 0; failed < 4; failed++) {
        Line real, cannot, lucky, stuck;
        CHECK(start(real, failed) == Result::done && real.heldAtPower && real.offFor == (failed == 0 ? 300u : 1000u) && real.heldFor == 500);
        cannot.canHold = false; // a UART that does not let go of RTS: the chip says nothing after its Reset, and is off again
        CHECK(start(cannot, failed) == Result::noAnswer && !cannot.heldAtPower && !cannot.on);
        lucky.canHold = lucky.minds = false;
        CHECK(start(lucky, failed) == Result::done);
        stuck.letsGo = false;
        CHECK(start(stuck, failed) == Result::portFails && !stuck.on);
    }
}

TEST(bluetooth_a_chip_that_is_asked_again_leaves_no_answer_for_the_next_host)
{
    const uint8_t reset[4] = { 1, 0x03, 0x0c, 0 };
    Late good, lost, slow, pending, deaf;
    CHECK(BluetoothStart(good).answers() && good.resets == 1 && good.coming.empty());
    lost.loses = 1;
    CHECK(BluetoothStart(lost).answers() && lost.resets == 2 && lost.coming.empty());
    slow.after = 600; // the answer to the first comes when the second has been sent
    CHECK(BluetoothStart(slow).answers() && slow.resets == 2 && slow.coming.empty());
    pending.after = 30;
    pending.send(reset, sizeof(reset)); // the last host's, which it did not wait for
    CHECK(BluetoothStart(pending).answers() && pending.resets == 2 && pending.coming.empty());
    deaf.deaf = true;
    CHECK(!BluetoothStart(deaf).answers() && deaf.resets == 2 && deaf.now < 1500);
}

TEST(bluetooth_bytes_that_can_never_leave_do_not_count_as_waiting)
{
    using S = BluetoothSending;
    CHECK(S::waiting(false, 300, 20) == 320 && S::waiting(true, 4096, 20) == 0);
    CHECK(S::empty(0) && S::empty(1) && !S::empty(2));
    CHECK(S::low(2048, 0) && !S::low(2049, 0) && !S::low(10, 1));
    CHECK(S::room(0, 0) == 4096 && S::room(4000, 0) == 96 && S::room(5000, 0) == 0 && S::room(10, 1) == 0); // one piece of ours at a time
    // After a fault the terminal layer finds room, and nothing to wait for: else it would ask for ever
    const uint32_t gone = S::waiting(true, 4096, 0);
    CHECK(S::room(gone, 0) == 4096 && S::low(gone, 0) && S::empty(gone));

    S line;
    CHECK(!line.stuck(500, 100, 10000) && !line.stuck(500, 100, 12999) && line.stuck(500, 100, 13000));
    CHECK(!line.stuck(400, 200, 14000)); // it moves again
    CHECK(!line.stuck(900, 200, 16999) && line.stuck(900, 200, 17000)); // more waits, and still none leaves
    // A packet from the chip that stays without its end
    S in;
    CHECK(!in.cut(true, 5, 100) && !in.cut(true, 5, 1099) && in.cut(true, 5, 1100));
    CHECK(!in.cut(true, 6, 2000) && !in.cut(true, 6, 2999) && in.cut(true, 6, 3000)); // a byte more, and then again none
    CHECK(!in.cut(false, 6, 4000) && !in.cut(true, 6, 9000) && !in.cut(true, 6, 9999) && in.cut(true, 6, 10000));

    CHECK(!line.stuck(1, 200, 18000) && !line.stuck(300, 200, 40000) && !line.stuck(300, 200, 42999) && line.stuck(300, 200, 43000)); // empty in between
}

TEST(bluetooth_macos_hears_that_nothing_waits_before_our_thread_sleeps)
{
    using S = BluetoothSending;
    for (const uint32_t waiting : { 0u, 1u, 2u, 4096u }) {
        CHECK(S::tellFirst(waiting, false) == (waiting <= 1)); // the FIFO's last bytes stay for ever, or not: no event would tell
        CHECK(!S::tellFirst(waiting, true));                   // it knows: the thread may sleep, or it would go round without end
    }
    CHECK(S::tellFirst(S::waiting(true, 4096, 20), false)); // a dead chip
}

TEST(bluetooth_who_waits_for_a_full_queue_to_be_read_looks_again_after_a_while)
{
    using W = BluetoothWatching;
    using Next = W::Next;
    constexpr uint32_t open = 0xc0000000, event = 0x00100000, enable = 0x00400000;
    // Who waits until a bit of `mask` is set: what it does at first, and when the time is over
    const auto watch = [](uint32_t state, uint32_t mask) { return std::pair(W::next(state, mask, mask, false), W::next(state, mask, mask, true)); };
    CHECK(watch(open, event) == std::pair(Next::sleepShort, Next::done));
    CHECK(watch(open | event, event) == std::pair(Next::done, Next::done));
    for (const uint32_t mask : { enable, event | enable, 0x04000000u }) { // these have to come
        CHECK(watch(open, mask) == std::pair(Next::sleep, Next::sleep));
    }
    CHECK(watch(0x40000000, 0x80000000 | event) == std::pair(Next::sleep, Next::sleep));
    // Closed, or no longer active: an error, also when the time is over, as Apple's receiving thread ends at it
    for (const uint32_t state : { 0u, 0x80000000u, 0x40000000u }) {
        CHECK(watch(state, event) == std::pair(Next::ended, Next::ended));
        CHECK(watch(state, enable) == std::pair(Next::ended, Next::ended));
    }
    CHECK(W::next(0x40000000, 0, 0x80000000, false) == Next::done);        // who waits for the close itself gets it as wished
    CHECK(W::next(open, 0, 0x80000000, true) == Next::sleep);
    CHECK(W::kLimit <= 100);
}

TEST(bluetooth_a_dead_or_babbling_line_ends_the_start)
{
    const Data file = patches();
    Line deaf;
    deaf.deafResets = 1000;
    CHECK(run(deaf, file) == Result::noAnswer && deaf.resets == 6 && deaf.milliseconds < 4000 && !deaf.on);
    for (const int byte : { 0x55, 0x04, 0xff }) { // no event at all, and events without end
        Line babbling;
        babbling.babble = byte;
        CHECK(run(babbling, file) == Result::noAnswer && !babbling.on && babbling.babbled < 6 * 9000);
    }
    Line off, stuck, slow, fast, other, few;
    few.shortAddress = true;
    CHECK(run(few, file) == Result::refused && !few.on);
    off.noPowerOn = true;
    CHECK(run(off, file) == Result::noPower && off.commands == 0);
    stuck.noPowerOff = true;
    CHECK(run(stuck, file) == Result::noPower && stuck.commands == 0);
    slow.badRate = 115200;
    CHECK(run(slow, file) == Result::portFails && slow.commands == 0);
    fast.badRate = 3000000;
    CHECK(run(fast, file) == Result::portFails && !fast.on);
    other.wrongAddress = true;
    CHECK(run(other, file) == Result::otherAddress && !other.on);
}

TEST(bluetooth_the_model_takes_the_commands_of_a_start_only_in_their_places)
{
    BluetoothModel model;
    model.powerOn();
    const auto ask = [&model](const Data &data) {
        model.take(data.data(), data.size(), model.rate());
        Data out(64);
        out.resize(model.give(out.data(), out.size()));
        return out.size() < 7 ? -1 : int(out[6]);
    };
    const Data write1 = { 1, 0x4c, 0xfc, 5, 0, 0, 0x21, 0, 1 }, launch = { 1, 0x4e, 0xfc, 4, 0xff, 0xff, 0xff, 0xff };
    CHECK(model.rate() == 115200 && !model.patched());
    CHECK(ask(write1) == 0x0c && ask(launch) == 0x0c && ask({ 1, 0x18, 0xfc, 6, 1, 0, 0, 0, 0, 0 }) == 0x12);
    CHECK(ask({ 1, 0x2e, 0xfc, 0 }) == 0 && ask({ 1, 0x03, 0x0c, 0 }) == -1); // download mode hears nothing else
    CHECK(ask(write1) == 0 && ask(launch) == 0 && model.patched() && model.written() == 1);
    CHECK(ask({ 1, 0x03, 0x0c, 0 }) == 0 && ask({ 1, 0x18, 0xfc, 6, 0, 0, 0xc0, 0xc6, 0x2d, 0 }) == 0 && model.rate() == 3000000);
}
