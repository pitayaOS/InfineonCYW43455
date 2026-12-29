// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  main.cpp
//  Tests
//
//  The driver's logic against a model of the board (Board.hpp). `Tests` runs all tests, `Tests <part of a name>` some.
//  With CYW43455_FILES=<folder> it also loads the board's own firmware files, which are not ours to keep here; without it that test counts as skipped.
//  TEST_DIRECT=1 runs them with large transfers by DMA, TEST_BUNDLES=1 with frames in bundles.
//

#include "Settings.hpp"
#include "Test.hpp"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <sstream>

using namespace cyw;

#pragma mark - What a test needs

namespace {

struct Test {
    const char *name;
    void (*run)();
};
std::vector<Test> &tests()
{
    static std::vector<Test> all;
    return all;
}

} // namespace

Register::Register(const char *name, void (*run)())
{
    tests().push_back({ name, run });
}

std::string place(const char *file, int line, const char *what)
{
    return std::string(strrchr(file, '/') != nullptr ? strrchr(file, '/') + 1 : file) + ":" + std::to_string(line) + ": " + what;
}

std::vector<std::string> logged, stages;

std::vector<std::string> errors;

void cyw::printed(char level, const char *format, ...)
{
    char line[400];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    if (strncmp(line, "start: ", 7) == 0) { // one for each stage of a start, in a build for developers: they have a test of their own
        stages.push_back(line);
        return;
    }
    logged.push_back(line);
    if (level == 'e') {
        errors.push_back(line);
    }
}

bool wasWrong(const std::string &part)
{
    return std::any_of(errors.begin(), errors.end(), [&](const std::string &line) { return line.find(part) != std::string::npos; });
}

bool wasLogged(const std::string &part)
{
    return std::any_of(logged.begin(), logged.end(), [&](const std::string &line) { return line.find(part) != std::string::npos; });
}

Data bytes(const std::string &text) { return Data(text.begin(), text.end()); }

Data noise(size_t length)
{
    Data out(length);
    for (size_t i = 0; i < length; i++) {
        out[i] = uint8_t(uint32_t(i) * 2654435761u >> 24);
    }
    return out;
}

const uint8_t kAddress[6] = { 0x02, 0x00, 0x5e, 0x10, 0x9f, 0xfe };
const std::string kSettings = "# a comment\r\nNVRAMRev=$Rev$\r\n\nmacaddr=02:00:00:00:00:01\n boardrev=0x1 #more\nodd\nRAW1=80\n";

Rig::Rig(Fault fault) : board(fault)
{
    memset(buffers.get(), 0xaa, sizeof(FrameBuffers));
    chip.sdpcm.setBuffers(buffers.get());
    board.lend(buffers.get(), sizeof(FrameBuffers));
    chip.host.setTable(buffers->table);
    chip.host.direct = getenv("TEST_DIRECT") != nullptr;
    logged.clear();
    stages.clear();
}

IOReturn Rig::load(const Data &code)
{
    OK(identify());
    this->code = code;
    files = { { this->code.data(), this->code.size() }, { settings.data(), settings.size() }, kAddress };
    return chip.load(files);
}

/// The first command, as the bus gives it.
static IOReturn command(Rig &rig) { return rig.chip.sdpcm.set("bus:txglom", Data(4).data(), 4); }

#pragma mark - From power-on to the chip's ID

/// The numbers are those of the real board.
static Data operator+(Data a, const Data &b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

TEST(finds_the_chip)
{
    Rig rig;
    OK(rig.identify());
    CHECK(rig.chip.backplane.chip == 0x4345 && rig.chip.backplane.revision == 6);
    const SDIOCard &card = rig.chip.card;
    CHECK(card.vendor == 0x02d0 && card.device == 0x4345);
    CHECK(rig.board.hz == 50000000);
}

/// Line by line, as `wl_on_pins` and `sdio2_30_pins` of the board's device tree ask for it. The board refuses every other line.
TEST(the_lines_get_their_functions_and_pulls_and_go_back)
{
    Rig rig;
    for (int round = 0; round < 2; round++) {
        OK(rig.identify());
        CHECK((rig.board.lines[28] == Board::Line{ "gpio", "none", true, true }));
        CHECK((rig.board.lines[30] == Board::Line{ "sdio", "none" }));
        for (uint32_t pin = 31; pin <= 35; pin++) {
            CHECK((rig.board.lines[pin] == Board::Line{ "sdio", "up" }));
        }
        rig.chip.powerOff();
        CHECK(!rig.board.chipOn());
        for (uint32_t pin = 30; pin <= 35; pin++) {
            CHECK((rig.board.lines[pin] == Board::Line{ "before", "down" }));
        }
    }
}

/// A chip that was stopped is off already: a new start waits only for what is missing. The board refuses a start after less than 280 ms.
TEST(a_new_start_does_not_wait_twice_for_the_power)
{
    Rig rig;
    OK(rig.identify());
    const uint64_t stopped = rig.board.now();
    rig.chip.powerOff();
    OK(rig.identify());
    const uint64_t again = rig.board.now() - stopped;
    CHECK(again >= 450000 && again < 600000);
}

/// BT_ON is line 29. Under Linux it is high whenever Wi-Fi starts; macOS finds it low.
TEST(the_bluetooth_half_gets_power_before_wifi_on_wish_only)
{
    Rig rig;
    OK(rig.identify()); // the board refuses the line
    CHECK(!rig.board.bluetoothAtStart && rig.board.lines.count(29) == 0);
    rig.chip.powerOff();
    rig.board.startsBluetooth = true;
    rig.chip.pins.powersBluetooth = true;
    for (int round = 0; round < 2; round++) {
        logged.clear();
        OK(rig.identify());
        CHECK(rig.board.bluetoothAtStart && wasLogged("the Bluetooth half has power, before Wi-Fi starts"));
        rig.chip.powerOff();
        CHECK((rig.board.lines[29] == Board::Line{ "before", "down" }) && !rig.board.chipOn());
    }
    Rig left; // the chip still runs, from Linux: first it goes off, then Bluetooth gets its power
    left.board.startsBluetooth = true;
    left.chip.pins.powersBluetooth = true;
    CHECK(left.board.chipOn());
    OK(left.identify());
    CHECK(left.board.bluetoothAtStart);
    left.chip.powerOff();
    rig.board.breaksBluetooth = true; // Wi-Fi starts all the same
    logged.clear();
    OK(rig.identify());
    CHECK(!rig.board.bluetoothAtStart && wasLogged("line 29 cannot be set") && !wasLogged("has power"));
    rig.chip.powerOff();
    rig.board.breaksBluetooth = false;
    rig.chip.pins.powersBluetooth = false;
    rig.board.startsBluetooth = false; // from here on the board refuses the line again
    OK(rig.identify());
    CHECK(!rig.board.bluetoothAtStart);
    rig.chip.powerOff();
}

TEST(a_failure_says_why_and_leaves_the_chip_off)
{
    const struct { Fault fault; IOReturn result; const char *line; } cases[] = {
        { Fault::noCard, kIOReturnIOError, "SD command 5 (0x00000000) failed: the host reports an error, status 0x00018000" },
        { Fault::hostStaysInReset, kIOReturnNotResponding, "the SD host stays in reset" },
        { Fault::noClock, kIOReturnNotReady, "the SD host's clock does not become stable" },
        { Fault::linesBusy, kIOReturnBusy, "SD command 5 (0x00000000) failed: the host is busy, state 0x00f00003" },
        { Fault::neverReady, kIOReturnNotReady, "the SDIO card does not get ready" },
        { Fault::memoryCard, kIOReturnNoDevice, "the SDIO card is not the Wi-Fi chip" },
        { Fault::noHighSpeed, kIOReturnUnsupported, "the SDIO card has no high speed" },
        { Fault::otherVendor, kIOReturnUnsupported, "the SDIO card is not Broadcom's: maker 0x0297, product 0x4345" },
        { Fault::cisWithoutEnd, kIOReturnInvalid, "the information structure of the SDIO card's function 1 at 0x01100 makes no sense" },
        { Fault::function1Dead, kIOReturnNotReady, "function 1 of the SDIO card does not get ready" },
        { Fault::chipClockDead, kIOReturnNotReady, "no clock within 1000 ms, asked with 0x28, its clock register has 0x28" },
        { Fault::otherChip, kIOReturnUnsupported, "not a 43455 of revision 6, its number register has 0x15154345" },
        { Fault::dataError, kIOReturnIOError, "SD command 53" },
    };
    for (const auto &c : cases) {
        Rig rig(c.fault);
        CHECK(rig.identify() == c.result);
        CHECK(logged.size() == 1 && wasLogged(c.line));
        CHECK(!rig.board.chipOn());
        CHECK((rig.board.lines[30] == Board::Line{ "before", "down" } && rig.board.lines[35] == Board::Line{ "before", "down" }));
    }
}

/// The last line of a start that failed says how far it came.
TEST(each_stage_of_a_start_is_told)
{
    const struct { Fault fault; const char *last; } cases[] = {
        { Fault::hostStaysInReset, "" }, { Fault::noCard, "" }, { Fault::neverReady, "start: CMD5 is answered" }, { Fault::noHighSpeed, "start: CMD3 gives the address 0001" },
        { Fault::otherVendor, "start: 50 MHz, data on one edge" }, { Fault::otherChip, "start: 50 MHz" }, { Fault::noRadio, "start: function 1 is on; the chip is a 4345, revision 6" },
        { Fault::badMemory, "start: the processor has 819200 bytes of memory from 00198000 on" }, { Fault::firmwareDead, "start: the firmware is in" },
        { Fault::packetsDead, "start: the firmware runs" }, { Fault::none, "start: function 2 is on" },
    };
    for (const auto &c : cases) {
        Rig rig(c.fault);
        stages.clear();
        const IOReturn result = rig.identify();
        if (result == kIOReturnSuccess) {
            rig.files = { { (rig.code = noise(100000)).data(), 100000 }, { rig.settings.data(), rig.settings.size() }, kAddress };
            CHECK((rig.chip.load(rig.files) == kIOReturnSuccess) == (c.fault == Fault::none));
        }
        CHECK((stages.empty() ? std::string() : stages.back()).rfind(c.last, 0) == 0 && stages.empty() == (c.last[0] == 0));
    }
    CHECK(stages.size() == 11); // of the good start
}

TEST(without_the_lines_the_chip_is_not_spoken_to)
{
    for (const auto &[fault, line] : { std::pair{ Fault::noPins, "line 28 cannot be set" }, std::pair{ Fault::noPower, "line 28 cannot be set" } }) {
        Rig rig(fault);
        CHECK(rig.identify() == kIOReturnNotAttached);
        CHECK(wasLogged(line) && !wasLogged("CMD"));
    }
}

TEST(slow_clocks_need_the_divisors_upper_bits)
{
    Rig rig;
    const uint32_t cases[][2] = { { 100000, 100000 }, { 400000, 400000 }, { 25000000, 25000000 }, { 30000000, 25000000 } };
    for (const auto &[wanted, got] : cases) {
        OK(rig.chip.host.setClock(wanted));
        CHECK(rig.board.hz == got);
    }
}

TEST(a_bad_information_structure_ends_the_start)
{
    const Data maker = { 0x20, 4, 0xd0, 0x02, 0x45, 0x43 }, at = { 0x00, 0x20, 0x00 };
    const struct { Data at, bytes; IOReturn result; } cases[] = {
        { { 0x00, 0x20, 0x00 }, {}, kIOReturnInvalid },                          // zeros without end
        { { 0x00, 0x00, 0x00 }, {}, kIOReturnInvalid },                          // nowhere
        { { 0xff, 0xff, 0xff }, {}, kIOReturnInvalid },
        { { 0xfe, 0x7f, 0x01 }, { 0x80, 0x10 }, kIOReturnInvalid },              // goes past the end
        { at, { 0xff }, kIOReturnUnsupported },                               // says nothing
        { at, { 0x20, 2, 0xd0, 0x02, 0xff }, kIOReturnUnsupported },          // too short to name a maker
        { at, maker + Data{ 0xff }, kIOReturnSuccess },
        { at, Data{ 0, 0, 0x91, 3, 0xff, 0xff, 0xff, 0, 0x15, 0 } + maker + Data{ 0x81, 0xff }, kIOReturnSuccess }, // entries that nobody knows, and the other way to end
    };
    for (const auto &c : cases) {
        Rig rig;
        rig.board.put(0x09, c.at);
        rig.board.put(uint32_t(c.at[0] | c.at[1] << 8 | c.at[2] << 16), c.bytes);
        logged.clear();
        CHECK(rig.identify() == c.result);
        CHECK(logged.size() == (c.result == kIOReturnSuccess ? 0 : 1));
    }
    for (const uint32_t function : { 1u, 2u }) { // it cannot take our blocks
        Rig rig;
        rig.board.put(0x1000 + 0x100 * function + 2 + 12, { 32, 0 });
        CHECK(rig.identify() == kIOReturnUnsupported && wasLogged("cannot take blocks of"));
    }
}

#pragma mark - The chip's inside

static void stopProcessor(Rig &rig)
{
    CoreTable cores;
    OK(findCores(rig.chip.backplane, cores));
    OK(stopCores(rig.chip.backplane, cores.arm, cores.radio));
}

TEST(the_window_moves)
{
    Rig rig;
    OK(rig.identify());
    stopProcessor(rig);
    Backplane &inside = rig.chip.backplane;
    const uint32_t cases[][2] = { { 0x18000004, 1 }, { 0x198000, 0x12345678 }, { 0x19fffc, 2 }, { 0x1a0000, 3 }, { 0x18102400, 4 } };
    for (const auto &[address, value] : cases) {
        OK(inside.write(address, value));
    }
    for (const auto &[address, value] : cases) {
        uint32_t got = 0;
        OK(inside.read(address, got));
        CHECK(got == value && rig.board.chip.read(address) == value);
    }
    uint32_t got;
    const unsigned moves = rig.board.windowMoves;
    OK(inside.read(0x18102408, got)); // in the window already
    CHECK(rig.board.windowMoves == moves);
    CHECK(inside.read(0x18000002, got) == kIOReturnBadArgument);
}

TEST(memory_is_copied_over_window_edges)
{
    Rig rig;
    OK(rig.identify());
    stopProcessor(rig);
    Backplane &inside = rig.chip.backplane;
    const Data data = noise(0x9003);
    Data scratch(1000);
    for (const uint32_t start : { Chip::kRAM + 0x7fc4, Chip::kRAM + 0x7ffc, Chip::kRAM + 4 }) {
        OK(inside.copyIn(start, data.data(), data.size()));
        CHECK(rig.board.chip.ram(start, data.size()) == data);
        CHECK(rig.board.chip.ram(start + 0x9000, 4)[3] == 0); // the last word is filled up
        OK(inside.verify(start, data.data(), data.size(), scratch.data(), scratch.size()));
        rig.board.chip.poke(start + 0x9000, ~load32(rig.board.chip.ram(start + 0x9000, 4).data()));
        logged.clear();
        CHECK(inside.verify(start, data.data(), data.size(), scratch.data(), scratch.size()) == kIOReturnDeviceError);
        char where[32];
        snprintf(where, sizeof(where), "at 0x%08x, not", start + 0x9000);
        CHECK(wasLogged(where));
    }
    CHECK(inside.copyIn(Chip::kRAM + 2, data.data(), 4) == kIOReturnBadArgument);
    CHECK(inside.copyIn(UINT32_MAX - 3, data.data(), 8) == kIOReturnBadArgument);
    CHECK(inside.copyOut(Chip::kRAM, scratch.data(), 5) == kIOReturnBadArgument);
}

TEST(a_function_that_is_off_refuses)
{
    Rig rig;
    OK(rig.identify());
    uint8_t byte, data[64];
    CHECK(rig.chip.host.readByte(2, 0, byte) == kIOReturnDeviceError);
    CHECK(rig.chip.host.read(2, 0, false, 512, data, sizeof(data)) == kIOReturnDeviceError);
    OK(rig.chip.host.readByte(0, 0x13, byte)); // the host works on after it
}

TEST(the_cores_are_found)
{
    Rig rig;
    OK(rig.identify());
    CoreTable cores;
    OK(findCores(rig.chip.backplane, cores));
    const auto is = [](const Core &c, uint32_t base, uint32_t wrapper, uint8_t revision) {
        return c.base == base && c.wrapper == wrapper && c.revision == revision;
    };
    CHECK(is(cores.arm, 0x18002000, 0x18102000, 10));
    CHECK(is(cores.sdio, 0x18005000, 0x18105000, 21));
    CHECK(is(cores.radio, 0x18001000, 0x18101000, 50));
}

TEST(a_bad_table_of_cores_is_an_error)
{
    const auto region = [](uint32_t base, uint32_t type) { return base | type << 6 | 5; };
    const auto core = [](uint32_t part, uint32_t revision) { return std::vector<uint32_t>{ 0x4bfu << 20 | part << 8 | 1, revision << 24 | 0x211 }; };
    const auto whole = [&](uint32_t part, uint32_t revision, uint32_t base) {
        std::vector<uint32_t> all = core(part, revision);
        all.insert(all.end(), { 0x103, region(base, 0), region(base + 0x100000, 3) });
        return all;
    };
    const auto find = [&](std::vector<uint32_t> table, CoreTable *found = nullptr) {
        Rig rig;
        OK(rig.identify());
        rig.board.chip.setTable(std::move(table));
        CoreTable cores;
        logged.clear();
        const IOReturn result = findCores(rig.chip.backplane, cores);
        CHECK(logged.size() == (result == kIOReturnSuccess ? 0 : 1));
        if (found != nullptr) {
            found->arm = cores.arm, found->powerUnit = cores.powerUnit;
        }
        return result;
    };
    const std::vector<uint32_t> arm = whole(0x83e, 10, 0x18002000), sdio = whole(0x829, 21, 0x18005000), radio = whole(0x812, 50, 0x18001000), end = { 0xf };
    const auto all = [](std::initializer_list<std::vector<uint32_t>> parts) {
        std::vector<uint32_t> table;
        for (const auto &part : parts) {
            table.insert(table.end(), part.begin(), part.end());
        }
        return table;
    };
    Rig rig;
    CoreTable found;
    CHECK(find(all({ arm, sdio, radio, end }), &found) == kIOReturnSuccess && found.arm.wrapper == 0x18102000 && found.powerUnit == 0); // no power unit of its own is fine
    CHECK(find(all({ arm, sdio, radio })) == kIOReturnInvalid); // without an end
    CHECK(find({ 0 }) == kIOReturnInvalid && find({ 0xffffffff }) == kIOReturnInvalid);
    CHECK(find(end) == kIOReturnNotFound && find(all({ arm, sdio, end })) == kIOReturnNotFound);
    CHECK(find(all({ arm, sdio, { radio[0] }, end })) == kIOReturnInvalid); // half a description
    CHECK(find(all({ arm, sdio, { radio[0], radio[1], radio[2], radio[3] }, end })) == kIOReturnNotFound); // without a wrapper
}

#pragma mark - The firmware

TEST(the_firmware_starts_and_takes_a_command)
{
    Rig rig;
    OK(rig.load(noise(200001))); // not a whole number of words, and over several windows
    CHECK(rig.chip.memoryEnd() == 0x00260000);
    CHECK(rig.board.chip.ram(Chip::kRAM, rig.code.size()) == rig.code);
    OK(command(rig));
    CHECK(rig.board.chip.variables["bus:txglom"] == Data(4));
    auto &f1 = rig.board.function1;
    CHECK(f1[0x10008] == 0x60 && f1[0x10009] == 0x10 && f1[0x1001d] == 0xd0);
    CHECK(f1[0x1001f] == 1 && f1[0x1000e] == 0x12); // awake, with the fast clock
    CHECK(rig.board.chip.mailsTaken == 1);
    CHECK(logged.empty());
}

TEST(a_start_can_end_with_linuxs_settings_for_sleep)
{
    for (const bool wanted : { false, true }) {
        for (const uint32_t control : { 0xfffffffbu, 0x4u }) {
            Rig rig;
            logged.clear();
            rig.chip.letsSleep = wanted;
            rig.board.chip.write(0x18012654, control, 0); // the power unit is a core of its own there
            rig.board.chip.write(0x18000654, ~control, 0);
            rig.board.function1[0x1001e] = 0x81;
            OK(rig.load(noise(4096)));
            const bool set = wanted && control == 4;
            CHECK(rig.board.chip.read(0x18012650) == (wanted ? 3 : rig.board.chip.read(0x18012660)) && rig.board.chip.read(0x18012654) == control);
            CHECK(rig.board.function1[0x1001e] == (set ? 0x83 : 0x81) && rig.board.function1[0x1000e] == (set ? 0x02 : 0x12));
            CHECK(rig.board.common(0xf0) == (set ? 6 : 0));
            CHECK(wasLogged("saves its state, may sleep: power unit 0xdeadbeef, control 3 0x00000004, wake-up control had 0x81") == set);
            CHECK(wasLogged("does not save its state, stays awake: power unit 0xdeadbeef, control 3 0xfffffffb") == (wanted && !set) && logged.empty() == !wanted);
            OK(command(rig)); // and it works on
        }
    }
}

TEST(the_settings_lie_at_the_memorys_end)
{
    Rig rig;
    OK(rig.load(noise(64)));
    const Data packed = bytes(std::string("NVRAMRev=$Rev$\0boardrev=0x1 \0macaddr=02:00:5e:10:9f:fe\0", 55) + '\0'); // 56 bytes: 14 words
    CHECK(rig.board.chip.ram(Chip::kRAM + Chip::kRAMBytes - 60, 56) == packed);
    uint8_t out[100];
    size_t length;
    OK(packSettings(rig.settings.data(), rig.settings.size(), kAddress, out, sizeof(out), length));
    CHECK(length == 60 && load32(out + 56) == 0xfff1000e);
}

TEST(settings_are_packed_or_refused)
{
    const auto pack = [](const std::string &text, const uint8_t *address = nullptr) {
        uint8_t out[64];
        size_t length = 0;
        const IOReturn result = packSettings(reinterpret_cast<const uint8_t *>(text.data()), text.size(), address, out, sizeof(out), length);
        return result == kIOReturnSuccess ? std::string(out, out + length) : "error " + std::to_string(unsigned(result));
    };
    using namespace std::string_literals;
    const std::string invalid = "error " + std::to_string(unsigned(kIOReturnInvalid)), full = "error " + std::to_string(unsigned(kIOReturnNoSpace));
    CHECK(pack("a=1") == "a=1\0boardrev=0xff\0\0\0\x05\0\xfa\xff"s);
    CHECK(pack("macaddr=1\nboardrev=2") == "macaddr=1\0boardrev=2\0\0\0\0\x06\0\xf9\xff"s);
    for (const char *bad : { "", "# only\n", "a b=1", "devpath0=pcie/1/4/\n0:a=1", "pcie/1/4/a=1", "RAW1=1" }) {
        CHECK(pack(bad) == invalid);
    }
    CHECK(pack("a=" + std::string(80, '1')) == full);
    CHECK(pack("a=12345678901234567890", kAddress) == full); // by the address alone
}

/// Every form of line that a board's file has. What must come of it is written out here, byte by byte.
TEST(each_setting_reaches_the_memory_whole)
{
    using namespace std::string_literals;
    const std::string text = "# made up, with each form of line that a board's file has\r\n"
                             "NVRAMRev=$Rev: 12 $\r\n"
                             "\r\n"
                             "  \t sromrev=11\n"
                             "boardrev=0x1abc   \r\n"
                             "macaddr=02:00:00:00:00:01\r\n"
                             "pa2ga0=-111,2222,-333\r\n"
                             "pdoffset=0xf,-3,+7,0XAb\n"
                             "rxgains=3, 4,5\t# a comment, with a comma\n"
                             "ccode=ALL # another=1\r\n"
                             "   \r\n"
                             "#muxenab=0x10\n"
                             "regrev=\r\n"
                             "swctrl=0x4=0x8,1\n"
                             "RAW1=80 02\n"
                             "last=-1,2"; // and no end of its line
    const std::string packed = "NVRAMRev=$Rev: 12 $\0"      // 20 bytes
                               "sromrev=11\0"               // 31
                               "boardrev=0x1abc   \0"       // 50
                               "pa2ga0=-111,2222,-333\0"    // 72
                               "pdoffset=0xf,-3,+7,0XAb\0"  // 96
                               "rxgains=3, 4,5\0"           // 111
                               "ccode=ALL \0"               // 122
                               "regrev=\0"                  // 130
                               "swctrl=0x4=0x8,1\0"         // 147
                               "last=-1,2\0"                // 157
                               "macaddr=02:00:5e:10:9f:fe\0" // 183
                               "\0"s;                       // 184: 46 words
    uint8_t out[256];
    size_t length = 0;
    OK(packSettings(reinterpret_cast<const uint8_t *>(text.data()), text.size(), kAddress, out, sizeof(out), length));
    CHECK(std::string(out, out + length) == packed + "\x2e\0\xd1\xff"s);
    Rig rig;
    rig.settings = bytes(text);
    OK(rig.load(noise(64)));
    CHECK(rig.board.chip.ram(Chip::kRAM + Chip::kRAMBytes - 4 - 184, 184) == bytes(packed));
}

TEST(a_firmware_that_does_not_load_says_why)
{
    const struct { Fault fault; IOReturn result; const char *line; } cases[] = {
        { Fault::noRadio, kIOReturnNotFound, "the chip's table of cores is not enough: ARM there, SDIO there, radio not listed" },
        { Fault::endlessTable, kIOReturnInvalid, "table of cores at 0x18109000 makes no sense at word 1024: it has no end" },
        { Fault::armStaysInReset, kIOReturnNotResponding, "processor does not come out of reset" },
        { Fault::badMemory, kIOReturnDeviceError, "at 0x001aa342, not" },
        { Fault::firmwareDead, kIOReturnNotReady, "no clock within 1000 ms, asked with 0x10" },
        { Fault::packetsDead, kIOReturnNotReady, "function 2 of the SDIO card does not get ready" },
    };
    for (const auto &c : cases) {
        Rig rig(c.fault);
        CHECK(rig.load(noise(100000)) == c.result);
        CHECK(logged.size() == 1 && wasLogged(c.line));
    }
    for (const size_t size : { size_t(0), size_t(3), size_t(Chip::kRAMBytes - 59), size_t(2 * Chip::kRAMBytes) }) {
        Rig rig;
        CHECK(rig.load(noise(size)) == kIOReturnNoSpace);
    }
    Rig rig;
    OK(rig.load(noise(Chip::kRAMBytes - 60))); // just fits
}

TEST(a_firmware_that_does_not_answer_says_why)
{
    const struct { Fault fault; IOReturn result; const char *line; } cases[] = {
        { Fault::otherProtocol, kIOReturnUnsupportedMode, "speaks version 3 of SDPCM instead of 4 (mailbox 0x00030008)" },
        { Fault::silent, kIOReturnNotResponding, "no answer to the setting bus:txglom" },
        { Fault::halts, kIOReturnOffline, "has stopped (mailbox 0x00040010)" },
        { Fault::brokenFrame, kIOReturnSuccess, "no frame: " }, // only that frame is lost
        { Fault::longFrame, kIOReturnSuccess, nullptr },
    };
    for (const auto &c : cases) {
        Rig rig(c.fault);
        OK(rig.load(noise(4096)));
        CHECK(command(rig) == c.result);
        CHECK(c.line == nullptr ? logged.empty() : logged.size() == 1 && wasLogged(c.line));
        if (c.fault == Fault::halts) { // the port asks for the reason
            rig.chip.tellStop(false);
            CHECK(logged.size() == 2 && wasLogged("does not say why it stopped"));
        }
        if (c.result == kIOReturnSuccess) {
            OK(command(rig));
        }
    }
}

TEST(many_commands_of_all_sizes)
{
    Rig rig;
    OK(rig.load(noise(4096)));
    Sdpcm &sdpcm = rig.chip.sdpcm;
    const Data data = noise(3000);
    // Over the 256 numbers of the frames, and from one write to several blocks
    for (size_t i = 0; i < 600; i++) {
        const size_t size = i * 37 % 1492; // 1518 with the header and the name: the most that the driver sends
        OK(sdpcm.set("bus:txglom", &data[i], size));
        CHECK(rig.board.chip.variables["bus:txglom"] == Data(&data[i], &data[i] + size));
    }
    CHECK(sdpcm.set("nothing", data.data(), 1) == kIOReturnUnsupported);
    CHECK(sdpcm.set("bus:txglom", data.data(), 1492) == kIOReturnBadArgument); // the chip would never answer, and data are not cut
    CHECK(sdpcm.set("bus:txglom", data.data(), 2048) == kIOReturnBadArgument);
    CHECK(sdpcm.set(std::string(3000, 'a').c_str(), nullptr, 0) == kIOReturnBadArgument);
    CHECK(rig.board.chip.commands == 601);
}

TEST(a_firmware_that_stopped_says_where)
{
    Rig rig;
    rig.chip.tellStop(true); // nothing was started
    CHECK(logged.empty());
    OK(rig.load(noise(4096)));
    Chip &chip = rig.board.chip;
    const uint32_t end = rig.chip.memoryEnd(), shared = load32(chip.ram(end - 4, 4).data()), trap = 0x1c0000, text = 0x1c0100;
    const auto stop = [&](uint32_t flags, bool all) {
        chip.poke(shared, flags);
        logged.clear();
        rig.chip.tellStop(all);
        return logged.size();
    };
    chip.poke(shared + 4, trap);
    for (uint32_t i = 0; i < 20; i++) {
        chip.poke(trap + 4 * i, 0xa0000000 + i);
    }
    CHECK(stop(0x403, false) == 2 && wasLogged("the firmware's trap: type 0xa0000000 at 0xa0000001") && wasLogged("pc 0xa0000013 lr 0xa0000012 sp 0xa0000011 cpsr 0xa0000002 spsr 0xa0000003") && !wasLogged("a0000004"));
    CHECK(stop(0x403, true) > 2 && wasLogged("r0 0xa0000004 r1 0xa0000005") && wasLogged("r12 0xa0000010") && wasLogged("56789abcdef0123")); // its own log too
    const char words[] = "xy" "wlc->join != 0\0" "wlc_\x01sae.c\0"; // neither begins at a whole word
    for (uint32_t i = 0; i < sizeof(words); i += 4) {
        uint32_t word = 0;
        memcpy(&word, words + i, std::min<size_t>(4, sizeof(words) - i));
        chip.poke(text + i, word);
    }
    chip.poke(shared + 8, text + 2), chip.poke(shared + 12, text + 17), chip.poke(shared + 16, 1234);
    CHECK(stop(0x303, false) == 1 && wasLogged("the firmware found wrong: wlc_?sae.c, line 1234: wlc->join != 0"));
    CHECK(stop(0x703, false) == 3 && stop(0x103, false) == 1 && wasLogged("does not say why it stopped (flags 0x00000103)"));
    for (uint32_t i = 0; i < 100; i += 4) { // a text without an end
        chip.poke(text + i, 0x61616161);
    }
    CHECK(stop(0x303, false) == 1 && wasLogged(std::string(64, 'a')) && !wasLogged(std::string(65, 'a')));
    for (const uint32_t bad : { 0u, 4u, trap + 1, end - 76, end, 0xfffffffcu }) { // nowhere, or not whole
        chip.poke(shared + 4, bad), chip.poke(shared + 8, bad), chip.poke(shared + 12, bad);
        stop(0x703, false);
        CHECK(!wasLogged("firmware's trap") && wasLogged("found wrong"));
    }
    chip.poke(end - 4, 0xffe5001a);
    CHECK(stop(0x403, false) == 2 && wasLogged("why it stopped cannot be read"));
}

TEST(the_firmwares_log_is_read_in_order)
{
    Rig rig;
    rig.chip.tellConsole(); // nothing was started: nothing is read, and nothing said
    CHECK(logged.empty());
    OK(rig.load(noise(4096)));
    rig.chip.tellConsole();
    std::string whole;
    for (const std::string &line : logged) {
        CHECK(line.rfind("chip: ", 0) == 0);
        whole += line.substr(6);
    }
    CHECK(whole.size() == 4096 - 64 - 2 && whole.rfind("56789abcdef0123", 0) == 0);
    CHECK(whole.substr(whole.size() - 6) == "cdeend");
    rig.board.chip.poke(rig.chip.memoryEnd() - 4, 0xffe5001a); // the settings' length: the firmware never ran
    logged.clear();
    rig.chip.tellConsole();
    CHECK(wasLogged("cannot be read"));
}

TEST(the_boards_own_files_load)
{
    const char *folder = getenv("CYW43455_FILES");
    if (folder == nullptr) {
        throw Skipped{ "it needs CYW43455_FILES" };
    }
    const auto read = [&](const char *end) {
        std::ifstream in(std::string(folder) + "/brcmfmac43455-sdio." + end, std::ios::binary);
        CHECK(in.good());
        return Data(std::istreambuf_iterator<char>(in), {});
    };
    Rig rig;
    rig.settings = read("txt");
    const Data code = read("bin");
    OK(rig.load(code));
    OK(command(rig));
    const Data loaded = rig.board.chip.ram(Chip::kRAM, 0x60000); // what the model's firmware shares lies further up
    CHECK(std::equal(loaded.begin(), loaded.end(), code.begin()));
    // Its settings, read once more in another way: a file that has more in its lines than each_setting_reaches_the_memory_whole knows shows here
    std::istringstream text(std::string(rig.settings.begin(), rig.settings.end()));
    std::string settings;
    for (std::string line; std::getline(text, line);) {
        line = line.substr(0, line.find_first_of("#\r"));
        line.erase(0, line.find_first_not_of(" \t"));
        if (!line.empty() && line.rfind("macaddr=", 0) != 0) {
            settings += line + '\0';
        }
    }
    settings += std::string("macaddr=02:00:5e:10:9f:fe") + '\0';
    settings.resize((settings.size() + 4) / 4 * 4); // at least one more zero
    CHECK(rig.board.chip.ram(uint32_t(Chip::kRAM + Chip::kRAMBytes - 4 - settings.size()), settings.size()) == bytes(settings));
}

int main(int count, char **arguments)
{
    unsigned failed = 0, ran = 0, skipped = 0, number = 0, part = 0, parts = 1; // TEST_PART=2/4: the third of four parts, for runs side by side
    if (const char *which = getenv("TEST_PART"); which != nullptr && (sscanf(which, "%u/%u", &part, &parts) != 2 || part >= parts)) {
        printf("FAILED: TEST_PART is %s\n", which);
        return 1;
    }
    for (const Test &test : tests()) {
        if (number++ % parts != part) {
            continue;
        }
        if (count > 1 && std::string(test.name).find(arguments[1]) == std::string::npos) {
            continue;
        }
        try {
            test.run();
            ran++;
            printf("ok      %s\n", test.name);
        } catch (const Skipped &e) {
            skipped++;
            printf("skipped %s: %s\n", test.name, e.why);
        } catch (const std::exception &e) {
            ran++;
            failed++;
            printf("FAILED  %s: %s\n", test.name, e.what());
            for (const std::string &line : logged) {
                printf("        %s\n", line.c_str());
            }
        }
    }
    printf("%u tests, %u failed", ran, failed);
    if (skipped != 0) {
        printf(", %u skipped", skipped);
    }
    printf("\n");
    return failed != 0 || ran == 0;
}
