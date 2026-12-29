// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  AppleBCMWLANBusInterfaceSDIO.cpp
//  InfineonCYW43455
//

#include "AppleBCMWLANBusInterfaceSDIO.hpp"
#include "FirmwareStore.hpp"
#include "IOImageLoaderDatastore.hpp"
#include "Skywalk.hpp"

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <pexpert/pexpert.h>
#include <sys/sysctl.h>
#include <sys/random.h>
#include <kern/clock.h>
#include <libkern/OSAtomic.h>

#define super AppleBCMWLANBusInterface
OSDefineMetaClassAndStructors(AppleBCMWLANBusInterfaceSDIO, AppleBCMWLANBusInterface)
OSDefineMetaClassAndStructors(InfineonCYW43455Completions, IOEventSource)

// What the core calls, with cywlog=all: the first three calls of each method
#define TRACE(format, ...)                                                                    \
    do {                                                                                      \
        static volatile SInt32 calls;                                                         \
        if (gJournal.everything() && OSIncrementAtomic(&calls) < 3) {                             \
            PiDetail("bus %s" format, __func__, ##__VA_ARGS__);                               \
        }                                                                                     \
    } while (0)

/// A single one for all, as the sysctl that switches it is: `sudo sysctl debug.cyw43455_log=1`, or the boot argument cywlog=all; 2 or cywlog=sets.
static cyw::Journal gJournal;
SYSCTL_INT(_debug, OID_AUTO, cyw43455_log, CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, const_cast<int *>(&gJournal.all), 0,
    "1: a line for each packet, event and command of the CYW43455, so that Wi-Fi hardly moves. 2: only for each command that sets something");

/// How frames cross the bus (SDIOPort::Way), to compare the ways in one start: `sudo sysctl debug.cyw43455_ways=7`. The boot argument cywways sets it for the start.
static constexpr int kUsualWay = cyw::SDIOPort::byDMA | cyw::SDIOPort::sleepsLong | cyw::SDIOPort::inBundles | cyw::SDIOPort::sleepsAlways;
static volatile int gWays = kUsualWay;
static constexpr int kAllWays = cyw::SDIOPort::byDMA | cyw::SDIOPort::sleepsLong | cyw::SDIOPort::inBundles | cyw::SDIOPort::sleepsAlways;
/// 0 to 15 in digits; -1: anything else.
static constexpr int waysOf(const char *text)
{
    int ways = 0;
    const char *at = text;
    for (; *at >= '0' && *at <= '9' && ways <= kAllWays; at++) {
        ways = 10 * ways + *at - '0';
    }
    return at != text && *at == 0 && ways <= kAllWays ? ways : -1;
}
static_assert(waysOf("0") == 0 && waysOf("7") == 7 && waysOf("15") == 15);
static_assert(waysOf("") == -1 && waysOf("16") == -1 && waysOf("7x") == -1 && waysOf("-2") == -1 && waysOf("99999999999") == -1);
SYSCTL_INT(_debug, OID_AUTO, cyw43455_ways, CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, const_cast<int *>(&gWays), 0,
    "the CYW43455's frames, a sum: 1: by DMA. 2: the processor sleeps while a bundle moves. 4: several frames in one bundle. 8: it sleeps for single frames too");

/// Whether packets keep their class on the air, to compare both in one start. The boot argument cywwmm sets it for the start.
static volatile int gClasses = 0;
SYSCTL_INT(_debug, OID_AUTO, cyw43455_wmm, CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, const_cast<int *>(&gClasses), 0,
    "1: the CYW43455 sends voice, video and background traffic in Wi-Fi's own classes. 0: all packets in the usual one");

/// How the chip shares its antenna with its Bluetooth half (Exchange::sharing), to compare in one start. Off as delivered: the chip is not told.
static volatile int gSharing = -1;
SYSCTL_INT(_debug, OID_AUTO, cyw43455_btc, CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, const_cast<int *>(&gSharing), 0,
    "the CYW43455's btc_mode: 0: Wi-Fi on 2.4 GHz pays no heed to Bluetooth. 1: as usual. -1: the chip is not told");

/// Whether the chip stays awake on 2.4 GHz (Exchange::awake), to compare in one start. Off as delivered: it dozes as macOS orders.
static volatile int gAwake = 0;
SYSCTL_INT(_debug, OID_AUTO, cyw43455_awake, CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, const_cast<int *>(&gAwake), 0,
    "1: the CYW43455 stays awake on 2.4 GHz. 2: only while next to nothing is sent. 0: it dozes as macOS orders");

/// Whether the chip is asked each 10 s how warm it is (Exchange::feelsWarmth); among the counters. Off as delivered.
static volatile int gWarmth = 0;
SYSCTL_INT(_debug, OID_AUTO, cyw43455_warmth, CTLFLAG_RW | CTLFLAG_KERN | CTLFLAG_LOCKED, const_cast<int *>(&gWarmth), 0,
    "1: the CYW43455 is asked each 10 s how warm it is. 0: it is not");

static bool bluetoothHasItsDriver();

static constexpr char kRestart[] = "RestartAfter2GHz", kRestartNow[] = "RestartNow"; // FreshStart.hpp

// Boot arguments are read as text (PE_parse_boot_arg_str): PE_parse_boot_argn gives `=1` as a number, and no comparison with "1" is ever true.

bool AppleBCMWLANBusInterfaceSDIO::start(IOService *provider)
{
    PiLogStart();
    char value[8] = {};
    if (PE_parse_boot_arg_str("cywlog", value, sizeof(value))) {
        gJournal.all = strcmp(value, "all") == 0 ? 1 : strcmp(value, "sets") == 0 ? cyw::Journal::kSets : 0;
    }
    TRACE(" begins");
    firmware_store::read(provider); // without files the core still starts, and says what it misses
    _workQueue = IO80211WorkQueue::workQueue();
    if (_workQueue == nullptr) {
        return false;
    }
    const bool started = super::start(provider);
    TRACE(": %d", started);
    // As Apple's PCIe bus does in its deferredStart(): a fault reporter on the logger's stream, and IO80211Family's wrapper for the core
    _faults = started ? CCFaultReporter::withStreamWorkloop(getCCLogs().faults, _workQueue) : nullptr;
    _faultsForCore = _faults != nullptr ? IO80211FaultReporter::allocWithParams(_faults) : nullptr;
    TRACE(": fault reporters %d %d", _faults != nullptr, _faultsForCore != nullptr);
    if (_faultsForCore != nullptr) {
        setFaultReporter(_faults);
        setIO80211FaultReporter(_faultsForCore);
    }
    if (started && (_faultsForCore == nullptr || !allocateCommandPath())) { // without the reporters the core panics in its own start
        PiError("no memory for the way between macOS and the chip");
        super::stop(provider);
        return false;
    }
    if (started) {
        configureModel(provider);
        if (!_modelled && !findChip(provider)) {
            super::stop(provider);
            return false;
        }
        makeInterrupt(provider);
        sysctl_register_oid(&sysctl__debug_cyw43455_log);
        sysctl_register_oid(&sysctl__debug_cyw43455_ways);
        sysctl_register_oid(&sysctl__debug_cyw43455_wmm);
        sysctl_register_oid(&sysctl__debug_cyw43455_btc);
        sysctl_register_oid(&sysctl__debug_cyw43455_awake);
        sysctl_register_oid(&sysctl__debug_cyw43455_warmth);
        _switched = true;
        publishRestarts(true);
        joinPower(); // before the core comes: it is to hang below us
        registerService();
    }
    return started;
}

// Sizes as Apple's PCIe bus has them
static constexpr unsigned kCommandQueue = 128, kAnswerQueue = 512, kAnswerBuffers = 64, kAnswerSize = 2048, kEventPadding = 64;

bool AppleBCMWLANBusInterfaceSDIO::allocateCommandPath()
{
    _commands = AppleBCMWLANCommandQueue::withCapacity(kCommandQueue);
    _completed = AppleBCMWLANCommandQueue::withCapacity(kCommandQueue);
    _committed = AppleBCMWLANCommandQueue::withCapacity(kCommandQueue);
    _events = AppleBCMWLANObjectQueue::withCapacity(kAnswerQueue);
    _answers = AppleBCMWLANObjectQueue::withCapacity(kAnswerQueue);
    if (_commands == nullptr || _completed == nullptr || _committed == nullptr || _events == nullptr || _answers == nullptr) {
        return false;
    }
    setTxDescriptorCommandQueue(_commands);
    setTxCompletionDescriptorCommandQueue(_completed);
    setTxCommittedCommandDescriptorQueue(_committed);
    setRxDescriptorEventQueue(_events);
    setRxDescriptorCommandQueue(_answers);
    setTxDescriptorPacketactiveDataACs(0xffff);
    IO80211BufferPoolOptions options = {};
    options.count = kAnswerBuffers;
    options.size = kAnswerSize;
    options.name = "ctlRx";
    options.faults = getIO80211FaultReporter();
    options.direction = 1;
    _answerBuffers = IO80211BufferPool_withOptions(&options, false);
    options.name = "evtRx";
    _eventBuffers = IO80211BufferPool_withOptions(&options, false);
    _completions = InfineonCYW43455Completions::withBus(this);
    _timer = IOTimerEventSource::timerEventSource(this, OSMemberFunctionCast(IOTimerEventSource::Action, this,
        &AppleBCMWLANBusInterfaceSDIO::timeout));
    char test[16] = {}; // cywtest=nostandins: to see what the core does without them (it fails its start-up and reports a fault)
    _exchange.standIns = !(PE_parse_boot_arg_str("cywtest", test, sizeof(test)) && strcmp(test, "nostandins") == 0);
    _port.eventsAnywhere = PE_parse_boot_arg_str("cywevents", test, sizeof(test)) && strcmp(test, "any") == 0; // cywevents=any: events are taken from every channel of the bus, not only from their own
    // cywbt=0: the chip's Bluetooth half gets no power, not from here nor from its own driver, which reads this too
    _port.setPowersBluetooth(!(PE_parse_boot_arg_str("cywbt", test, sizeof(test)) && strcmp(test, "0") == 0) && !bluetoothHasItsDriver());
    _port.setDirect(true);
    gWays = kUsualWay;
    if (PE_parse_boot_arg_str("cywdma", test, sizeof(test))) { // 0: whole frames by hand, not by DMA; turns: every ten seconds the other way
        gWays = strcmp(test, "0") == 0 ? 0 : kUsualWay;
        _port.setDirect(gWays != 0);
        _port.setTurns(strcmp(test, "turns") == 0);
    }
    if (PE_parse_boot_arg_str("cywways", test, sizeof(test))) { // goes before cywdma
        if (const int ways = waysOf(test); ways >= 0) {
            gWays = ways;
        } else {
            PiError("cywways=%s is refused: only 0 to %d are known", test, kAllWays);
        }
    }
    PiBasic("frames cross the bus in way %d", gWays);
    if (PE_parse_boot_arg_str("cywpause", test, sizeof(test))) { // 1: packets wait while the chip asks for a pause; turns: every ten seconds the other way
        _port.setHeeds(strcmp(test, "1") == 0);
        _port.setHeedTurns(strcmp(test, "turns") == 0);
    }
    _port.setDoubleRate(!(PE_parse_boot_arg_str("cywddr", test, sizeof(test)) && strcmp(test, "0") == 0)); // cywddr=0: one edge and 3.3 V. Without a word the port goes back to that by itself if both edges fail
    // cywsr=1: a start ends with brcmfmac's settings for the chip's sleep (Backplane::allowSleep)
    _port.setEndsLikeLinux(PE_parse_boot_arg_str("cywsr", test, sizeof(test)) && strcmp(test, "1") == 0);
    _port.tellsAll = PE_parse_boot_arg_str("cywlast", test, sizeof(test)) && strcmp(test, "1") == 0; // cywlast=1: when the chip stops, its own log goes to ours. That may name networks: only for tests with a network of one's own
    _exchange.offerSAE = !(PE_parse_boot_arg_str("cywtest", test, sizeof(test)) && strcmp(test, "nosae") == 0); // WPA3
    _exchange.guardWhereOffered(PE_parse_boot_arg_str("cywpmf", test, sizeof(test)) && strcmp(test, "1") == 0); // cywpmf=1: a WPA2 network's management frames are protected also where it is only offered
    char country[8] = {}; // cywcountry=US: the country whose rules the radio follows, if the chip should not go by its own
    const bool named = PE_parse_boot_arg_str("cywcountry", country, sizeof(country));
    if (named && commands::takeCountry(_exchange.country, country)) {
        PiBasic("the country is to be %s", _exchange.country);
    } else {
        // Usual: the one that macOS finds out, by the networks around. Until then, and with cywcountry=chip for ever, the chip's own
        _exchange.macCountry = !named || strcmp(country, "chip") != 0;
        if (named && _exchange.macCountry && strcmp(country, "macos") != 0) {
            PiError("cywcountry names no country: it wants two letters, or chip. The radio follows the country that macOS finds out");
        }
    }
    if (PE_parse_boot_arg_str("cywburst", test, sizeof(test))) { // 0: the chip is not told to send several bundles in one turn; turns: every ten seconds the other way
        _exchange.bursts = strcmp(test, "0") == 0 ? cyw::Exchange::Bursts::untouched : strcmp(test, "turns") == 0 ? cyw::Exchange::Bursts::turns : cyw::Exchange::Bursts::on;
    }
    if (PE_parse_boot_arg_str("cywleave", test, sizeof(test))) { // 1: the link is ended at an access point's goodbye; silent: only if no handshake follows the chip's own change; lock: as 1, after roam_off 1; stand: roam_off 1 all the time; keep: as 1, and macOS's order to look for another one is kept from the chip; hold: only that
        _exchange.atGoodbye = strcmp(test, "1") == 0 ? cyw::Exchange::AtGoodbye::always : strcmp(test, "silent") == 0 ? cyw::Exchange::AtGoodbye::silent : strcmp(test, "lock") == 0 ? cyw::Exchange::AtGoodbye::locked : strcmp(test, "stand") == 0 ? cyw::Exchange::AtGoodbye::standing : strcmp(test, "keep") == 0 ? cyw::Exchange::AtGoodbye::withheld : strcmp(test, "hold") == 0 ? cyw::Exchange::AtGoodbye::held : cyw::Exchange::AtGoodbye::nothing;
    }
    _exchange.searchTests = PE_parse_boot_arg_str("cywtest", test, sizeof(test)) && strcmp(test, "searches") == 0;
    gClasses = PE_parse_boot_arg_str("cywwmm", test, sizeof(test)) && strcmp(test, "1") == 0; // cywwmm=1: voice, video and background go out as such. Off as delivered: on a Pi voice gained some 3 ms
    _platform.meetBluetooth();
    if (_answerBuffers == nullptr || _eventBuffers == nullptr || _completions == nullptr || _timer == nullptr) {
        return false;
    }
    return _workQueue->addEventSource(_completions) == kIOReturnSuccess && _workQueue->addEventSource(_timer) == kIOReturnSuccess;
}

/// BT_ON has one owner. With this node it is InfineonCYW43455Bluetooth, which switches it off and on whenever it starts that half: Wi-Fi would raise it in
/// the middle of that, or take the power from under it. By the node and not by the driver, which may come later or start anew at any time.
static bool bluetoothHasItsDriver()
{
    static const char kWanted[] = "brcm,bcm43455-bt";
    IORegistryIterator *nodes = IORegistryIterator::iterateOver(gIODTPlane, kIORegistryIterateRecursively);
    bool there = false;
    while (nodes != nullptr && !there) {
        while (IORegistryEntry *node = there ? nullptr : nodes->getNextObject()) {
            OSObject *value = node->copyProperty("compatible");
            const OSData *names = OSDynamicCast(OSData, value); // one after the other, each with its zero
            const char *list = names != nullptr ? static_cast<const char *>(names->getBytesNoCopy()) : nullptr;
            const size_t length = names != nullptr ? names->getLength() : 0;
            for (size_t at = 0; at + sizeof(kWanted) <= length && !there; at += strnlen(list + at, length - at) + 1) {
                there = memcmp(list + at, kWanted, sizeof(kWanted)) == 0;
            }
            OSSafeReleaseNULL(value);
        }
        if (nodes->isValid()) {
            break;
        }
        nodes->reset(); // the tree changed meanwhile
    }
    OSSafeReleaseNULL(nodes);
    if (there) {
        PiDetail("the Bluetooth half has a driver of its own: Wi-Fi leaves its power alone");
    }
    return there;
}

/// `text` in the first `length` bytes of `in`; the kernel does not export strnstr to kexts.
static const char *find(const char *in, size_t length, const char *text)
{
    const size_t size = strlen(text);
    for (size_t i = 0; i + size <= length; i++) {
        if (memcmp(in + i, text, size) == 0) {
            return in + i;
        }
    }
    return nullptr;
}

// The core's, not virtual: takes one interface's part of an event log's statistics
extern IOReturn AppleBCMWLANCore_parseIFStatsContainer(AppleBCMWLANCore *core, OSData *container) asm(
    "__ZN16AppleBCMWLANCore21parseIFStatsContainerEP6OSData");

/// The registers from the node, and the driver of the chip's lines. Nothing is written yet: the chip starts when the core brings its firmware.
bool AppleBCMWLANBusInterfaceSDIO::findChip(IOService *provider)
{
    _frames = static_cast<cyw::FrameBuffers *>(_platform.allocate(sizeof(*_frames)));
    if (_frames == nullptr) {
        return false;
    }
    _port.setBuffers(_frames);
    return _platform.map(provider);
}

// The model starts as slowly as the real chip, unless cywmodelstart=0. On a Pi 5, 2.0 s went from the chip's loss to the loaded firmware, and 2.6 s more until the core had set it
// up. macOS tries a refused join again after 0.4 s and then gives it up: a model that is back at once would hide faults that only the real delay shows.
static constexpr uint32_t kModelLoadMS = 2000, kModelSetUpMS = 2600;
static uint64_t modelSlowUntil;
static void modelPause()
{
    if (mach_absolute_time() < modelSlowUntil) {
        IOSleep(25);
    }
}

/// Our address from the node, and for the model a version line made from the banner in the firmware file.
void AppleBCMWLANBusInterfaceSDIO::configureModel(IOService *provider)
{
    OSData *given = OSDynamicCast(OSData, provider->getProperty("local-mac-address"));
    if (given != nullptr && given->getLength() == sizeof(_address)) {
        memcpy(_address, given->getBytesNoCopy(), sizeof(_address));
    }
    _modelled = provider->getProperty("chip-model") != nullptr;
    if (!_modelled) {
        return;
    }
    char version[160] = "wl0: version unknown";
    OSData *code = firmware_store::copy(firmware_store::code);
    if (code != nullptr) {
        const char *bytes = static_cast<const char *>(code->getBytesNoCopy());
        const size_t length = code->getLength();
        const char *found = find(bytes, length, "Version: ");
        if (found != nullptr) {
            found += 9;
            const size_t room = size_t(bytes + length - found);
            const size_t line = strnlen(found, room < 200 ? room : 200);
            const char *crc = find(found, line, " CRC:");
            const char *fwid = find(found, line, "FWID ");
            snprintf(version, sizeof(version), "wl0: version %.*s %.*s", int(crc != nullptr ? crc - found : 0), found,
                int(fwid != nullptr ? found + line - fwid : 0), fwid != nullptr ? fwid : "");
        }
        code->release();
    }
    _model.configure(_address, version);
    PiDetail("the chip is a model: %s", version);
    char value[8] = {};
    // cywdump=1: every setting goes to the log whole, keys too
    _modelPort.dump = PE_parse_boot_arg_str("cywdump", value, sizeof(value));
    if (!PE_parse_boot_arg_str("cywmodelstart", value, sizeof(value)) || strcmp(value, "0") != 0) {
        _modelPort.pause = modelPause;
    }
    static char except[512]; // cywrefuse=<names, or ->: ChipModel::refuseSets
    if (PE_parse_boot_arg_str("cywrefuse", except, sizeof(except))) {
        _model.refuseSets(except);
        PiDetail("the model refuses every set but %s", except);
    }
}

InfineonCYW43455Completions *InfineonCYW43455Completions::withBus(AppleBCMWLANBusInterfaceSDIO *bus)
{
    InfineonCYW43455Completions *source = OSTypeAlloc(InfineonCYW43455Completions);
    if (source != nullptr && !source->init(bus)) {
        OSSafeReleaseNULL(source);
    }
    return source;
}

void InfineonCYW43455Completions::signal()
{
    OSBitOrAtomic(1, &_pending);
    signalWorkAvailable();
}

bool InfineonCYW43455Completions::checkForWork()
{
    if (OSCompareAndSwap(1, 0, &_pending)) {
        static_cast<AppleBCMWLANBusInterfaceSDIO *>(owner)->reportCompleted();
    }
    return false;
}

/// As Apple's PCIe bus's reportCompleted(): completed commands first, then answers and events.
void AppleBCMWLANBusInterfaceSDIO::reportCompleted()
{
    giveCommitted();
    const bool called = OSBitAndAtomic(0, &_called) != 0;
    if (_due || called) {
        _due = false;
        if (const int ways = gWays; ways < 0 || ways > kAllWays) {
            PiError("debug.cyw43455_ways=%d is refused: only 0 to %d are known. It stays %d", ways, kAllWays, _ways);
            gWays = _ways;
        } else if (ways != _ways) {
            _ways = ways;
            PiBasic("frames cross the bus in way %d from now on", ways);
            _port.takeWay(ways);
            _exchange.bundles = (ways & cyw::SDIOPort::inBundles) != 0 ? cyw::Exchange::kUsualBundles : 0;
        }
        if (const int awake = gAwake; awake >= 0 && awake <= int(cyw::Exchange::Awake::pauses)) {
            _exchange.awake = cyw::Exchange::Awake(awake);
        } else {
            PiError("debug.cyw43455_awake=%d is refused: only 0 to 2 are known", awake);
            gAwake = int(_exchange.awake);
        }
        _exchange.feelsWarmth = gWarmth != 0;
        if (const int sharing = gSharing; sharing >= -1 && sharing <= cyw::Exchange::kMostSharing) {
            _exchange.sharing = sharing;
        } else {
            PiError("debug.cyw43455_btc=%d is refused: only -1 to %d are known", sharing, int(cyw::Exchange::kMostSharing));
            gSharing = _exchange.sharing;
        }
        const IOReturn result = _exchange.step(called);
        if (result != kIOReturnSuccess) {
            PiDetail("the chip is lost: %x", result); // the exchange has said it, if it is a fault
        }
        publishRestarts(false);
    }
    const bool completedSome = _completed->getSize() != 0;
    if (completedSome) {
        TxIODescriptor completed = getTxCompletionDescriptor();
        reportCompletedTxIOs(completed, 0);
    }
    if (_answers->getSize() != 0 || _events->getSize() != 0) {
        RxIODescriptor received = getRxDescriptor();
        enqueueRxIOs(received);
        logJoinState("after answers and events");
    }
    // Packets sent go back to macOS
    if (_skywalk != nullptr) {
        _skywalk->completeTransmitted();
    }
    // Commands that the core queued while one was answered wait for the bus to ask again: the core allows one at a time
    // (getMaxActiveCommandCount), and does not ask itself when one completes
    if (completedSome) {
        requestGated(reinterpret_cast<void *>(uintptr_t(1)), nullptr, nullptr, nullptr);
    }
    armTimer();
}

/// The timer's action runs on another thread than the work queue's, with its gate held. The core must never be called from there: in its
/// handling of events it asks whether it is on the work queue's thread, and if not sends its commands synchronously and sleeps for their
/// answers, which then could come only from this timer (a join stalled so for 2.5 s, until the core's watchdog reset the chip). So the
/// timer only says that it is time; reportCompleted(), on the work queue's thread, does the rest.
void AppleBCMWLANBusInterfaceSDIO::timeout(IOTimerEventSource *)
{
    _armed = 0;
    _due = true;
    _completions->signal();
}

/// Without the interrupt the chip is asked again and again. cywirq=0: it is left alone; cywirq=model: the model has one too.
void AppleBCMWLANBusInterfaceSDIO::makeInterrupt(IOService *provider)
{
    char wish[8] = {};
    const bool wished = PE_parse_boot_arg_str("cywirq", wish, sizeof(wish));
    if (_modelled) {
        if (wished && strcmp(wish, "model") == 0) {
            _modelCalls = IOTimerEventSource::timerEventSource(this, OSMemberFunctionCast(IOTimerEventSource::Action, this,
                &AppleBCMWLANBusInterfaceSDIO::askModel));
            _modelPort.canCall = _exchange.listens = _modelCalls != nullptr && _workQueue->addEventSource(_modelCalls) == kIOReturnSuccess;
            if (_exchange.listens) {
                _modelCalls->setTimeoutMS(1);
            }
        }
    } else if (!wished || strcmp(wish, "0") != 0) {
        _interrupt = IOFilterInterruptEventSource::filterInterruptEventSource(this,
            OSMemberFunctionCast(IOInterruptEventSource::Action, this, &AppleBCMWLANBusInterfaceSDIO::handleNothing),
            OSMemberFunctionCast(IOFilterInterruptEventSource::Filter, this, &AppleBCMWLANBusInterfaceSDIO::interruptOccurred), provider, 0);
        if (_interrupt != nullptr && _workQueue->addEventSource(_interrupt) == kIOReturnSuccess) {
            _interrupt->enable(); // nothing comes before the chip runs: the host holds it back until SDHost::allowInterrupt()
            _exchange.listens = true;
            _port.setMaySleep(true);
        } else {
            OSSafeReleaseNULL(_interrupt);
        }
    }
    PiDetail("%s", _exchange.listens ? "the chip calls by its interrupt" : "no interrupt: the chip is asked");
}

/// Not with the gate closed for long: an interrupt that runs is waited for.
void AppleBCMWLANBusInterfaceSDIO::removeInterrupt()
{
    if (_interrupt != nullptr) {
        _interrupt->disable();
        _workQueue->removeEventSource(_interrupt);
        OSSafeReleaseNULL(_interrupt);
    }
    if (_modelCalls != nullptr) {
        _modelCalls->cancelTimeout();
        _workQueue->removeEventSource(_modelCalls);
        OSSafeReleaseNULL(_modelCalls);
    }
}

/// In the interrupt itself: nothing here may wait or take a lock. It is a level, so the host holds it back until the chip was read empty.
bool AppleBCMWLANBusInterfaceSDIO::interruptOccurred(IOFilterInterruptEventSource *)
{
    if (cyw::SDHost::takeInterrupt(_platform)) {
        called();
    }
    return false; // the work queue's thread was told; the source has nothing to do itself
}

void AppleBCMWLANBusInterfaceSDIO::askModel(IOTimerEventSource *timer)
{
    if (_modelPort.calls()) {
        called();
    }
    timer->setTimeoutMS(1);
}

void AppleBCMWLANBusInterfaceSDIO::called()
{
    OSBitOrAtomic(1, &_called);
    _completions->signal();
}

/// The next look at the chip. A sooner one replaces a later one, never the other way round: a stream of commands would put it off for ever.
void AppleBCMWLANBusInterfaceSDIO::armTimer()
{
    const uint32_t pause = _due ? 0 : _exchange.pauseUS();
    if (pause != 0 && (_armed == 0 || pause < _armed)) {
        _armed = pause;
        _timer->setTimeoutUS(pause);
    }
}

/// Commands sent, reported as committed. Always before a command goes into the completed queue: the queues link commands by one field.
void AppleBCMWLANBusInterfaceSDIO::giveCommitted()
{
    if (_committed->getSize() != 0) {
        reportCommittedTxCommands();
    }
}

/// At a halt the core takes its commands back and uses them again: the bus must hold none, nor old answers and events.
void AppleBCMWLANBusInterfaceSDIO::dropAll()
{
    AppleBCMWLANCommandQueue *const commandQueues[] = { _commands, _committed, _completed };
    for (AppleBCMWLANCommandQueue *queue : commandQueues) {
        while (queue != nullptr && queue->lockDequeue() != nullptr) {
        }
    }
    AppleBCMWLANObjectQueue *const objectQueues[] = { _events, _answers };
    for (AppleBCMWLANObjectQueue *queue : objectQueues) {
        while (OSObject *object = queue != nullptr ? (queue->dequeue)() : nullptr) {
            static_cast<IO80211Buffer *>(object)->returnBuffer();
        }
    }
    _exchange.drop();
    _modelPort.reset();
}

/// A frame from macOS to the chip; on the work queue, as IOSkywalkFamily calls the transmit queues there. False: not now, the packet stays.
bool AppleBCMWLANBusInterfaceSDIO::sendFrame(OSObject *object, const uint8_t *frame, size_t length, uint8_t priority)
{
    auto *bus = static_cast<AppleBCMWLANBusInterfaceSDIO *>(object);
    const IOReturn result = bus->_exchange.transmit({ frame, length }, gClasses != 0 ? priority : 0);
    if (length >= 14 && gJournal.everything()) {
        PiDetail("frame out, %zu bytes, type %02x%02x: %x", length, frame[12], frame[13], result);
    }
    if (result == kIOReturnNoResources) {
        bus->armTimer(); // after the next look at the chip the queue is asked again. That comes soon: with nothing sent before it, only the net of 100 ms would be there
        return false;
    }
    bus->_completions->signal(); // the packet goes back to macOS
    return true;                 // with any other error it is lost, as in the air
}

/// With cywlog=all: the core's join adapter's state, which decides whether the system hears "connect complete" (Documents/Design.md):
/// at +1 a join waits for it, at +4 it was sent, at +5 SET_SSID asks for the BSS again, at +640 the join's status (0xffff: none yet).
/// Read from the core's instance variables (AppleBCMWLANCore +296, its join adapter at +5448, the adapter's state at +16), macOS 26.5 only.
void AppleBCMWLANBusInterfaceSDIO::logJoinState(const char *when)
{
    if (!gJournal.everything() || _core == nullptr) {
        return;
    }
    const uint8_t *ivars = *reinterpret_cast<uint8_t *const *>(reinterpret_cast<const uint8_t *>(_core) + 296);
    const uint8_t *adapter = ivars != nullptr ? *reinterpret_cast<uint8_t *const *>(ivars + 5448) : nullptr;
    const uint8_t *state = adapter != nullptr ? *reinterpret_cast<uint8_t *const *>(adapter + 16) : nullptr;
    if (state != nullptr) {
        uint16_t status;
        memcpy(&status, state + 640, 2);
        const uint32_t now = uint32_t(state[1] & 1) | uint32_t(state[4] & 1) << 1 | uint32_t(state[5] & 1) << 2 | uint32_t(status) << 8;
        if (now == _lastJoinState) {
            return; // only changes: it is read after every answer
        }
        _lastJoinState = now;
        PiDetail("join state %s: waits %u, sent %u, again %u, status %#x", when, state[1] & 1, state[4] & 1, state[5] & 1, status);
    }
}

/// An event for the core, into its event queue.
void AppleBCMWLANBusInterfaceSDIO::happened(cyw::Bytes frame)
{
    IO80211Buffer *event = _eventBuffers->getBuffer();
    if (event == nullptr || event->getCapacity() < frame.length) {
        PiError("no buffer for an event of %zu bytes: it is lost", frame.length);
        if (event != nullptr) {
            event->returnBuffer();
        }
        return;
    }
    uint32_t type = 0, status = 0;
    uint16_t flags = 0;
    if (commands::readEvent(frame.data, frame.length, type, status, flags)) {
        if (type == bcdc::kPskSup) {
            PiDetail("the handshake is done; the chip has the keys%s", _modelled && _model.keysInstalled() ? " (the model agrees)" : "");
        } else if (gJournal.event(type, status)) {
            PiDetail("event %u, status %u, flags %x, reason %u", type, status, flags, commands::eventReason(frame.data));
        }
    }
    uint8_t *bytes = static_cast<uint8_t *>(event->getBytesNoCopy());
    memcpy(bytes, frame.data, frame.length);
    // Zeros after the event, as SDIO's padding to its block size brings: the core reads an escan result's whole length from the network's
    // record on, 12 bytes past the event's end, and its copy of the event is only as long as the buffer
    const size_t left = event->getCapacity() - frame.length, padding = left < kEventPadding ? left : kEventPadding;
    memset(bytes + frame.length, 0, padding);
    event->setLength(frame.length + padding);
    (_events->enqueue)(event);
}

void AppleBCMWLANBusInterfaceSDIO::received(cyw::Bytes frame)
{
    if (frame.length >= 14 && gJournal.everything()) {
        PiDetail("frame in, %zu bytes, type %02x%02x", frame.length, frame.data[12], frame.data[13]);
    }
    if (_skywalk != nullptr && !_skywalk->receive(frame.data, frame.length)) {
        _untaken++; // lost, as in the air
    }
}

/// The chip's statistics to the core, which takes them from a newer firmware's event log: without the beacons counted there it believes after
/// 60 s that the access point is gone, and resets the chip.
void AppleBCMWLANBusInterfaceSDIO::counted(cyw::Bytes statistics)
{
    OSData *data = _core != nullptr ? OSData::withBytes(statistics.data, unsigned(statistics.length)) : nullptr;
    if (data != nullptr) {
        const IOReturn result = AppleBCMWLANCore_parseIFStatsContainer(_core, data);
        if (result != kIOReturnSuccess || gJournal.everything()) {
            PiDetail("statistics for the core: %x", result);
        }
        data->release();
    }
}

/// As Apple's PCIe bus's requestIOTxGated() for commands: the core moves what it has into our queue; each goes to the chip.
IOReturn AppleBCMWLANBusInterfaceSDIO::requestGated(void *type, void *, void *, void *)
{
    if ((uintptr_t(type) & 1) == 0) {
        return kIOReturnSuccess; // packets go through Skywalk.cpp
    }
    for (;;) {
        setTxDescriptorCommandioCount(8);
        setTxDescriptorPacketactiveDataACs(0xff);
        setTxDescriptorPacketioCount(0);
        TxIODescriptor descriptor = getTxDescriptor();
        dequeueTxIOs(descriptor);
        bool any = false;
        while (IOCommand *command = _commands->lockDequeue()) {
            any = true;
            auto *buffer = reinterpret_cast<AppleBCMWLANTxBuffer *>(command);
            const void *payload = buffer->getPayload(0);
            if (!_exchange.command(buffer, { static_cast<const uint8_t *>(payload), payload != nullptr ? size_t(buffer->getPayloadLength()) : 0 })) {
                panic("InfineonCYW43455: more commands than the core's queue holds");
            }
            // Committed, as Apple's PCIe bus reports it from its doorbell: later, in the completion pass, never inside the core's own call
            _committed->lockEnqueue(command);
        }
        if (!any) {
            break;
        }
    }
    _completions->signal();
    return kIOReturnSuccess;
}

void AppleBCMWLANBusInterfaceSDIO::noted(uint32_t command, bool set, const char *name, int32_t status, bool stoodIn)
{
    if (gJournal.command(command, set, name, status)) {
        PiDetail("command %u %s %s: %d%s", command, set ? "set" : "get", name, status, stoodIn ? ", stood in" : "");
    }
}

/// With cywlog=sets only: what one of the few harmless settings is set to, its first 32 bytes.
void AppleBCMWLANBusInterfaceSDIO::ordered(uint32_t command, const char *name, cyw::Bytes value)
{
    if (gJournal.all != cyw::Journal::kSets) {
        return;
    }
    char text[2 * 32 + 1] = "";
    for (size_t i = 0; i < value.length && i < 32; i++) {
        snprintf(text + 2 * i, 3, "%02x", unsigned(value.data[i]));
    }
    PiDetail("value %u %s = %s", command, name, text);
}

/// A command done: its answer (or none) to the core, at the end of this completion pass.
void AppleBCMWLANBusInterfaceSDIO::answered(void *token, cyw::Bytes bytes)
{
    auto *command = static_cast<AppleBCMWLANTxBuffer *>(token);
    IO80211Buffer *answer = bytes.length != 0 ? _answerBuffers->getBuffer() : nullptr;
    if (answer != nullptr && bytes.length > answer->getCapacity()) {
        answer->returnBuffer();
        answer = nullptr;
    }
    if (answer != nullptr) {
        memcpy(answer->getBytesNoCopy(), bytes.data, bytes.length);
        answer->setLength(bytes.length);
    }
    command->setStatus(answer != nullptr ? kIOReturnSuccess : kIOReturnNotResponding);
    _completed->lockEnqueue(reinterpret_cast<IOCommand *>(command));
    if (answer != nullptr) {
        (_answers->enqueue)(answer);
    }
}

bool AppleBCMWLANBusInterfaceSDIO::needWorkQueue()
{
    TRACE("");
    return false;
}

IO80211WorkQueue *AppleBCMWLANBusInterfaceSDIO::getWorkQueue() const
{
    TRACE("");
    return _workQueue;
}

void AppleBCMWLANBusInterfaceSDIO::free()
{
    // First whoever calls, then what is called. A pass that still runs may set the timer once more: without a work queue that does nothing, so it stays until the passes have ended
    if (_workQueue != nullptr) {
        removeInterrupt();
        if (_timer != nullptr) {
            _timer->cancelTimeout();
            _workQueue->removeEventSource(_timer);
        }
        if (_completions != nullptr) {
            _workQueue->removeEventSource(_completions);
        }
    }
    OSSafeReleaseNULL(_timer);
    OSSafeReleaseNULL(_completions);
    OSSafeReleaseNULL(_skywalk);
    _frames = nullptr;
    _platform.unmap(); // and the frames' memory
    OSSafeReleaseNULL(_answerBuffers);
    OSSafeReleaseNULL(_eventBuffers);
    OSSafeReleaseNULL(_commands);
    OSSafeReleaseNULL(_completed);
    OSSafeReleaseNULL(_committed);
    OSSafeReleaseNULL(_events);
    OSSafeReleaseNULL(_answers);
    OSSafeReleaseNULL(_faultsForCore); // the queues and pools above point to both
    OSSafeReleaseNULL(_faults);
    OSSafeReleaseNULL(_workQueue);
    super::free();
}

void AppleBCMWLANBusInterfaceSDIO::stop(IOService *provider)
{
    TRACE("");
    if (_switched) {
        sysctl_unregister_oid(&sysctl__debug_cyw43455_log);
        sysctl_unregister_oid(&sysctl__debug_cyw43455_ways);
        sysctl_unregister_oid(&sysctl__debug_cyw43455_wmm);
        sysctl_unregister_oid(&sysctl__debug_cyw43455_btc);
        sysctl_unregister_oid(&sysctl__debug_cyw43455_awake);
        sysctl_unregister_oid(&sysctl__debug_cyw43455_warmth);
        _switched = false;
    }
    if (_announcer != nullptr) {
        _announcer->remove();
        _announcer = nullptr;
    }
    if (_powered) {
        PMstop(); // waits for a change that is under way
        _powered = false;
    }
    if (_workQueue != nullptr) {
        halt(false);
        removeInterrupt();
    }
    super::stop(provider);
}

/// The sizes of the images that the loader brings, and a chip image for them; as Apple's PCIe bus does.
IOImageDescriptor *AppleBCMWLANBusInterfaceSDIO::allocateImageDescriptor(IOService const *, OSDictionary *dictionary) const
{
    auto *images = reinterpret_cast<IOImageLoaderImageDictionary *>(dictionary);
    unsigned long long sizes[4] = {};
    static const char *const types[4] = { "Firmware", "NVRAM", "Regulatory", "TxCap" };
    for (unsigned i = 0; i < 4; i++) {
        OSDictionary *image = IOImageLoaderImageDictionary::getAttributesFromUniqueAttribute(images, types[i]); // the other gives the name
        OSNumber *size = image != nullptr ? OSDynamicCast(OSNumber, IOImageLoaderImageDictionary::getAttribute(image, "imagesize")) : nullptr;
        sizes[i] = size != nullptr ? size->unsigned64BitValue() : 0;
    }
    TRACE("(%llu, %llu, %llu, %llu)", sizes[0], sizes[1], sizes[2], sizes[3]);
    if (sizes[0] == 0 || sizes[1] == 0) {
        return nullptr;
    }
    AppleBCMWLANChipImage *image = allocChipImage(sizes[0], sizes[1], sizes[2], sizes[3], 0, 0);
    return reinterpret_cast<IOImageDescriptor *>(image);
}

/// The firmware at 0, 1024 bytes of provisioning after it, then the NVRAM with 16 bytes more, then the rest; each aligned to 128, as Apple's PCIe
/// bus lays it out.
AppleBCMWLANChipImage *AppleBCMWLANBusInterfaceSDIO::allocChipImage(unsigned long long firmware, unsigned long long nvram,
    unsigned long long regulatory, unsigned long long txCap, unsigned long long signature, unsigned long long platformConfiguration) const
{
    const auto up = [](unsigned long long n) { return (n + 127) & ~127ull; };
    Ranges ranges = {};
    ranges.firmware = { 0, firmware };
    ranges.provisioning = { up(firmware), 1024 };
    ranges.nvram = { up(ranges.provisioning.offset + 1024), nvram + 16 };
    ranges.signature = { up(ranges.nvram.offset + ranges.nvram.length), signature };
    ranges.regulatory = { up(ranges.signature.offset + signature), regulatory };
    ranges.txCap = { up(ranges.regulatory.offset + regulatory), txCap };
    ranges.platformConfiguration = { up(ranges.txCap.offset + txCap), platformConfiguration };
    const unsigned long long total = up(ranges.platformConfiguration.offset + platformConfiguration);
    TRACE("(%llu %llu %llu %llu %llu %llu): %llu", firmware, nvram, regulatory, txCap, signature, platformConfiguration, total);
    return AppleBCMWLANChipImage::withRange(total, ranges, getLogger(), 128);
}

IOReturn AppleBCMWLANBusInterfaceSDIO::generateChipImage(AppleBCMWLANChipImage *) const
{
    TRACE("");
    return kIOReturnSuccess; // as Apple's PCIe bus
}

IOReturn AppleBCMWLANBusInterfaceSDIO::completeChipImage(AppleBCMWLANChipImage *) const
{
    TRACE("");
    return kIOReturnSuccess; // nothing to change in the image for SDIO
}

/// Not within a sleep. The core may be here without the gate, so setPowerState() and this look at each other's word: each gives its own first.
IOReturn AppleBCMWLANBusInterfaceSDIO::loadChipImage(AppleBCMWLANChipImage const *)
{
    _loads = true;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const IOReturn result = _goes ? kIOReturnOffline : load();
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    _loads = false;
    return result;
}

IOReturn AppleBCMWLANBusInterfaceSDIO::load()
{
    PiDetail("bus loadChipImage: %s, %s the gate", _modelled ? "the model" : "over SDIO", _workQueue->inGate() ? "in" : "without"); // each: more than one is a reset
    if (!_modelled) {
        // The same files as in the core's image, but as Linux has them: packSettings() makes the chip's form of the settings
        OSData *code = firmware_store::copy(firmware_store::code), *settings = firmware_store::copy(firmware_store::settings);
        IOReturn result = kIOReturnNotFound;
        if (code != nullptr && settings != nullptr) {
            static const uint8_t none[sizeof(_address)] = {};
            const cyw::FirmwareFiles files = { { static_cast<const uint8_t *>(code->getBytesNoCopy()), code->getLength() },
                { static_cast<const uint8_t *>(settings->getBytesNoCopy()), settings->getLength() },
                memcmp(_address, none, sizeof(none)) != 0 ? _address : nullptr };
            result = _port.start(files); // nobody else uses the chip meanwhile: Exchange has no port
        }
        OSSafeReleaseNULL(code);
        OSSafeReleaseNULL(settings);
        PiDetail("the chip's firmware: %x", result);
        if (result != kIOReturnSuccess) {
            PiError("the chip has no firmware: %x", result);
            return result;
        }
    }
    if (_modelled && _modelPort.pause != nullptr) {
        IOSleep(kModelLoadMS);
        clock_interval_to_deadline(kModelSetUpMS, kMillisecondScale, &modelSlowUntil);
    }
    return _workQueue->runAction([](OSObject *bus, void *, void *, void *, void *) -> IOReturn {
        auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
        that->_exchange.setPort(that->_modelled ? static_cast<cyw::ChipPort *>(&that->_modelPort) : &that->_port);
        that->_completions->signal();
        return kIOReturnSuccess;
    }, this);
}

/// The switch of the workaround, whether the link may be slow, the two numbers and the band, as whoever looks finds them: a single property is read without serializeProperties(). Within the gate, or before anybody knows us.
void AppleBCMWLANBusInterfaceSDIO::publishRestarts(bool always)
{
    const cyw::Exchange::Counters &now = _exchange.counters();
    const struct {
        const char *name;
        uint64_t value;
    } all[] = { { kRestart, _exchange.fresh.on() }, { "MayBeSlowAfter2GHz", _exchange.fresh.slow() }, { "RestartsAfter2GHz", now.freshStarts }, { "RestartsNotBack", now.freshAway }, { "Band", _exchange.fresh.gigahertz() } };
    static_assert(sizeof(all) / sizeof(all[0]) == sizeof(_published) / sizeof(_published[0]), "one each");
    for (unsigned i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (always || _published[i] != all[i].value) {
            _published[i] = all[i].value;
            i < 2 ? setProperty(all[i].name, all[i].value != 0) : setProperty(all[i].name, all[i].value, 64);
        }
    }
}

/// From an app: `RestartAfter2GHz`, a boolean, or `RestartNow`, true, from root and from who is at the screen ("console" is kIOClientPrivilegeConsoleUser of IOKitKeysPrivate.h: logged in, and with the
/// session that is shown now). Nothing else of ours can be set; what is not ours goes where it went before.
IOReturn AppleBCMWLANBusInterfaceSDIO::setProperties(OSObject *properties)
{
    OSDictionary *given = OSDynamicCast(OSDictionary, properties);
    const bool now = given != nullptr && given->getObject(kRestartNow) != nullptr;
    const OSObject *wish = given != nullptr ? given->getObject(now ? kRestartNow : kRestart) : nullptr;
    if (wish == nullptr) {
        return super::setProperties(properties);
    }
    if (IOUserClient::clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) != kIOReturnSuccess
        && IOUserClient::clientHasPrivilege(current_task(), "console") != kIOReturnSuccess) {
        return kIOReturnNotPrivileged;
    }
    const OSBoolean *on = OSDynamicCast(OSBoolean, wish);
    if (on == nullptr || given->getCount() != 1 || (now && !on->isTrue())) {
        return kIOReturnBadArgument;
    }
    if (_workQueue == nullptr) {
        return kIOReturnNotReady;
    }
    if (now) {
        return _workQueue->runAction([](OSObject *bus, void *, void *, void *, void *) -> IOReturn {
            auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
            const IOReturn result = that->_exchange.askRestart();
            if (result == kIOReturnSuccess) {
                that->_due = true;
                that->_completions->signal();
            }
            return result;
        }, this);
    }
    return _workQueue->runAction([](OSObject *bus, void *wished, void *, void *, void *) -> IOReturn {
        auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
        const bool on = wished != nullptr;
        if (that->_exchange.fresh.on() != on) {
            that->_exchange.fresh.set(on);
            PiDetail("%s is switched %s", kRestart, on ? "on" : "off");
        }
        that->publishRestarts(false);
        return kIOReturnSuccess;
    }, this, on->isTrue() ? this : nullptr);
}

/// The counters, made when somebody asks: `ioreg -rlw0 -c AppleBCMWLANBusInterfaceSDIO | grep Counters`. Numbers only, nothing of the network.
bool AppleBCMWLANBusInterfaceSDIO::serializeProperties(OSSerialize *out) const
{
    const cyw::Exchange::Counters now = _exchange.counters();
    const struct {
        const char *name;
        uint64_t value;
    } all[] = { { "frames in", now.framesIn }, { "frames in that macOS did not take", _untaken }, { "bytes in", now.bytesIn }, { "frames out", now.framesOut }, { "frames out with a class", now.framesClassed }, { "bytes out", now.bytesOut },
        { "frames out again later", now.framesLate }, { "frames out lost", now.framesLost }, { "frames out without a link", now.framesUnlinked }, { "frames out under another address", now.framesForeign },
        { "starts of the chip", now.chipStarts }, { "starts with the country set", now.countriesSet },
        { "starts anew on 5 GHz", now.freshStarts }, { "of these, not back", now.freshAway }, { "starts left out", now.freshLeft },
        { "settings kept from the chip", now.heldBack }, { "events", now.events }, { "commands", now.commands },
        { "commands without an answer", now.unanswered }, { "questions asked again", now.askedAgain }, { "btc_mode as the chip says", now.sharing }, { "power saving as the chip says", now.dozes }, { "orders of ours about saving power", now.dozeOrders }, { "degrees Celsius as the chip says", now.warmth },
        { "looks", now.steps }, { "looks that found nothing", now.idleSteps },
        { "of these, looks that brought room or a signal", now.roomSteps }, { "us without room for a packet", now.roomlessUS }, { "us until new room was used", now.roomUnusedUS },
        { "us with the port", now.portUS }, { "longest look, us", now.longestStepUS }, { "longest answer, us", now.longestAnswerUS },
        { "slowest command", now.slowestCommand }, { "longest gap between looks, us", now.longestGapUS },
        { "calls", now.calls }, { "calls for nothing", now.callsEmpty }, { "calls that did not come", now.callsMissed },
        { "frames in that ask for a pause", _port.sdpcm().pauses }, { "signals for a pause", _port.sdpcm().pauseSignals },
        { "kinds of traffic that ever had a pause", _port.sdpcm().pausedKinds }, { "packets held for a pause", _port.sdpcm().turnedAway },
        { "packets sent after a silent pause", _port.sdpcm().silentPauses },
        { "most frames taken at once", _port.sdpcm().mostRoom },
        { "bundles in", _port.sdpcm().bundles }, { "frames in them", _port.sdpcm().bundled }, { "most frames in one", _port.sdpcm().mostBundled },
        { "bundles lost", _port.sdpcm().brokenBundles }, { "sleeps during a transfer", _port.sleeps() }, { "ends without an interrupt", _port.missedEnds() },
        { "double rate", _port.doubled() }, { "errors with the double rate", _port.doubledErrors() },
        { "large transfers by hand", _port.way(false).transfers }, { "us for these by hand", _port.way(false).us },
        { "large transfers by DMA", _port.way(true).transfers }, { "us for these by DMA", _port.way(true).us } };
    OSDictionary *counters = OSDictionary::withCapacity(sizeof(all) / sizeof(all[0]));
    if (counters != nullptr) {
        for (const auto &each : all) {
            OSNumber *number = OSNumber::withNumber(each.value, 64);
            if (number != nullptr) {
                counters->setObject(each.name, number);
                number->release();
            }
        }
        const_cast<AppleBCMWLANBusInterfaceSDIO *>(this)->setProperty("Counters", counters);
        counters->release();
    }
    return super::serializeProperties(out);
}

/// Until the core loads the firmware again. In the gate.
void AppleBCMWLANBusInterfaceSDIO::stopChip()
{
    dropAll();
    _exchange.setPort(nullptr);
    if (!_modelled) {
        _port.stop();
    }
}

// MARK: - The sleep of the whole computer (Documents/Design.md)

/// Two states, on and off. IOKit hangs every driver directly below its root, side by side, whoever the provider is (IOPlatformExpert::PMRegisterDevice): the core is hung below us in joinPMtree(),
/// so that it is off before us and on after us.
void AppleBCMWLANBusInterfaceSDIO::joinPower()
{
    static IOPMPowerState states[2] = { { kIOPMPowerStateVersion1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        { kIOPMPowerStateVersion1, kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0 } };
    PMinit();
    getProvider()->joinPMtree(this);
    _powered = registerPowerDriver(this, states, 2) == IOPMNoErr;
    _announcer = registerPrioritySleepWakeInterest(announced, this);
    if (!_powered || _announcer == nullptr) {
        PiError("macOS does not take the chip into its order of a sleep");
    } else {
        makeUsable();
    }
}

void AppleBCMWLANBusInterfaceSDIO::joinPMtree(IOService *driver)
{
    if (!_powered || addPowerChild(driver) != IOPMNoErr) {
        super::joinPMtree(driver);
    }
}

/// The core asks isSystemHibernating() as its own power ends, before ours does: so the news of the sleep has to be here before that.
IOReturn AppleBCMWLANBusInterfaceSDIO::announced(void *bus, void *, UInt32 message, IOService *, void *, vm_size_t)
{
    auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
    switch (message) {
    case kIOMessageSystemWillSleep:
        that->_falls = true;
        break;
    case kIOMessageSystemWillNotSleep:
    case kIOMessageSystemHasPoweredOn:
        that->_falls = false;
        break;
    default:
        return kIOReturnUnsupported;
    }
    return kIOReturnSuccess;
}

/// Yes, for each sleep: the chip's power goes, as on a Mac only when it hibernates. The core then does not leave the chip on guard for packets that wake the computer.
bool AppleBCMWLANBusInterfaceSDIO::isSystemHibernating(unsigned int &state)
{
    state = _falls ? 1 : 0; // kIOHibernateStateHibernating
    return _falls;
}

/// On a thread of IOKit's that may wait. Off: from here on nobody touches the host or the chip, and each command is refused at once. On: the chip counts as given up, and the core loads its
/// firmware as after any other loss.
IOReturn AppleBCMWLANBusInterfaceSDIO::setPowerState(unsigned long state, IOService *)
{
    _goes = state == 0;
    if (state != 0) {
        _falls = false; // macOS's own word comes only after every driver is on, and the core asks before that: told yes it would put the start of the chip off, and nothing would call for it again
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    while (state == 0 && _loads) { // 2 to 5 s, and it has an end
        IOSleep(10);
    }
    if (_workQueue != nullptr) {
        _workQueue->runAction([](OSObject *bus, void *on, void *, void *, void *) -> IOReturn {
            auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
            if (that->_asleep == (on == nullptr)) {
                return kIOReturnSuccess; // also the first word, just after registerPowerDriver()
            }
            that->_asleep = on == nullptr;
            if (that->_asleep) {
                PiDetail("the computer sleeps: the chip's power goes");
                that->stopChip();
                that->_timer->cancelTimeout();
                that->_armed = 0;
                that->_due = false;
            } else {
                PiDetail("the computer is awake");
                that->_exchange.wake();
                that->_completions->signal();
            }
            that->publishRestarts(false);
            return kIOReturnSuccess;
        }, this, state != 0 ? this : nullptr);
    }
    return kIOPMAckImplied;
}

IOReturn AppleBCMWLANBusInterfaceSDIO::registerDriver(AppleBCMWLANCore *core, AppleBCMWLANBusInterfaceCallbacks *callbacks)
{
    const IOReturn result = super::registerDriver(core, callbacks);
    _core = core;
    TRACE(": %x", result);
    if (result == kIOReturnSuccess) {
        firmware_store::coreRegistered(_workQueue);
    }
    return result;
}

/// The core goes, and it does not halt the bus before that. Its commands go with it, so the chip must have none, and nothing may be told to it any more.
IOReturn AppleBCMWLANBusInterfaceSDIO::unregisterDriver(AppleBCMWLANCore *core, AppleBCMWLANBusInterfaceCallbacks *callbacks)
{
    TRACE("");
    _workQueue->runAction([](OSObject *bus, void *, void *, void *, void *) -> IOReturn {
        auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
        that->stopChip();
        that->_core = nullptr;
        return kIOReturnSuccess;
    }, this);
    firmware_store::coreGone();
    return super::unregisterDriver(core, callbacks);
}

/// macOS asks Apple's PCIe chips to stop on purpose when it finds the network too slow; the core then starts them anew. It does not look at our answer, a refusal as before. The lines
/// say whether it ever asks.
IOReturn AppleBCMWLANBusInterfaceSDIO::setupForcedTrap(forcedFwTrapReason reason)
{
    PiBasic("macOS wants a new start of the chip, for its reason %d: not done", int(reason));
    return super::setupForcedTrap(reason);
}
IOReturn AppleBCMWLANBusInterfaceSDIO::trap(unsigned int code)
{
    PiBasic("macOS asks the chip to stop, code %x: not done", code);
    return super::trap(code);
}

AppleBCMWLANTxBuffer *AppleBCMWLANBusInterfaceSDIO::newTxBuffer(unsigned long long size, IO80211BufferPool *pool) const
{
    TRACE("(%llu)", size);
    return AppleBCMWLANTxBuffer::withOptions(this, size, pool); // as Apple's PCIe bus does
}

IOReturn AppleBCMWLANBusInterfaceSDIO::parseOTP(OSObject *, OTPTupleHandler, void *)
{
    TRACE("");
    return kIOReturnSuccess;
}

unsigned long long AppleBCMWLANBusInterfaceSDIO::getMaxControlFrameHeaders() const { TRACE(""); return 0; }
// The core's limits for a command's answer and for the command itself, each with BCDC's 16-byte header; the answer must fit in an answer buffer
unsigned long long AppleBCMWLANBusInterfaceSDIO::getMaxRxControlFramePayload() const { return 2032; }
unsigned long long AppleBCMWLANBusInterfaceSDIO::getMaxTxControlFramePayload() const { TRACE(""); return 1880; }
unsigned int AppleBCMWLANBusInterfaceSDIO::getMaxOutstandingTxDataFrames() const { TRACE(""); return 64; }
unsigned int AppleBCMWLANBusInterfaceSDIO::getMaxActiveCommandCount() const { TRACE(""); return 1; }
bool AppleBCMWLANBusInterfaceSDIO::isPowerOn() const { TRACE(""); return !_asleep; } // no: the core puts a restart of the chip off until it wakes up itself
bool AppleBCMWLANBusInterfaceSDIO::isBusRegisteredAndPoweredOn() { TRACE(""); return !_asleep; }
IOReturn AppleBCMWLANBusInterfaceSDIO::reset() { TRACE(""); return kIOReturnSuccess; }
IOReturn AppleBCMWLANBusInterfaceSDIO::prepareForWoW() { TRACE(""); return kIOReturnSuccess; }
IOReturn AppleBCMWLANBusInterfaceSDIO::halt(bool how)
{
    TRACE("(%d)", how);
    return _workQueue->runAction([](OSObject *bus, void *, void *, void *, void *) -> IOReturn {
        auto *that = static_cast<AppleBCMWLANBusInterfaceSDIO *>(bus);
        if (that->_modelled && that->_model.lastRefusedSet()[0] != 0) {
            PiDetail("the set refused last before this halt: %s", that->_model.lastRefusedSet());
        }
        that->stopChip();
        return kIOReturnSuccess;
    }, this);
}
IOService *AppleBCMWLANBusInterfaceSDIO::getProvisioningRoot() const { TRACE(""); return getProvider(); }
unsigned int AppleBCMWLANBusInterfaceSDIO::getSoCRAMSize() const { TRACE(""); return 0xc8000; }
IOReturn AppleBCMWLANBusInterfaceSDIO::logState() const { TRACE(""); return kIOReturnSuccess; }
IOReturn AppleBCMWLANBusInterfaceSDIO::getModuleInfo(OSDictionary *, OSString **) { TRACE(""); return kIOReturnUnsupported; }
bool AppleBCMWLANBusInterfaceSDIO::setOLYHALPropertyHelper(char const *key, OSObject *) { TRACE("(%s)", key); return true; }
IOReturn AppleBCMWLANBusInterfaceSDIO::setAMFMPropertyHelper(OSString *, OSString *) { TRACE(""); return kIOReturnSuccess; }
OSDictionary *AppleBCMWLANBusInterfaceSDIO::getFilesDB() { TRACE(""); return firmware_store::copyFilesDB(); }
bool AppleBCMWLANBusInterfaceSDIO::isSecureBootEnabled() { TRACE(""); return false; }
IOReturn AppleBCMWLANBusInterfaceSDIO::requestIOTx(requestIOTxTypes type)
{
    TRACE("(%d)", int(type));
    if (_workQueue->onThread()) { // as Apple's PCIe bus: on the work queue's thread the gate is held already
        return requestGated(reinterpret_cast<void *>(uintptr_t(type)), nullptr, nullptr, nullptr);
    }
    return _workQueue->runAction(OSMemberFunctionCast(IOWorkLoop::Action, this, &AppleBCMWLANBusInterfaceSDIO::requestGated), this,
        reinterpret_cast<void *>(uintptr_t(type)));
}
IOReturn AppleBCMWLANBusInterfaceSDIO::pollRxIOs() { TRACE(""); return kIOReturnSuccess; }
/// Commands stay with the core until they are answered, and it asks here about one that is older than 1.1 s: if nothing is being done, it starts the chip again.
bool AppleBCMWLANBusInterfaceSDIO::workPendingForEpoch(unsigned long long *) 
{
    return _workQueue->inGate() ? _exchange.stillWorks() : _exchange.working();
}
unsigned int AppleBCMWLANBusInterfaceSDIO::getChipNumber() { TRACE(""); return 0x4345; }
void AppleBCMWLANBusInterfaceSDIO::FWSetupDone() { TRACE(""); super::FWSetupDone(); }
bool AppleBCMWLANBusInterfaceSDIO::allocateSkywalkBusResource()
{
    if (_skywalk == nullptr) {
        _skywalk = OSTypeAlloc(InfineonCYW43455Skywalk);
        if (_skywalk != nullptr && !_skywalk->initWithBus(this, _workQueue, getLogger(), getFaultReporter(), sendFrame)) {
            OSSafeReleaseNULL(_skywalk);
        }
    }
    TRACE(": %d", _skywalk != nullptr);
    return _skywalk != nullptr;
}
AppleBCMWLANBusSkywalk *AppleBCMWLANBusInterfaceSDIO::getBusSkywalk() { TRACE(""); return _skywalk; }
