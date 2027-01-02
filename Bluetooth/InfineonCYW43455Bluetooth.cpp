// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  InfineonCYW43455Bluetooth.cpp
//  InfineonCYW43455Bluetooth
//

#include "InfineonCYW43455Bluetooth.hpp"

#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/thread.h>
#include <libkern/crc.h>
#include <pexpert/pexpert.h>
#include <sys/proc.h>

#define PI_LOG_NAME "InfineonCYW43455Bluetooth"
#define PI_LOG_SHORT "cyw43455bt"
#include "../InfineonCYW43455/PiLog.h"

PI_LOG_LEVEL;

#define super IOSerialDriverSync
OSDefineMetaClassAndStructors(InfineonCYW43455Bluetooth, IOSerialDriverSync);

using namespace serial;

namespace {

/// What the caller of setState may not touch: whether the port is taken and active is told by acquirePort and executeEvent.
constexpr uint32_t kOurs = kAcquired | kIsActive;
static_assert(BluetoothWatching::kEnds == kOurs);
/// Inputs of a port whose chip is always there, and empty queues.
constexpr uint32_t kIdle = kSendEmpty | kSendLow | kReceiveEmpty | kReceiveLow | kClearToSend | kCarrier | kDataSetReady;
constexpr uint32_t kReceiveQueue = 16384;                    ///< the UART's
constexpr uint32_t kLook = 500;                              ///< ms, between two looks at a line on which bytes wait
constexpr uint64_t kMostPatches = 256 << 10;
constexpr int kStarts = 3;
constexpr uint32_t kBetweenStarts = 1000;                    ///< ms
constexpr uint32_t kSettle = 200;                            ///< ms, for the last bytes before a sleep

const char *text(BluetoothStart::Result result)
{
    switch (result) {
    case BluetoothStart::Result::done: return "done";
    case BluetoothStart::Result::badPatches: return "the patch file is not one";
    case BluetoothStart::Result::noPower: return "BT_ON cannot be switched";
    case BluetoothStart::Result::portFails: return "the UART fails";
    case BluetoothStart::Result::noAnswer: return "the chip does not answer";
    case BluetoothStart::Result::refused: return "the chip refuses";
    case BluetoothStart::Result::otherAddress: return "the chip has not taken its address";
    case BluetoothStart::Result::deadPatches: return "the patches do nothing";
    }
    return "?";
}

uint64_t uptime() ///< in ms
{
    uint64_t now;
    clock_get_uptime(&now);
    absolutetime_to_nanoseconds(now, &now);
    return now / 1000000;
}

/// The model as a line that loses nothing.
struct ModelLine {
    BluetoothModel &model;
    uint32_t give(uint8_t *out, uint32_t room) { return uint32_t(model.give(out, room)); }
    UARTState state() const { return {}; }
    bool failed() const { return false; }
};

/// The real line. While the computer sleeps nobody but wakeCheck() takes anything from it; what that has taken comes first afterwards.
struct WokenLine {
    BluetoothLine &line;
    BluetoothWake &wake;
    bool looksIn;
    uint32_t give(uint8_t *out, uint32_t room) { return looksIn ? 0 : wake.stored() != 0 ? uint32_t(wake.give(out, room)) : line.give(out, room); }
    UARTState state() { return line.state(); }
    bool failed() const { return line.failed(); }
};

} // namespace

bool InfineonCYW43455Bluetooth::start(IOService *provider)
{
    PiLogStart();
    char wish[8] = {};
    if (PE_parse_boot_arg_str("cywbt", wish, sizeof(wish)) && strcmp(wish, "0") == 0) { // the Wi-Fi driver leaves this half's power off then too
        PiBasic("cywbt=0: Bluetooth stays off");
        return false;
    }
    if (!super::start(provider)) {
        return false;
    }
    _state = kIdle;
    _rate = 115200;
    _chip = Chip::starting;
    _lock = IOLockAlloc();
    _gate = IONew(BluetoothGate, 1);
    bool ok = _lock != nullptr && _gate != nullptr;
    if (_gate != nullptr) {
        new (_gate) BluetoothGate;
        _gate->onNews(news, this);
        char value[8] = {}; // as text: PE_parse_boot_argn gives `=1` as a number
        if (PE_parse_boot_arg_str("cywbtid", value, sizeof(value))) {
            const bool known = _gate->setKnownChip(value);
            PiBasic("cywbtid=%s: %smacOS is told chip id %u", value, known ? "" : "only 63 or 102 is allowed, ", _gate->knownChip());
        }
        _quick = !(PE_parse_boot_arg_str("cywbtfast", value, sizeof(value)) && strcmp(value, "0") == 0);
    }
    if (ok && provider->getProperty("chip-model") != nullptr) {
        ok = startModel(provider);
    } else if (ok) {
        ok = readNode(provider);
        _line = ok ? IONew(BluetoothLine, 1) : nullptr;
        if (_line != nullptr) {
            new (_line) BluetoothLine;
        }
        ok = _line != nullptr && _line->init(heard, this, provider->getProperty("log-power") != nullptr);
        thread_t thread;
        _running = ok;
        if (ok) {
            retain(); // the thread's
            ok = _running = kernel_thread_start(run, this, &thread) == KERN_SUCCESS;
            if (ok) {
                thread_deallocate(thread);
            } else {
                release();
            }
        }
    }
    if (!ok) {
        stop(provider);
        return false;
    }
    joinPower();
    return ok;
}

/// The board's address and the patch file. Without either the chip is not touched.
bool InfineonCYW43455Bluetooth::readNode(IOService *provider)
{
    OSData *address = OSDynamicCast(OSData, provider->getProperty("local-bd-address"));
    if (address == nullptr || address->getLength() != 6) {
        PiError("the node has no local-bd-address: Bluetooth stays off");
        return false;
    }
    uint8_t any = 0;
    for (unsigned i = 0; i < 6; i++) { // the Pi's firmware writes it with the lowest byte first
        _address[i] = static_cast<const uint8_t *>(address->getBytesNoCopy())[5 - i];
        any |= _address[i];
    }
    struct {
        uint64_t address, length;
    } place = {};
    OSData *firmware = OSDynamicCast(OSData, provider->getProperty("firmware"));
    if (any == 0 || firmware == nullptr || firmware->getLength() != sizeof(place)) {
        PiError("%s: Bluetooth stays off", any == 0 ? "the node's local-bd-address is zero" : "the node has no patch file");
        return false;
    }
    memcpy(&place, firmware->getBytesNoCopy(), sizeof(place));
    // The loader wrote past the caches, so it is read past them; as normal memory, which takes any alignment
    IOMemoryDescriptor *memory = place.length != 0 && place.length <= kMostPatches
        ? IOMemoryDescriptor::withAddressRange(place.address, place.length, kIODirectionOut, nullptr) : nullptr;
    IOMemoryMap *map = memory != nullptr ? memory->map(kIOMapWriteCombineCache | kIOMapReadOnly) : nullptr;
    _patches = map != nullptr ? OSData::withBytes(reinterpret_cast<const void *>(map->getVirtualAddress()), unsigned(place.length)) : nullptr;
    OSSafeReleaseNULL(map);
    OSSafeReleaseNULL(memory);
    if (_patches == nullptr) {
        PiError("cannot read the patch file: Bluetooth stays off");
        return false;
    }
    PiDetail("patch file: %u bytes, CRC-32 %08x", _patches->getLength(), uint32_t(crc32(0, _patches->getBytesNoCopy(), _patches->getLength())));
    return true;
}

bool InfineonCYW43455Bluetooth::startModel(IOService *provider)
{
    _model = IONew(BluetoothModel, 1);
    if (_model == nullptr) {
        return false;
    }
    new (_model) BluetoothModel;
    static const uint8_t kNone[6] = { 0x02, 0, 0, 0, 0, 0x01 };
    memcpy(_address, kNone, sizeof(_address));
    OSData *address = OSDynamicCast(OSData, provider->getProperty("local-bd-address"));
    if (address != nullptr && address->getLength() == 6) {
        for (unsigned i = 0; i < 6; i++) {
            _address[i] = static_cast<const uint8_t *>(address->getBytesNoCopy())[5 - i];
        }
    }
    OSData *id = OSDynamicCast(OSData, provider->getProperty("chip-model"));
    _model->configure(_address, id != nullptr && id->getLength() == 4 ? *static_cast<const uint8_t *>(id->getBytesNoCopy()) : 107);
    _model->onCommand(seen, this);
    _chip = Chip::ready;
    return publish();
}

bool InfineonCYW43455Bluetooth::publish()
{
    OSObject *made = OSMetaClass::allocClassWithName("IORS232SerialStreamSync");
    IOSerialStreamSync *stream = OSDynamicCast(IOSerialStreamSync, made);
    if (stream == nullptr || !stream->init(static_cast<OSDictionary *>(nullptr), static_cast<void *>(nullptr))) {
        PiError("macOS has no serial stream");
        OSSafeReleaseNULL(made);
        return false;
    }
    stream->setProperty("IOTTYBaseName", "BLTH");
    stream->setProperty("IOTTYSuffix", "");
    if (!stream->attach(this)) {
        stream->release();
        return false;
    }
    _stream = stream;
    stream->setName("BLTH");
    stream->registerService();
    registerService(); // now Wi-Fi's kext can find us; nothing else looks for this class
    PiDetail("the port BLTH is there%s", _model != nullptr ? ", with a model of the chip" : "");
    return true;
}

// MARK: - The sleep of the whole computer (Documents/Design.md). The chip stays on and listens; or, where that is not possible, BT_ON goes low, and it starts from nothing afterwards

void InfineonCYW43455Bluetooth::joinPower()
{
    static IOPMPowerState states[2] = { { kIOPMPowerStateVersion1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        { kIOPMPowerStateVersion1, kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0 } };
    PMinit();
    getProvider()->joinPMtree(this);
    _powered = registerPowerDriver(this, states, 2) == IOPMNoErr;
    if (_powered) {
        makeUsable();
    } else {
        PiError("macOS does not take the chip into its order of a sleep");
    }
    char wish[8] = {};
    if (_powered && _line != nullptr && !(PE_parse_boot_arg_str("cywbtwake", wish, sizeof(wish)) && strcmp(wish, "0") == 0)) {
        const IOReturn ret = setWakeCheck(true);
        _wakes = ret == kIOReturnSuccess;
        PiDetail("keyboards and mice %s the computer from its sleep: %x", _wakes ? "wake" : "do not wake", ret); // a kernel without sleep does not know the call
    }
}

IOReturn InfineonCYW43455Bluetooth::setWakeCheck(bool on)
{
    IOService *const kernel = getPlatform(); // IOPlatformExpert hides the call that takes a name
    return kernel->callPlatformFunction("bcm2712-wake-check", false, reinterpret_cast<void *>(&wakeCheck), this, reinterpret_cast<void *>(uintptr_t(on)),
        const_cast<char *>("Bluetooth"));
}

/// In the sleep, every 30 ms, on the first core with interrupts off, while all else stands still: no lock, no log, no memory but our own.
UInt32 InfineonCYW43455Bluetooth::wakeCheck(void *self)
{
    InfineonCYW43455Bluetooth *me = static_cast<InfineonCYW43455Bluetooth *>(self);
    if (!me->_looksIn) {
        return 0;
    }
    uint8_t part[BluetoothLine::kLook];
    BluetoothWake &wake = me->_gate->wake();
    const uint32_t count = wake.full() ? 0 : me->_line->look(part);
    return UInt32(wake.heard(part, count));
}

/// The thread, as the computer falls asleep: macOS has told the chip already what may still come, and its programs stand still. true: from now on only wakeCheck() takes what the
/// chip says. It must begin with a packet, and nothing may be on its way to the chip.
bool InfineonCYW43455Bluetooth::listen()
{
    for (uint32_t waited = 0; _wakes && _chip == Chip::ready && (_state & kAcquired) != 0 && waited < kSettle; waited++) {
        refresh();
        if (_gate->failed()) {
            break;
        }
        if (sending() == 0 && !_gate->begun() && _gate->wake().stored() == 0) {
            if (!_line->quiet(true)) {
                PiDetail("the UART does not become quiet, or its kext does not know how");
                break;
            }
            pump(); // what came before it was quiet
            if (!_gate->failed() && !_gate->begun() && sending() == 0) {
                _gate->wake().begin(_gate->personWaits(uptime()) ? BluetoothWake::Who::person : BluetoothWake::Who::nobody);
                _looksIn = true;
                return true;
            }
            _line->quiet(false);
        }
        IOLockUnlock(_lock);
        IOSleep(1);
        IOLockLock(_lock);
    }
    return false;
}

/// The thread, after the wake: what the chip has said meanwhile goes to macOS first, then what the UART has. After a hibernation the chip and the UART have been without power.
void InfineonCYW43455Bluetooth::listenNoMore()
{
    BluetoothWake &wake = _gate->wake();
    OSObject *property = getPMRootDomain()->copyProperty("IOHibernateState");
    OSData *data = OSDynamicCast(OSData, property);
    const bool lost = data != nullptr && data->getLength() == 4 && *static_cast<const uint32_t *>(data->getBytesNoCopy()) == 2;
    OSSafeReleaseNULL(property);
    _looksIn = false;
    const BluetoothWake::Who who = wake.who();
    _wokeUp += who == BluetoothWake::Who::person;
    PiBasic("the computer is awake%s; the chip stayed on with %u keyboards and mice, %zu bytes wait in %u packets, %u of advertising thrown away",
        who == BluetoothWake::Who::person ? ", by a keyboard or mouse" : who == BluetoothWake::Who::macOS ? ", for something that macOS has to see to" : "", wake.devices(),
        wake.stored(), wake.packets(), wake.advertising());
    if (lost || !_line->quiet(false)) {
        PiBasic("the chip was without power: it is started anew");
        wake.drop();
        _chip = Chip::asleep; // from here on as after any loss
        fault();
        refresh();
        IOLockUnlock(_lock);
        _line->close();
        IOLockLock(_lock);
        return;
    }
    _chip = Chip::ready;
    refresh();
    IOLockWakeup(_lock, &_state, false); // who waits for the port
}

/// On a thread of IOKit's that may wait. Off: until the thread has taken the power; a start of the chip that is under way ends first. On: the thread starts the chip, and nobody waits for it but
/// who opens the port.
IOReturn InfineonCYW43455Bluetooth::setPowerState(unsigned long state, IOService *)
{
    IOLockLock(_lock);
    const bool sleeps = state == 0;
    if (_sleeps != sleeps) {
        _sleeps = sleeps;
        if (_line == nullptr) { // the model within this kext has no power to lose; its host sees the same
            if (sleeps && (_state & kAcquired) != 0) { // with the port closed the error would only shut the gate for whoever opens it next
                fault();
                refresh();
            }
        } else {
            IOLockWakeup(_lock, &_state, false);
            while (sleeps && _running && _sleeps && !_down) {
                IOLockSleep(_lock, &_down, THREAD_UNINT);
            }
        }
    }
    IOLockUnlock(_lock);
    return kIOPMAckImplied;
}

void InfineonCYW43455Bluetooth::stop(IOService *provider)
{
    if (_wakes) {
        setWakeCheck(false);
        _wakes = false;
    }
    if (_powered) {
        PMstop();
        _powered = false;
    }
    if (_lock != nullptr) {
        IOLockLock(_lock);
        _stopping = true;
        IOLockWakeup(_lock, &_state, false);
        IOLockWakeup(_lock, &_down, false);
        while (_running) {
            IOLockSleep(_lock, &_running, THREAD_UNINT); // the thread switches the chip off; a start in progress ends first
        }
        IOLockUnlock(_lock);
    }
    if (_stream != nullptr) {
        _stream->detach(this);
        OSSafeReleaseNULL(_stream);
    }
    super::stop(provider);
}

void InfineonCYW43455Bluetooth::free()
{
    if (_line != nullptr) {
        _line->free();
        IODelete(_line, BluetoothLine, 1);
        _line = nullptr;
    }
    if (_model != nullptr) {
        IODelete(_model, BluetoothModel, 1);
        _model = nullptr;
    }
    if (_gate != nullptr) {
        IODelete(_gate, BluetoothGate, 1);
        _gate = nullptr;
    }
    OSSafeReleaseNULL(_patches);
    if (_lock != nullptr) {
        IOLockFree(_lock);
        _lock = nullptr;
    }
    super::free();
}

/// `Counters` in the I/O registry, made when somebody reads it.
bool InfineonCYW43455Bluetooth::serializeProperties(OSSerialize *into) const
{
    InfineonCYW43455Bluetooth *me = const_cast<InfineonCYW43455Bluetooth *>(this);
    OSDictionary *counters = _lock != nullptr && _gate != nullptr ? OSDictionary::withCapacity(32) : nullptr;
    if (counters != nullptr) {
        IOLockLock(_lock);
        const UARTState line = _line != nullptr && _chip == Chip::ready ? me->_line->state() : UARTState{};
        const struct {
            const char *name;
            uint64_t value;
        } all[] = { { "packets from the chip", _gate->packets() }, { "commands to the chip", _gate->commands() }, { "commands refused", _refused },
            { "bytes that began no packet", _gate->noise() }, { "faults", _faults }, { "starts of the chip", _starts }, { "bytes in", line.received },
            { "bytes out", line.sent }, { "overruns", line.overruns }, { "framing errors", line.framingErrors }, { "breaks", line.breaks },
            { "bytes unread", _gate->waiting() }, { "bytes unread in the UART", line.receiveWaiting },
            { "sleeps with the chip on", _stayedOn }, { "wakes by a keyboard or mouse", _wokeUp }, { "bytes seen before a sleep", _caughtIn }, { "room seen before a sleep", _caughtOut } };
        IOLockUnlock(_lock);
        for (const auto &each : all) {
            OSNumber *number = OSNumber::withNumber(each.value, 64);
            if (number != nullptr) {
                counters->setObject(each.name, number);
                number->release();
            }
        }
        me->setProperty("Counters", counters);
        counters->release();
    }
    return super::serializeProperties(into);
}

// MARK: - The thread that starts the chip. It alone opens and closes the line

void InfineonCYW43455Bluetooth::run(void *self, wait_result_t)
{
    InfineonCYW43455Bluetooth *me = static_cast<InfineonCYW43455Bluetooth *>(self);
    me->work();
    IOLockLock(me->_lock);
    me->_running = false;
    IOLockWakeup(me->_lock, &me->_running, false);
    IOLockWakeup(me->_lock, &me->_down, false);
    IOLockUnlock(me->_lock);
    me->release();
    thread_terminate(current_thread());
}

void InfineonCYW43455Bluetooth::work()
{
    if (!_line->find()) {
        return;
    }
    IOLockLock(_lock);
    while (!_stopping) {
        if (_sleeps && _chip == Chip::listening) {
            IOLockSleep(_lock, &_state, THREAD_UNINT);
        } else if (_chip == Chip::listening) {
            _down = false;
            listenNoMore();
        } else if (_sleeps && _chip == Chip::ready && listen()) {
            _chip = Chip::listening;
            _stayedOn++;
            PiDetail("the computer sleeps: the chip stays on, with %u keyboards and mice", _gate->wake().devices());
            _down = true;
            IOLockWakeup(_lock, &_down, false);
        } else if (_sleeps && _chip != Chip::asleep) { // for macOS as any other loss of the chip: it closes the port, and opens it again after the sleep
            _chip = Chip::asleep;
            fault();
            refresh();
            IOLockUnlock(_lock);
            _line->close();
            IOLockLock(_lock);
            PiDetail("the computer sleeps: the chip's power is off");
            _down = true;
            IOLockWakeup(_lock, &_down, false);
        } else if (_chip == Chip::asleep && !_sleeps && (_state & kAcquired) == 0) { // who still has the port open talks to the chip of before the sleep, and closes it first
            PiDetail("the computer is awake");
            _chip = Chip::starting;
            _down = false; // not before: a second sleep may come while the port is still open, and finds the power off
        } else if (_chip == Chip::starting) {
            IOLockUnlock(_lock);
            const bool started = startChip(), there = started && (_stream != nullptr || publish());
            IOLockLock(_lock);
            _chip = there ? Chip::ready : Chip::off;
            _check = false;
            IOLockWakeup(_lock, &_state, false);
            if (_stream == nullptr && !_sleeps) {
                break; // nobody can open the port and so ask for another try
            }
        } else if (_check && _chip == Chip::ready) {
            _chip = Chip::starting; // who opens the port now waits
            _check = false;
            IOLockUnlock(_lock);
            const bool well = chipAnswers();
            IOLockLock(_lock);
            if (well) {
                _chip = Chip::ready;
                IOLockWakeup(_lock, &_state, false);
            }
        } else {
            watchLine();
        }
    }
    IOLockUnlock(_lock);
    _line->close();
}

/// Sleeps until something changes; while bytes wait for the chip, it looks whether they move. No event of the UART's tells that they do not.
void InfineonCYW43455Bluetooth::watchLine()
{
    if (_chip == Chip::ready && BluetoothSending::tellFirst(sending(), (_state & kSendEmpty) != 0)) {
        refresh();
        _check = _check || (_gate->failed() && (_state & kAcquired) == 0); // it may have found a fault
        return;
    }
    if (_chip != Chip::ready || (BluetoothSending::empty(sending()) && !_gate->begun())) {
        _looks = false;
        IOLockSleep(_lock, &_state, THREAD_UNINT); // the first byte that waits changes _state; for half a packet heard() wakes us
        return;
    }
    _looks = true;
    uint64_t now, end;
    clock_interval_to_deadline(kLook, NSEC_PER_MSEC, &end);
    IOLockSleepDeadline(_lock, &_state, end, THREAD_UNINT);
    if (_chip != Chip::ready) {
        return;
    }
    clock_get_uptime(&now);
    absolutetime_to_nanoseconds(now, &now);
    const uint32_t waiting = sending();
    const UARTState line = _line->state();
    const bool stuck = _sending.stuck(waiting, line.sent, now / 1000000);
    // Not while macOS reads nothing: then the rest of the packet may wait in the UART
    const bool cut = _sending.cut(_gate->begun() && line.receiveWaiting == 0, line.received, now / 1000000);
    if (stuck || cut) {
        if (stuck) {
            PiError("the chip takes nothing any more: %u bytes wait", waiting);
        } else {
            PiError("the end of a packet did not come: bytes were lost on the line");
        }
        fault();
        refresh();
        _check = (_state & kAcquired) == 0;
    }
}

bool InfineonCYW43455Bluetooth::startChip()
{
    for (int i = 1; i <= kStarts && !_stopping && !_sleeps; i++) {
        _line->close();
        uint64_t begun, now;
        clock_get_uptime(&begun);
        BluetoothStart start(*_line);
        BluetoothStart::Result result = BluetoothStart::Result::portFails;
        if (_line->open()) {
            result = start.start(static_cast<const uint8_t *>(_patches->getBytesNoCopy()), _patches->getLength(), _address, i - 1, _quick);
        }
        clock_get_uptime(&now);
        absolutetime_to_nanoseconds(now - begun, &now);
        if (result == BluetoothStart::Result::done) {
            const BluetoothStart::Found &found = start.found();
            PiBasic("the chip runs, with %u patches, at %u baud, after %llu ms; RTS was %s while BT_ON rose%s", start.taken(), BluetoothStart::kRate, now / 1000000,
                found.held ? "off" : "on", found.quick ? "; the patches went over at the fast rate" : "");
            PiDetail("its revision is %04x, was %04x%s; maker %04x; voice goes to %u%s%s%s", found.after, found.before,
                found.after == found.before ? ": THE PATCHES DO NOTHING" : "", found.maker, found.voice, found.voice == 1 ? ", here" : ": NOT HERE",
                found.maySleep ? "; it may sleep" : "", found.silentDownload ? "; it did not answer Download_Minidriver" : "");
            if (found.after == found.before) {
                PiError("the patches do nothing: the chip's revision is %04x as before", found.after);
            }
            IOLockLock(_lock);
            forget();
            _starts++;
            IOLockUnlock(_lock);
            return true;
        }
        PiError("start %d of %d, RTS %s while BT_ON rose: %s; command %04x at the %s rate, status %02x, %u patches taken, %llu ms", i, kStarts,
            start.found().held ? "off" : "on", text(result), start.command(),
            start.fast() ? "fast" : "first", start.status(), start.taken(), now / 1000000);
        if (result == BluetoothStart::Result::badPatches) {
            break;
        }
        _quick = false;
        IOSleep(i < kStarts ? kBetweenStarts : 0);
    }
    _line->close();
    if (!_sleeps) {
        PiError("Bluetooth stays off");
    }
    return false;
}

/// After the port was closed, or a fault while nobody had it open. What the last host has sent goes out first, as the chip may have half of it.
bool InfineonCYW43455Bluetooth::chipAnswers()
{
    IOLockLock(_lock);
    const bool failed = _gate->failed() || _line->failed();
    IOLockUnlock(_lock);
    BluetoothStart start(*_line);
    // _chip is not `ready`: nobody else touches _out now
    const bool well = !failed && _line->send(_out + _outGiven, _outFilled - _outGiven) && start.answers();
    if (!well) {
        PiError("%s: the chip is started anew", failed ? "after a fault" : "no answer to Reset");
        _quick = false; // perhaps a patch is wrong
    }
    IOLockLock(_lock);
    forget();
    IOLockUnlock(_lock);
    return well;
}

// MARK: - The port's state. All with the lock held

void InfineonCYW43455Bluetooth::change(uint32_t state, uint32_t mask)
{
    const uint32_t before = _state;
    _state = (_state & ~mask) | (state & mask);
    if (_state != before) {
        IOLockWakeup(_lock, &_state, false);
    }
}

IOReturn InfineonCYW43455Bluetooth::sleepForChange()
{
    return IOLockSleep(_lock, &_state, THREAD_ABORTSAFE) == THREAD_AWAKENED ? kIOReturnSuccess : kIOReturnIOError;
}

/// Both directions begin anew.
void InfineonCYW43455Bluetooth::forget()
{
    _gate->reset();
    _outGiven = _outFilled = 0;
    if (_line != nullptr) {
        _receiving.begin(_line->state());
    }
}

/// What the chip has said, into the gate, as far as there is room. The rest waits in the UART, which holds the chip off by RTS when it is full.
void InfineonCYW43455Bluetooth::pump()
{
    _gate->setNow(uptime());
    if (_model != nullptr) {
        ModelLine line{ *_model };
        _receiving.pump(line, *_gate);
        return;
    }
    WokenLine line{ *_line, _gate->wake(), _looksIn };
    if (!_receiving.pump(line, *_gate)) {
        fault();
    }
    if (_receiving.firstDamage()) {
        PiBasic("the first damage on the line since the gate began anew: %u framing errors, %u breaks; from now on they are only counted", _receiving.framingErrors(),
            _receiving.breaks());
    }
}

/// The line, or a chip that says nothing of it itself, has failed.
void InfineonCYW43455Bluetooth::fault()
{
    if (!_gate->failed()) {
        _faults++;
        _gate->fail();
    }
}

/// Bytes in front of the UART, that have passed the gate.
uint32_t InfineonCYW43455Bluetooth::ours() const
{
    return uint32_t(_outFilled - _outGiven);
}

/// Bytes on their way to the chip that can still get there.
uint32_t InfineonCYW43455Bluetooth::sending()
{
    return BluetoothSending::waiting(_gate->failed(), _line != nullptr ? _line->state().sendWaiting : 0, ours());
}

/// What has passed the gate, into the UART. True when nothing waits any more.
bool InfineonCYW43455Bluetooth::flush()
{
    if (_gate->failed()) {
        _outGiven = _outFilled; // the chip is gone
    } else if (_model != nullptr) {
        _model->take(_out + _outGiven, _outFilled - _outGiven, _rate);
        _outGiven = _outFilled;
    } else if (_outGiven != _outFilled && !_looksIn) { // in the sleep nothing may be sent: it goes after the wake
        _outGiven += _line->take(_out + _outGiven, uint32_t(_outFilled - _outGiven));
    }
    if (_outGiven != _outFilled) {
        return false;
    }
    _outGiven = _outFilled = 0;
    return true;
}

/// Moves what can be moved, and tells how full the queues are.
void InfineonCYW43455Bluetooth::refresh()
{
    pump(); // first, as it may find a fault: then nothing waits any more
    flush();
    const uint32_t waiting = sending();
    change((_gate->waiting() == 0 ? kReceiveEmpty | kReceiveLow : 0) | (BluetoothSending::empty(waiting) ? kSendEmpty : 0)
            | (BluetoothSending::low(waiting, ours()) ? kSendLow : 0),
        kReceiveEmpty | kReceiveLow | kSendEmpty | kSendLow);
}

uint32_t InfineonCYW43455Bluetooth::give(uint8_t *out, uint32_t room)
{
    uint32_t count = 0;
    for (size_t part = 1; part != 0 && count < room; count += uint32_t(part)) {
        pump();
        part = _gate->toHost(out + count, room - count);
    }
    return count;
}

// MARK: - What macOS's terminal layer calls

IOReturn InfineonCYW43455Bluetooth::acquirePort(bool sleep, void *)
{
    IOLockLock(_lock);
    IOReturn ret = kIOReturnSuccess;
    if (_chip == Chip::off && !_stopping) { // it could not be started when it was needed last: tried once more
        _chip = Chip::starting;
        IOLockWakeup(_lock, &_state, false);
    }
    for (;;) {
        if (_stopping || _chip == Chip::off) {
            ret = kIOReturnNotReady;
        } else if (_chip == Chip::starting || _chip == Chip::asleep || _chip == Chip::listening || _check) {
            ret = sleepForChange(); // whatever `sleep` says: it takes seconds, and has an end
        } else if ((_state & kAcquired) != 0) {
            ret = sleep ? sleepForChange() : kIOReturnExclusiveAccess;
        } else {
            break;
        }
        if (ret != kIOReturnSuccess) {
            break;
        }
    }
    if (ret == kIOReturnSuccess) {
        change(kIdle | kAcquired, ~0u);
        _gate->use().opened(true, uptime());
        refresh();
        _flow = 0;
        _parity = kNoParity;
        _stopBits = 2;
        _dataSize = 16;
    }
    IOLockUnlock(_lock);
    char name[32] = {};
    proc_selfname(name, sizeof(name));
    PiDetail("opened by %s: %x", name, ret);
    return ret;
}

IOReturn InfineonCYW43455Bluetooth::releasePort(void *)
{
    IOLockLock(_lock);
    const bool was = (_state & kAcquired) != 0;
    change(0, kOurs);
    if (was) {
        _gate->use().opened(false, uptime());
    }
    if (_model != nullptr) {
        const uint32_t commands = _commands, noise = _model->noise(), dropped = _model->dropped();
        forget();
        IOLockUnlock(_lock);
        PiDetail("closed after %u commands in all, %u bytes of noise, %u answers without room", commands, noise, dropped);
    } else {
        _check = was;
        IOLockWakeup(_lock, &_state, false); // the thread, also if the state is as it was
        const uint32_t packets = _gate->packets(), noise = _gate->noise(), refused = _refused;
        const UARTState now = _line->state();
        // Why it was closed, if not by a fault that is logged: who kept whom waiting. No command's parameters
        const uint16_t last = _gate->last();
        const bool answered = _gate->answered(), half = _gate->begun();
        const uint32_t unread = uint32_t(_gate->waiting()) + now.receiveWaiting, unsent = sending();
        const uint64_t at = uptime(), sent = at - _sentAt, heard = at - _heardAt, read = at - _readAt;
        IOLockUnlock(_lock);
        PiDetail("before the close: command %04x was %s; macOS sent %llu ms ago and read %llu ms ago, the chip sent %llu ms ago; %u bytes unread%s, %u not sent", last,
            answered ? "answered" : "NOT answered", sent, read, heard, unread, half ? ", half a packet" : "", unsent);
        PiDetail("closed; in all %u packets from the chip, %u bytes of noise, %u commands refused; %llu bytes in, %llu out, %u overruns, %u framing errors, %u breaks",
            packets, noise, refused, now.received, now.sent, now.overruns, now.framingErrors, now.breaks);
    }
    return was ? kIOReturnSuccess : kIOReturnNotOpen;
}

IOReturn InfineonCYW43455Bluetooth::setState(UInt32 state, UInt32 mask, void *)
{
    if ((mask & kOurs) != 0) {
        return kIOReturnBadArgument;
    }
    IOLockLock(_lock);
    const bool open = (_state & kAcquired) != 0;
    if (open) {
        change(state, mask);
    }
    IOLockUnlock(_lock);
    return open ? kIOReturnSuccess : kIOReturnNotOpen;
}

UInt32 InfineonCYW43455Bluetooth::getState(void *)
{
    IOLockLock(_lock);
    const uint32_t state = _state;
    IOLockUnlock(_lock);
    return state;
}

/// Returns when one of the bits in `mask` is as in `state`, or with an error when the port is closed or no longer active; for one bit also after a while
/// (BluetoothWatching).
IOReturn InfineonCYW43455Bluetooth::watchState(UInt32 *state, UInt32 mask, void *)
{
    IOLockLock(_lock);
    IOReturn ret = (_state & kAcquired) != 0 ? kIOReturnSuccess : kIOReturnNotOpen;
    uint64_t end;
    clock_interval_to_deadline(BluetoothWatching::kLimit, NSEC_PER_MSEC, &end);
    bool over = false;
    while (ret == kIOReturnSuccess) {
        const BluetoothWatching::Next next = BluetoothWatching::next(_state, *state, mask, over);
        if (next == BluetoothWatching::Next::done) {
            break;
        }
        if (next == BluetoothWatching::Next::sleepShort) {
            const wait_result_t woken = IOLockSleepDeadline(_lock, &_state, end, THREAD_ABORTSAFE);
            over = woken == THREAD_TIMED_OUT;
            ret = over || woken == THREAD_AWAKENED ? kIOReturnSuccess : kIOReturnIOError;
        } else {
            ret = next == BluetoothWatching::Next::ended ? kIOReturnIOError : sleepForChange();
        }
    }
    *state = _state;
    IOLockUnlock(_lock);
    return ret;
}

UInt32 InfineonCYW43455Bluetooth::nextEvent(void *)
{
    IOLockLock(_lock);
    refresh();
    const bool any = (_state & kReceiveEmpty) == 0;
    IOLockUnlock(_lock);
    return any ? kDataByte : kNothing;
}

IOReturn InfineonCYW43455Bluetooth::executeEvent(UInt32 event, UInt32 data, void *)
{
    IOReturn ret = kIOReturnSuccess;
    uint32_t rate = 0;
    IOLockLock(_lock);
    if ((_state & kAcquired) == 0) {
        ret = kIOReturnNotOpen;
    } else {
        switch (event) {
        case kActive:
            change(data != 0 ? kIsActive : 0, kIsActive);
            break;
        case kReceiveFlush:
            do {
                pump();
            } while (_gate->drop() != 0);
            refresh();
            break;
        case kRate:
            if (data / 2 != _rate) {
                rate = _rate = data / 2;
            }
            break;
        case kFlowControl: _flow = data; break;
        case kParity: _parity = data; break;
        case kStopBits: _stopBits = data; break;
        case kDataSize: _dataSize = data; break;
        default: break; // special characters and waiting times have no meaning here
        }
    }
    IOLockUnlock(_lock);
    if (rate != 0) {
        PiDetail("%u baud", rate);
    }
    return ret;
}

IOReturn InfineonCYW43455Bluetooth::requestEvent(UInt32 event, UInt32 *data, void *)
{
    if (data == nullptr) {
        return kIOReturnBadArgument;
    }
    IOReturn ret = kIOReturnSuccess;
    IOLockLock(_lock);
    switch (event) {
    case kActive: *data = (_state & kIsActive) != 0; break;
    case kSendSize: *data = BluetoothSending::kQueue; break;
    case kReceiveSize: *data = kReceiveQueue; break;
    case kSendRoom: *data = BluetoothSending::room(sending(), ours()); break;
    case kReceiveWaiting: *data = uint32_t(_gate->waiting()); break;
    case kRate: *data = _rate * 2; break;
    case kDataSize: *data = _dataSize; break;
    case kParity: *data = _parity; break;
    case kStopBits: *data = _stopBits; break;
    case kFlowControl: *data = _flow; break;
    default:
        *data = 0;
        ret = kIOReturnBadArgument;
        break;
    }
    IOLockUnlock(_lock);
    return ret;
}

IOReturn InfineonCYW43455Bluetooth::enqueueEvent(UInt32 event, UInt32 data, bool, void *refCon)
{
    return executeEvent(event, data, refCon); // nothing waits in front of it
}

/// Only data ever waits in the receive queue, and that is for dequeueData.
IOReturn InfineonCYW43455Bluetooth::dequeueEvent(UInt32 *event, UInt32 *data, bool, void *)
{
    if (event == nullptr || data == nullptr) {
        return kIOReturnBadArgument;
    }
    *event = kNothing;
    *data = 0;
    return kIOReturnSuccess;
}

IOReturn InfineonCYW43455Bluetooth::enqueueData(UInt8 *buffer, UInt32 size, UInt32 *count, bool sleep, void *)
{
    if (buffer == nullptr || count == nullptr) {
        return kIOReturnBadArgument;
    }
    *count = 0;
    IOLockLock(_lock);
    IOReturn ret = kIOReturnSuccess;
    for (;;) {
        if ((_state & kAcquired) == 0) {
            ret = kIOReturnNotOpen;
            break;
        }
        while (*count < size && flush()) { // the gate's output has room for one piece, and is empty again before the next
            constexpr uint32_t piece = sizeof(_out) - BluetoothGate::kLongestCommand;
            const uint32_t some = size - *count < piece ? size - *count : piece;
            _gate->setNow(uptime());
            _outFilled = _gate->fromHost(buffer + *count, some, _out);
            _sentAt = uptime();
            *count += some;
        }
        refresh();
        if (*count == size || !sleep) {
            break;
        }
        if (_outFilled == 0) { // the same as in dequeueData(): refresh() has made the room itself
            _caughtOut++;
            continue;
        }
        if ((_state & kIsActive) == 0) {
            ret = kIOReturnIOError;
            break;
        }
        ret = sleepForChange();
        if (ret != kIOReturnSuccess) {
            break;
        }
    }
    IOLockUnlock(_lock);
    return ret;
}

IOReturn InfineonCYW43455Bluetooth::dequeueData(UInt8 *buffer, UInt32 size, UInt32 *count, UInt32 min, void *)
{
    if (buffer == nullptr || count == nullptr || min > size) {
        return kIOReturnBadArgument;
    }
    *count = 0;
    IOLockLock(_lock);
    IOReturn ret = kIOReturnSuccess;
    for (;;) {
        if ((_state & kAcquired) == 0) {
            ret = kIOReturnNotOpen;
            break;
        }
        *count += give(buffer + *count, size - *count);
        _readAt = *count != 0 ? uptime() : _readAt;
        refresh();
        if (*count >= min) {
            break;
        }
        // refresh() itself has perhaps just fetched what we would sleep for. Its wake-up is over then, and the next bytes change nothing in the state:
        // we would sleep until macOS sends something. Stalls of 29 and 31 s in QEMU
        if (_gate->waiting() != 0) {
            _caughtIn++;
            continue;
        }
        if ((_state & kIsActive) == 0) {
            ret = kIOReturnIOError;
            break;
        }
        ret = sleepForChange();
        if (ret != kIOReturnSuccess) {
            break;
        }
    }
    IOLockUnlock(_lock);
    return ret;
}

// MARK: - What Wi-Fi's kext calls

/// Before Wi-Fi's half of the chip starts anew. Without the lock: three numbers, each right by itself. Nothing in this kext calls Wi-Fi's.
IOReturn InfineonCYW43455Bluetooth::callPlatformFunction(const OSSymbol *name, bool wait, void *devices, void *soundMS, void *onMS, void *last)
{
    if (name == nullptr || !name->isEqualTo(BluetoothUse::kCall)) {
        return super::callPlatformFunction(name, wait, devices, soundMS, onMS, last);
    }
    if (devices == nullptr || soundMS == nullptr || onMS == nullptr) {
        return kIOReturnBadArgument;
    }
    if (_gate == nullptr) {
        return kIOReturnOffline;
    }
    *static_cast<uint32_t *>(devices) = _gate->use().devices();
    *static_cast<uint32_t *>(soundMS) = _gate->use().soundMS(uptime());
    *static_cast<uint32_t *>(onMS) = _gate->use().onMS(uptime());
    return kIOReturnSuccess;
}

// MARK: - What the UART and the chip say

/// On the UART's thread.
void InfineonCYW43455Bluetooth::heard(void *self, uint32_t events)
{
    InfineonCYW43455Bluetooth *me = static_cast<InfineonCYW43455Bluetooth *>(self);
    if ((events & (kUARTOverrun | kUARTFailed)) != 0) {
        PiDetail("%s", (events & kUARTFailed) != 0 ? "the UART failed" : "the UART lost bytes");
    }
    IOLockLock(me->_lock);
    if (me->_chip == Chip::ready) {
        me->_heardAt = (events & kUARTReceived) != 0 ? uptime() : me->_heardAt;
        me->_receiving.heard(events);
        me->refresh();
        if (me->_gate->begun() && !me->_looks) {
            IOLockWakeup(me->_lock, &me->_state, false); // watchLine() looks whether its end comes
        }
        if (me->_gate->failed() && (me->_state & kAcquired) == 0 && !me->_check) { // nobody has the port open: started anew at once
            me->_check = true;
            IOLockWakeup(me->_lock, &me->_state, false);
        }
    }
    IOLockUnlock(me->_lock);
}

/// With the lock held. No parameters of any command: they could tell about somebody's devices.
void InfineonCYW43455Bluetooth::news(void *self, BluetoothGate::News news, uint16_t command, uint8_t value)
{
    InfineonCYW43455Bluetooth *me = static_cast<InfineonCYW43455Bluetooth *>(self);
    switch (news) {
    case BluetoothGate::News::refused:
        if (++me->_refused <= 100) {
            PiDetail("command %04x refused: %02x", command, value);
        }
        break;
    case BluetoothGate::News::chip: PiDetail("the chip's id is %u; macOS is told %u", value, me->_gate->knownChip()); break;
    case BluetoothGate::News::kept: PiDetail("command %04x is not for this chip: refused here", command); break;
    case BluetoothGate::News::missing: PiDetail("the chip's list of commands lacks bits %02x of octet %u; macOS is told that they are there", value, command); break;
    case BluetoothGate::News::crashed:
        me->_faults++;
        PiError("the chip reports a hardware error: %02x", value);
        break;
    case BluetoothGate::News::dumps:
        me->_faults++;
        PiError("the chip's firmware has crashed: it writes down its memory");
        break;
    case BluetoothGate::News::tooLong:
        me->_faults++;
        PiError("a packet that no chip sends: bytes were lost on the line");
        break;
    }
}

// MARK: - The model's log

/// With the lock held; IOLog may sleep, which is allowed under an IOLock. No parameters but of the few that tell nothing about anyone.
void InfineonCYW43455Bluetooth::seen(void *context, uint16_t command, const uint8_t *, uint8_t length, uint8_t status)
{
    InfineonCYW43455Bluetooth *self = static_cast<InfineonCYW43455Bluetooth *>(context);
    if (++self->_commands <= 400 || status != 0) {
        PiDetail("command %u: %04x, %u bytes: %s", self->_commands, command, length,
            status == 0 ? "done" : status == BluetoothModel::kUnknownCommand ? "REFUSED, unknown" : "REFUSED, wrong length or value");
    }
}
