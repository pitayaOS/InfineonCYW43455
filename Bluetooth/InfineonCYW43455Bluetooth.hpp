// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  InfineonCYW43455Bluetooth.hpp
//  InfineonCYW43455Bluetooth
//
//  The Bluetooth half of the CYW43455 as a serial port, /dev/cu.BLTH, for macOS's own bluetoothd. A thread of our own starts the chip (BluetoothStart),
//  and only then the port appears. If the chip cannot be started, there is no port, and Wi-Fi, the chip's other half, notices nothing.
//
//  All bytes pass the gate (BluetoothGate). A fault of the chip or the UART reaches bluetoothd as Hardware Error, at which it ends itself and is started
//  again by launchd; the port stays. Each time the port is closed the chip must answer a Reset, or it is started anew, as after every fault; whoever opens
//  the port meanwhile waits for that.
//
//  The node, under arm-io:
//    name                "bluetooth". bluetoothd and BlueTool look for a service of this name
//    compatible          "brcm,bcm43455-bt"
//    transport-encoding  3: the serial transport. See Documents/Design.md for why not 1
//    local-bd-address    the board's address, 6 bytes, the lowest first; the loader puts it in
//    firmware            where the loader has put the patch file: address and length, 8 bytes each
//    chip-model          for QEMU: the model answers in place of the chip, and there is no UART; its value, if any, is the chip id that it gives
//
//  Boot arguments, both for trials:
//    cywbtid=102         macOS is told this chip id and not 63: with it bluetoothd uses wide-band voice
//    cywbtfast=1         the patch file goes over at 3,000,000 baud
//

#ifndef InfineonCYW43455Bluetooth_hpp
#define InfineonCYW43455Bluetooth_hpp

#include "AppleSerial.hpp"
#include "BluetoothGate.hpp"
#include "BluetoothLine.hpp"
#include "BluetoothModel.hpp"
#include "BluetoothSending.hpp"

class InfineonCYW43455Bluetooth : public IOSerialDriverSync {
    OSDeclareDefaultStructors(InfineonCYW43455Bluetooth);

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    bool serializeProperties(OSSerialize *into) const override;
    /// Wi-Fi's kext asks whether Bluetooth is in use (BluetoothUse::kCall). Never waits.
    IOReturn callPlatformFunction(const OSSymbol *name, bool wait, void *devices, void *soundMS, void *onMS, void *) override;

    IOReturn setPowerState(unsigned long state, IOService *who) override;

    IOReturn acquirePort(bool sleep, void *refCon) override;
    IOReturn releasePort(void *refCon) override;
    IOReturn setState(UInt32 state, UInt32 mask, void *refCon) override;
    UInt32 getState(void *refCon) override;
    IOReturn watchState(UInt32 *state, UInt32 mask, void *refCon) override;
    UInt32 nextEvent(void *refCon) override;
    IOReturn executeEvent(UInt32 event, UInt32 data, void *refCon) override;
    IOReturn requestEvent(UInt32 event, UInt32 *data, void *refCon) override;
    IOReturn enqueueEvent(UInt32 event, UInt32 data, bool sleep, void *refCon) override;
    IOReturn dequeueEvent(UInt32 *event, UInt32 *data, bool sleep, void *refCon) override;
    IOReturn enqueueData(UInt8 *buffer, UInt32 size, UInt32 *count, bool sleep, void *refCon) override;
    IOReturn dequeueData(UInt8 *buffer, UInt32 size, UInt32 *count, UInt32 min, void *refCon) override;

private:
    /// Where the chip is. Only the thread changes it, but for `off`, which who opens the port turns into `starting`. While the computer sleeps: `listening`, the chip is on and
    /// keeps its links, and keyboards and mice wake the computer; or `asleep`, it has no power until the computer wakes.
    enum class Chip : uint8_t { starting, ready, off, asleep, listening };

    bool readNode(IOService *provider);
    bool startModel(IOService *provider);
    bool publish();
    void joinPower();
    static UInt32 wakeCheck(void *self);
    IOReturn setWakeCheck(bool on);
    bool listen();
    void listenNoMore();
    static void run(void *self, wait_result_t);
    void work();
    bool startChip();
    bool chipAnswers();

    void change(uint32_t state, uint32_t mask);
    IOReturn sleepForChange();
    void refresh();
    void pump();
    bool flush();
    uint32_t ours() const;
    uint32_t sending();
    void fault();
    void watchLine();
    void forget();
    uint32_t give(uint8_t *out, uint32_t room);
    static void heard(void *self, uint32_t events);
    static void news(void *self, BluetoothGate::News news, uint16_t command, uint8_t value);
    static void seen(void *self, uint16_t command, const uint8_t *parameters, uint8_t length, uint8_t status);

    IOLock *_lock;               ///< for everything below but _line and _patches
    uint32_t _state;             ///< of the port, as macOS's terminal layer knows it; threads sleep on its address
    uint32_t _rate;              ///< bits per second, as macOS set them. The real line stays at the chip's rate whatever is set
    uint32_t _flow, _parity, _stopBits, _dataSize;
    Chip _chip;
    bool _check;                 ///< the port was closed: see whether the chip still answers
    bool _stopping, _running;    ///< the thread
    bool _sleeps;                ///< the computer does, or is about to: the thread takes the chip's power
    bool _down;                  ///< and it is off
    bool _powered;               ///< macOS changes our power, too
    bool _wakes;                 ///< the kernel asks us in its sleep whether somebody is there (cywbtwake=0: not)
    bool _looksIn;               ///< and the line is quiet for that. Changed only while all threads run, read by wakeCheck()
    uint32_t _wokeUp, _stayedOn; ///< how often, for the log
    IOSerialStreamSync *_stream;
    uint8_t _address[6];         ///< the highest byte first
    OSData *_patches;
    bool _quick;                 ///< the patches go over at the fast rate (cywbtfast=0: not), until something fails. Only the thread's
    BluetoothLine *_line;        ///< the real chip, or
    BluetoothModel *_model;      ///< the model
    BluetoothGate *_gate;
    uint8_t _out[1024 + BluetoothGate::kLongestCommand]; ///< has passed the gate and waits for room in the UART: from _outGiven to _outFilled
    size_t _outGiven, _outFilled;
    BluetoothSending _sending;
    BluetoothReceiving _receiving;
    bool _looks;                 ///< the thread looks again and again whether the line moves
    uint64_t _sentAt, _heardAt, _readAt; ///< in ms: macOS sent something, the chip did, macOS read something. For the log
    uint32_t _commands;          ///< that the model has seen, for the log
    uint32_t _caughtIn, _caughtOut; ///< how often dequeueData() and enqueueData() would have slept although there were bytes, or room. For the log
    uint32_t _refused, _faults, _starts; ///< commands by the chip; of the chip or the UART; of the chip. For the log
};

#endif /* InfineonCYW43455Bluetooth_hpp */
