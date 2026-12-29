// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  AppleBCMWLANBusInterfaceSDIO.hpp
//  InfineonCYW43455
//
//  Our bus for Apple's Wi-Fi driver: the class that AppleBCMWLANCore's personality "AppleBCMWLAN SDIO" looks for. The kernel's side: the
//  core's queues, buffers and packets, the work queue and its timer. What goes to the chip and comes back is Exchange's.
//

#ifndef AppleBCMWLANBusInterfaceSDIO_hpp
#define AppleBCMWLANBusInterfaceSDIO_hpp

#include "AppleBCMWLANBusInterface.hpp"
#include "Exchange.hpp"
#include "Journal.hpp"
#include "ModelPort.hpp"
#include "Registers.hpp"
#include "SDIOPort.hpp"

#include <IOKit/IOEventSource.h>
#include <IOKit/IOFilterInterruptEventSource.h>
#include <IOKit/IOTimerEventSource.h>

class InfineonCYW43455Skywalk;
class AppleBCMWLANBusInterfaceSDIO;

/// Runs the core's completion callbacks on the work queue, after the bus has put commands and answers into the core's queues; Apple's PCIe bus
/// has AppleBCMWLANCallbackEventSource for this.
class InfineonCYW43455Completions : public IOEventSource {
    OSDeclareDefaultStructors(InfineonCYW43455Completions)

public:
    static InfineonCYW43455Completions *withBus(AppleBCMWLANBusInterfaceSDIO *bus);
    void signal();

protected:
    bool checkForWork() override;

private:
    volatile UInt32 _pending = 0;
};

class AppleBCMWLANBusInterfaceSDIO : public AppleBCMWLANBusInterface, private cyw::Exchange::Owner {
    OSDeclareDefaultStructors(AppleBCMWLANBusInterfaceSDIO)

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;

    IOImageDescriptor *allocateImageDescriptor(IOService const *provider, OSDictionary *dictionary) const override;
    AppleBCMWLANChipImage *allocChipImage(unsigned long long, unsigned long long, unsigned long long, unsigned long long, unsigned long long,
        unsigned long long) const override;
    IOReturn generateChipImage(AppleBCMWLANChipImage *image) const override;
    IOReturn completeChipImage(AppleBCMWLANChipImage *image) const override;
    IOReturn loadChipImage(AppleBCMWLANChipImage const *image) override;
    IOReturn registerDriver(AppleBCMWLANCore *core, AppleBCMWLANBusInterfaceCallbacks *callbacks) override;
    IOReturn unregisterDriver(AppleBCMWLANCore *core, AppleBCMWLANBusInterfaceCallbacks *callbacks) override;
    IOReturn setupForcedTrap(forcedFwTrapReason reason) override;
    IOReturn trap(unsigned int code) override;
    AppleBCMWLANTxBuffer *newTxBuffer(unsigned long long size, IO80211BufferPool *pool) const override;
    IOReturn parseOTP(OSObject *owner, OTPTupleHandler handler, void *context) override;
    unsigned long long getMaxControlFrameHeaders() const override;
    unsigned long long getMaxRxControlFramePayload() const override;
    unsigned long long getMaxTxControlFramePayload() const override;
    unsigned int getMaxOutstandingTxDataFrames() const override;
    unsigned int getMaxActiveCommandCount() const override;
    bool isPowerOn() const override;
    bool isBusRegisteredAndPoweredOn() override;
    IOReturn reset() override;
    IOReturn prepareForWoW() override;
    IOReturn halt(bool) override;
    IOService *getProvisioningRoot() const override;
    unsigned int getSoCRAMSize() const override;
    IOReturn logState() const override;
    IOReturn getModuleInfo(OSDictionary *info, OSString **name) override;
    bool setOLYHALPropertyHelper(char const *key, OSObject *value) override;
    IOReturn setAMFMPropertyHelper(OSString *key, OSString *value) override;
    OSDictionary *getFilesDB() override;
    bool isSecureBootEnabled() override;
    IOReturn requestIOTx(requestIOTxTypes type) override;
    IOReturn pollRxIOs() override;
    bool workPendingForEpoch(unsigned long long *epoch) override;
    unsigned int getChipNumber() override;
    void FWSetupDone() override;
    AppleBCMWLANBusSkywalk *getBusSkywalk() override;
    bool needWorkQueue() override;
    bool allocateSkywalkBusResource() override;
    IO80211WorkQueue *getWorkQueue() const override;
    void free() override;
    bool serializeProperties(OSSerialize *out) const override;
    IOReturn setProperties(OSObject *properties) override;
    // The sleep of the whole computer (Documents/Design.md): the chip loses its power, and with it its firmware
    IOReturn setPowerState(unsigned long state, IOService *who) override;
    void joinPMtree(IOService *driver) override;
    bool isSystemHibernating(unsigned int &state) override;

    /// For InfineonCYW43455Completions: hands the core what is completed and answered.
    void reportCompleted();

private:
    bool allocateCommandPath();
    IOReturn requestGated(void *type, void *, void *, void *);
    void configureModel(IOService *provider);
    void publishRestarts(bool always);
    uint64_t _published[5] = {};
    void timeout(IOTimerEventSource *timer);
    // The chip calls
    void makeInterrupt(IOService *provider);
    void removeInterrupt();
    bool interruptOccurred(IOFilterInterruptEventSource *source);
    void handleNothing(IOInterruptEventSource *, int) {}
    void askModel(IOTimerEventSource *timer);
    void called();
    // Exchange's results, on the work queue's thread
    void answered(void *command, cyw::Bytes answer) override;
    void happened(cyw::Bytes event) override;
    void received(cyw::Bytes frame) override;
    void counted(cyw::Bytes statistics) override;
    void noted(uint32_t command, bool set, const char *name, int32_t status, bool stoodIn) override;
    void ordered(uint32_t command, const char *name, cyw::Bytes value) override;
    void logJoinState(const char *when);
    static bool sendFrame(OSObject *bus, const uint8_t *frame, size_t length, uint8_t priority);
    AppleBCMWLANCore *_core = nullptr;
    CCFaultReporter *_faults = nullptr; // both made in start(); the base only points to them
    IO80211FaultReporter *_faultsForCore = nullptr;
    uint64_t _untaken = 0;     // frames that came in and found no packet or no open queue
    uint32_t _lastJoinState = 0xffffffff;

    IO80211WorkQueue *_workQueue = nullptr; // shared with the core, as Apple's PCIe bus does
    InfineonCYW43455Skywalk *_skywalk = nullptr;

    // The command path, as Apple's PCIe bus has it (allocateIPCDescriptorQueues, allocateIPCPools, allocateIPCTimers)
    AppleBCMWLANCommandQueue *_commands = nullptr, *_completed = nullptr, *_committed = nullptr;
    AppleBCMWLANObjectQueue *_events = nullptr, *_answers = nullptr;
    IO80211BufferPool *_answerBuffers = nullptr, *_eventBuffers = nullptr;
    InfineonCYW43455Completions *_completions = nullptr;
    IOTimerEventSource *_timer = nullptr; // when the chip is asked again
    uint32_t _armed = 0;                  // for how many microseconds the timer was set; 0: it is not
    bool _switched = false;               // the sysctl is there
    bool _due = false;                    // it fired: the work queue's thread takes the next step
    IOFilterInterruptEventSource *_interrupt = nullptr;
    int _ways = cyw::SDIOPort::byDMA; // as _port and _exchange have it
    IOTimerEventSource *_modelCalls = nullptr; // in place of it, for the model
    volatile UInt32 _called = 0;
    void armTimer();
    void giveCommitted();
    void dropAll();
    Registers _platform; // the SDIO host's too; mapped only for the real chip
    cyw::Exchange _exchange{ _platform, *this };

    // The real chip
    bool findChip(IOService *provider);
    cyw::SDIOPort _port{ _platform };
    cyw::FrameBuffers *_frames = nullptr;
    uint8_t _address[6] = {};

    // In QEMU, a model of the chip in place of SDIO: the node's "chip-model" property
    bool _modelled = false;
    ChipModel _model;
    cyw::ModelPort _modelPort{ _model };
    void stopChip();

    void joinPower();
    static IOReturn announced(void *bus, void *, UInt32 message, IOService *, void *, vm_size_t);
    IONotifier *_announcer = nullptr; // macOS says that a sleep comes, before any driver's power is changed
    bool _powered = false;            // macOS changes our power, too
    bool _asleep = false;             // from our own power's end until its return. Written within the gate
    volatile bool _falls = false;     // a sleep was announced
    volatile bool _goes = false;      // our power is about to end, or gone: no firmware is loaded any more
    volatile bool _loads = false;     // and one that is being loaded is waited for
    IOReturn load();
};


#endif /* AppleBCMWLANBusInterfaceSDIO_hpp */
