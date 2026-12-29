// Declarations of interfaces of Apple's. Our own text here is under the Apache License 2.0; CREDITS.md says where each declaration comes from.

//
//  AppleBCMWLANBusInterface.hpp
//  InfineonCYW43455
//
//  The base class of a bus for Apple's Wi-Fi driver, AppleBCMWLANCore.kext of macOS 26.5 (25F71), for which Apple publishes no header. Names,
//  order and size come from the KDK's binary: each slot's comment is its index in the vtable. Return types are read from Apple's own
//  implementations (AppleBCMWLANBusInterfacePCIe) and matter only for the methods we override or call. Tools/check-classes.py, which Tools/kc.sh
//  runs, compares every build with Apple's class.
//
//  The core attaches to a bus whose class is called AppleBCMWLANBusInterfaceSDIO (its personality "AppleBCMWLAN SDIO"), and then calls
//  registerDriver() with a table of callbacks. Commands come as AppleBCMWLANTxBuffer objects in BCDC framing; see Documents/Design.md.
//

#ifndef AppleBCMWLANBusInterface_hpp
#define AppleBCMWLANBusInterface_hpp

#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOCommand.h>

// Apple's types, opaque here. Their names are part of the mangled names, so they must be spelled as Apple does.
class AppleBCMWLANBusSkywalk;
class AppleBCMWLANCore;
class IO80211Buffer;
class IO80211BufferPool;
class IO80211FaultReporter;
class IO80211FlowQueue;
class IOImageDescriptor;
class IOImageLoader;
struct AppleBCMWLANBusInterfaceCallbacks;
struct HSICOTPTupleVers1;
struct IO80211FlowQueueHash;
struct apple80211_timesync_info;
struct ether_addr;
enum forcedFwTrapReason : int;
enum requestIOTxTypes : int;

/// IO80211Family's work loop for Wi-Fi drivers; only what we use.
class IO80211WorkQueue : public IOWorkLoop {
public:
    static IO80211WorkQueue *workQueue();
};

class CCDataStream;
class CCLogStream;
class AppleBCMWLANBusInterface;

class IO80211SkywalkInterface;
struct skywalkInterfaceRegisterParams_t;

/// The bus's side of the data path for each interface that the core makes; getBusSkywalk() hands it out. Apple's PCIe bus has a subclass.
class AppleBCMWLANBusSkywalk : public OSObject {
    OSDeclareDefaultStructors(AppleBCMWLANBusSkywalk)

public:
    bool init() override; // 21; free() is OSObject's

    virtual IOReturn registerSkywalkInterface(skywalkInterfaceRegisterParams_t *params);           // 39
    virtual IOReturn attachTxSubmissionQueues(IO80211SkywalkInterface *interface);                 // 40
    virtual IOReturn detachTxSubmissionQueues(IO80211SkywalkInterface *interface);                 // 41
    virtual void collectAdapterStats(char *out, unsigned long room, unsigned long, unsigned long); // 42
    virtual void setMonitorMode(bool on);                                                         // 43
    virtual bool validateRxDMAStall();                                                            // 44
    virtual void completeRegistration(unsigned int);                                              // 45
    virtual void setInterfaceBitmap(unsigned int bitmap);                                         // 46
    virtual unsigned short findFlowIdWithFlowHash(IO80211FlowQueueHash *hash);                     // 47
    virtual void setCommonLogger(OSObject *logger);                                               // 48
    virtual void retrievePendingPacketsOnRoam(unsigned int *, unsigned int *);                    // 49
};                                                                                                // no fields of its own

static_assert(sizeof(AppleBCMWLANBusSkywalk) == 0x10, "the size of AppleBCMWLANBusSkywalk in macOS 26.5");

/// A chip image's seven parts, in the order of Apple's PCIe bus's allocChipImage(): firmware, provisioning, NVRAM, signature, platform
/// configuration, regulatory, TxCap. In the image itself they must follow each other as initWithRange() checks it.
struct Segment {
    unsigned long long offset, length;
};
struct Ranges {
    Segment firmware, provisioning, nvram, signature, platformConfiguration, regulatory, txCap;
};

/// The firmware as the core loads it, an IOImageDescriptor; only what we use.
class AppleBCMWLANChipImage : public OSObject {
public:
    static AppleBCMWLANChipImage *withRange(unsigned long long size, Ranges const &ranges, CCLogStream *logger, unsigned long alignment);
    /// Maps the image's parts into a task: their addresses and lengths go into `map` (twelve or more words).
    IOReturn prepareMapping(struct task *into, struct AppleBCMWLANChipImageMap &map);
};

/// A buffer for commands and packets, in the core; an IOCommand. Only what we use.
class AppleBCMWLANTxBuffer : public OSObject {
public:
    static AppleBCMWLANTxBuffer *withOptions(AppleBCMWLANBusInterface const *bus, unsigned long long size, IO80211BufferPool *pool);
    void *getPayload(unsigned long long offset);
    unsigned long long getPayloadLength() const;
    void setStatus(int status); // an IOReturn: the core reads it when the command completes
};

/// The core's queues between it and its bus; only what we use. The lock* functions take the queue's lock, as the core's Commander does.
class AppleBCMWLANCommandQueue : public OSObject {
public:
    static AppleBCMWLANCommandQueue *withCapacity(unsigned int capacity);
    IOCommand *lockDequeue();
    void lockEnqueue(IOCommand *command);
    unsigned int getSize() const;
};
class AppleBCMWLANObjectQueue : public OSObject {
public:
    static AppleBCMWLANObjectQueue *withCapacity(unsigned int capacity);
    bool(enqueue)(OSObject *object); // in parentheses: <kern/queue.h> has macros of these names
    OSObject *(dequeue)();
    unsigned int getSize() const;
};

/// What the bus hands the core's callbacks: how many commands it takes and the queue they go into (and, for packets, the same again). The
/// core's own copy is in its instance variables at +592 (transmit), +616 (completion) and +640 (committed).
struct TxIODescriptor {
    unsigned short commandCount;
    unsigned short pad[3];
    AppleBCMWLANCommandQueue *commands;
    unsigned short packetCount;
    unsigned short activeDataACs;
    unsigned int pad2;
};
static_assert(sizeof(TxIODescriptor) == 24, "TxIODescriptor in macOS 26.5");

/// Answers and events for the core, at +656 and +664 of its instance variables.
struct RxIODescriptor {
    AppleBCMWLANObjectQueue *events;
    AppleBCMWLANObjectQueue *commands;
};

/// IO80211Family's options for a pool of buffers, as Apple's PCIe bus fills them for its answers ("ctlRx").
struct IO80211BufferPoolOptions {
    unsigned long long count, size, flags;
    const char *name;
    IO80211FaultReporter *faults;
    unsigned int direction; // 1 for received
    unsigned int pad;
    unsigned long long zero[2];
};
/// IO80211BufferPool::withOptions, a static of a class that the generated header declares.
extern IO80211BufferPool *IO80211BufferPool_withOptions(IO80211BufferPoolOptions *options, bool dynamic) asm(
    "__ZN17IO80211BufferPool11withOptionsEP24IO80211BufferPoolOptionsb");

/// corecapture's fault reporter; only what we use.
class CCFaultReporter : public OSObject {
public:
    static CCFaultReporter *withStreamWorkloop(CCDataStream *stream, IOWorkLoop *workLoop);
};

/// IO80211Family's wrapper of it, which the core asks for through its bus.
class IO80211FaultReporter : public OSObject {
public:
    static IO80211FaultReporter *allocWithParams(CCFaultReporter *reporter);
};

/// What getCCLogs() hands out: the corecapture streams of the bus's logger, the one for faults last.
struct AppleBCMWLANCCLogs {
    void *streams[4];
    CCDataStream *faults; // the last: Apple's PCIe bus's deferredStart() reads it at +32 (the first is no stream for faults: macOS panics with it)
};
static_assert(sizeof(AppleBCMWLANCCLogs) == 40, "getCCLogs() in macOS 26.5");

typedef int (*OTPTupleHandler)(OSObject *, unsigned char, unsigned char, const void *, void *);

class AppleBCMWLANBusInterface : public IOService {
    OSDeclareAbstractStructors(AppleBCMWLANBusInterface)

public:
    // Its overrides of IOService and OSObject
    bool init(OSDictionary *dictionary) override;
    void free() override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    const char *stringFromReturn(IOReturn result) override;
    int errnoFromReturn(IOReturn result) override;

    virtual bool isSystemHibernating(unsigned int& a0); // 272
    virtual bool isWatchdogBlocked(); // 273
    virtual bool needWorkQueue(); // 274
    virtual IO80211WorkQueue * getWorkQueue() const; // 275
    virtual bool busSupportsACFlowControl(); // 276
    virtual IOImageDescriptor * allocateImageDescriptor(IOService const* a0, OSDictionary* a1) const = 0; // 277
    virtual AppleBCMWLANChipImage * allocChipImage(unsigned long long a0, unsigned long long a1, unsigned long long a2, unsigned long long a3, unsigned long long a4, unsigned long long a5) const = 0; // 278
    virtual IOReturn generateChipImage(AppleBCMWLANChipImage* a0) const = 0; // 279
    virtual IOReturn validateChipImage(AppleBCMWLANChipImage const* a0) const; // 280
    virtual IOReturn verifyImages(OSDictionary const* a0, IOImageLoader const* a1) const; // 281
    virtual IOReturn completeChipImage(AppleBCMWLANChipImage* a0) const = 0; // 282
    virtual IOReturn loadChipImage(AppleBCMWLANChipImage const* a0) = 0; // 283
    virtual IOReturn registerDriver(AppleBCMWLANCore* a0, AppleBCMWLANBusInterfaceCallbacks* a1); // 284
    virtual IOReturn unregisterDriver(AppleBCMWLANCore* a0, AppleBCMWLANBusInterfaceCallbacks* a1); // 285
    virtual void notifyDriverFail(); // 286
    virtual AppleBCMWLANTxBuffer * newTxBuffer(unsigned long long a0, IO80211BufferPool* a1) const = 0; // 287
    virtual IOReturn parseOTP(OSObject* a0, OTPTupleHandler a1, void* a2) = 0; // 288
    virtual IOReturn parseOTPTuple(unsigned char a0, unsigned char a1, void const* a2, void* a3); // 289
    virtual unsigned long long getMaxControlFrameHeaders() const = 0; // 290
    virtual unsigned long long getMaxRxControlFramePayload() const; // 291
    virtual void overwriteMaxRxControlFramePayload(unsigned long long a0); // 292
    virtual unsigned long long getMaxTxControlFramePayload() const = 0; // 293
    virtual unsigned int getMaxOutstandingTxDataFrames() const = 0; // 294
    virtual unsigned int getMaxActiveCommandCount() const = 0; // 295
    virtual bool isPowerOn() const = 0; // 296
    virtual bool isBusRegisteredAndPoweredOn() = 0; // 297
    virtual IOReturn reset() = 0; // 298
    virtual bool watchdogPowerCheckBypass() const; // 299
    virtual void FWSetupDone(); // 300
    virtual IOReturn prepareForWoW() = 0; // 301
    virtual IOReturn halt(bool a0) = 0; // 302
    virtual IOReturn wake(); // 303
    virtual bool supportsTrap(); // 304
    virtual IOReturn trap(unsigned int a0); // 305
    virtual bool isFWTrap(); // 306
    virtual IOReturn setupForcedTrap(forcedFwTrapReason a0); // 307
    virtual IOService * getProvisioningRoot() const = 0; // 308
    virtual unsigned int getSoCRAMSize() const = 0; // 309
    virtual IOReturn readUCodeRAM(unsigned int a0, OSData* a1, unsigned long long a2, unsigned int a3); // 310
    virtual unsigned int getUCodeSCRSize() const; // 311
    virtual unsigned int getUCodeSHMSize() const; // 312
    virtual IOReturn performDebugAction(int a0, unsigned int a1, void* a2, unsigned long long* a3); // 313
    virtual void dumpState(char* a0, unsigned int a1, unsigned int a2, bool a3) const; // 314
    virtual IOReturn logState() const = 0; // 315
    virtual void setMMIOLogState(bool a0); // 316
    virtual IOReturn wakeupHost(); // 317
    virtual IOReturn toggleDeviceWake(bool& a0); // 318
    virtual IOReturn sd_devreg(int a0, int a1, unsigned int a2, unsigned char& a3, bool& a4); // 319
    virtual IOReturn sbreg(int a0, unsigned int a1, unsigned int& a2, bool& a3); // 320
    virtual IOReturn lowerWlanRegOn(); // 321
    virtual IOReturn dsEnableDisable(); // 322
    virtual IOReturn getModuleInfo(OSDictionary* a0, OSString** a1) = 0; // 323
    virtual bool setOLYHALPropertyHelper(char const* a0, OSObject* a1) = 0; // 324: true if it is done
    virtual IOReturn setAMFMPropertyHelper(OSString* a0, OSString* a1) = 0; // 325
    virtual void dumpStatistics(); // 326
    virtual void clearStatistics(); // 327
    virtual void logLowLevelState(); // 328
    virtual void disconnectBus(); // 329
    virtual IOReturn requestIOTx(requestIOTxTypes a0); // 330
    virtual IOReturn pollRxIOs(); // 331
    virtual unsigned int getChipNumber(); // 332
    virtual bool shouldGenerateFileName(); // 333
    virtual OSDictionary * getFilesDB() = 0; // 334
    virtual void setFaultReporter(CCFaultReporter* a0); // 335
    virtual void setIO80211FaultReporter(IO80211FaultReporter* a0); // 336
    virtual bool isSecureBootEnabled() = 0; // 337
    virtual void cancelRingMgmtTimers(); // 338
    virtual bool busSupportsFlowId(); // 339
    virtual IO80211FlowQueue * requestFlowQueue(ether_addr const& a0, ether_addr const& a1, unsigned int a2, unsigned char a3); // 340
    virtual void releaseFlowQueue(IO80211FlowQueue* a0); // 341
    virtual void crashRetainCTSWaitPowerOffTimeout(); // 342
    virtual void crashRetainCTSWaitCommitRingsTimeout(); // 343
    virtual IOReturn sendHostTimeSyncMessage(unsigned short a0, IO80211Buffer* a1, unsigned int a2); // 344
    virtual IOReturn getTimestampingCapabilities(bool* a0, bool* a1); // 345
    virtual IOReturn getPacketTSCounter(unsigned int* a0); // 346
    virtual IOReturn enablePacketTimestamping(); // 347
    virtual IOReturn disablePacketTimestamping(); // 348
    virtual IOReturn enableTimeSyncEngine(bool a0); // 349
    virtual void disableTimeSyncEngine(); // 350
    virtual IOReturn testTimeSyncEngine(unsigned int a0); // 351
    virtual IOReturn dumpTimeSyncInfo(char* a0, int a1, int a2); // 352
    virtual IOReturn getTimeSyncInfo(apple80211_timesync_info* a0); // 353
    virtual void configureTimeSyncCapability(bool a0, unsigned int a1); // 354
    virtual void workaroundPTMIfNeeded(); // 355
    virtual bool isPacketTimestampingEnabledGated(); // 356
    virtual bool isPortEnableFailure(); // 357
    virtual bool busSupportsTrapInfo(); // 358
    virtual unsigned int getTrapInfoSequenceNum(); // 359
    virtual IOReturn copyTrapInfoBlob(unsigned char* a0, unsigned long a1); // 360
    virtual bool busSupportsCrashTracerTrapMiniDump(); // 361
    virtual IOReturn copyCrashTracerTrapMiniDump(unsigned char* a0, unsigned long a1); // 362
    virtual bool workPendingForEpoch(unsigned long long* a0); // 363
    virtual AppleBCMWLANCore * getCoreDriver(); // 364
    virtual void setStopDataPath(bool a0); // 365
    virtual bool getStopDataPath(); // 366
    virtual void setLlwTxRingSize(unsigned int a0); // 367
    virtual void setTxRingSize(unsigned int a0); // 368
    virtual void setRxRingSize(unsigned int a0); // 369
    virtual void setTxSubmissionQueueSize(unsigned int a0); // 370
    virtual void setSkywalkPacketPoolSize(unsigned int a0); // 371
    virtual bool doesHWIdentifiersKeyContainString(char const* a0, char const* a1, unsigned long a2); // 372
    virtual bool doesHWIdentifiersKeyEqualString(char const* a0, char const* a1, unsigned long a2); // 373
    virtual void printWorkPendingForIPCStats(); // 374
    virtual void driverRegisterCompletion(); // 375
    virtual void driverUnregisterCompletion(); // 376
    virtual void parseVersion1Tuple(unsigned char a0, unsigned char a1, HSICOTPTupleVers1 const* a2); // 377
    virtual IOReturn initDebug(); // 378
    virtual void destroyDebug(); // 379
    virtual void freeResources(); // 380
    virtual IOReturn setVendorIdProperty(OSString* a0); // 381
    virtual AppleBCMWLANBusSkywalk * getBusSkywalk(); // 382
    virtual void findAndReleaseFlowQueue(IO80211FlowQueueHash* a0); // 383
    virtual void findAndReleaseFlowQueueWithFlowId(IO80211FlowQueueHash* a0, unsigned short a1); // 384
    virtual bool allocateSkywalkBusResource(); // 385: true if it has one
    virtual unsigned int getActiveTxPacketCount(); // 386
    virtual unsigned int getActiveRxBufferCount(); // 387
    virtual bool isFWLowLatencySupportEnabled(); // 388
    virtual void setChipUnrecoverable(); // 389
    virtual bool isSystemWokenByWiFi(char* a0, char const* a1, unsigned long a2); // 390
    virtual IOReturn setShutdownActionBlock(int (^a0)()); // 391
    virtual bool isIOKitEnvironment(); // 392
    virtual bool isIOKitModePreferred(); // 393

    // Not virtual, in the core
    AppleBCMWLANCCLogs getCCLogs();
    CCLogStream *getLogger() const;
    CCFaultReporter *getFaultReporter();
    IO80211FaultReporter *getIO80211FaultReporter();

    // The command path, in the core; see Documents/Design.md
    void setTxDescriptorCommandQueue(AppleBCMWLANCommandQueue *queue);
    void setTxCompletionDescriptorCommandQueue(AppleBCMWLANCommandQueue *queue);
    void setTxCommittedCommandDescriptorQueue(AppleBCMWLANCommandQueue *queue);
    void setRxDescriptorEventQueue(AppleBCMWLANObjectQueue *queue);
    void setRxDescriptorCommandQueue(AppleBCMWLANObjectQueue *queue);
    void setTxDescriptorCommandioCount(unsigned short count);
    void setTxDescriptorPacketactiveDataACs(unsigned short acs);
    void setTxDescriptorPacketioCount(unsigned short count);
    TxIODescriptor getTxDescriptor();
    TxIODescriptor getTxCompletionDescriptor();
    RxIODescriptor getRxDescriptor();
    AppleBCMWLANCommandQueue *getTxDescriptorCommandQueue();
    AppleBCMWLANCommandQueue *getTxCommittedCommandDescriptorQueue();
    AppleBCMWLANCommandQueue *getTxCompletionDescriptorCommandQueue();
    AppleBCMWLANObjectQueue *getRxDescriptorCommandQueue();
    AppleBCMWLANObjectQueue *getRxDescriptorEventQueue();
    void dequeueTxIOs(TxIODescriptor &descriptor);
    void reportCommittedTxCommands();
    void reportCompletedTxIOs(TxIODescriptor &descriptor, int);
    void enqueueRxIOs(RxIODescriptor &descriptor);

protected:
    void *_ivars; // Apple's instance variables: the core and its callbacks at +0 and +584

};

static_assert(sizeof(AppleBCMWLANBusInterface) == 0x90, "the size of AppleBCMWLANBusInterface in macOS 26.5");

#endif /* AppleBCMWLANBusInterface_hpp */
