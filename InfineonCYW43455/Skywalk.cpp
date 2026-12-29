// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Skywalk.cpp
//  InfineonCYW43455
//
//  Sizes and order as in Apple's AppleBCMWLANPCIeSkywalk (allocSkywalkCommonResources, registerSkywalkInterface), read in the KDK's binary.
//

#include "Skywalk.hpp"
#include "Log.hpp"

#include <IOKit/IOLib.h>

// IOSkywalkFamily's, not virtual
extern void IOSkywalkNetworkPacket_setHeadroom(IOSkywalkNetworkPacket *packet, uint8_t headroom) asm("__ZN22IOSkywalkNetworkPacket11setHeadroomEh");
extern void IOSkywalkNetworkPacket_setLinkHeaderLength(IOSkywalkNetworkPacket *packet, uint8_t length) asm(
    "__ZN22IOSkywalkNetworkPacket19setLinkHeaderLengthEh");

OSDefineMetaClassAndStructors(InfineonCYW43455Packet, IO80211NetworkPacket)
OSDefineMetaClassAndStructors(InfineonCYW43455PacketPool, AppleBCMWLANSkywalkPacketPool)
OSDefineMetaClassAndStructors(InfineonCYW43455TxQueue, AppleBCMWLANSkywalkTxSubmissionQueue)
OSDefineMetaClassAndStructors(InfineonCYW43455TxDoneQueue, AppleBCMWLANSkywalkTxCompletionQueue)
OSDefineMetaClassAndStructors(InfineonCYW43455RxQueue, AppleBCMWLANSkywalkRxCompletionQueue)
OSDefineMetaClassAndStructors(InfineonCYW43455MulticastQueue, AppleBCMWLANSkywalkMulticastQueue)
OSDefineMetaClassAndStructors(InfineonCYW43455Skywalk, AppleBCMWLANBusSkywalk)

namespace {

// Apple's PCIe bus's defaults
constexpr uint32_t kTxQueue = 512, kRxQueue = 1024, kPackets = 4 * 512 + 512 + 2 * 1024 + 256, kBuffer = 0x800;

// A packet now or not at all. Without this an empty pool is waited for, on the one thread that gives sent packets back to it, and after 20 s the kernel panics.
constexpr IOOptionBits kNoWait = 1;

/// What the core passes to registerSkywalkInterface, as far as it is read here.
struct RegisterParams {
    IO80211SkywalkInterface *interface;
    uint8_t txQueues;
    uint8_t pad[7];
    const uint32_t *acs;                               // one per transmit queue
    AppleBCMWLANSkywalkTxSubmissionQueue **txOut;      // as many
    void *unused4;
    AppleBCMWLANSkywalkTxCompletionQueue **txDoneOut;
    AppleBCMWLANSkywalkRxCompletionQueue **rxOut;
    AppleBCMWLANSkywalkMulticastQueue **multicastOut; // optional
    AppleBCMWLANSkywalkPacketPool **poolOut1;
    AppleBCMWLANSkywalkPacketPool **poolOut2;
    uint16_t value80;
    uint8_t pad80[6];
    CCLogStream *logger;                               // optional: for this interface's queues
};
static_assert(offsetof(RegisterParams, txOut) == 24 && offsetof(RegisterParams, rxOut) == 48 && offsetof(RegisterParams, value80) == 80
    && offsetof(RegisterParams, logger) == 88);

/// AppleBCMWLANSkywalkPoolOptions as Apple's PCIe bus fills it.
struct PoolOptions {
    uint32_t packets, buffers, bufferSize, one, zero, one2;
    uint64_t zero2;
};

/// WMM's access categories, as apple80211_wme_ac numbers them
cyw::Turns::Class classOf(uint32_t ac)
{
    using Class = cyw::Turns::Class;
    return ac == 3 ? Class::voice : ac == 2 ? Class::video : ac == 1 ? Class::background : Class::rest;
}

template <class Queue> Queue *make()
{
    Queue *queue = OSTypeAlloc(Queue);
    return queue;
}

} // namespace

/// As Apple's PCIe pool, without its own fields: the packet's base class initialises it from the pool.
IOSkywalkPacket *InfineonCYW43455PacketPool::newPacketWithDescriptor(IOSkywalkPacketDescriptor *descriptor)
{
    InfineonCYW43455Packet *packet = OSTypeAlloc(InfineonCYW43455Packet);
    if (packet != nullptr && !packet->initWithPool(this, descriptor, 0)) {
        OSSafeReleaseNULL(packet);
    }
    return packet;
}

bool InfineonCYW43455Skywalk::initWithBus(AppleBCMWLANBusInterface *bus, IO80211WorkQueue *workQueue, CCLogStream *logger, CCFaultReporter *faults,
    FrameSender send)
{
    _send = send;
    if (!AppleBCMWLANBusSkywalk::init()) {
        return false;
    }
    _bus = bus;
    _workQueue = workQueue;
    _logger = logger;
    _faults = faults;
    const PoolOptions options = { kPackets, kPackets, kBuffer, 1, 0, 1, 0 };
    _pool = make<InfineonCYW43455PacketPool>();
    const bool made = _pool != nullptr
        && _pool->initWithName("AppleBCMWLANSkywalkPool", bus, reinterpret_cast<const AppleBCMWLANSkywalkPoolOptions *>(&options), logger, faults);
    PiDetail("skywalk packet pool: %d", made);
    if (!made) {
        OSSafeReleaseNULL(_pool);
    }
    return made;
}

void InfineonCYW43455Skywalk::free()
{
    _sentCount = 0; // the pool takes back whatever is still out, as it goes. Not from here: that would call queues that the core has taken off the work queue
    for (InfineonCYW43455TxQueue *&queue : _transmit) {
        if (queue != nullptr) {
            queue->skywalk = nullptr;
        }
        OSSafeReleaseNULL(queue);
    }
    OSSafeReleaseNULL(_multicast);
    OSSafeReleaseNULL(_transmitted);
    OSSafeReleaseNULL(_received);
    OSSafeReleaseNULL(_pool);
    AppleBCMWLANBusSkywalk::free();
}

IOReturn InfineonCYW43455Skywalk::registerSkywalkInterface(skywalkInterfaceRegisterParams_t *raw)
{
    RegisterParams *params = reinterpret_cast<RegisterParams *>(raw);
    if (params->interface == nullptr || params->txOut == nullptr || params->txDoneOut == nullptr || params->rxOut == nullptr) {
        return kIOReturnBadArgument;
    }
    AppleBCMWLANSkywalkPacketPool *pool = _pool; // all interfaces share it, as on Apple's PCIe bus
    CCLogStream *logger = params->logger != nullptr ? params->logger : _logger;
    const uint16_t id = 0; // for each interface: enough for one, which is all that this firmware and macOS use here
    bool ok = true;
    for (unsigned i = 0; i < params->txQueues && ok; i++) {
        InfineonCYW43455TxQueue *queue = make<InfineonCYW43455TxQueue>();
        ok = queue != nullptr && queue->initWithPoolAndQueueInfo(reinterpret_cast<OSObject *>(params->interface), pool, id, i,
                                     apple80211_wme_ac(params->acs != nullptr ? params->acs[i] : 0), kTxQueue, logger, _faults, _workQueue);
        if (queue != nullptr) {
            queue->skywalk = this;
            queue->number = i < kTransmitQueues ? i : kTransmitQueues - 1;
        }
        params->txOut[i] = queue;
    }
    InfineonCYW43455TxDoneQueue *done = ok ? make<InfineonCYW43455TxDoneQueue>() : nullptr;
    ok = done != nullptr && done->initWithPoolAndQueueInfo(reinterpret_cast<OSObject *>(params->interface), pool, id, params->txQueues, kTxQueue, _workQueue);
    *params->txDoneOut = done;
    InfineonCYW43455RxQueue *rx = ok ? make<InfineonCYW43455RxQueue>() : nullptr;
    ok = rx != nullptr && rx->initWithPoolAndQueueInfo(reinterpret_cast<OSObject *>(params->interface), pool, id, params->txQueues + 1, kRxQueue, _workQueue);
    *params->rxOut = rx;
    if (ok && params->multicastOut != nullptr) {
        InfineonCYW43455MulticastQueue *multicast = make<InfineonCYW43455MulticastQueue>();
        ok = multicast != nullptr && multicast->initWithInterface(params->interface);
        *params->multicastOut = multicast;
    }
    if (ok && params->poolOut1 != nullptr) {
        *params->poolOut1 = pool;
    }
    if (ok && params->poolOut2 != nullptr) {
        *params->poolOut2 = pool;
    }
    PiDetail("skywalk interface registers: %d, %u transmit queues, classes %u %u %u %u", ok, params->txQueues, params->acs != nullptr && params->txQueues > 0 ? params->acs[0] : 99,
        params->acs != nullptr && params->txQueues > 1 ? params->acs[1] : 99, params->acs != nullptr && params->txQueues > 2 ? params->acs[2] : 99,
        params->acs != nullptr && params->txQueues > 3 ? params->acs[3] : 99);
    if (ok) {
        if (_received == nullptr) {
            _interface = params->interface;
            for (unsigned i = 0; i < params->txQueues && i < kTransmitQueues; i++) {
                _transmit[i] = static_cast<InfineonCYW43455TxQueue *>(params->txOut[i]);
                _transmit[i]->retain();
                _turns.setClass(i, classOf(params->acs != nullptr ? params->acs[i] : 0));
            }
            if (params->multicastOut != nullptr) {
                _multicast = static_cast<InfineonCYW43455MulticastQueue *>(*params->multicastOut);
                _multicast->retain();
            }
            done->retain();
            rx->retain();
            _transmitted = done;
            _received = rx;
        }
    }
    return ok ? kIOReturnSuccess : kIOReturnNoMemory;
}

unsigned int InfineonCYW43455TxQueue::dequeuePackets(OSObject *, IO80211NetworkPacket **packets, unsigned int count, void *)
{
    return skywalk != nullptr ? skywalk->transmit(number, packets, count) : 0;
}

unsigned int InfineonCYW43455Skywalk::transmit(unsigned queue, IO80211NetworkPacket **packets, unsigned int count)
{
    unsigned int taken = 0;
    if (count == 0 || !_turns.may(queue)) {
        return 0; // others have waited longer: the packets stay in IOSkywalkFamily's queue until its turn
    }
    while (taken < count && _sentCount < kWaiting) {
        IO80211NetworkPacket *packet = packets[taken];
        const uint8_t *frame = reinterpret_cast<const uint8_t *>(packet->getDataVirtualAddress()) + packet->getDataOffset();
        const unsigned int length = packet->getDataLength();
        if (_send != nullptr && length != 0 && !_send(_bus, frame, length, _turns.priority(queue))) {
            break; // the chip takes no more just now
        }
        _sent[_sentCount++] = packet;
        taken++;
    }
    if (taken != 0) {
        _turns.took(queue);
    }
    if (taken < count) {
        _turns.wait(queue); // the rest wait in IOSkywalkFamily's queue until the sent ones are back
    }
    return taken;
}

void InfineonCYW43455Skywalk::completeTransmitted()
{
    if (_sentCount != 0 && _transmitted != nullptr) {
        const IOReturn result = _transmitted->IOSkywalkTxCompletionQueue::enqueuePackets(_sent, _sentCount, 0);
        if (result != kIOReturnSuccess) { // mostly Offline: Wi-Fi is being switched off, and the queue is closed. It has taken none of them, so they stay here until it does
            if (!_keptSaid) {
                PiDetail("skywalk %u packets sent are given back later: %x", _sentCount, result);
            }
            _keptSaid = true;
            return;
        }
    }
    _keptSaid = false;
    _sentCount = 0;
    // requestDequeue() with 0 sends what it can before it returns, so the order of these calls is who gets the room
    _turns.askAll([this](unsigned queue) {
        if (_transmit[queue] != nullptr) {
            _transmit[queue]->requestDequeue(nullptr, 0);
        }
    });
}

bool InfineonCYW43455Skywalk::receive(const uint8_t *frame, size_t length)
{
    IOSkywalkPacket *packet = nullptr;
    if (_received == nullptr || _pool == nullptr || length > 2048 || _pool->allocatePacket(&packet, kNoWait) != kIOReturnSuccess || packet == nullptr) {
        return false;
    }
    auto *network = static_cast<IO80211NetworkPacket *>(packet);
    // Only this gives a new packet its buffer; for receiving (1), as Apple's PCIe pool does it
    if (network->prepareWithQueue(nullptr, 1) != kIOReturnSuccess) {
        _pool->deallocatePacket(packet);
        return false;
    }
    IOSkywalkNetworkPacket_setHeadroom(network, 0);
    uint8_t *data = reinterpret_cast<uint8_t *>(packet->getDataVirtualAddress()) + packet->getDataOffset();
    memcpy(data, frame, length);
    packet->setDataLength(unsigned(length));
    IOSkywalkNetworkPacket_setLinkHeaderLength(network, 14);
    IOSkywalkPacket *const packets[1] = { packet };
    const IOReturn result = _received->IOSkywalkRxCompletionQueue::enqueuePackets(packets, 1, 0);
    if (result != kIOReturnSuccess) {
        _pool->deallocatePacket(packet);
        return false;
    }
    return true;
}

/// The link is up: the queues begin, as Apple's PCIe bus enables them here. Without it macOS's packets stay in them.
IOReturn InfineonCYW43455Skywalk::attachTxSubmissionQueues(IO80211SkywalkInterface *interface)
{
    PiDetail("skywalk attachTxSubmissionQueues");
    if (interface != _interface) {
        return kIOReturnSuccess;
    }
    if (_multicast != nullptr) {
        _multicast->enable();
        _multicast->requestDequeue();
    }
    for (InfineonCYW43455TxQueue *queue : _transmit) {
        if (queue != nullptr) {
            queue->enable();
            queue->requestDequeue(nullptr, 0);
        }
    }
    return kIOReturnSuccess;
}

IOReturn InfineonCYW43455Skywalk::detachTxSubmissionQueues(IO80211SkywalkInterface *interface)
{
    PiDetail("skywalk detachTxSubmissionQueues");
    if (interface != _interface) {
        return kIOReturnSuccess;
    }
    if (_multicast != nullptr) {
        _multicast->disable();
    }
    for (InfineonCYW43455TxQueue *queue : _transmit) {
        if (queue != nullptr) {
            queue->disable();
        }
    }
    return kIOReturnSuccess;
}

void InfineonCYW43455Skywalk::completeRegistration(unsigned int value) { PiDetail("skywalk completeRegistration(%u)", value); }
void InfineonCYW43455Skywalk::setInterfaceBitmap(unsigned int bitmap) { PiDetail("skywalk setInterfaceBitmap(%x)", bitmap); }
