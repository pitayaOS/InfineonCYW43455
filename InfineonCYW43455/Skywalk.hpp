// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Skywalk.hpp
//  InfineonCYW43455
//
//  The data path between Apple's Wi-Fi driver and the chip: the bus's Skywalk object and its queues, subclasses of the core's own, as Apple's
//  PCIe bus has them. See Documents/Design.md.
//

#ifndef Skywalk_hpp
#define Skywalk_hpp

#include "AppleBCMWLANBusInterface.hpp"
#include "AppleBCMWLANSkywalk.hpp"
#include "Turns.hpp"

/// A packet, as the core's code handles them. The core's pool makes none itself: each bus brings its own class.
class InfineonCYW43455Packet : public IO80211NetworkPacket {
    OSDeclareDefaultStructors(InfineonCYW43455Packet)
};

class InfineonCYW43455PacketPool : public AppleBCMWLANSkywalkPacketPool {
    OSDeclareDefaultStructors(InfineonCYW43455PacketPool)

public:
    IOSkywalkPacket *newPacketWithDescriptor(IOSkywalkPacketDescriptor *descriptor) override;
};
class InfineonCYW43455Skywalk;

/// Where macOS's packets leave: IOSkywalkFamily hands them here (the core's action calls dequeuePackets), and they go to the bus.
class InfineonCYW43455TxQueue : public AppleBCMWLANSkywalkTxSubmissionQueue {
    OSDeclareDefaultStructors(InfineonCYW43455TxQueue)

public:
    unsigned int dequeuePackets(OSObject *owner, IO80211NetworkPacket **packets, unsigned int count, void *context) override;
    InfineonCYW43455Skywalk *skywalk = nullptr; // not retained: it owns this queue
    unsigned number = 0;                        // among the interface's transmit queues
};
class InfineonCYW43455TxDoneQueue : public AppleBCMWLANSkywalkTxCompletionQueue {
    OSDeclareDefaultStructors(InfineonCYW43455TxDoneQueue)
};
class InfineonCYW43455RxQueue : public AppleBCMWLANSkywalkRxCompletionQueue {
    OSDeclareDefaultStructors(InfineonCYW43455RxQueue)
};
class InfineonCYW43455MulticastQueue : public AppleBCMWLANSkywalkMulticastQueue {
    OSDeclareDefaultStructors(InfineonCYW43455MulticastQueue)
};

class InfineonCYW43455Skywalk : public AppleBCMWLANBusSkywalk {
    OSDeclareDefaultStructors(InfineonCYW43455Skywalk)

public:
    /// How a frame (Ethernet, as macOS sends it) goes to the chip. False: not now, the packet stays in its queue.
    using FrameSender = bool (*)(OSObject *bus, const uint8_t *frame, size_t length, uint8_t priority);

    /// The packet pool that all interfaces share, as Apple's PCIe bus makes it.
    bool initWithBus(AppleBCMWLANBusInterface *bus, IO80211WorkQueue *workQueue, CCLogStream *logger, CCFaultReporter *faults, FrameSender send);

    /// From the transmit queues: each packet's frame to the chip; the packets wait for completeTransmitted(). Returns how many were taken.
    unsigned int transmit(unsigned queue, IO80211NetworkPacket **packets, unsigned int count);
    /// From the bus's completion pass: the packets sent go back to macOS.
    void completeTransmitted();
    /// A frame from the chip (Ethernet) to macOS. False if there is no interface or no packet for it.
    bool receive(const uint8_t *frame, size_t length);
    void free() override;

    IOReturn registerSkywalkInterface(skywalkInterfaceRegisterParams_t *params) override;
    IOReturn attachTxSubmissionQueues(IO80211SkywalkInterface *interface) override;
    IOReturn detachTxSubmissionQueues(IO80211SkywalkInterface *interface) override;
    void completeRegistration(unsigned int value) override;
    void setInterfaceBitmap(unsigned int bitmap) override;

private:
    AppleBCMWLANBusInterface *_bus = nullptr;
    IO80211WorkQueue *_workQueue = nullptr;
    CCLogStream *_logger = nullptr;
    CCFaultReporter *_faults = nullptr;
    InfineonCYW43455PacketPool *_pool = nullptr;
    FrameSender _send = nullptr;
    // The infrastructure interface's queues (the first that registers); retained
    IO80211SkywalkInterface *_interface = nullptr; // not retained: only compared
    static constexpr unsigned kTransmitQueues = cyw::Turns::kMost;
    InfineonCYW43455TxQueue *_transmit[kTransmitQueues] = {};
    InfineonCYW43455MulticastQueue *_multicast = nullptr;
    cyw::Turns _turns; // the queues that had more packets than the chip took, or than fit in _sent: they are asked again once those are back
    InfineonCYW43455TxDoneQueue *_transmitted = nullptr;
    InfineonCYW43455RxQueue *_received = nullptr;
    static constexpr unsigned kWaiting = 256;
    IOSkywalkPacket *_sent[kWaiting];
    unsigned _sentCount = 0;
    bool _keptSaid = false;
};

#endif /* Skywalk_hpp */
