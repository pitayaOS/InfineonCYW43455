// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDHost.hpp
//  InfineonCYW43455
//
//  The BCM2712's SD host as the driver uses it: SDBus, and beside it 1.8 V with DDR50 if asked for, frames by DMA (ADMA2) if asked for, and the card's interrupt.
//

#ifndef SDHost_hpp
#define SDHost_hpp

#include "SDBus.hpp"

namespace cyw {

class SDHost : public SDBus {
public:
    static constexpr uint32_t kFastHz = 50000000;

    using SDBus::SDBus;

    /// Everything off, then 3.3 V, one data line, and the clock a card is identified at.
    IOReturn reset();
    /// As the register says, whoever wrote it: true before the first reset() if a system crashed with the lines at 1.8 V.
    bool isLow();
    /// After the card has agreed to 1.8 V: CMD11, and the lines' voltage changes on both sides. After an error only the card's power brings it back.
    IOReturn lowerVoltage();
    /// 3.3 V again. Only while the card has no power.
    void restoreVoltage();
    /// Data on both edges of kFastHz (DDR50). The card knows already.
    IOReturn setDoubleRate();
    bool lowered = false, doubled = false; ///< what is so now
    unsigned doubledErrors() const { return _doubledErrors + (doubled ? wireErrors - _errorsBefore : 0); } ///< with the double rate, since the driver runs

    /// Lets the card's interrupt through, once: whoever hears it calls takeInterrupt(). If the card wants something already, it comes at once.
    void allowInterrupt();
    /// For the interrupt's handler, whatever it came for. If a transfer has ended, the thread that sleeps for it wakes up. True: the card calls; it is held back until it is
    /// allowed again. The status is only read, so that this may run beside a command.
    static bool takeInterrupt(Platform &platform);

    /// `length` is whole blocks of `blockSize`, or less than one block. `rising`: each byte has its own address.
    IOReturn read(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, uint8_t *data, size_t length);
    IOReturn write(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, const uint8_t *data, size_t length);

    /// Whole blocks from kLeastDirect bytes on go by the host's DMA, if the platform lets it to their place; `table` must be such a place too. Before reset().
    /// `direct` may change at any time between two transfers.
    void setTable(uint32_t *table) { _table = table; }
    volatile bool direct = false;
    /// The frames' transfers of kLeastDirect bytes or more that went well, and how long they took: by hand, and by DMA.
    struct Way {
        uint64_t transfers = 0, us = 0;
    } ways[2];
    static constexpr size_t kLeastDirect = 512;

private:
    bool prepare(const uint8_t *data, size_t length);
    void count(uint8_t function, size_t length, bool byDMA, uint64_t since);
    void change(uint32_t offset, uint32_t mask, uint32_t value) { platform().change(offset, mask, value); }

    uint32_t *_table = nullptr;
    unsigned _errorsBefore = 0, _doubledErrors = 0;
};

} // namespace cyw

#endif /* SDHost_hpp */
