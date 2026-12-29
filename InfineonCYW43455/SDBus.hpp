// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SDBus.hpp
//  InfineonCYW43455
//
//  The BCM2712's SD host: its start, its clock and lines, SDIO commands and their data. The registers, and the orders of steps where these agree, are from the drivers of
//  OpenBSD (sdhc.c, ISC), FreeBSD (sdhci.c, BSD-2-Clause) and EDK2 (SdMmcPciHcDxe, BrcmStbSdhciDxe; BSD-2-Clause-Patent), see CREDITS.md. It knows nothing of 1.8 V, of DMA
//  and of the card's interrupt: that is in SDHost.
//

#ifndef SDBus_hpp
#define SDBus_hpp

#include "Platform.hpp"

namespace cyw {

enum class Direction : uint8_t { read, write };

class SDBus {
public:
    /// The kind of answer: none; R4, which has no CRC; R1, R5 and R6; R1b, with busy on the data line after it.
    enum class Reply : uint8_t { none, unchecked, normal, busy };
    /// What the piece writes to 034h: the command's end, the transfer's end, room, data, and all errors. The card's interrupt (100h) is not in it.
    static constexpr uint32_t kStatuses = 0x03ff0033;

    explicit SDBus(Platform &platform) : _platform(platform) {}
    Platform &platform() { return _platform; }

    /// From any state to one in which a card can be identified.
    IOReturn reset();
    void stopClock();
    /// The fastest clock that is not above `hz`.
    IOReturn setClock(uint32_t hz);
    void setFourLines();
    IOReturn setHighSpeed();

    IOReturn command(uint8_t index, uint32_t argument, Reply reply, uint32_t *response = nullptr);
    IOReturn readByte(uint8_t function, uint32_t address, uint8_t &value);
    IOReturn writeByte(uint8_t function, uint32_t address, uint8_t value);
    /// `length`: up to 511 whole blocks, or less than one. `rising`: each byte has its own address.
    IOReturn read(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, uint8_t *data, size_t length);
    IOReturn write(uint8_t function, uint32_t address, bool rising, uint16_t blockSize, const uint8_t *data, size_t length);
    /// For data that go by DMA. After success endTransfer() has to follow; between the two only commands without data and without busy.
    IOReturn beginTransfer(Direction direction, uint8_t function, uint32_t address, bool rising, uint16_t blockSize, size_t length, uint32_t mode);
    IOReturn endTransfer();

    /// Failures of commands and transfers are expected: neither log nor count them.
    void setQuiet(bool quiet) { _quiet = quiet; }
    unsigned wireErrors = 0;

    /// Transfers begun by beginTransfer() with at least so many bytes sleep in endTransfer(), until the host's interrupt. The others are waited for awake.
    size_t sleepsFrom = SIZE_MAX;
    unsigned sleeps = 0;        ///< Transfers for which the thread went to sleep
    unsigned missedEnds = 0;    ///< Of these: the end was there, but no interrupt had told of it. More than a few mean that something is wrong with the interrupt

private:
    struct Request {
        uint8_t index = 0;
        Reply reply = Reply::none;
        uint32_t argument = 0;
        uint32_t blocks = 0; ///< for 004h: size and number; 0: no data
        uint32_t mode = 0;   ///< for the Transfer Mode register

        bool usesDataLines() const { return blocks != 0 || reply == Reply::busy; }
    };

    IOReturn startClock(uint32_t hz);
    bool resetLines(uint32_t which);
    IOReturn send(const Request &request, uint32_t *response);
    IOReturn await(uint32_t wanted, uint32_t errors, uint64_t limit);
    IOReturn sleepUntilEnd(uint64_t limit);
    IOReturn judge(uint32_t wanted, uint32_t errors) const;
    IOReturn failed(IOReturn result, const Request &request);

    Platform &_platform;
    Request _transfer;             ///< the one that runs
    size_t _length = 0;            ///< of its data
    uint32_t _said = 0;            ///< the last word of host or card, for the log
    uint16_t _largestBlock = 512;  ///< that the host can hold
    bool _running = false;         ///< between beginTransfer() and endTransfer()
    bool _byHand = false;          ///< read() or write() moves its data
    bool _stuck = false;           ///< the last reset of the lines did not end
    bool _quiet = false;
};

} // namespace cyw

#endif /* SDBus_hpp */
