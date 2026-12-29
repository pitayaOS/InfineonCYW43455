// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  Test.hpp
//  Tests
//
//  What a test needs. A test is a function that throws. One that cannot run here throws Skipped: it is counted apart, as it has shown nothing.
//

#ifndef Test_hpp
#define Test_hpp

#include "Board.hpp"
#include "WiFiChip.hpp"

#include <algorithm>
#include <memory>

struct Register {
    Register(const char *name, void (*run)());
};

struct Skipped {
    const char *why;
};

#define TEST(name)                         \
    static void name();                    \
    static const Register name##_(#name, name); \
    static void name()
#define CHECK(condition) \
    do {                 \
        if (!(condition)) fail(place(__FILE__, __LINE__, #condition)); \
    } while (0)
#define OK(expression) CHECK((expression) == kIOReturnSuccess)

std::string place(const char *file, int line, const char *what);

/// What the driver has logged since the last Rig was made.
extern std::vector<std::string> logged;
bool wasLogged(const std::string &part);
/// Those of them that every build prints, and on the serial port: PiError's.
extern std::vector<std::string> errors;
bool wasWrong(const std::string &part);

Data bytes(const std::string &text);
/// Something that is different everywhere.
Data noise(size_t length);

extern const uint8_t kAddress[6];
extern const std::string kSettings;

/// A board and the driver's logic on it.
struct Rig {
    explicit Rig(Fault fault = Fault::none);
    IOReturn identify() { return chip.identify(); }
    IOReturn load(const Data &code);

    Board board;
    std::unique_ptr<cyw::FrameBuffers> buffers = std::make_unique<cyw::FrameBuffers>();
    cyw::WiFiChip chip{ board };
    Data code, settings = bytes(kSettings);
    cyw::FirmwareFiles files;
};

#endif /* Test_hpp */
