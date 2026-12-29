// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0
// wifiswitch state|on|off|now|wrong: the workaround's switch in the Wi-Fi driver (FreshStart.hpp), set the way an app does it, and all that it tells
// clang -Wall -O2 -framework IOKit -framework CoreFoundation Tools/WiFiSwitch/wifiswitch.c -o wifiswitch
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <mach/mach_error.h>
#include <stdio.h>
#include <string.h>

int main(int count, char **arguments)
{
    const char *wish = count == 2 ? arguments[1] : "";
    const io_service_t driver = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleBCMWLANBusInterfaceSDIO"));
    if (driver == IO_OBJECT_NULL) {
        printf("wifiswitch: the driver is not there\n");
        return 1;
    }
    kern_return_t result = KERN_SUCCESS;
    if (strcmp(wish, "state") == 0) {
        static const char *const names[] = { "RestartAfter2GHz", "MayBeSlowAfter2GHz", "RestartsAfter2GHz", "RestartsNotBack", "Band" }; // RestartNow can only be set
        printf("wifiswitch:");
        for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            CFStringRef name = CFStringCreateWithCString(NULL, names[i], kCFStringEncodingUTF8);
            CFTypeRef value = IORegistryEntryCreateCFProperty(driver, name, NULL, 0);
            long long number = -1;
            if (value == NULL) {
                printf(" %s=missing", names[i]);
            } else if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
                printf(" %s=%s", names[i], CFBooleanGetValue(value) ? "true" : "false");
            } else if (CFGetTypeID(value) == CFNumberGetTypeID() && CFNumberGetValue(value, kCFNumberLongLongType, &number)) {
                printf(" %s=%lld", names[i], number);
            } else {
                printf(" %s=ANOTHER TYPE", names[i]);
            }
        }
        printf("\n");
        return 0;
    }
    if (strcmp(wish, "on") == 0 || strcmp(wish, "off") == 0) {
        result = IORegistryEntrySetCFProperty(driver, CFSTR("RestartAfter2GHz"), strcmp(wish, "on") == 0 ? kCFBooleanTrue : kCFBooleanFalse);
    } else if (strcmp(wish, "now") == 0) {
        result = IORegistryEntrySetCFProperty(driver, CFSTR("RestartNow"), kCFBooleanTrue);
    } else if (strcmp(wish, "wrong") == 0) { // each must be refused
        const int one = 1;
        CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &one);
        printf("wifiswitch: a number %x, a text %x, RestartNow false %x, something else %x\n", IORegistryEntrySetCFProperty(driver, CFSTR("RestartAfter2GHz"), number),
            IORegistryEntrySetCFProperty(driver, CFSTR("RestartAfter2GHz"), CFSTR("1")), IORegistryEntrySetCFProperty(driver, CFSTR("RestartNow"), kCFBooleanFalse),
            IORegistryEntrySetCFProperty(driver, CFSTR("RestartsNotBack"), number));
        const void *names[] = { CFSTR("RestartAfter2GHz"), CFSTR("Band") }, *values[] = { kCFBooleanTrue, number };
        CFDictionaryRef two = CFDictionaryCreate(NULL, names, values, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        printf("wifiswitch: two at once %x\n", IORegistryEntrySetCFProperties(driver, two));
        return 0;
    } else {
        printf("wifiswitch state|on|off|now|wrong\n");
        return 2;
    }
    printf("wifiswitch: %s: %x %s\n", wish, result, mach_error_string(result));
    return result == KERN_SUCCESS ? 0 : 1;
}
