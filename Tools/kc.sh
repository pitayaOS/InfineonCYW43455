#!/bin/bash
# Copyright 2026 Alex Garcia
# SPDX-License-Identifier: Apache-2.0
# kc.sh <name> [bundle id...]: builds the Xcode project's kext, refuses one that the Pi's processor cannot run, and makes
# build/kc/<name>.development, a kernel collection with it (../Shared/kc.sh).
set -euo pipefail; cd "$(dirname "$0")/.."; name="$1"; shift; mkdir -p build/kc build/logs
. Tools/paths.sh; need GPIO "the folder with BroadcomBCM2712GPIO.kext"
# RELEASE=1: the kexts as the user gets them, without the lines of development (InfineonCYW43455/PiLog.h)
xcode=build/xcode; quiet=()
if [ -n "${RELEASE:-}" ]; then xcode=build/xcode-release; quiet=('GCC_PREPROCESSOR_DEFINITIONS=$(inherited) PI_LOG_MAX=1'); fi
built=$xcode/Build/Products/Release/InfineonCYW43455.kext; say=build/logs/xcodebuild.log
../Shared/queued.sh build xcodebuild -scheme InfineonCYW43455 -configuration Release -derivedDataPath "$xcode" ${quiet[@]+"${quiet[@]}"} build > "$say" 2>&1 || { grep -E 'error:' "$say" || tail -5 "$say"; exit 1; }
python3 ../Shared/check_kext.py "$built/Contents/MacOS/InfineonCYW43455"; python3 Tools/check-classes.py "$built/Contents/MacOS/InfineonCYW43455"
# The driver of the chip's lines
gpio="$GPIO/BroadcomBCM2712GPIO.kext"
python3 ../Shared/check_kext.py "$gpio/Contents/MacOS/BroadcomBCM2712GPIO"
# BLUETOOTH=1: the kext of the Bluetooth half too
bluetooth=()
if [ -n "${BLUETOOTH:-}" ]; then
    kext=$xcode/Build/Products/Release/InfineonCYW43455Bluetooth.kext; bluetooth=(--kext "$kext" com.apple.iokit.IOSerialFamily com.apple.iokit.IOBluetoothFamily)
    ../Shared/queued.sh build xcodebuild -scheme InfineonCYW43455Bluetooth -configuration Release -derivedDataPath "$xcode" ${quiet[@]+"${quiet[@]}"} build > "$say" 2>&1 || { grep -E 'error:' "$say" || tail -5 "$say"; exit 1; }
    python3 ../Shared/check_kext.py "$kext/Contents/MacOS/InfineonCYW43455Bluetooth"; python3 Tools/check-classes.py "$kext/Contents/MacOS/InfineonCYW43455Bluetooth"
    # UART=<folder>: BroadcomBCM2712UART.kext from there too, for the real chip or for one behind QEMU's UART
    if [ -n "${UART:-}" ]; then
        python3 ../Shared/check_kext.py "$UART/BroadcomBCM2712UART.kext/Contents/MacOS/BroadcomBCM2712UART"; bluetooth+=(--kext "$UART/BroadcomBCM2712UART.kext")
    fi
fi
# What IONetworkingFamily needs, and what AppleMobileFileIntegrity needs in its turn
../Shared/kc.sh "build/kc/$name" --kext "$built" --kext "$gpio" com.apple.iokit.IONetworkingFamily com.apple.security.sandbox com.apple.driver.AppleMobileFileIntegrity \
    com.apple.driver.watchdog com.apple.security.quarantine ${bluetooth[@]+"${bluetooth[@]}"} "$@"
