#!/usr/bin/env python3
# Copyright 2026 Alex Garcia
# SPDX-License-Identifier: Apache-2.0
"""check-classes.py <binary of one of our kexts>: fails if a class of ours does not fit the class of Apple's that it is built on. Compared with the KDK
of macOS 26.5: each slot of the vtable must be Apple's, or a method of ours with the same name in the same place. The sizes are asserted in the headers.
Apple's vtable does not name pure virtual methods. For those of the bus, a subclass of Apple's does; for those of the serial driver, Apple's stream, which
passes each call on to the driver's method of the same name.

Uses ../Shared/apple_classes.py. Tools/kc.sh runs it at each build."""
import os
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../Shared"))
import apple_classes

SDIO, SERIAL = "AppleBCMWLANBusInterfaceSDIO", "InfineonCYW43455Bluetooth"
CORE, FAMILY, LOADER = "AppleBCMWLANCore", "IO80211Family", "IOImageLoader"
# ours, the kext of Apple's class, that class
CLASSES = {
    "InfineonCYW43455": [
        (SDIO, CORE, "AppleBCMWLANBusInterface"),
        ("InfineonCYW43455Skywalk", CORE, "AppleBCMWLANBusSkywalk"),
        ("InfineonCYW43455PacketPool", CORE, "AppleBCMWLANSkywalkPacketPool"),
        ("InfineonCYW43455TxQueue", CORE, "AppleBCMWLANSkywalkTxSubmissionQueue"),
        ("InfineonCYW43455TxDoneQueue", CORE, "AppleBCMWLANSkywalkTxCompletionQueue"),
        ("InfineonCYW43455RxQueue", CORE, "AppleBCMWLANSkywalkRxCompletionQueue"),
        ("InfineonCYW43455MulticastQueue", CORE, "AppleBCMWLANSkywalkMulticastQueue"),
        ("InfineonCYW43455Packet", FAMILY, "IO80211NetworkPacket"),
        ("InfineonCYW43455Images", LOADER, "IOImageLoaderDatastore"),
        ("InfineonCYW43455Hashes", LOADER, "IOImageLoaderHashstore"),
    ],
    "InfineonCYW43455Bluetooth": [(SERIAL, "IOSerialFamily", "IOSerialDriverSync")],
}


def binary(kext):
    return f"{apple_classes.EXTENSIONS}/{kext}.kext/Contents/MacOS/{kext}"


def called(first, count):
    """{slot: the serial driver's method that Apple's stream calls there}"""
    with open(binary("IOSerialFamily"), "rb") as f:
        data = f.read()
    if data[:4] == b"\xca\xfe\xba\xbe":  # objdump heeds no architecture: give it the arm64e part
        parts = [struct.unpack_from(">5I", data, 8 + 20 * i) for i in range(struct.unpack_from(">I", data, 4)[0])]
        at, length = next((o, z) for cpu, _, o, z, _ in parts if cpu == 0x100000C)
        data = data[at:at + length]
    with tempfile.NamedTemporaryFile() as thin:
        thin.write(data)
        thin.flush()
        code = subprocess.run(["xcrun", "objdump", "-d", "--no-show-raw-insn", thin.name], capture_output=True, text=True, check=True).stdout
    code = subprocess.run(["c++filt"], input=code, capture_output=True, text=True, check=True).stdout
    found = {}
    for name, given, body in re.findall(r"^[0-9a-f]+ <IOSerialStreamSync::(\w+)\((.*?)\)>:\n(.*?)\n\n", code, re.M | re.S):
        used = {int(n, 16) // 8 for n in re.findall(r"mov\s+x17, #(0x[0-9a-f]+)", body)} & set(range(first, first + count))
        if len(used) == 1:
            found[used.pop()] = f"IOSerialDriverSync::{name}({given}{', ' if given else ''}void*)"  # and the driver's own refCon
    return found


def apples(ours, kext, base):
    table = apple_classes.slots(binary(kext), base)
    pure = [i for i, name in enumerate(table) if "pure" in name]
    if pure and ours == SERIAL:
        names = called(pure[0], len(pure))
        table = [names.get(i, name) for i, name in enumerate(table)]
    elif pure and ours == SDIO:
        other = apple_classes.slots(binary("AppleBCMWLANBusInterfacePCIe"), "AppleBCMWLANBusInterfacePCIe")
        table = [name for name, _ in apple_classes.named(base, table, other)]
    return table


def main():
    kext = os.path.basename(sys.argv[1])
    if not os.path.isdir(apple_classes.KDK):
        print(f"warning: without {os.path.basename(apple_classes.KDK)} the classes are not compared with Apple's")
        return
    wrong = []
    for ours, home, base in CLASSES[kext]:
        mine = apple_classes.slots(sys.argv[1], ours)
        apple = apples(ours, home, base)
        while len(mine) > len(apple) and mine[-1].startswith(ours + "::"):
            mine.pop()  # new virtual methods of ours, after Apple's last
        own, bad = apple_classes.compare(mine, apple, ours)
        wrong += [f"{ours} does not fit {base}: {b}" for b in bad]
        print(f"{ours}: {len(mine)} slots, {len(own)} of them ours, {len(bad)} wrong")
    if wrong:
        sys.exit("error: " + "\n".join(wrong[:20]))


if __name__ == "__main__":
    main()
