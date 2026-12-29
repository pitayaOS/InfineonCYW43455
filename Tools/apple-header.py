#!/usr/bin/env python3
# Copyright 2026 Alex Garcia
# SPDX-License-Identifier: Apache-2.0
"""apple-header.py <out.hpp> <binary>:<Class> [<binary>:<Class>]... [--returns file]: a header that declares Apple classes as the KDK's binaries
have them, for kexts that subclass them. The classes are given from the base down; the first one's parent must have a public header (its first
slots are taken as inherited). Each class declares the virtual methods that are new in it, in slot order, with the parameter types of their mangled
names; a pure one ends in "= 0". Return types are void unless the --returns file names one ("Class::method int"): they matter only for methods that
a kext overrides or calls. Unknown types are declared opaque: struct, or enum if passed by value. Instance sizes come from the binary.
Uses ../Shared/apple_classes.py. Each slot's index is in a comment, so what Tools/check-classes.py says can be read against it."""
import os
import re
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../Shared"))
import apple_classes  # noqa: E402

KNOWN = {"bool", "char", "int", "short", "long", "unsigned", "void", "const", "signed", "float", "double", "OSObject", "OSDictionary", "OSString",
         "OSData", "OSArray", "OSNumber", "OSSymbol", "OSSet", "OSMetaClass", "OSMetaClassBase", "IOService", "IOWorkLoop", "IOEventSource",
         "IOCommandGate", "IOTimerEventSource", "IOMemoryDescriptor", "IOMemoryMap", "IOBufferMemoryDescriptor", "task", "thread_call",
         "OSCollection", "OSIterator", "IOCommand", "OSSerialize", "IORegistryEntry", "IORegistryPlane", "IONotifier", "IOUserClient", "IOReturn"}


NESTED = {}  # class -> types declared inside it, as mangled names show them


def declare(chain, public, returns, done, types, value_types):
    """The declarations of one chain of classes, from its public base down, leaving out those in `done`."""
    blocks = []
    parent_slots, parent = None, public
    # a pure slot has no name in the class that declares it: it takes the name of the method that a class further down puts there
    last = apple_classes.slots(*chain[-1])
    for binary, cls in chain:
        slots = apple_classes.slots(binary, cls)
        size = apple_classes.size(binary, cls)
        if parent_slots is None:
            inherited = [i for i, n in enumerate(slots) if "::" in n and n.split("::")[0] in KNOWN | {public}]
            start = max(inherited) + 1
        else:
            start = len(parent_slots)
        parent_slots, base = slots, parent
        parent = cls
        if cls in done:
            continue
        done.add(cls)
        own = []
        for i in range(start, len(slots)):
            n = slots[i]
            m = re.match(r"(?:(\w+)::)?(~?\w+)\((.*)\)( const)?$", n)
            if "pure" in n and i < len(last) and "pure" not in last[i]:
                n = last[i]
                m = re.match(r"(?:(\w+)::)?(~?\w+)\((.*)\)( const)?$", n)
                if m:
                    own.append((i, (m[2], m[3], m[4] or "", True)))
                    continue
            if "pure" in n or not m:
                own.append((i, None))
                continue
            own.append((i, (m[2], m[3], m[4] or "", False)))
            for outer, inner in re.findall(r"([A-Za-z_]\w*)::([A-Za-z_]\w*)", m[3]):
                NESTED.setdefault(outer, set()).add(inner)
            for t in re.findall(r"(?<!::)\b[A-Za-z_]\w*\b(?!::)", re.sub(r"\w+::\w+", "", m[3])):
                if t not in KNOWN:
                    types.add(t)
            for q in [q.strip() for q in m[3].split(",") if q.strip()]:
                if not q.endswith(("*", "&")) and re.match(r"^[A-Za-z_]\w*$", q) and q not in KNOWN:
                    value_types.add(q)
        overrides = [n for n in slots[:start] if n.startswith(cls + "::") and "~" not in n and "getMetaClass" not in n]
        lines = [f"class {cls} : public {base} {{", f"    OSDeclareDefaultStructors({cls})", "", "public:"]
        for nested in sorted(NESTED.get(cls, ())):
            lines.append(f"    struct {nested};")
        for n in overrides:
            m = re.match(r"\w+::(\w+)\((.*)\)( const)?$", n)
            if m:
                r = returns.get(f"{cls}::{m[1]}", "bool" if m[1] in ("init", "start") else "void")
                lines.append(f"    {r} {m[1]}({m[2]}){m[3] or ''} override;")
        for i, sig in own:
            if sig is None:
                lines.append(f"    virtual void _pure{i}() = 0; // {i}")
                continue
            name, params, const, pure = sig
            r = returns.get(f"{cls}::{name}", "void")
            lines.append(f"    virtual {r} {name}({params}){const}{' = 0' if pure else ''}; // {i}")
        lines += ["", f"    uint8_t _{cls}[{size:#x} - sizeof({base})]; // Apple's instance variables", "};",
                  f"static_assert(sizeof({cls}) == {size:#x});", ""]
        blocks.append("\n".join(lines))
    return blocks


def main():
    args = sys.argv[1:]
    returns = {}
    if "--returns" in args:
        i = args.index("--returns")
        for line in open(args[i + 1]):
            if line.strip() and not line.startswith("#"):
                key, _, kind = line.strip().partition(" ")
                returns[key] = kind.strip()
        del args[i:i + 2]
    out, rest = args[0], args[1:]
    chains, current = [], []
    for a in rest + ["--"]:
        if a == "--":
            if current:
                chains.append(current)
            current = []
        else:
            current.append(a)
    done, types, value_types, blocks = set(), set(), set(), []
    declared = set()
    for chain in chains:
        public = "OSObject"
        if chain[0] == "--base":
            public, chain = chain[1], chain[2:]
        declared.add(public)
        blocks += declare([c.split(":") for c in chain], public, returns, done, types, value_types)
    lines = ["// Declarations of interfaces of Apple's. Our own text here is under the Apache License 2.0; CREDITS.md says where each declaration comes from.", "// Generated by Tools/apple-header.py from the KDK of macOS 26.5 (25F71). Do not edit: change the --returns file and run it again.",
             "", "#pragma once", "", "#include <IOKit/IOService.h>", "#include <IOKit/IOEventSource.h>", "#include <IOKit/IOCommand.h>", ""]
    for t in sorted(done):
        lines.append(f"class {t};")
    for t in sorted(types - done - declared):
        lines.append(f"enum {t} : int;" if t in value_types else f"struct {t};")
    lines.append("")
    open(out, "w").write("\n".join(lines + blocks) + "\n")
    print(f"{out}: {len(done)} classes")


if __name__ == "__main__":
    main()
