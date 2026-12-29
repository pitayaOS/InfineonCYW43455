// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FirmwareStore.cpp
//  InfineonCYW43455
//

#include "FirmwareStore.hpp"
#include "Gzip.hpp"
#include "Log.hpp"

#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/OSAtomic.h>
#include <libkern/crc.h>
#include <kern/thread.h>

namespace firmware_store {

const char *const kNames[count] = { "cyw43455.bin", "cyw43455.clm_blob", "cyw43455.txt", "cyw43455.txcap" };
const char *const kTypes[count] = { "Firmware", "Regulatory", "NVRAM", "TxCap" };

namespace {

constexpr char kConsumer[] = "com.apple.driver.AppleBCMWLANCore";
const UInt64 kMost[count - 1] = { 4 << 20, 1 << 20, 64 << 10 };
const uint8_t kTxCap[16] = {};

OSData *gFiles[count]; // set once by the bus's start, before the core can ask; never changed after
IOLock *gLock = IOLockAlloc();
volatile bool gCoreRegistered = false;
IOWorkLoop *gWorkLoop; // the core's, retained; changed with gCoreRegistered, under the lock
constexpr uint32_t kWaitMS = 30000;

struct Range {
    UInt64 address, size;
};

/// Everything an index points to, in one allocation, with the compressed images after it.
struct Built {
    image_index::Index index;
    const image_index::Record *pointers[count];
    image_index::Record records[count];
    image_index::ImageRecord images[count];
    image_index::Image data[count];
    image_index::Digest names[count];
    image_index::Digest shas[count];
    uint8_t *compressed[count];
    unsigned long compressedLength[count];
};

void dispose(Built *built)
{
    if (built == nullptr) {
        return;
    }
    for (unsigned i = 0; i < count; i++) {
        if (built->compressed[i] != nullptr) {
            IOFreeData(built->compressed[i], built->compressedLength[i]);
        }
    }
    IOFreeData(built, sizeof(Built));
}

/// An index of all files, of the given type. A hash store's carries digests and sizes, a datastore's the compressed images too.
Built *build(uint64_t type)
{
    Built *built = static_cast<Built *>(IOMallocData(sizeof(Built)));
    if (built == nullptr) {
        return nullptr;
    }
    bzero(built, sizeof(*built));
    built->index = { image_index::kVersion, nullptr, type, kConsumer, count, built->pointers };
    IOLockLock(gLock);
    for (unsigned i = 0; i < count; i++) {
        OSData *file = gFiles[i];
        if (file == nullptr) {
            IOLockUnlock(gLock);
            dispose(built);
            return nullptr;
        }
        const uint8_t *bytes = static_cast<const uint8_t *>(file->getBytesNoCopy());
        const uint32_t length = file->getLength();
        built->names[i].size = built->shas[i].size = 32;
        IOImageLoader::sha256(built->names[i].bytes, reinterpret_cast<const unsigned char *>(kNames[i]), uint32_t(strlen(kNames[i])));
        IOImageLoader::sha256(built->shas[i].bytes, bytes, length);
        built->images[i] = { &built->shas[i], length, length, &built->data[i] };
        if (type == image_index::kData) {
            // IOImageLoader::compress() is only a stub in the kernel, so the images are stored as gzip without compression
            const unsigned long room = gzip::storedSize(length);
            built->compressed[i] = static_cast<uint8_t *>(IOMallocData(room));
            built->compressedLength[i] = room;
            unsigned long used = 0;
            if (built->compressed[i] != nullptr) {
                used = gzip::store(bytes, length, uint32_t(crc32(0, bytes, length)), built->compressed[i]);
            }
            if (used == 0) {
                PiError("cannot compress %s", kNames[i]);
                IOLockUnlock(gLock);
                dispose(built);
                return nullptr;
            }
            built->images[i].length = uint32_t(used);
            built->data[i].data = built->compressed[i];
        }
        built->records[i] = { &built->names[i], &built->images[i] };
        built->pointers[i] = &built->records[i];
    }
    IOLockUnlock(gLock);
    return built;
}

} // namespace

bool read(IOService *node)
{
    OSData *data = OSDynamicCast(OSData, node->getProperty("firmware"));
    if (data == nullptr || data->getLength() != (count - 1) * sizeof(Range)) {
        PiError("the device tree's `firmware` is missing or not %u ranges", unsigned(count - 1));
        return false;
    }
    OSData *files[count] = {};
    bool ok = true;
    for (unsigned i = 0; i < count - 1 && ok; i++) {
        Range range;
        memcpy(&range, data->getBytesNoCopy(i * sizeof(Range), sizeof(Range)), sizeof(range));
        ok = range.size != 0 && range.size <= kMost[i];
        // The loader wrote past the caches, so it is read past them; as normal memory, which takes any alignment.
        IOMemoryDescriptor *memory = ok ? IOMemoryDescriptor::withAddressRange(range.address, range.size, kIODirectionOut, nullptr) : nullptr;
        IOMemoryMap *map = memory != nullptr ? memory->map(kIOMapWriteCombineCache | kIOMapReadOnly) : nullptr;
        files[i] = map != nullptr ? OSData::withBytes(reinterpret_cast<const void *>(map->getVirtualAddress()), unsigned(range.size)) : nullptr;
        OSSafeReleaseNULL(map);
        OSSafeReleaseNULL(memory);
        ok = files[i] != nullptr;
        if (ok) {
            PiDetail("file %u: %llu bytes, CRC-32 %08x", i, range.size, uint32_t(crc32(0, files[i]->getBytesNoCopy(), files[i]->getLength())));
        } else {
            PiError("cannot read `firmware` %u", i);
        }
    }
    files[txCap] = ok ? OSData::withBytes(kTxCap, sizeof(kTxCap)) : nullptr;
    ok = ok && files[txCap] != nullptr;
    IOLockLock(gLock);
    for (unsigned i = 0; i < count; i++) {
        if (ok && gFiles[i] == nullptr) {
            gFiles[i] = files[i]; // kept for the kext's life
        } else {
            OSSafeReleaseNULL(files[i]);
        }
    }
    IOLockUnlock(gLock);
    return ok;
}

uint32_t size(File file)
{
    IOLockLock(gLock);
    const uint32_t length = gFiles[file] != nullptr ? gFiles[file]->getLength() : 0;
    IOLockUnlock(gLock);
    return length;
}

OSData *copy(File file)
{
    IOLockLock(gLock);
    OSData *data = gFiles[file];
    if (data != nullptr) {
        data->retain();
    }
    IOLockUnlock(gLock);
    return data;
}

void coreRegistered(IOWorkLoop *workLoop)
{
    IOLockLock(gLock);
    if (workLoop != nullptr && gWorkLoop == nullptr) {
        workLoop->retain();
        gWorkLoop = workLoop;
    }
    gCoreRegistered = true;
    IOLockUnlock(gLock);
}

void coreGone()
{
    IOLockLock(gLock);
    IOWorkLoop *workLoop = gWorkLoop;
    gWorkLoop = nullptr;
    gCoreRegistered = false;
    IOLockUnlock(gLock);
    OSSafeReleaseNULL(workLoop);
}

/// The core's work loop, retained; null if there is none.
IOWorkLoop *copyWorkLoop()
{
    IOLockLock(gLock);
    IOWorkLoop *workLoop = gWorkLoop;
    if (workLoop != nullptr) {
        workLoop->retain();
    }
    IOLockUnlock(gLock);
    return workLoop;
}

/// What Apple's loader does through IOImageLoader's user client, here with kernel_task: one entry per image, its buffers mapped, filled, checked.
void load(IOImageLoader *loader)
{
    for (uint32_t waited = 0; !gCoreRegistered && waited < kWaitMS; waited += 100) {
        IOSleep(100);
    }
    // Apple's chip image checks that the dictionary is IOImageLoader's own class, so it is made as one
    OSDictionary *images = OSDynamicCast(OSDictionary, OSMetaClass::allocClassWithName("IOImageLoaderImageDictionary"));
    if (images != nullptr && !images->initWithCapacity(count)) {
        OSSafeReleaseNULL(images);
    }
    for (unsigned i = 0; i < count && images != nullptr; i++) {
        OSDictionary *image = OSDictionary::withCapacity(3);
        OSString *name = OSString::withCString(kNames[i]), *type = OSString::withCString(kTypes[i]);
        OSNumber *length = OSNumber::withNumber(size(File(i)), 64);
        if (image != nullptr && name != nullptr && type != nullptr && length != nullptr) {
            image->setObject("imagename", name);
            image->setObject("imagetype", type);
            image->setObject("imagesize", length);
            images->setObject(kNames[i], image);
        }
        OSSafeReleaseNULL(image);
        OSSafeReleaseNULL(name);
        OSSafeReleaseNULL(type);
        OSSafeReleaseNULL(length);
    }
    IOReturn result = images != nullptr && images->getCount() == count ? loader->prepareImageLoad(kernel_task, images) : kIOReturnNoMemory;
    PiDetail("loading the firmware: prepared %x", result);
    for (unsigned i = 0; i < count && result == kIOReturnSuccess; i++) {
        auto *all = reinterpret_cast<IOImageLoaderImageDictionary *>(images);
        OSDictionary *image = IOImageLoaderImageDictionary::getAttributesFromUniqueAttribute(all, kTypes[i]);
        OSNumber *buffer = image != nullptr ? OSDynamicCast(OSNumber, IOImageLoaderImageDictionary::getAttribute(image, "buffer")) : nullptr;
        OSNumber *room = image != nullptr ? OSDynamicCast(OSNumber, IOImageLoaderImageDictionary::getAttribute(image, "buffersize")) : nullptr;
        IOLockLock(gLock);
        OSData *file = gFiles[i];
        if (buffer == nullptr || room == nullptr || file == nullptr || room->unsigned64BitValue() < file->getLength()) {
            PiError("loading the firmware: no buffer for %s (%d %d)", kNames[i], buffer != nullptr, room != nullptr);
            result = kIOReturnNoSpace;
        } else {
            memcpy(reinterpret_cast<void *>(buffer->unsigned64BitValue()), file->getBytesNoCopy(), file->getLength());
        }
        IOLockUnlock(gLock);
    }
    if (result == kIOReturnSuccess) {
        // The core boots the chip from here and sends its first commands, which it may do only in its work loop's gate
        IOWorkLoop::Action complete = [](OSObject *owner, void *images, void *, void *, void *) -> IOReturn {
            return static_cast<IOImageLoader *>(owner)->completeImageLoad(kernel_task, static_cast<OSDictionary *>(images));
        };
        IOWorkLoop *workLoop = copyWorkLoop();
        result = workLoop != nullptr ? workLoop->runAction(complete, loader, images) : loader->completeImageLoad(kernel_task, images);
        OSSafeReleaseNULL(workLoop);
        PiDetail("loading the firmware: completed %x", result);
    }
    OSSafeReleaseNULL(images);
    loader->release();
}

OSDictionary *copyFilesDB()
{
    OSDictionary *names = OSDictionary::withCapacity(count), *db = OSDictionary::withCapacity(1);
    for (unsigned i = 0; i < count && names != nullptr; i++) {
        OSString *name = OSString::withCString(kNames[i]);
        names->setObject(kTypes[i], name);
        OSSafeReleaseNULL(name);
    }
    if (db != nullptr && names != nullptr) {
        db->setObject("default", names);
    }
    OSSafeReleaseNULL(names);
    return db;
}

} // namespace firmware_store

using namespace firmware_store;

OSDefineMetaClassAndStructors(InfineonCYW43455Images, IOImageLoaderDatastore)
OSDefineMetaClassAndStructors(InfineonCYW43455Hashes, IOImageLoaderHashstore)

bool InfineonCYW43455Images::init(OSDictionary *dictionary)
{
    Built *built = build(image_index::kData);
    if (built == nullptr) {
        PiError("no images for the core: the bus has no files");
        return false;
    }
    _built = built;
    strlcpy(_consumer, kConsumer, sizeof(_consumer));
    _index = &built->index;
    PiDetail("images ready: %u, %u, %u and %u bytes compressed", built->images[0].length, built->images[1].length, built->images[2].length,
        built->images[3].length);
    return IOImageLoaderDatastore::init(dictionary);
}

bool InfineonCYW43455Images::start(IOService *provider)
{
    if (!IOImageLoaderDatastore::start(provider)) {
        return false;
    }
    IOImageLoader *loader = OSDynamicCast(IOImageLoader, provider);
    if (loader != nullptr) {
        loader->retain();
        thread_t thread;
        if (kernel_thread_start([](void *argument, wait_result_t) {
                load(static_cast<IOImageLoader *>(argument));
                thread_terminate(current_thread());
            }, loader, &thread) == KERN_SUCCESS) {
            thread_deallocate(thread);
        } else {
            loader->release();
        }
    }
    return true;
}

void InfineonCYW43455Images::free()
{
    dispose(static_cast<Built *>(_built));
    _built = nullptr;
    IOImageLoaderDatastore::free();
}

bool InfineonCYW43455Hashes::init(OSDictionary *dictionary)
{
    Built *built = build(image_index::kHash);
    if (built == nullptr) {
        return false;
    }
    _built = built;
    strlcpy(_consumer, kConsumer, sizeof(_consumer));
    _index = &built->index;
    return IOImageLoaderHashstore::init(dictionary);
}

void InfineonCYW43455Hashes::free()
{
    dispose(static_cast<Built *>(_built));
    _built = nullptr;
    IOImageLoaderHashstore::free();
}
