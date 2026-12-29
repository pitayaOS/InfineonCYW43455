// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  FirmwareStore.hpp
//  InfineonCYW43455
//
//  The chip's three files, as the loader left them in memory, handed to Apple's Wi-Fi driver the way Apple's own kexts hand it theirs: through
//  IOImageLoader, by a datastore with the images and a hash store with their digests. Both match the IOImageLoader that AppleBCMWLANCore makes.
//  The bus names the files in its files database (getFilesDB). See Documents/Design.md.
//

#ifndef FirmwareStore_hpp
#define FirmwareStore_hpp

#include "IOImageLoaderDatastore.hpp"

namespace firmware_store {

/// TxCap has no file for this chip; Apple's chip image wants one all the same, so a placeholder of a few bytes stands in.
enum File { code, regulations, settings, txCap, count };

/// The name under which the core asks for each, and its type in the files database.
extern const char *const kNames[count];
extern const char *const kTypes[count];

/// Copies the files from where the node's `firmware` property says. False, with a line in the log, if there are none or they cannot be read.
bool read(IOService *node);
/// The files database for the bus's getFilesDB(), retained; null if there is no memory.
OSDictionary *copyFilesDB();
/// The size of a file, 0 if there is none.
uint32_t size(File file);
/// The file, retained; null until read() found it.
OSData *copy(File file);
/// The core has registered with the bus; its start-up, which load() sets off, must run in the gate of this work loop, which they share.
void coreRegistered(IOWorkLoop *workLoop);
/// And it has gone: load() must neither wait for it nor use its work loop. That a second core comes to the same bus is not provided for (Skywalk keeps the first one's queues).
void coreGone();
/// Hands the files to the core through its IOImageLoader, as Apple's loader in user space would; waits for the core first.
void load(IOImageLoader *loader);

} // namespace firmware_store

/// The images.
class InfineonCYW43455Images : public IOImageLoaderDatastore {
    OSDeclareDefaultStructors(InfineonCYW43455Images)

public:
    bool init(OSDictionary *dictionary) override;
    void free() override;
    /// Also does, once the core has registered, what Apple's loader in user space would: hands the core's IOImageLoader the files.
    bool start(IOService *provider) override;

private:
    void *_built = nullptr; // what the index points to
};

/// Their digests, which IOImageLoader checks the images against.
class InfineonCYW43455Hashes : public IOImageLoaderHashstore {
    OSDeclareDefaultStructors(InfineonCYW43455Hashes)

public:
    bool init(OSDictionary *dictionary) override;
    void free() override;

private:
    void *_built = nullptr;
};

#endif /* FirmwareStore_hpp */
