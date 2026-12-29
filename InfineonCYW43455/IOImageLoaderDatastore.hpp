// Declarations of interfaces of Apple's. Our own text here is under the Apache License 2.0; CREDITS.md says where each declaration comes from.

//
//  IOImageLoaderDatastore.hpp
//  InfineonCYW43455
//
//  IOImageLoader.kext's base classes for kexts that hand images to a consumer, macOS 26.5 (25F71); Apple publishes no header. Read from the
//  KDK's binary and from BCMWLANFirmware4378_Hashstore.kext, which subclasses them. See Documents/Design.md.
//

#ifndef IOImageLoaderDatastore_hpp
#define IOImageLoaderDatastore_hpp

#include <IOKit/IOService.h>

class IOImageLoaderDatastore : public IOService {
    OSDeclareDefaultStructors(IOImageLoaderDatastore)

public:
    bool init(OSDictionary *dictionary) override;
    void free() override;
    bool start(IOService *provider) override;

    virtual IOReturn requestImageLoad(OSDictionary *images, unsigned int options);   // 272
    virtual IOReturn requestImageVerify(OSDictionary *images, unsigned int options); // 273

protected:
    char _consumer[256];  // +136: the bundle ID of the one who may use the images
    const void *_index;   // +392: the index, IOImageLoaderIndex below
};

static_assert(sizeof(IOImageLoaderDatastore) == 0x190, "the size of IOImageLoaderDatastore in macOS 26.5");

/// Holds SHA-256 digests that images are checked against; no methods of its own.
class IOImageLoaderHashstore : public IOImageLoaderDatastore {
    OSDeclareDefaultStructors(IOImageLoaderHashstore)
};

struct task;

/// IOImageLoader's dictionary of images: one dictionary of attributes per image. Only static helpers, used on plain dictionaries.
class IOImageLoaderImageDictionary : public OSDictionary {
public:
    /// The image's name, not its attributes.
    static OSObject *getImageFromUniqueImagetype(IOImageLoaderImageDictionary *images, char const *type);
    static OSDictionary *getAttributesFromUniqueAttribute(IOImageLoaderImageDictionary *images, char const *value);
    static OSObject *getAttribute(OSDictionary *image, char const *name);
};

/// What IOImageLoader exports that we use.
class IOImageLoader : public IOService {
public:
    /// What its user client does for Apple's loader in user space: the images' buffers are mapped into the task, filled, and checked.
    IOReturn prepareImageLoad(task *into, OSDictionary *images);
    IOReturn completeImageLoad(task *into, OSDictionary *images);

    static int compress(unsigned char *out, unsigned long *outLength, unsigned char const *in, unsigned long inLength);
    static int sha256(unsigned char *out, unsigned char const *in, unsigned int length);
};

namespace image_index {

constexpr char kVersion[] = "IOImageLoaderDatastore version: 244588994365";
constexpr uint64_t kData = 0x64617461; // 'data'
constexpr uint64_t kHash = 0x68617368; // 'hash'

struct Digest {          // also a SHA
    uint32_t size;
    uint8_t bytes[32];
};
struct Image {
    const void *data;
};
struct ImageRecord {
    const Digest *sha;   // of the image as it is used, uncompressed
    uint32_t length;     // +8: as stored
    uint32_t actualSize; // +12: uncompressed
    const Image *image;  // +16
};
struct Record {
    const Digest *name;  // SHA-256 of the image's name
    const ImageRecord *image;
};
struct Index {
    const char *version;
    const void *unused;
    uint64_t type;
    const char *consumer;
    uint32_t count;
    const Record *const *records;
};

static_assert(offsetof(Index, type) == 16 && offsetof(Index, consumer) == 24 && offsetof(Index, count) == 32 && offsetof(Index, records) == 40);
static_assert(offsetof(ImageRecord, length) == 8 && offsetof(ImageRecord, image) == 16);

} // namespace image_index

#endif /* IOImageLoaderDatastore_hpp */
