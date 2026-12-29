// Copyright 2026 Alex Garcia
// SPDX-License-Identifier: Apache-2.0

//
//  SAE.cpp
//  Tests
//
//  WPA3's password exchange: the examples of IEEE 802.11 (Annex J.10 for the exchange and the element by hash, J.13 for the traffic's keys; the
//  numbers were taken from hostap's tests, BSD licence, see CREDITS.md), points worked out in Python with plain long numbers, and both sides against each other.
//

#include "Crypto.hpp"
#include "SAE.hpp"
#include "Test.hpp"

#include <CommonCrypto/CommonCrypto.h>

using namespace cyw;

namespace {

Data hex(const std::string &text)
{
    Data out;
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        out.push_back(uint8_t(std::stoul(text.substr(i, 2), nullptr, 16)));
    }
    return out;
}
Bytes lent(const Data &data) { return { data.data(), data.size() }; }
Data operator+(Data a, const Data &b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}
bool is(const uint8_t *p, const Data &wanted) { return std::equal(wanted.begin(), wanted.end(), p); }

Data hmac256(const Data &key, const Data &text)
{
    Data out(CC_SHA256_DIGEST_LENGTH);
    CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), text.data(), text.size(), out.data());
    return out;
}

/// Gives the numbers that it is told to, then real ones.
struct Dice : Platform {
    uint32_t read(uint32_t) override { return 0; }
    void write(uint32_t, uint32_t) override {}
    IOReturn drive(uint32_t, bool) override { return kIOReturnSuccess; }
    IOReturn setPin(uint32_t, const char *, const char *) override { return kIOReturnSuccess; }
    uint64_t now() override { return 0; }
    void delay(uint32_t) override {}
    void random(uint8_t *out, size_t length) override
    {
        if (next.size() >= length) {
            std::copy_n(next.begin(), length, out);
            next.erase(next.begin(), next.begin() + long(length));
        } else {
            arc4random_buf(out, length);
        }
        drawn++;
    }

    Data next;
    unsigned drawn = 0;
};

const Data kA = hex("4d3f2fffe387"), kB = hex("a5d8aa958e3c");
const std::string kPassword = "mekmitasdigoat", kName = "byteme";
const Data kRandom = hex("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94");
const Data kMask = hex("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322");
const Data kOurCommit = hex("13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738fc961d08243505f47c035376d7ac4bc8"
                            "d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1");
const Data kTheirCommit = hex("1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c91536fd8ee6ca9b4a68a148b056a909b"
                              "e03e83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea317c2");
const Data kCheck = hex("1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a");
const Data kKey = hex("4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59");
const Data kKeyName = hex("8747a600eea3f9f22475df58ca1e5498");

struct Side {
    Side(const Data &us, const Data &them, bool byHash, const std::string &password = kPassword, const Data &random = {})
    {
        dice.next = random;
        const Data p = bytes(password), n = bytes(kName);
        OK(sae.begin({ lent(p), lent(n), us.data(), them.data(), byHash }));
    }
    Data commit()
    {
        uint8_t out[SAE::kMostFrame];
        const size_t length = sae.commit(out, sizeof(out));
        CHECK(length == 0 || sae.commit(out, length - 1) == 0);
        return Data(out, out + length);
    }
    /// From a copy that ends where the frame ends.
    Data take(const Data &frame)
    {
        const std::unique_ptr<uint8_t[]> exact(new uint8_t[frame.size()]);
        std::copy(frame.begin(), frame.end(), exact.get());
        uint8_t answer[SAE::kMostFrame];
        size_t length = 1;
        result = sae.take({ exact.get(), frame.size() }, answer, length);
        return Data(answer, answer + length);
    }
    bool says(const std::string &part) const { return std::string(sae.remark()).find(part) != std::string::npos; }

    Dice dice;
    SAE sae{ dice };
    IOReturn result = kIOReturnSuccess;
};

const Data kPlainHead = hex("030001000000"), kHashHead = hex("030001007e00"), kConfirmHead = hex("030002000000");

} // namespace

/// RFC 4231, 5869 and 4493, 802.11's J.13, and many lengths against CommonCrypto.
TEST(wpa3s_ciphers_are_right)
{
    uint8_t out[80];
    for (size_t i = 0; i < 300; i++) {
        const Data key = noise(i % 90), text = noise(i);
        const Bytes parts[2] = { { text.data(), text.size() / 3 }, lent(text).from(text.size() / 3) };
        hmacSHA256(lent(key), parts, 2, out);
        CHECK(is(out, hmac256(key, text)));
    }
    const Data seed = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    expandSHA256(seed.data(), "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9", out, 42);
    CHECK(is(out, hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")));

    const Data key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    const Data text = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    const std::pair<size_t, const char *> seals[] = { { 0, "bb1d6929e95937287fa37d129b756746" }, { 16, "070a16b46b4d4144f79bdd9dd04a287c" },
        { 40, "dfa66747de9ae63030ca32611497c827" }, { 64, "51f0bebf7e3b9d92fc49741779363cfe" } };
    for (const auto &[length, seal] : seals) {
        for (size_t cut = 0; cut <= length; cut++) {
            const Bytes parts[2] = { { text.data(), cut }, { text.data() + cut, length - cut } };
            cmacAES(key.data(), parts, 2, out);
            CHECK(is(out, hex(seal)));
        }
    }

    const Data network = hex("def43e5567e01ca6649265f19a290eeff8bd888f6c1d9cc9d10f04bd378f3cad");
    const Data context = hex("00904c01c107c0ffd4a8dbc1") + hex("404b012ffb43ed0fb43ea1f287c91f2506d21b4a92d74b5ea50c943350ce8671")
        + hex("be7a1ca284347b5bd67dbd2dfdb4d99f1afae0b88ba18e008718417e4b27ef5f");
    const Bytes parts[2] = { { context.data(), 12 }, { context.data() + 12, 64 } };
    deriveSHA256(lent(network), "Pairwise key expansion", parts, 2, out, 80);
    CHECK(is(out, hex("cd7b9e7555362df0b63568484a8112f5" "99cad3588da0f1e63fd190191039bb4b" "9e2e9377e7532e737a1bc250fe194a03"
                      "6c7fb97ceb55b01acff00f070942bdf5291feb4bee38e0365b25a250bb2ac9ff")));
}

/// The edges of the numbers' range, worked out in Python. (0, y) is the point that all multiples are of.
TEST(the_curve_is_right_at_its_edges)
{
    using namespace curve;
    using Rows = std::pair<const char *, const char *>[];
    const Data plain = hex("000000000000000000000000000000000000000000000000000000000000000066485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4");
    uint8_t out[64];
    Point point, other;
    Scalar scalar;
    CHECK(readPoint(plain.data(), point) && writePoint(point, out) && is(out, plain));
    for (const auto &[by, wanted] : Rows {
        { "0000000000000000000000000000000000000000000000000000000000000002",
            "c2242be359879ecf8a92b8d979c6dc96d9005a00236ba20e7eb2465fe76829b4432084085d73e7bf624825880c5908a44908597642fde9e440b3b836a1b905a6" },
        { "0000000000000000000000000000000000000000000000000000000000000003",
            "4edb2f8a9b1b9d31dc704c71e17cd2d51e1338620020b5febb703b78a52557b19f6c246d01e73176c7318a8b17bd3ca2149ce1aa9aee2f11be92df6e405c55b8" },
        { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
            "000000000000000000000000000000000000000000000000000000000000000099b7a386f1d07c29dbcc42a27b5f9449abe3d50de25178e8d7407a95e8b06c0b" },
        { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
            "c2242be359879ecf8a92b8d979c6dc96d9005a00236ba20e7eb2465fe76829b4bcdf7bf6a28c18419db7da77f3a6f75bb6f7a68abd02161bbf4c47c95e46fa59" },
        { "8000000000000000000000000000000000000000000000000000000000003039",
            "2d3af85364196f9e7cf121317c14c706477fdab60bd8dbcb5b976476a7fba7d4ca220c04118e57527aec5478d242f4f896167bc5a7a3369138487dd8903d33d3" },
        { "d23f0824128b2f330c5c7fd0a6a3a4506513270e269e0d37f2a74de452e6b438",
            "571495ee189fb025243997e2766219053f7f736c8d7915461888159a15d0a92bb528738b62f947232c6c815e5957f08a8252ce4788bc53d8afd4a263d02aa813" },
    }) {
        CHECK(readScalar(hex(by).data(), scalar) && writePoint(multiply(scalar, point), out) && is(out, hex(wanted)));
    }
    for (const auto &[hash, wanted] : Rows { // 0 and p have no 1/m
        { "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "a528bd8696bdaf996c65b982d94959d3146fe6a020693090bdba13132375f2240e5fb73d16791ce358fb5adb2d33668a3b24099fd8d401f6685e0e994fb4d756" },
        { "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "db4698c8497def7b647653b93facc51d5cdd384d642795b77e596b889f6facc727e86f687ca94e26b655508b3bfec36e3e73a474c9f7914931f09c6e91d3fa5b" },
        { "00000000000000000000000000000000ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "a528bd8696bdaf996c65b982d94959d3146fe6a020693090bdba13132375f2240e5fb73d16791ce358fb5adb2d33668a3b24099fd8d401f6685e0e994fb4d756" },
        { "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "e1514cb18af0101e1451639138fd1c89f7472f77c0db009c3656ae2b29175d27c92c05e0195cc4d48acaf91a7f867448191177a68b8e0573add63d1d31b61d3d" },
        { "6b0d549b6f03675a1600a35a099950d836f675cc81e74ef5e8e25d940ed904759531985d5d9dc9f81818e811892f902b",
            "639a1d9333b498a41c93b35edf6d7f101f39e701b48a4abe7860f3d7d44c2378be466d3dd5acd3210949bdc2c7e29ec42f4d32f4014eaf06bf527cc2abca3b9f" },
    }) {
        CHECK(writePoint(pointOfHash(hex(hash).data()), out) && is(out, hex(wanted)));
    }
    for (const auto &[hash, wanted] : Rows {
        { "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001" },
        { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550" },
        { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
            "0000000000000000000000000000000000000000000000000000000000000001" },
        { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            "0000000000000000000000000000000000000000000000000000000000000002" },
        { "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "00000000ffffffff00000000000000004319055258e8617b0c46353d039cdab0" },
    }) {
        writeScalar(scalarOfHash(hex(hash).data()), out);
        CHECK(is(out, hex(wanted)));
    }
    CHECK(!writePoint(add(point, negative(point)), out) && is(out, Data(64))); // infinity, and nothing changes when it is added
    CHECK(writePoint(add(add(point, negative(point)), point), out) && is(out, plain));

    // The same points with p added to x or y, which still fits into 32 bytes: every number has only one way to be written
    const Data smallY = hex("d7325d7646cd60d80a92738ceb345f844cffaf35841022cab176f692de8de1d70000000000000000000000000000000000000000000000000000000000000005");
    CHECK(readPoint(smallY.data(), other));
    CHECK(!readPoint(hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4").data(), other));
    CHECK(!readPoint(hex("d7325d7646cd60d80a92738ceb345f844cffaf35841022cab176f692de8de1d7ffffffff00000001000000000000000000000001000000000000000000000004").data(), other));
    const uint64_t odd = plain[63] & 1;
    CHECK(pointAt(plain.data(), odd, other) == ~uint64_t(0) && writePoint(other, out) && is(out, plain));
    CHECK(pointAt(plain.data(), odd ^ 1, other) == ~uint64_t(0) && writePoint(other, out) && !is(out, plain));
    CHECK(pointAt(hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff").data(), odd, other) == 0);
}

/// J.10: the element by hunting and pecking, the commit, and the keys.
TEST(the_standards_exchange_comes_out)
{
    Side us(kA, kB, false, kPassword, kRandom + kMask);
    CHECK(us.commit() == kPlainHead + kOurCommit);
    const Data confirm = us.take(kPlainHead + kTheirCommit);
    OK(us.result);
    CHECK(!us.sae.done() && us.sae.key() == nullptr && us.sae.keyName() == nullptr); // anybody can send a commit
    const Data ours(kOurCommit.begin() + 2, kOurCommit.end()), theirs(kTheirCommit.begin() + 2, kTheirCommit.end());
    CHECK(confirm == kConfirmHead + hex("0100") + hmac256(kCheck, hex("0100") + ours + theirs));
    CHECK(us.take(kConfirmHead + hex("0700") + hmac256(kCheck, hex("0700") + theirs + ours)).empty());
    CHECK(us.sae.done() && is(us.sae.key(), kKey) && is(us.sae.keyName(), kKeyName));
}

/// J.10: the element by hash, with an identifier.
TEST(the_standards_element_by_hash_comes_out)
{
    const Data name = bytes(kName), password = bytes(kPassword), identifier = bytes("psk4internet");
    const Data a = hex("00095b66ec1e"), b = hex("000b6bd90246");
    const Data wanted = hex("c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0");
    const curve::Point point = passwordPoint(lent(name), lent(password), lent(identifier));
    curve::Point element;
    uint8_t out[64];
    CHECK(passwordElement(point, a.data(), b.data(), element) && curve::writePoint(element, out) && is(out, wanted));
    CHECK(passwordElement(point, b.data(), a.data(), element) && curve::writePoint(element, out) && is(out, wanted));
}

/// Two sides of ours, both ways, with a new password each time.
TEST(both_sides_get_one_key)
{
    for (int i = 0; i < 12; i++) {
        const std::string password = "password " + std::to_string(i);
        Side us(kA, kB, i % 2 != 0, password), them(kB, kA, i % 2 != 0, password);
        const Data commit = us.commit();
        CHECK(Data(commit.begin(), commit.begin() + 6) == (i % 2 != 0 ? kHashHead : kPlainHead));
        const Data theirConfirm = them.take(commit), ourConfirm = us.take(them.commit());
        CHECK(!theirConfirm.empty() && !ourConfirm.empty() && !us.sae.done());
        CHECK(us.take(theirConfirm).empty() && them.take(ourConfirm).empty());
        CHECK(us.sae.done() && them.sae.done());
        CHECK(is(us.sae.key(), Data(them.sae.key(), them.sae.key() + 32)) && is(us.sae.keyName(), Data(them.sae.keyName(), them.sae.keyName() + 16)));
        Side again(kA, kB, i % 2 != 0, password);
        CHECK(again.commit() != commit); // new secrets each time
    }
}

TEST(another_password_or_another_way_gives_no_key)
{
    for (const bool byHash : { false, true }) {
        Side us(kA, kB, byHash, "one password"), them(kB, kA, byHash, "another password");
        const Data theirs = them.take(us.commit()), ours = us.take(them.commit());
        us.take(theirs);
        them.take(ours);
        CHECK(us.says("the seal is wrong") && !us.sae.done() && !them.sae.done());
        CHECK(us.take(kConfirmHead).empty() && !us.sae.done());
        CHECK(us.take(hex("030002000f00")).empty()); // what an access point says to it: 15
        CHECK(us.result == kIOReturnNotPermitted && us.sae.status() == 15 && us.commit().empty() && us.sae.key() == nullptr);
    }
    Side us(kA, kB, true), them(kB, kA, false);
    CHECK(us.take(them.commit()).empty() && us.result == kIOReturnNotPermitted);
}

TEST(the_access_point_gets_its_token_back)
{
    const Data token = noise(40);
    {
        Side us(kA, kB, false);
        const Data first = us.commit(), second = us.take(hex("030001004c001300") + token);
        CHECK(second == Data(first.begin(), first.begin() + 8) + token + Data(first.begin() + 8, first.end()) && us.commit() == second);
        const Data longest = noise(256);
        CHECK(us.take(hex("030001004c001300") + longest).size() == first.size() + 256);
        CHECK(us.take(hex("030001004c001300") + noise(257)).empty() && us.says("no use"));
        CHECK(us.take(hex("030001004c001300")).empty() && us.says("no use"));
        CHECK(us.take(hex("030001004c001400") + token).empty() && us.take(hex("030001004c0013")).empty());
        for (int i = 0; i < 3; i++) {
            CHECK(!us.take(hex("030001004c001300") + token).empty());
        }
        CHECK(us.take(hex("030001004c001300") + token).empty() && us.result == kIOReturnNotPermitted);
    }
    { // a new exchange knows nothing of the old one's tokens
        Side us(kA, kB, false);
        const Data password = bytes(kPassword), name = bytes(kName), first = us.commit();
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < 5; i++) {
                CHECK(us.take(hex("030001004c001300") + token).size() == first.size() + token.size());
            }
            OK(us.sae.begin({ lent(password), lent(name), kA.data(), kB.data(), false }));
            CHECK(us.commit().size() == first.size());
        }
    }
    Side us(kA, kB, true), them(kB, kA, true);
    const Data first = us.commit(), box = Data{ 255, 41, 93 } + token;
    CHECK(us.take(hex("030001004c001300") + box) == first + box);
    CHECK(us.take(hex("030001004c001300") + token).empty() && us.says("without its header"));
    CHECK(us.take(hex("030001004c001300") + Data{ 255, 42, 93 } + token).empty() && us.take(hex("030001004c001300ff005d")).empty());
    CHECK(us.take(hex("030001004c001300ff015d")).empty() && us.says("no use"));
    const Data longest = Data{ 255, 255, 93 } + noise(254);
    CHECK(us.take(hex("030001004c001300") + longest) == first + longest);
    CHECK(us.commit() == first + longest);
    us.take(them.take(first)); // still the same exchange
    CHECK(!us.take(them.commit()).empty() && !us.sae.done());
    CHECK(us.take(hex("030001004c001300") + box).empty() && us.says("nobody waits")); // too late for one
}

/// Nothing that others send may end the exchange, give a key, or read behind a frame.
TEST(frames_that_make_no_sense_change_nothing)
{
    Side us(kA, kB, false), them(kB, kA, false);
    const Data ours = us.commit(), theirs = them.commit(), confirm = them.take(ours);
    CHECK(us.take(confirm).empty() && us.says("nobody waits"));
    for (size_t i = 0; i < theirs.size(); i++) {
        CHECK(us.take(Data(theirs.begin(), theirs.begin() + long(i))).empty() && us.result == kIOReturnSuccess);
    }
    for (const char *other : { "020001000000", "030003000000", "030000000000", "0000", "" }) {
        CHECK(us.take(hex(other) + Data(theirs.begin() + 6, theirs.end())).empty() && us.result == kIOReturnSuccess);
    }
    Data group = theirs;
    group[6] = 20;
    CHECK(us.take(group).empty() && us.says("another group"));
    CHECK(us.take(ours).empty() && us.says("our own numbers"));
    Data half = theirs;
    std::copy(ours.begin() + 40, ours.end(), half.begin() + 40);
    CHECK(us.take(half).empty() && us.says("our own numbers"));
    half = theirs;
    std::copy(ours.begin() + 8, ours.begin() + 40, half.begin() + 8);
    CHECK(us.take(half).empty() && us.says("our own numbers"));

    const Data answer = us.take(theirs);
    CHECK(answer.size() == 40 && answer[6] == 1);
    const Data again = us.take(theirs); // our confirm was lost: the same with the next number, and another seal
    CHECK(again.size() == 40 && again[6] == 2 && Data(again.begin() + 8, again.end()) != Data(answer.begin() + 8, answer.end()));
    CHECK(us.take(Side(kB, kA, false).commit()).empty() && us.says("a second commit"));
    CHECK(us.take(hex("030001000100")).empty() && us.result == kIOReturnSuccess && us.says("after its time"));
    for (size_t i = 6; i < confirm.size(); i++) {
        Data bad = confirm;
        bad[i] ^= 1;
        CHECK(us.take(bad).empty() && us.result == kIOReturnSuccess && !us.sae.done());
        CHECK(us.take(Data(confirm.begin(), confirm.begin() + long(i))).empty() && !us.sae.done());
    }
    us.take(answer); // our own seal is none of theirs
    CHECK(!us.sae.done());
    us.take(confirm);
    CHECK(us.sae.done());
    const Data key(us.sae.key(), us.sae.key() + 32);
    CHECK(us.take(confirm).empty() && us.take(theirs).empty() && us.take(hex("030002000f00")).empty() && us.sae.done() && is(us.sae.key(), key));
    them.take(again);
    CHECK(them.sae.done() && is(them.sae.key(), key));
    us.sae.forget();
    CHECK(!us.sae.done() && us.sae.key() == nullptr && us.take(theirs).empty());
}

TEST(numbers_that_are_not_allowed_are_not_taken)
{
    const Data order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    const Data prime = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    const Data commit = Side(kB, kA, false).commit();
    const auto refuses = [&](size_t at, const Data &with) {
        Data bad = commit;
        std::copy(with.begin(), with.end(), bad.begin() + long(at));
        Side us(kA, kB, false);
        return us.take(bad).empty() && us.result == kIOReturnSuccess && us.says("not allowed") && us.take(commit).size() == 40; // and the right ones still are
    };
    for (const Data &scalar : { Data(32), Data(31) + Data{ 1 }, order, order + Data{}, Data(32, 0xff) }) {
        CHECK(refuses(8, scalar));
    }
    CHECK(refuses(40, Data(64)));                    // where the point at infinity would be
    CHECK(refuses(40, prime) && refuses(72, prime)); // out of range
    CHECK(refuses(103, Data{ uint8_t(commit[103] ^ 1) }));

    Side twice(kA, kB, false, kPassword, Data(32) + order + Data(31) + Data{ 1 } + kRandom + Data(32, 0xff) + kMask);
    CHECK(twice.commit() == kPlainHead + kOurCommit && twice.dice.drawn == 6); // those that are no good are drawn again

    // Secret and mask that add up to 0 or 1, which would not be allowed: both are drawn again
    for (const char *mask : { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f", "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550" }) {
        Side poor(kA, kB, false, kPassword, Data(31) + Data{ 2 } + hex(mask) + kRandom + kMask);
        CHECK(poor.commit() == kPlainHead + kOurCommit && poor.dice.drawn == 4);
    }

    Dice dice;
    SAE sae(dice);
    const Data some = bytes("x"), tooLong = Data(33);
    CHECK(sae.begin({ {}, lent(some), kA.data(), kB.data(), true }) != kIOReturnSuccess);
    CHECK(sae.begin({ lent(some), {}, kA.data(), kB.data(), true }) != kIOReturnSuccess);
    CHECK(sae.begin({ lent(some), lent(tooLong), kA.data(), kB.data(), true }) != kIOReturnSuccess);
    uint8_t out[SAE::kMostFrame];
    CHECK(sae.commit(out, sizeof(out)) == 0);
}

TEST(a_lost_confirm_goes_out_again)
{
    Side us(kA, kB, false), them(kB, kA, false);
    uint8_t out[SAE::kMostFrame];
    const auto again = [&](Side &side) {
        const size_t length = side.sae.again(out, sizeof(out));
        CHECK(length == 0 || side.sae.again(out, 39) == 0);
        return Data(out, out + length);
    };
    const Data commit = us.commit();
    CHECK(again(us) == commit);
    const Data theirFirst = them.take(commit), ourFirst = us.take(them.commit()), ourSecond = again(us);
    CHECK(ourFirst.size() == 40 && ourSecond.size() == 40 && ourFirst[6] == 1 && ourSecond[6] == 2);
    them.take(ourSecond);
    CHECK(them.sae.done());
    // Theirs was lost too: they are done, and hear ours with a higher number
    const Data ourThird = again(us), theirLast = them.take(ourThird);
    CHECK(theirLast.size() == 40 && theirLast[6] == 0xff && theirLast[7] == 0xff);
    CHECK(them.take(ourFirst).empty() && them.take(ourSecond).empty() && them.take(ourThird).empty() && them.says("there before")); // recordings
    CHECK(us.take(theirLast).empty() && us.sae.done());
    CHECK(them.take(again(us)).empty() && them.says("there before")); // two that are done do not go on for ever
    CHECK(is(us.sae.key(), Data(them.sae.key(), them.sae.key() + 32)));
    us.sae.forget();
    CHECK(again(us).empty());
}

TEST(a_commit_is_not_confirmed_without_end)
{
    Side us(kA, kB, false), them(kB, kA, false);
    const Data theirs = them.commit(), confirm = them.take(us.commit());
    CHECK(us.take(theirs).size() == 40);
    for (int i = 0; i < 5; i++) {
        CHECK(us.take(theirs).size() == 40);
    }
    CHECK(us.take(theirs).empty() && us.says("again and again") && us.result == kIOReturnSuccess);
    us.take(confirm);
    CHECK(us.sae.done());
    const Data password = bytes(kPassword), name = bytes(kName);
    OK(us.sae.begin({ lent(password), lent(name), kA.data(), kB.data(), false })); // counts anew
    CHECK(us.take(theirs).size() == 40 && us.take(theirs).size() == 40);
}

TEST(only_status_15_speaks_of_the_password)
{
    for (const int status : { 1, 15 }) {
        Side us(kA, kB, false), them(kB, kA, false);
        us.take(them.commit());
        us.take({ 3, 0, 2, 0, uint8_t(status), 0 });
        CHECK(us.result == kIOReturnNotPermitted && us.says("another password") == (status == 15));
    }
}

/// With the mask equal to the secret anybody could halve the commit's first number, and try passwords on the second.
TEST(numbers_that_repeat_are_refused)
{
    const Data password = bytes(kPassword), name = bytes(kName);
    struct Stuck final : Dice {
        void random(uint8_t *out, size_t length) override { memset(out, 0x5a, length); }
    } stuck;
    SAE sae(stuck);
    CHECK(sae.begin({ lent(password), lent(name), kA.data(), kB.data(), false }) != kIOReturnSuccess);
    Side once(kA, kB, false, kPassword, kRandom + kRandom + kRandom + kMask);
    CHECK(once.commit() == kPlainHead + kOurCommit && once.dice.drawn == 4);
}

/// Another begin() in the middle: nothing of the first exchange counts any more.
TEST(a_second_beginning_is_a_new_exchange)
{
    Side us(kA, kB, false), them(kB, kA, false);
    const Data first = us.commit(), theirs = them.commit();
    const Data confirm = them.take(first);
    us.take(theirs);
    const Data password = bytes(kPassword), name = bytes(kName);
    OK(us.sae.begin({ lent(password), lent(name), kA.data(), kB.data(), false }));
    CHECK(us.commit() != first && us.take(confirm).empty() && us.says("nobody waits"));
    us.take(theirs);
    us.take(confirm);
    CHECK(!us.sae.done() && us.says("the seal is wrong"));
}
