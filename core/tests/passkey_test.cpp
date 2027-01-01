// Checks passkeys the way a website would, from the published format.
#include "error.hpp"
#include "passkey.hpp"
#include "pmcore.h"

#include <catch2/catch_test_macros.hpp>
#include <openssl/evp.h>
#include <openssl/x509.h>

using namespace pm;
using crypto::Bytes;
using crypto::View;

namespace {
const Bytes user_id{1, 2, 3}, challenge{0xFB, 0xFF, 0x00, 0x10};
std::string str(View b) { return {b.begin(), b.end()}; }
Bytes hash(View v)
{
    Bytes out(32);
    EVP_Digest(v.data(), v.size(), out.data(), nullptr, EVP_sha256(), nullptr);
    return out;
}
bool verify(View spki, View message, View signature)
{
    const unsigned char* p = spki.data();
    EVP_PKEY* key = d2i_PUBKEY(nullptr, &p, static_cast<long>(spki.size()));
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok = key && EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, key) == 1
        && EVP_DigestVerify(ctx, signature.data(), signature.size(), message.data(), message.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}
}

TEST_CASE("Only the right websites may use a passkey")
{
    CHECK(rp_id_allowed("https://example.com", "example.com"));
    CHECK(rp_id_allowed("https://login.example.com:8443", "example.com"));
    CHECK(rp_id_allowed("http://localhost:3000", "localhost"));
    for (auto [origin, rp] : std::initializer_list<std::pair<const char*, const char*>>{
             {"https://example.com", "login.example.com"}, {"https://evilexample.com", "example.com"},
             {"https://example.com.evil.net", "example.com"}, {"http://example.com", "example.com"},
             {"https://example.com", "com"}, {"https://example.com", ""}, {"https://example.com", ".com"},
             {"https://example.com/path", "example.com"}, {"https://a@example.com", "example.com"},
             {"https://EXAMPLE.com", "example.com"}, {"https://evil.net\",\"x\":\"example.com", "example.com"},
             {"https://192.168.0.1", "0.1"}, {"https://192.168.0.1", "192.168.0.1"}, {"example.com", "example.com"},
             {"https://example.com:", "example.com"}, {"https://foo.localhost", "localhost"}, {"", "example.com"}})
        CHECK_FALSE(rp_id_allowed(origin, rp));
}

TEST_CASE("A website can register a passkey and check a login")
{
    const Passkey key = decode_passkey(encode_passkey(create_passkey("example.com", user_id, "adam", "Adam")));
    const auto made = answer_create(key, {.origin = "https://login.example.com", .challenge = challenge, .user_verified = true});
    CHECK(str(made.client_data_json)
          == R"({"type":"webauthn.create","challenge":"-_8AEA","origin":"https://login.example.com","crossOrigin":false})");

    cbor::Reader r(made.attestation_object);
    REQUIRE(r.map() == 3);
    CHECK((r.text() == "fmt" && r.text() == "none" && r.text() == "attStmt" && r.map() == 0 && r.text() == "authData"));
    const View data = r.bytes();
    r.finish();
    CHECK(crypto::equal(data, made.authenticator_data));
    CHECK(crypto::equal(data.first(32), hash(View(reinterpret_cast<const std::uint8_t*>("example.com"), 11))));
    CHECK(data[32] == 0x5D); // present, verified, backed up, has credential data
    CHECK((data[53] == 0 && data[54] == 32));
    CHECK(crypto::equal(data.subspan(55, 32), key.credential_id));
    cbor::Reader cose(data.subspan(87));
    REQUIRE(cose.map() == 5);
    CHECK((cose.integer() == 1 && cose.integer() == 2 && cose.integer() == 3 && cose.integer() == -7));
    CHECK((cose.integer() == -1 && cose.integer() == 1 && cose.integer() == -2));
    const View x = cose.bytes();
    CHECK(cose.integer() == -3);
    const View y = cose.bytes();
    cose.finish();
    // The public key in its other form ends in the same x and y.
    const View spki = made.public_key;
    REQUIRE(spki.size() == 91);
    CHECK((crypto::equal(spki.subspan(27, 32), x) && crypto::equal(spki.last(32), y)));

    const auto login = answer_get(key, {.origin = "https://example.com", .challenge = challenge, .user_verified = false});
    CHECK(login.authenticator_data.size() == 37);
    CHECK(login.authenticator_data[32] == 0x19); // not claimed as verified
    Bytes message = login.authenticator_data;
    const Bytes h = hash(login.client_data_json);
    message.insert(message.end(), h.begin(), h.end());
    CHECK(verify(made.public_key, message, login.signature));
    message[0] ^= 1;
    CHECK_FALSE(verify(made.public_key, message, login.signature));
    CHECK_THROWS_AS(answer_get(key, {.origin = "https://evil.net", .challenge = challenge, .user_verified = true}), Error);
}

TEST_CASE("An app needs the website's permission")
{
    const std::string app = "android:apk-key-hash:" + std::string(41, 'A') + "-_";
    CHECK(rp_id_allowed(app, "example.com", true));
    CHECK_FALSE(rp_id_allowed(app, "example.com"));
    for (const char* rp : {"", "com", "localhost", "192.168.0.1", ".example.com", "example.com/path", "EXAMPLE.com", "example.com:443"})
        CHECK_FALSE(rp_id_allowed(app, rp, true));
    for (const std::string& bad : {app + "A", app.substr(0, app.size() - 1), app.substr(0, app.size() - 1) + "\"",
                                   app.substr(0, app.size() - 1) + "=", "ios:" + app, std::string("android:apk-key-hash:")})
        CHECK_FALSE(rp_id_allowed(bad, "example.com", true));
    CHECK_FALSE(rp_id_allowed("https://evil.net", "example.com", true)); // doesn't help a website

    const Passkey key = create_passkey("example.com", user_id, "adam", "Adam");
    const auto a = answer_get(key, {.origin = app, .challenge = challenge, .app_verified = true});
    CHECK(str(a.client_data_json) == R"({"type":"webauthn.get","challenge":"-_8AEA","origin":")" + app + R"(","crossOrigin":false})");
    CHECK_THROWS_AS(answer_get(key, {.origin = app, .challenge = challenge}), Error);
}

TEST_CASE("A browser can have its own client data signed")
{
    const Passkey key = create_passkey("example.com", user_id, "adam", "Adam");
    const Bytes theirs = hash(challenge);
    const auto made = answer_create(key, {.origin = "https://example.com", .challenge = challenge, .client_data_hash = theirs});
    const auto login = answer_get(key, {.origin = "https://example.com", .challenge = challenge, .client_data_hash = theirs});
    CHECK((made.client_data_json.empty() && login.client_data_json.empty()));
    Bytes message = login.authenticator_data;
    message.insert(message.end(), theirs.begin(), theirs.end());
    CHECK(verify(made.public_key, message, login.signature));

    const Bytes half(theirs.begin(), theirs.begin() + 16);
    CHECK_THROWS_AS(answer_get(key, {.origin = "https://example.com", .challenge = challenge, .client_data_hash = half}), Error);
    CHECK_THROWS_AS(answer_get(key, {.origin = "https://evil.net", .challenge = challenge, .client_data_hash = theirs}), Error);
    // An app could hide what is signed behind a hash.
    const std::string app = "android:apk-key-hash:" + std::string(43, 'A');
    CHECK_THROWS_AS(answer_get(key, {.origin = app, .challenge = challenge, .app_verified = true, .client_data_hash = theirs}), Error);
}

TEST_CASE("Damaged passkeys are rejected")
{
    const auto good = encode_passkey(create_passkey("example.com", user_id, "a", "A"));
    for (std::size_t n = 0; n < good.size(); ++n)
        CHECK_THROWS_AS(decode_passkey({good.data(), n}), Error);
    auto key = decode_passkey(good);
    key.private_key.resize(10);
    CHECK_THROWS_AS(answer_get(key, {.origin = "https://example.com", .challenge = user_id, .user_verified = true}), Error);
    key = decode_passkey(good);
    key.algorithm = -49; // one that a later version may add
    CHECK_THROWS_AS(answer_get(key, {.origin = "https://example.com", .challenge = user_id, .user_verified = true}), Error);
}
