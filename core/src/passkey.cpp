#include "passkey.hpp"
#include "error.hpp"

#include <algorithm>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

namespace pm {
namespace {

using crypto::Bytes;
using crypto::View;

struct KeyFree { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
struct MdFree { void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); } };
using Key = std::unique_ptr<EVP_PKEY, KeyFree>;

void require(bool ok)
{
    if (!ok)
        throw Error(PM_ERR_INTERNAL);
}

Bytes sha256(View in)
{
    Bytes out(32);
    require(EVP_Digest(in.data(), in.size(), out.data(), nullptr, EVP_sha256(), nullptr) == 1);
    return out;
}

View view(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }
void put(Bytes& out, View v) { out.insert(out.end(), v.begin(), v.end()); }

Key load(const Passkey& k)
{
    if (k.algorithm != -7)
        throw Error(PM_ERR_UNSUPPORTED_VERSION);
    const unsigned char* p = k.private_key.data();
    Key key(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(k.private_key.size())));
    if (!key || !EVP_PKEY_is_a(key.get(), "EC"))
        throw Error(PM_ERR_CORRUPT);
    return key;
}

std::string base64url(View in)
{
    constexpr std::string_view digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    std::uint32_t bits = 0;
    int count = 0;
    for (auto b : in) {
        bits = (bits << 8 | b) & 0xFFFF;
        for (count += 8; count >= 6; count -= 6)
            out += digits[bits >> (count - 6) & 63];
    }
    if (count > 0)
        out += digits[bits << (6 - count) & 63];
    return out;
}

// Splits "https://host:port". Empty host if it isn't a plain origin.
struct Origin { std::string_view scheme, host; };
Origin parse_origin(std::string_view s)
{
    const auto at = s.find("://");
    if (at == s.npos)
        return {};
    Origin o{s.substr(0, at), s.substr(at + 3)};
    const auto colon = o.host.find(':');
    const auto port = colon == o.host.npos ? std::string_view() : o.host.substr(colon + 1);
    if (colon != o.host.npos && (port.empty() || port.size() > 5 || !std::ranges::all_of(port, [](char c) { return c >= '0' && c <= '9'; })))
        return {};
    o.host = o.host.substr(0, colon);
    // Browsers give origins in lower case, with international names already in their ASCII form.
    const bool plain = std::ranges::all_of(o.host, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'; });
    return plain ? o : Origin{};
}

Bytes client_data(std::string_view type, std::string_view origin, View challenge)
{
    // The origin was checked, so nothing here needs escaping.
    const std::string json = "{\"type\":\"" + std::string(type) + "\",\"challenge\":\"" + base64url(challenge)
        + "\",\"origin\":\"" + std::string(origin) + "\",\"crossOrigin\":false}";
    return Bytes(json.begin(), json.end());
}

Bytes authenticator_data(const Passkey& k, bool user_verified, bool creating)
{
    Bytes out = sha256(view(k.rp_id));
    // User present, user verified, can be backed up, is backed up (it syncs), has credential data.
    out.push_back(static_cast<std::uint8_t>(0x01 | (user_verified ? 0x04 : 0) | 0x08 | 0x10 | (creating ? 0x40 : 0)));
    out.insert(out.end(), 4, 0); // signature counter: 0 means it isn't used, as synced copies can't share one
    return out;
}

void check(const Passkey& k, const PasskeyRequest& r)
{
    const auto hash = r.client_data_hash.size();
    if (!rp_id_allowed(r.origin, k.rp_id, r.app_verified) || (hash != 0 && (hash != 32 || is_app_origin(r.origin))))
        throw Error(PM_ERR_INVALID_ARG);
}

}

constexpr std::string_view app_prefix = "android:apk-key-hash:";

bool is_app_origin(std::string_view origin) { return origin.starts_with(app_prefix); }

bool rp_id_allowed(std::string_view origin, std::string_view rp_id, bool app_verified)
{
    if (is_app_origin(origin)) {
        // The hash is SHA-256 in base64url. Nothing in it needs escaping in the client data either.
        const auto hash = origin.substr(app_prefix.size());
        const bool plain = hash.size() == 43 && std::ranges::all_of(hash, [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        });
        return app_verified && plain && rp_id != "localhost" && rp_id_allowed("https://" + std::string(rp_id), rp_id);
    }
    const Origin o = parse_origin(origin);
    if (o.host.empty() || rp_id.empty())
        return false;
    if (o.host == "localhost")
        return rp_id == "localhost" && (o.scheme == "http" || o.scheme == "https");
    // Neither a bare top-level domain nor an IP address can own passkeys.
    const bool named = std::ranges::any_of(rp_id.substr(rp_id.rfind('.') + 1), [](char c) { return c >= 'a' && c <= 'z'; });
    if (o.scheme != "https" || rp_id.find('.') == rp_id.npos || rp_id.starts_with('.') || rp_id.ends_with('.') || !named)
        return false;
    return o.host == rp_id
        || (o.host.size() > rp_id.size() && o.host.ends_with(rp_id) && o.host[o.host.size() - rp_id.size() - 1] == '.');
}

Passkey create_passkey(std::string rp_id, View user_id, std::string user_name, std::string user_display_name)
{
    if (user_id.empty() || user_id.size() > 64)
        throw Error(PM_ERR_INVALID_ARG);
    Passkey k;
    k.rp_id = std::move(rp_id);
    k.user_id.assign(user_id.begin(), user_id.end());
    k.user_name = std::move(user_name);
    k.user_display_name = std::move(user_display_name);
    k.credential_id.resize(32);
    crypto::random_bytes(k.credential_id);
    const Key key(EVP_EC_gen("P-256"));
    require(key != nullptr);
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype([](PKCS8_PRIV_KEY_INFO* p) { PKCS8_PRIV_KEY_INFO_free(p); })> info(EVP_PKEY2PKCS8(key.get()));
    require(info != nullptr);
    const int size = i2d_PKCS8_PRIV_KEY_INFO(info.get(), nullptr);
    require(size > 0);
    k.private_key.resize(static_cast<std::size_t>(size));
    unsigned char* p = k.private_key.data();
    require(i2d_PKCS8_PRIV_KEY_INFO(info.get(), &p) == size);
    return k;
}

SecretBytes encode_passkey(const Passkey& k)
{
    cbor::Writer w;
    w.map(7);
    w.text("alg"); w.integer(k.algorithm);
    w.text("id"); w.bytes(k.credential_id);
    w.text("rp"); w.text(k.rp_id);
    w.text("user"); w.bytes(k.user_id);
    w.text("name"); w.text(k.user_name);
    w.text("display"); w.text(k.user_display_name);
    w.text("key"); w.bytes(k.private_key);
    return w.data();
}

Passkey decode_passkey(View in)
{
    cbor::Reader r(in);
    Passkey k;
    const auto assign = [](auto& to, View v) { to.assign(v.begin(), v.end()); };
    for (std::size_t n = r.map(); n > 0; --n) {
        const auto key = r.text();
        if (key == "alg") k.algorithm = r.integer();
        else if (key == "id") assign(k.credential_id, r.bytes());
        else if (key == "rp") k.rp_id = r.text();
        else if (key == "user") assign(k.user_id, r.bytes());
        else if (key == "name") k.user_name = r.text();
        else if (key == "display") k.user_display_name = r.text();
        else if (key == "key") assign(k.private_key, r.bytes());
        else r.skip();
    }
    r.finish();
    if (k.credential_id.empty() || k.credential_id.size() > 1023 || k.rp_id.empty() || k.private_key.empty())
        throw Error(PM_ERR_CORRUPT);
    return k;
}

PasskeyAnswer answer_create(const Passkey& k, const PasskeyRequest& request)
{
    check(k, request);
    const Key key = load(k);
    std::uint8_t point[65]; // 4, x, y
    std::size_t size = 0;
    require(EVP_PKEY_set_utf8_string_param(key.get(), OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "uncompressed") == 1);
    require(EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point, &size) == 1 && size == 65 && point[0] == 4);

    cbor::Writer cose; // the public key in COSE form: EC2, ES256, P-256, x, y
    cose.map(5);
    cose.integer(1); cose.integer(2);
    cose.integer(3); cose.integer(-7);
    cose.integer(-1); cose.integer(1);
    cose.integer(-2); cose.bytes({point + 1, 32});
    cose.integer(-3); cose.bytes({point + 33, 32});

    PasskeyAnswer a;
    if (request.client_data_hash.empty())
        a.client_data_json = client_data("webauthn.create", request.origin, request.challenge);
    a.authenticator_data = authenticator_data(k, request.user_verified, true);
    a.authenticator_data.insert(a.authenticator_data.end(), 16, 0); // no authenticator model given
    a.authenticator_data.push_back(static_cast<std::uint8_t>(k.credential_id.size() >> 8));
    a.authenticator_data.push_back(static_cast<std::uint8_t>(k.credential_id.size()));
    put(a.authenticator_data, k.credential_id);
    put(a.authenticator_data, cose.data());

    cbor::Writer attestation;
    attestation.map(3);
    attestation.text("fmt"); attestation.text("none");
    attestation.text("attStmt"); attestation.map(0);
    attestation.text("authData"); attestation.bytes(a.authenticator_data);
    a.attestation_object.assign(attestation.data().begin(), attestation.data().end());

    const int length = i2d_PUBKEY(key.get(), nullptr);
    require(length > 0);
    a.public_key.resize(static_cast<std::size_t>(length));
    unsigned char* p = a.public_key.data();
    require(i2d_PUBKEY(key.get(), &p) == length);
    return a;
}

PasskeyAnswer answer_get(const Passkey& k, const PasskeyRequest& request)
{
    check(k, request);
    const Key key = load(k);
    PasskeyAnswer a;
    if (request.client_data_hash.empty())
        a.client_data_json = client_data("webauthn.get", request.origin, request.challenge);
    a.authenticator_data = authenticator_data(k, request.user_verified, false);
    Bytes message = a.authenticator_data;
    if (request.client_data_hash.empty())
        put(message, sha256(a.client_data_json));
    else
        put(message, request.client_data_hash);
    const std::unique_ptr<EVP_MD_CTX, MdFree> ctx(EVP_MD_CTX_new());
    std::size_t size = 0;
    require(ctx && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1);
    require(EVP_DigestSign(ctx.get(), nullptr, &size, message.data(), message.size()) == 1);
    a.signature.resize(size);
    require(EVP_DigestSign(ctx.get(), a.signature.data(), &size, message.data(), message.size()) == 1);
    a.signature.resize(size);
    return a;
}

}
