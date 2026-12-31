#include "crypto.hpp"
#include "error.hpp"

#include <algorithm>
#include <climits>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <string>

namespace pm::crypto {
namespace {

template <auto Free>
struct Deleter {
    template <class T>
    void operator()(T* p) const noexcept { Free(p); }
};
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, Deleter<EVP_CIPHER_CTX_free>>;
using Kdf = std::unique_ptr<EVP_KDF, Deleter<EVP_KDF_free>>;
using KdfCtx = std::unique_ptr<EVP_KDF_CTX, Deleter<EVP_KDF_CTX_free>>;

void require(bool ok)
{
    if (!ok) {
        ERR_clear_error();
        throw Error(PM_ERR_INTERNAL);
    }
}

int to_int(std::size_t size)
{
    if (size > INT_MAX)
        throw Error(PM_ERR_INVALID_ARG);
    return static_cast<int>(size);
}

// OpenSSL takes non-const pointers for parameters it only reads.
OSSL_PARAM octets(const char* name, View v)
{
    static std::uint8_t empty = 0;
    return OSSL_PARAM_construct_octet_string(
        name, v.empty() ? &empty : const_cast<std::uint8_t*>(v.data()), v.size());
}

KdfCtx kdf_context(const char* name)
{
    Kdf kdf(EVP_KDF_fetch(nullptr, name, nullptr));
    require(kdf != nullptr);
    KdfCtx ctx(EVP_KDF_CTX_new(kdf.get()));
    require(ctx != nullptr);
    return ctx;
}

// Part of the file format: never change these.
std::string_view info_for(Purpose purpose)
{
    switch (purpose) {
    case Purpose::VaultKey: return "pm1:vault-key";
    case Purpose::Meta: return "pm1:meta";
    case Purpose::Entry: return "pm1:entry";
    case Purpose::Fields: return "pm1:fields";
    case Purpose::History: return "pm1:history";
    case Purpose::Index: return "pm1:index";
    case Purpose::SyncState: return "pm1:sync-state";
    }
    throw Error(PM_ERR_INVALID_ARG);
}

// First half is the encryption key, second half the check value.
SecureBuffer one_time_keys(const SecureBuffer& key, Purpose purpose, View salt)
{
    if (key.size() != key_size)
        throw Error(PM_ERR_INVALID_ARG);
    SecureBuffer out(key_size + check_size);
    detail::hkdf_sha512(key.span(), salt, info_for(purpose), out.span());
    return out;
}

}

bool Argon2Params::acceptable() const noexcept
{
    return memory_kib >= 64 * 1024 && memory_kib <= 1024 * 1024 && passes >= 3 && passes <= 64
        && lanes >= 1 && lanes <= 16;
}

void random_bytes(std::span<std::uint8_t> out)
{
    require(RAND_bytes(out.data(), to_int(out.size())) == 1);
}

SecureBuffer random_key()
{
    SecureBuffer key(key_size);
    require(RAND_priv_bytes(key.data(), to_int(key.size())) == 1);
    return key;
}

bool equal(View a, View b) noexcept
{
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}

Bytes seal(const SecureBuffer& key, Purpose purpose, View context, View plaintext)
{
    to_int(plaintext.size());
    Bytes out(seal_overhead + plaintext.size());
    const std::span<std::uint8_t> all(out);
    const auto salt = all.first(salt_size);
    const auto check = all.subspan(salt_size, check_size);
    const auto nonce = all.subspan(salt_size + check_size, nonce_size);
    std::uint8_t* ciphertext = nonce.data() + nonce_size;

    random_bytes(salt);
    random_bytes(nonce);
    const SecureBuffer keys = one_time_keys(key, purpose, salt);
    std::ranges::copy(keys.span().last(check_size), check.begin());
    detail::gcm_encrypt(keys.span().first(key_size), nonce, context, plaintext, ciphertext,
                        ciphertext + plaintext.size());
    return out;
}

SecureBuffer open(const SecureBuffer& key, Purpose purpose, View context, View sealed)
{
    if (sealed.size() < seal_overhead)
        throw Error(PM_ERR_CORRUPT);
    const View salt = sealed.first(salt_size);
    const View check = sealed.subspan(salt_size, check_size);
    const View nonce = sealed.subspan(salt_size + check_size, nonce_size);
    const View ciphertext = sealed.subspan(salt_size + check_size + nonce_size, sealed.size() - seal_overhead);

    const SecureBuffer keys = one_time_keys(key, purpose, salt);
    if (!equal(keys.span().last(check_size), check))
        throw Error(PM_ERR_CORRUPT);
    SecureBuffer out(ciphertext.size());
    // On failure `out` is wiped and never returned.
    if (!detail::gcm_decrypt(keys.span().first(key_size), nonce, context, ciphertext, sealed.last(tag_size),
                             out.data()))
        throw Error(PM_ERR_CORRUPT);
    return out;
}

SecureBuffer derive_unlock_key(View password, const SecureBuffer& secret_key, View password_salt,
                               View vault_id, const Argon2Params& params)
{
    if (!params.acceptable() || secret_key.size() != key_size || password_salt.size() != password_salt_size
        || vault_id.empty())
        throw Error(PM_ERR_INVALID_ARG);
    // Fixed-size parts, so joining them is unambiguous.
    SecureBuffer both(key_size * 2);
    detail::argon2id(password, password_salt, params, both.span().first(key_size));
    std::ranges::copy(secret_key.span(), both.data() + key_size);
    SecureBuffer out(key_size);
    detail::hkdf_sha512(both.span(), vault_id, "pm1:unlock", out.span());
    return out;
}

namespace detail {

void argon2id(View password, View salt, const Argon2Params& params, std::span<std::uint8_t> out)
{
    std::uint32_t memory = params.memory_kib, passes = params.passes, lanes = params.lanes;
    const OSSL_PARAM p[] = {
        octets(OSSL_KDF_PARAM_PASSWORD, password),
        octets(OSSL_KDF_PARAM_SALT, salt),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_end(),
    };
    require(EVP_KDF_derive(kdf_context("ARGON2ID").get(), out.data(), out.size(), p) == 1);
}

void hkdf_sha512(View key, View salt, std::string_view info, std::span<std::uint8_t> out)
{
    std::string digest = "SHA512";
    const OSSL_PARAM p[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
        octets(OSSL_KDF_PARAM_KEY, key),
        octets(OSSL_KDF_PARAM_SALT, salt),
        octets(OSSL_KDF_PARAM_INFO, {reinterpret_cast<const std::uint8_t*>(info.data()), info.size()}),
        OSSL_PARAM_construct_end(),
    };
    require(EVP_KDF_derive(kdf_context("HKDF").get(), out.data(), out.size(), p) == 1);
}

void gcm_encrypt(View key, View nonce, View aad, View in, std::uint8_t* out, std::uint8_t* tag)
{
    if (key.size() != key_size || nonce.size() != nonce_size)
        throw Error(PM_ERR_INVALID_ARG);
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    require(ctx != nullptr);
    int n = 0;
    require(EVP_EncryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), key.data(), nonce.data(), nullptr) == 1);
    if (!aad.empty())
        require(EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(), to_int(aad.size())) == 1);
    if (!in.empty())
        require(EVP_EncryptUpdate(ctx.get(), out, &n, in.data(), to_int(in.size())) == 1);
    std::uint8_t unused[EVP_MAX_BLOCK_LENGTH];
    require(EVP_EncryptFinal_ex(ctx.get(), unused, &n) == 1);
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag_size), tag) == 1);
}

bool gcm_decrypt(View key, View nonce, View aad, View in, View tag, std::uint8_t* out)
{
    if (key.size() != key_size || nonce.size() != nonce_size || tag.size() != tag_size)
        throw Error(PM_ERR_INVALID_ARG);
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    require(ctx != nullptr);
    int n = 0;
    require(EVP_DecryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), key.data(), nonce.data(), nullptr) == 1);
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(tag_size),
                                const_cast<std::uint8_t*>(tag.data())) == 1);
    if (!aad.empty())
        require(EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(), to_int(aad.size())) == 1);
    if (!in.empty())
        require(EVP_DecryptUpdate(ctx.get(), out, &n, in.data(), to_int(in.size())) == 1);
    std::uint8_t unused[EVP_MAX_BLOCK_LENGTH];
    const bool ok = EVP_DecryptFinal_ex(ctx.get(), unused, &n) == 1;
    if (!ok)
        ERR_clear_error();
    return ok;
}

}
}
