#pragma once
#include "secure_buffer.hpp"
#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

// All encryption in the core goes through this file. See PLAN.md, "Vault encryption".
namespace pm::crypto {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

inline constexpr std::size_t key_size = 32;
inline constexpr std::size_t nonce_size = 12;
inline constexpr std::size_t tag_size = 16;
inline constexpr std::size_t salt_size = 32;
inline constexpr std::size_t check_size = 32;
inline constexpr std::size_t password_salt_size = 16;
inline constexpr std::size_t seal_overhead = salt_size + check_size + nonce_size + tag_size;

// What a one-time key is for. Data sealed for one purpose can't be opened as another.
enum class Purpose { VaultKey, Meta, Entry, Fields, History, Index, SyncState };

struct Argon2Params {
    std::uint32_t memory_kib = 64 * 1024;
    std::uint32_t passes = 3;
    std::uint32_t lanes = 4;

    // Refuses settings that are too weak, or so large that a bad file could exhaust memory.
    bool acceptable() const noexcept;
    bool operator==(const Argon2Params&) const = default;
};

void random_bytes(std::span<std::uint8_t> out);
SecureBuffer random_key();
bool equal(View a, View b) noexcept; // constant time for equal lengths

// Encrypts with a new one-time key. Result: salt | check value | nonce | ciphertext | tag.
// `context` isn't stored, but opening fails unless it is the same.
Bytes seal(const SecureBuffer& key, Purpose purpose, View context, View plaintext);

// Throws Error(PM_ERR_CORRUPT) if the key, purpose, context or data don't match.
SecureBuffer open(const SecureBuffer& key, Purpose purpose, View context, View sealed);

// The key that encrypts the vault key, from the master password and the secret key.
SecureBuffer derive_unlock_key(View password, const SecureBuffer& secret_key, View password_salt,
                               View vault_id, const Argon2Params& params);

// Building blocks, exposed for tests against published vectors. Use the functions above instead.
namespace detail {
void argon2id(View password, View salt, const Argon2Params& params, std::span<std::uint8_t> out);
void hkdf_sha512(View key, View salt, std::string_view info, std::span<std::uint8_t> out);
void gcm_encrypt(View key, View nonce, View aad, View in, std::uint8_t* out, std::uint8_t* tag);
bool gcm_decrypt(View key, View nonce, View aad, View in, View tag, std::uint8_t* out);
}

}
