#include "secret_key.hpp"
#include "crypto.hpp"
#include "error.hpp"

#include <algorithm>
#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace pm {
namespace {

constexpr std::string_view alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32
constexpr std::string_view prefix = "PM1";
constexpr std::size_t checksum_size = 3;
constexpr std::size_t payload_size = crypto::key_size + checksum_size; // 35 bytes = exactly 56 characters
constexpr std::size_t char_count = payload_size * 8 / 5;
constexpr std::size_t group_size = 7;

void checksum(crypto::View key, std::uint8_t* out)
{
    std::uint8_t digest[32];
    if (EVP_Digest(key.data(), key.size(), digest, nullptr, EVP_sha256(), nullptr) != 1)
        throw Error(PM_ERR_INTERNAL);
    std::copy_n(digest, checksum_size, out);
    OPENSSL_cleanse(digest, sizeof digest);
}

char normalize(char c)
{
    if (c >= 'a' && c <= 'z')
        c = static_cast<char>(c - 'a' + 'A');
    if (c == 'O')
        return '0';
    if (c == 'I' || c == 'L')
        return '1';
    return c;
}

}

SecureBuffer format_secret_key(const SecureBuffer& key)
{
    if (key.size() != crypto::key_size)
        throw Error(PM_ERR_INVALID_ARG);
    SecureBuffer payload(payload_size);
    std::ranges::copy(key.span(), payload.data());
    checksum(key.span(), payload.data() + crypto::key_size);

    SecureBuffer text(prefix.size() + char_count + char_count / group_size);
    std::uint8_t* out = std::ranges::copy(prefix, text.data()).out;
    for (std::size_t i = 0; i < char_count; ++i) {
        if (i % group_size == 0)
            *out++ = '-';
        unsigned value = 0;
        for (std::size_t bit = i * 5; bit < i * 5 + 5; ++bit)
            value = value << 1 | (payload.data()[bit / 8] >> (7 - bit % 8) & 1u);
        *out++ = static_cast<std::uint8_t>(alphabet[value]);
    }
    return text;
}

SecureBuffer parse_secret_key(std::string_view text)
{
    SecureBuffer chars(prefix.size() + char_count);
    std::size_t n = 0;
    for (char c : text) {
        if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        if (n == chars.size())
            throw Error(PM_ERR_INVALID_ARG);
        chars.data()[n++] = static_cast<std::uint8_t>(normalize(c));
    }
    if (n != chars.size() || !std::equal(prefix.begin(), prefix.end(), chars.data()))
        throw Error(PM_ERR_INVALID_ARG);

    SecureBuffer payload(payload_size); // starts zeroed
    for (std::size_t i = 0; i < char_count; ++i) {
        const auto value = alphabet.find(static_cast<char>(chars.data()[prefix.size() + i]));
        if (value == std::string_view::npos)
            throw Error(PM_ERR_INVALID_ARG);
        for (std::size_t b = 0; b < 5; ++b) {
            const std::size_t bit = i * 5 + b;
            const unsigned set = value >> (4 - b) & 1u;
            payload.data()[bit / 8] = static_cast<std::uint8_t>(payload.data()[bit / 8] | set << (7 - bit % 8));
        }
    }
    std::uint8_t expected[checksum_size];
    checksum(payload.span().first(crypto::key_size), expected);
    if (!crypto::equal(expected, payload.span().last(checksum_size)))
        throw Error(PM_ERR_INVALID_ARG);
    return SecureBuffer(payload.span().first(crypto::key_size));
}

}
