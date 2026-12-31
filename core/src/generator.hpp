#pragma once
#include "secure_buffer.hpp"
#include <cstdint>
#include <string>

namespace pm {

struct PasswordOptions {
    std::uint32_t length = 20;
    bool lower = true, upper = true, digits = true, symbols = true;
    bool avoid_ambiguous = false; // leaves out characters that look alike, such as l, 1, O and 0
};

// Every chosen kind of character appears at least once.
SecureBuffer generate_password(const PasswordOptions& options);

struct PassphraseOptions {
    std::uint32_t words = 6;
    bool uppercase = false; // the first letter of every word
    bool digits = false;    // a digit after one of the words
    std::string separator = "-";
};
SecureBuffer generate_passphrase(const PassphraseOptions& options);

// How many equally likely results there are, as a power of two, rounded down.
std::uint32_t password_bits(const PasswordOptions& options);
std::uint32_t passphrase_bits(const PassphraseOptions& options);

}
