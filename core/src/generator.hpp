#pragma once
#include "secure_buffer.hpp"
#include <cstdint>

namespace pm {

struct PasswordOptions {
    std::uint32_t length = 20;
    bool lower = true, upper = true, digits = true, symbols = true;
    bool avoid_ambiguous = false; // leaves out characters that look alike, such as l, 1, O and 0
};

// Every chosen kind of character appears at least once.
SecureBuffer generate_password(const PasswordOptions& options);
SecureBuffer generate_passphrase(std::uint32_t words); // joined with '-'

}
