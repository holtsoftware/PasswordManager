#pragma once
#include "secure_buffer.hpp"
#include <string_view>

namespace pm {

// The secret key as text for people: PM1-XXXXXXX-... with 8 groups of 7 characters. It ends in a
// checksum, so typing mistakes are found before trying to unlock.
SecureBuffer format_secret_key(const SecureBuffer& key);

// Ignores case, spaces and dashes, and reads O as 0, and I and L as 1.
// Throws Error(PM_ERR_INVALID_ARG) if it isn't a valid key.
SecureBuffer parse_secret_key(std::string_view text);

}
