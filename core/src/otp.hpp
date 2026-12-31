#pragma once
#include "cbor.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace pm {

// Settings for one-time codes: TOTP (RFC 6238) and HOTP (RFC 4226).
struct Otp {
    enum class Hash { Sha1, Sha256, Sha512 };
    bool time_based = true;
    SecretBytes secret;
    Hash hash = Hash::Sha1;
    std::uint32_t digits = 6;
    std::uint32_t period = 30;  // time-based
    std::uint64_t counter = 0;  // counter-based: the next one to use
    std::string issuer, account;
};

// Reads an otpauth:// link or a plain setup key. Throws Error(PM_ERR_INVALID_ARG) if it's neither.
Otp parse_otp(std::string_view text);
SecretBytes format_otp(const Otp& otp); // as an otpauth:// link
SecretBytes otp_code(const Otp& otp, std::uint64_t counter);

}
