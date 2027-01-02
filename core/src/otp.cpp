#include "otp.hpp"
#include "error.hpp"

#include <algorithm>
#include <charconv>
#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace pm {
namespace {

constexpr std::string_view base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
[[noreturn]] void invalid() { throw Error(PM_ERR_INVALID_ARG); }

SecretBytes decode_base32(std::string_view text)
{
    SecretBytes out;
    std::uint32_t bits = 0;
    int count = 0;
    for (char c : text) {
        if (c == ' ' || c == '-' || c == '=')
            continue;
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 'a' + 'A');
        const auto v = base32.find(c);
        if (v == base32.npos)
            invalid();
        bits = (bits << 5 | static_cast<std::uint32_t>(v)) & 0xFFFF;
        count += 5;
        if (count >= 8) {
            count -= 8;
            out.push_back(static_cast<std::uint8_t>(bits >> count));
        }
    }
    if (out.empty() || out.size() > 1024)
        invalid();
    return out;
}

SecretBytes unescape(std::string_view text)
{
    const auto digit = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        invalid();
    };
    SecretBytes out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            out.push_back(static_cast<std::uint8_t>(text[i]));
            continue;
        }
        if (text.size() - i < 3)
            invalid();
        out.push_back(static_cast<std::uint8_t>(digit(text[i + 1]) * 16 + digit(text[i + 2])));
        i += 2;
    }
    return out;
}

std::string_view as_text(const SecretBytes& b) { return {reinterpret_cast<const char*>(b.data()), b.size()}; }

std::string plain_text(std::string_view escaped)
{
    const auto bytes = unescape(escaped);
    if (!valid_utf8(as_text(bytes)))
        invalid();
    return std::string(as_text(bytes));
}

std::uint64_t number(std::string_view text, std::uint64_t min, std::uint64_t max)
{
    std::uint64_t v = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (ec != std::errc() || end != text.data() + text.size() || v < min || v > max)
        invalid();
    return v;
}

bool same(std::string_view a, std::string_view lower)
{
    return a.size() == lower.size() && std::equal(a.begin(), a.end(), lower.begin(), [](char x, char y) {
        return (x >= 'A' && x <= 'Z' ? static_cast<char>(x + 32) : x) == y;
    });
}

void append(SecretBytes& out, std::string_view s) { out.insert(out.end(), s.begin(), s.end()); }

void append_escaped(SecretBytes& out, std::string_view s)
{
    for (char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<std::uint8_t>(c));
        } else {
            const auto b = static_cast<unsigned char>(c);
            const char hex[] = {'%', "0123456789ABCDEF"[b >> 4], "0123456789ABCDEF"[b & 15]};
            append(out, {hex, 3});
        }
    }
}

}

Otp parse_otp(std::string_view text)
{
    Otp otp;
    constexpr std::string_view scheme = "otpauth://";
    if (!same(text.substr(0, scheme.size()), scheme)) {
        otp.secret = decode_base32(text);
        return otp;
    }
    text.remove_prefix(scheme.size());
    const auto slash = text.find('/');
    if (slash == text.npos)
        invalid();
    const auto type = text.substr(0, slash);
    if (same(type, "hotp"))
        otp.time_based = false;
    else if (!same(type, "totp"))
        invalid();
    text.remove_prefix(slash + 1);
    const auto question = text.find('?');
    if (question == text.npos)
        invalid();
    std::string label = plain_text(text.substr(0, question));
    if (const auto colon = label.find(':'); colon != label.npos) {
        otp.issuer = label.substr(0, colon);
        label.erase(0, colon + 1);
        label.erase(0, label.find_first_not_of(' '));
    }
    otp.account = label;
    text = text.substr(question + 1);
    text = text.substr(0, text.find('#'));
    while (!text.empty()) {
        const auto end = std::min(text.find('&'), text.size());
        const auto item = text.substr(0, end);
        text.remove_prefix(std::min(end + 1, text.size()));
        const auto equals = item.find('=');
        if (equals == item.npos)
            continue;
        const auto key = item.substr(0, equals), value = item.substr(equals + 1);
        if (key == "secret") {
            const auto plain = unescape(value);
            otp.secret = decode_base32(as_text(plain));
        } else if (key == "issuer") {
            otp.issuer = plain_text(value);
        } else if (key == "digits") {
            otp.digits = static_cast<std::uint32_t>(number(value, 6, 9));
        } else if (key == "period") {
            otp.period = static_cast<std::uint32_t>(number(value, 1, 3600));
        } else if (key == "counter") {
            otp.counter = number(value, 0, UINT64_MAX - 1);
        } else if (key == "algorithm") {
            if (same(value, "sha1")) otp.hash = Otp::Hash::Sha1;
            else if (same(value, "sha256")) otp.hash = Otp::Hash::Sha256;
            else if (same(value, "sha512")) otp.hash = Otp::Hash::Sha512;
            else invalid();
        }
    }
    if (otp.secret.empty())
        invalid();
    return otp;
}

SecretBytes format_otp(const Otp& otp)
{
    SecretBytes out;
    append(out, otp.time_based ? "otpauth://totp/" : "otpauth://hotp/");
    if (!otp.issuer.empty()) {
        append_escaped(out, otp.issuer);
        append(out, ":");
    }
    append_escaped(out, otp.account);
    append(out, "?secret=");
    std::uint32_t bits = 0;
    int count = 0;
    for (auto b : otp.secret) {
        bits = (bits << 8 | b) & 0xFFFF;
        for (count += 8; count >= 5; count -= 5)
            out.push_back(static_cast<std::uint8_t>(base32[bits >> (count - 5) & 31]));
    }
    if (count > 0)
        out.push_back(static_cast<std::uint8_t>(base32[bits << (5 - count) & 31]));
    if (!otp.issuer.empty()) {
        append(out, "&issuer=");
        append_escaped(out, otp.issuer);
    }
    append(out, otp.hash == Otp::Hash::Sha1 ? "&algorithm=SHA1" : otp.hash == Otp::Hash::Sha256 ? "&algorithm=SHA256" : "&algorithm=SHA512");
    append(out, "&digits=" + std::to_string(otp.digits));
    append(out, otp.time_based ? "&period=" + std::to_string(otp.period) : "&counter=" + std::to_string(otp.counter));
    return out;
}

SecretBytes otp_code(const Otp& otp, std::uint64_t counter)
{
    std::uint8_t message[8], mac[EVP_MAX_MD_SIZE];
    for (int i = 0; i < 8; ++i)
        message[i] = static_cast<std::uint8_t>(counter >> (56 - 8 * i));
    const EVP_MD* md = otp.hash == Otp::Hash::Sha1 ? EVP_sha1() : otp.hash == Otp::Hash::Sha256 ? EVP_sha256() : EVP_sha512();
    unsigned size = 0;
    if (!HMAC(md, otp.secret.data(), static_cast<int>(otp.secret.size()), message, sizeof message, mac, &size))
        throw Error(PM_ERR_INTERNAL);
    const unsigned at = mac[size - 1] & 15u;
    std::uint64_t value = (mac[at] & 0x7Fu) << 24 | mac[at + 1] << 16 | mac[at + 2] << 8 | mac[at + 3];
    OPENSSL_cleanse(mac, sizeof mac);
    SecretBytes out(otp.digits);
    for (std::size_t i = out.size(); i-- > 0; value /= 10)
        out[i] = static_cast<std::uint8_t>('0' + value % 10);
    return out;
}

}
