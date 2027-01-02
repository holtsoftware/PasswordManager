#include "crypto.hpp"
#include "error.hpp"
#include "secret_key.hpp"

#include <catch2/catch_test_macros.hpp>
#include <cctype>
#include <string>

using namespace pm;
using namespace pm::crypto;

namespace {

View view(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }

std::string hex(View v)
{
    std::string s;
    for (auto b : v) {
        s += "0123456789abcdef"[b >> 4];
        s += "0123456789abcdef"[b & 15];
    }
    return s;
}

SecureBuffer counting_key(std::uint8_t first)
{
    SecureBuffer k(key_size);
    for (auto& b : k.span())
        b = first++;
    return k;
}

template <class F>
pm_status status_of(F&& f)
{
    try {
        f();
    } catch (const Error& e) {
        return e.status();
    }
    return PM_OK;
}

}

TEST_CASE("AES-256-GCM matches the published vector")
{
    const Bytes key(32), nonce(12), in(16); // GCM specification, test case 14
    Bytes out(16), tag(16);
    detail::gcm_encrypt(key, nonce, {}, in, out.data(), tag.data());
    CHECK(hex(out) == "cea7403d4d606b6e074ec5d3baf39d18");
    CHECK(hex(tag) == "d0d1c8a799996bf0265b98b5d48ab919");
}

TEST_CASE("Argon2id matches the reference implementation's vector")
{
    Bytes out(32);
    detail::argon2id(view("password"), view("somesalt"), {65536, 2, 1}, out);
    CHECK(hex(out) == "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
}

TEST_CASE("HKDF-SHA-512 matches an independent implementation")
{
    Bytes out(64);
    detail::hkdf_sha512(counting_key(0).span(), counting_key(100).span(), "pm1:entry", out);
    CHECK(hex(out) == "0fd126f9555a8163c6ca013a8a31060bab373b1390fc143145f5a5058ccaa6850d6f696633cec33597106634106cee64ec1e9ae8ee3759efa1efdf5def42b5cf");
}

TEST_CASE("Sealed data opens again")
{
    const auto key = random_key();
    for (std::string text : {std::string(), std::string("x"), std::string(100'000, 'y')}) {
        const auto sealed = seal(key, Purpose::Entry, view("context"), view(text));
        CHECK(sealed.size() == text.size() + seal_overhead);
        CHECK(equal(open(key, Purpose::Entry, view("context"), sealed).span(), view(text)));
    }
}

TEST_CASE("Sealing twice never gives the same result")
{
    const auto key = random_key();
    const auto a = seal(key, Purpose::Entry, {}, view("same"));
    const auto b = seal(key, Purpose::Entry, {}, view("same"));
    CHECK(hex(View(a).first(salt_size)) != hex(View(b).first(salt_size)));
    CHECK(hex(View(a).last(tag_size + 4)) != hex(View(b).last(tag_size + 4)));
}

TEST_CASE("Any changed byte is detected")
{
    const auto key = random_key();
    const auto sealed = seal(key, Purpose::Fields, view("id"), view("secret"));
    for (std::size_t i = 0; i < sealed.size(); ++i) {
        auto bad = sealed;
        bad[i] ^= 1;
        CHECK(status_of([&] { open(key, Purpose::Fields, view("id"), bad); }) == PM_ERR_CORRUPT);
    }
    for (std::size_t n = 0; n < sealed.size(); ++n)
        CHECK(status_of([&] { open(key, Purpose::Fields, view("id"), View(sealed).first(n)); }) == PM_ERR_CORRUPT);
}

TEST_CASE("The wrong key, purpose or context is rejected")
{
    const auto key = random_key();
    const auto sealed = seal(key, Purpose::Fields, view("entry-1"), view("secret"));
    CHECK(status_of([&] { open(random_key(), Purpose::Fields, view("entry-1"), sealed); }) == PM_ERR_CORRUPT);
    CHECK(status_of([&] { open(key, Purpose::History, view("entry-1"), sealed); }) == PM_ERR_CORRUPT);
    CHECK(status_of([&] { open(key, Purpose::Fields, view("entry-2"), sealed); }) == PM_ERR_CORRUPT);
}

TEST_CASE("The unlock key depends on every input")
{
    const Bytes salt(password_salt_size, 1), other_salt(password_salt_size, 2);
    const auto secret = counting_key(0);
    const auto derive = [&](std::string_view pw, const SecureBuffer& sk, View s, std::string_view vault) {
        return hex(derive_unlock_key(view(pw), sk, s, view(vault), {}).span());
    };
    const auto base = derive("password", secret, salt, "vault-1");
    CHECK(base == derive("password", secret, salt, "vault-1"));
    CHECK(base != derive("Password", secret, salt, "vault-1"));
    CHECK(base != derive("password", counting_key(1), salt, "vault-1"));
    CHECK(base != derive("password", secret, other_salt, "vault-1"));
    CHECK(base != derive("password", secret, salt, "vault-2"));
}

TEST_CASE("Weak or excessive Argon2id settings are refused")
{
    CHECK(Argon2Params{}.acceptable());
    CHECK_FALSE(Argon2Params{64 * 1024 - 1, 3, 4}.acceptable());
    CHECK_FALSE(Argon2Params{64 * 1024, 2, 4}.acceptable());
    CHECK_FALSE(Argon2Params{4u * 1024 * 1024, 3, 4}.acceptable());
    const Bytes salt(password_salt_size);
    CHECK(status_of([&] { derive_unlock_key(view("p"), random_key(), salt, view("v"), {8, 1, 1}); })
          == PM_ERR_INVALID_ARG);
}

TEST_CASE("The secret key survives being written down and typed in")
{
    for (int i = 0; i < 50; ++i) {
        const auto key = random_key();
        const auto text = format_secret_key(key);
        std::string s(text.span().begin(), text.span().end());
        CHECK(s.size() == 67);
        CHECK(equal(parse_secret_key(s).span(), key.span()));

        std::string typed;
        for (char c : s)
            typed += c == '-' ? ' ' : c == '0' ? 'o' : c == '1' ? 'l' : static_cast<char>(std::tolower(c));
        CHECK(equal(parse_secret_key(typed).span(), key.span()));
    }
}

TEST_CASE("Typing mistakes in the secret key are found")
{
    const auto text = format_secret_key(counting_key(7));
    const std::string s(text.span().begin(), text.span().end());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '-')
            continue;
        auto bad = s;
        bad[i] = s[i] == 'Z' ? 'Y' : 'Z';
        CHECK(status_of([&] { parse_secret_key(bad); }) == PM_ERR_INVALID_ARG);
    }
    CHECK(status_of([&] { parse_secret_key(""); }) == PM_ERR_INVALID_ARG);
    CHECK(status_of([&] { parse_secret_key(s + "A"); }) == PM_ERR_INVALID_ARG);
    CHECK(status_of([&] { parse_secret_key(s.substr(0, s.size() - 1)); }) == PM_ERR_INVALID_ARG);
}
