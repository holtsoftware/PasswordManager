#include "error.hpp"
#include "generator.hpp"
#include "otp.hpp"
#include "search.hpp"

#include <catch2/catch_test_macros.hpp>
#include <algorithm>
#include <cctype>
#include <set>

using namespace pm;

namespace {
std::string str(const SecretBytes& b) { return {b.begin(), b.end()}; }
Info info(std::string title, std::string user = "", std::string url = "") { return {{}, "login", title, {user}, {url}, {}, {}}; }
bool rejects(std::string_view s)
{
    try { parse_otp(s); } catch (const Error& e) { return e.status() == PM_ERR_INVALID_ARG; }
    return false;
}
}

TEST_CASE("Search tolerates typos and ranks exact matches first")
{
    const auto github = info("GitHub", "adam", "https://github.com");
    CHECK(search_score("github", github) > search_score("git", github));
    CHECK(search_score("git", github) > search_score("hub", github));
    CHECK(search_score("hub", github) > search_score("gihtub", github));
    CHECK(search_score("gihtub", github) > 0);
    CHECK(search_score("GITHUB adam", github) > 0);
    CHECK(search_score("github eve", github) == 0);
    CHECK(search_score("gut", github) == 0); // too short to guess
    CHECK(search_score("amazon", github) == 0);
    CHECK(search_score("me@example.com", info("Mail", "me@example.com")) > 0);
    CHECK(search_score("ÜBER", info("über")) > 0);
    CHECK(search_score("банк", info("БАНК")) > 0);
}

TEST_CASE("Autofill only matches the same site")
{
    CHECK(url_matches("https://github.com/login", "https://github.com/session"));
    CHECK(url_matches("github.com", "https://www.GitHub.com/"));
    CHECK(url_matches("http://old.example", "https://old.example/"));
    CHECK(url_matches("http://localhost:8080", "http://localhost:8080/x"));
    CHECK(url_matches("https://[::1]:8443", "https://[::1]:8443/"));
    for (auto page : {"https://github.com.evil.example/", "https://evil.example/github.com", "https://github.com@evil.example/",
                      "https://evil.example\\@github.com/", "https://evilgithub.com/", "https://gist.github.com/",
                      "http://github.com/", "https://github.com:8443/", "https://github.co/", "ftp://github.com/",
                      "github.com", "https://", "", "https://evil.example#github.com", "https://evil.example?github.com"})
        CHECK_FALSE(url_matches("https://github.com", page));
    CHECK_FALSE(url_matches("", "https://github.com/"));
    CHECK_FALSE(url_matches("http://localhost:8080", "https://localhost:8080/"));
}

TEST_CASE("TOTP and HOTP match the RFC test vectors")
{
    const auto otp = [](Otp::Hash hash, std::string_view key, std::uint32_t digits) {
        Otp o;
        o.hash = hash; o.digits = digits; o.secret.assign(key.begin(), key.end());
        return o;
    };
    const auto sha1 = otp(Otp::Hash::Sha1, "12345678901234567890", 8);
    const auto sha256 = otp(Otp::Hash::Sha256, "12345678901234567890123456789012", 8);
    const auto sha512 = otp(Otp::Hash::Sha512, "1234567890123456789012345678901234567890123456789012345678901234", 8);
    CHECK(str(otp_code(sha1, 59 / 30)) == "94287082");
    CHECK(str(otp_code(sha256, 59 / 30)) == "46119246");
    CHECK(str(otp_code(sha512, 59 / 30)) == "90693936");
    CHECK(str(otp_code(sha1, 20000000000 / 30)) == "65353130");
    const auto hotp = otp(Otp::Hash::Sha1, "12345678901234567890", 6);
    CHECK(str(otp_code(hotp, 0)) == "755224");
    CHECK(str(otp_code(hotp, 9)) == "520489");
}

TEST_CASE("2FA setup links are read and written")
{
    auto o = parse_otp("otpauth://totp/ACME%20Co:john@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60");
    CHECK(o.issuer == "ACME Co");
    CHECK(o.account == "john@example.com");
    CHECK((o.digits == 8 && o.period == 60 && o.hash == Otp::Hash::Sha256));
    const auto again = parse_otp(str(format_otp(o)));
    CHECK((again.secret == o.secret && again.digits == 8 && again.period == 60 && again.issuer == o.issuer && again.account == o.account));
    CHECK(str(parse_otp("jbsw y3dp-ehpk 3pxp").secret) == std::string("Hello!\xDE\xAD\xBE\xEF"));
    CHECK(parse_otp("otpauth://hotp/x?secret=JBSWY3DP&counter=5").counter == 5);
    for (auto s : {"", "not a key!", "otpauth://totp/x", "otpauth://totp/x?secret=", "otpauth://other/x?secret=JBSWY3DP",
                   "otpauth://totp/x?secret=JBSWY3DP&digits=99", "otpauth://totp/x?secret=JBSWY3DP&period=0",
                   "otpauth://totp/%zz?secret=JBSWY3DP", "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5"})
        CHECK(rejects(s));
}

TEST_CASE("Generated passwords follow the options")
{
    std::set<std::string> seen;
    for (int i = 0; i < 200; ++i) {
        const auto p = generate_password({8, true, true, true, true, true});
        const std::string s(p.span().begin(), p.span().end());
        CHECK(s.size() == 8);
        CHECK(s.find_first_of("Il1|O0o") == s.npos);
        CHECK(s.find_first_of("23456789") != s.npos);
        CHECK(s.find_first_of("ABCDEFGHJKLMNPQRSTUVWXYZ") != s.npos);
        seen.insert(s);
    }
    CHECK(seen.size() == 200);
    CHECK_THROWS_AS(generate_password({8, false, false, false, false, false}), Error);
    CHECK_THROWS_AS(generate_password({3, true, true, true, true, false}), Error);
}

TEST_CASE("Generated passphrases follow the options")
{
    const auto make = [](const PassphraseOptions& o) {
        const auto p = generate_passphrase(o);
        return std::string(p.span().begin(), p.span().end());
    };
    const auto count = [](const std::string& s, int (*is)(int)) {
        return std::ranges::count_if(s, [&](char c) { return is(static_cast<unsigned char>(c)) != 0; });
    };
    CHECK(std::ranges::count(make({}), '-') >= 5); // some words have a dash of their own
    std::set<std::string> seen;
    for (int i = 0; i < 100; ++i) {
        const auto s = make({5, true, true, "_"});
        CHECK(std::ranges::count(s, '_') == 4);
        CHECK(count(s, std::isupper) == 5);
        CHECK(count(s, std::isdigit) == 1);
        CHECK(std::isupper(static_cast<unsigned char>(s[0])));
        seen.insert(s);
    }
    CHECK(seen.size() == 100);
    const auto plain = make({4, false, false, ""});
    CHECK((count(plain, std::isupper) == 0 && count(plain, std::isdigit) == 0));
    CHECK_THROWS_AS(make({2, false, false, "-"}), Error);
    CHECK_THROWS_AS(make({65, false, false, "-"}), Error);
    CHECK_THROWS_AS(make({6, false, false, std::string(17, '-')}), Error);
}

TEST_CASE("The strength of generated passwords is not overstated")
{
    CHECK(passphrase_bits({6, false, false, "-"}) == 77);
    CHECK(passphrase_bits({6, true, false, " "}) == 77); // always the same letters, so it adds nothing
    CHECK(passphrase_bits({6, false, true, "-"}) == 83);
    CHECK(password_bits({10, false, false, true, false, false}) == 33);
    CHECK(password_bits({2, true, false, true, false, false}) == 9); // a letter and a digit, in either order: 520
    CHECK(password_bits({20, true, true, true, true, false}) == 129);
    CHECK_THROWS_AS(password_bits({20, false, false, false, false, false}), Error);
    CHECK_THROWS_AS(passphrase_bits({0, false, false, "-"}), Error);
}
