#include "generator.hpp"
#include "crypto.hpp"
#include "error.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <string>
#include <vector>

namespace pm {
namespace {

constexpr std::string_view word_list[] = {
#include "wordlist.inc"
};
static_assert(std::size(word_list) == 7776);

// Evenly spread over 0..limit-1: values that would favour some results are thrown away.
std::uint32_t random_below(std::uint32_t limit)
{
    const std::uint32_t reject = (0u - limit) % limit;
    for (;;) {
        std::uint8_t b[4];
        crypto::random_bytes(b);
        const std::uint32_t v = std::uint32_t{b[0]} << 24 | std::uint32_t{b[1]} << 16 | std::uint32_t{b[2]} << 8 | b[3];
        if (v >= reject)
            return v % limit;
    }
}

std::vector<std::string> kinds(const PasswordOptions& o)
{
    std::vector<std::string> sets;
    const auto add = [&](bool wanted, std::string chars) {
        if (!wanted)
            return;
        if (o.avoid_ambiguous)
            std::erase_if(chars, [](char c) { return std::string_view("Il1|O0o`'\"").find(c) != std::string_view::npos; });
        sets.push_back(std::move(chars));
    };
    add(o.lower, "abcdefghijklmnopqrstuvwxyz");
    add(o.upper, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    add(o.digits, "0123456789");
    add(o.symbols, "!#$%&()*+,-./:;<=>?@[]^_{|}~");
    if (sets.empty() || o.length < sets.size() || o.length > 1024)
        throw Error(PM_ERR_INVALID_ARG);
    return sets;
}

void check(const PassphraseOptions& o)
{
    if (o.words < 3 || o.words > 64 || o.separator.size() > 16)
        throw Error(PM_ERR_INVALID_ARG);
}

}

SecureBuffer generate_password(const PasswordOptions& o)
{
    const auto sets = kinds(o);
    std::string all;
    for (const auto& s : sets)
        all += s;
    // Drawing again until every kind appears keeps all allowed passwords equally likely.
    SecureBuffer out(o.length);
    for (;;) {
        for (auto& c : out.span())
            c = static_cast<std::uint8_t>(all[random_below(static_cast<std::uint32_t>(all.size()))]);
        if (std::ranges::all_of(sets, [&](const std::string& set) {
                return std::ranges::any_of(out.span(), [&](std::uint8_t c) { return set.find(static_cast<char>(c)) != set.npos; });
            }))
            return out;
    }
}

SecureBuffer generate_passphrase(const PassphraseOptions& o)
{
    check(o);
    std::vector<std::string_view> chosen;
    std::size_t size = (o.words - 1) * o.separator.size() + (o.digits ? 1 : 0);
    for (std::uint32_t i = 0; i < o.words; ++i) {
        chosen.push_back(word_list[random_below(static_cast<std::uint32_t>(std::size(word_list)))]);
        size += chosen.back().size();
    }
    const std::size_t digit_after = o.digits ? random_below(o.words) : o.words;
    SecureBuffer out(size);
    auto* p = out.data();
    for (std::size_t i = 0; i < chosen.size(); ++i) {
        if (i > 0)
            p = std::ranges::copy(o.separator, p).out;
        auto* const word = p;
        p = std::ranges::copy(chosen[i], p).out;
        if (o.uppercase && *word >= 'a' && *word <= 'z')
            *word = static_cast<std::uint8_t>(*word - 'a' + 'A');
        if (i == digit_after)
            *p++ = static_cast<std::uint8_t>('0' + random_below(10));
    }
    return out;
}

std::uint32_t password_bits(const PasswordOptions& o)
{
    const auto sets = kinds(o);
    double all = 0;
    for (const auto& s : sets)
        all += static_cast<double>(s.size());
    // The share of passwords that have every kind: all of them, minus those without one kind, plus those without two...
    double share = 0;
    for (unsigned missing = 0; missing < 1u << sets.size(); ++missing) {
        double left = all;
        for (std::size_t i = 0; i < sets.size(); ++i)
            if (missing >> i & 1)
                left -= static_cast<double>(sets[i].size());
        share += (std::popcount(missing) % 2 ? -1 : 1) * std::pow(left / all, o.length);
    }
    return static_cast<std::uint32_t>(o.length * std::log2(all) + std::log2(share));
}

std::uint32_t passphrase_bits(const PassphraseOptions& o)
{
    check(o);
    return static_cast<std::uint32_t>(o.words * std::log2(std::size(word_list)) + (o.digits ? std::log2(10.0 * o.words) : 0));
}

}
