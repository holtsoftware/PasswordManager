#include "generator.hpp"
#include "crypto.hpp"
#include "error.hpp"

#include <algorithm>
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

}

SecureBuffer generate_password(const PasswordOptions& o)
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

SecureBuffer generate_passphrase(std::uint32_t words)
{
    if (words < 3 || words > 64)
        throw Error(PM_ERR_INVALID_ARG);
    std::vector<std::string_view> chosen;
    std::size_t size = words - 1;
    for (std::uint32_t i = 0; i < words; ++i) {
        chosen.push_back(word_list[random_below(static_cast<std::uint32_t>(std::size(word_list)))]);
        size += chosen.back().size();
    }
    SecureBuffer out(size);
    auto* p = out.data();
    for (std::size_t i = 0; i < chosen.size(); ++i) {
        if (i > 0)
            *p++ = '-';
        p = std::ranges::copy(chosen[i], p).out;
    }
    return out;
}

}
