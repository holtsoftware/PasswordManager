#include "search.hpp"

#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

namespace pm {
namespace {

std::u32string decode(std::string_view s) // input is valid UTF-8
{
    std::u32string out;
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i++]);
        int extra = c < 0x80 ? 0 : c < 0xE0 ? 1 : c < 0xF0 ? 2 : 3;
        char32_t cp = extra == 0 ? c : c & (0x3Fu >> extra);
        for (; extra > 0 && i < s.size(); --extra)
            cp = cp << 6 | (static_cast<unsigned char>(s[i++]) & 0x3Fu);
        out.push_back(cp);
    }
    return out;
}

char32_t lower(char32_t c)
{
    if ((c >= U'A' && c <= U'Z') || (c >= 0xC0 && c <= 0xDE && c != 0xD7)) return c + 32;
    if ((c >= 0x100 && c <= 0x137) || (c >= 0x14A && c <= 0x177)) return c | 1;
    if ((c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E)) return c + (c & 1);
    if (c >= 0x391 && c <= 0x3A9) return c + 32;
    if (c >= 0x410 && c <= 0x42F) return c + 32;
    if (c >= 0x400 && c <= 0x40F) return c + 80;
    return c;
}

std::u32string fold(std::string_view s)
{
    auto out = decode(s);
    for (auto& c : out)
        c = lower(c);
    return out;
}

std::vector<std::u32string> words(const std::u32string& s)
{
    std::vector<std::u32string> out;
    std::u32string word;
    for (char32_t c : s) {
        const bool separator = c < 0x80 && !((c >= U'a' && c <= U'z') || (c >= U'0' && c <= U'9'));
        if (!separator)
            word.push_back(c);
        else if (!word.empty())
            out.push_back(std::exchange(word, {}));
    }
    if (!word.empty())
        out.push_back(word);
    return out;
}

// Edits (add, remove, change or swap letters) between `a` and the closest beginning of `b`.
std::size_t typos(const std::u32string& a, const std::u32string& b)
{
    std::vector<std::size_t> before, previous(b.size() + 1), row(b.size() + 1);
    for (std::size_t j = 0; j <= b.size(); ++j)
        previous[j] = j;
    for (std::size_t i = 1; i <= a.size(); ++i) {
        row[0] = i;
        for (std::size_t j = 1; j <= b.size(); ++j) {
            row[j] = std::min({previous[j] + 1, row[j - 1] + 1, previous[j - 1] + (a[i - 1] != b[j - 1])});
            if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                row[j] = std::min(row[j], before[j - 2] + 1);
        }
        before = previous;
        previous = row;
    }
    return *std::ranges::min_element(previous);
}

int word_score(const std::u32string& query, const std::u32string& text, const std::vector<std::u32string>& parts)
{
    if (text == query)
        return 100;
    int best = 0;
    for (const auto& part : parts) {
        if (part == query)
            best = std::max(best, 90);
        else if (part.starts_with(query))
            best = std::max(best, 75);
    }
    if (best == 0 && text.find(query) != text.npos)
        best = 50;
    // Short words are too easily one typo away from something unrelated.
    const std::size_t allowed = query.size() >= 8 ? 2 : query.size() >= 4 ? 1 : 0;
    if (best == 0 && allowed > 0)
        for (const auto& part : parts)
            if (const auto n = typos(query, part); n <= allowed)
                best = std::max(best, 30 - 10 * static_cast<int>(n - 1));
    return best;
}

struct Url {
    std::string scheme, host, port;
};

std::optional<Url> parse_url(std::string_view text)
{
    Url url;
    const auto colon = text.find("://");
    if (colon != text.npos) {
        url.scheme = fold_case(text.substr(0, colon));
        text.remove_prefix(colon + 3);
    } else {
        url.scheme = "https"; // people often save just "github.com"
    }
    if (url.scheme != "https" && url.scheme != "http")
        return std::nullopt;
    // Browsers treat \ like /, so a host can't be hidden behind one.
    text = text.substr(0, text.find_first_of("/\\?#"));
    if (const auto at = text.rfind('@'); at != text.npos)
        text.remove_prefix(at + 1);
    std::size_t port = text.npos;
    if (text.starts_with('[')) {
        const auto end = text.find(']');
        if (end == text.npos)
            return std::nullopt;
        if (end + 1 < text.size()) {
            if (text[end + 1] != ':')
                return std::nullopt;
            port = end + 1;
        }
    } else {
        port = text.find(':');
    }
    if (port != text.npos) {
        url.port = text.substr(port + 1);
        text = text.substr(0, port);
        if (!std::ranges::all_of(url.port, [](char c) { return c >= '0' && c <= '9'; }))
            return std::nullopt;
    }
    if (url.port.empty())
        url.port = url.scheme == "https" ? "443" : "80";
    url.host = fold_case(text);
    if (url.host.ends_with('.'))
        url.host.pop_back();
    if (url.host.starts_with("www."))
        url.host.erase(0, 4);
    const bool odd = std::ranges::any_of(url.host, [](char c) { return static_cast<unsigned char>(c) <= ' ' || c == '%'; });
    if (url.host.empty() || odd)
        return std::nullopt;
    return url;
}

}

std::string fold_case(std::string_view utf8)
{
    std::string out;
    for (char32_t c : fold(utf8)) {
        if (c < 0x80) {
            out += static_cast<char>(c);
        } else if (c < 0x800) {
            out += static_cast<char>(0xC0 | c >> 6);
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            if (c < 0x10000) {
                out += static_cast<char>(0xE0 | c >> 12);
            } else {
                out += static_cast<char>(0xF0 | c >> 18);
                out += static_cast<char>(0x80 | (c >> 12 & 0x3F));
            }
            out += static_cast<char>(0x80 | (c >> 6 & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return out;
}

int search_score(std::string_view query, const Info& info)
{
    struct Text {
        std::u32string text;
        std::vector<std::u32string> parts;
        int weight;
    };
    std::vector<Text> texts;
    const auto add = [&](std::string_view s, int weight) {
        auto text = fold(s);
        auto parts = words(text);
        texts.push_back({std::move(text), std::move(parts), weight});
    };
    add(info.title, 4);
    for (const auto& s : info.urls) add(s, 3);
    for (const auto& s : info.usernames) add(s, 2);
    for (const auto& s : info.tags) add(s, 2);

    int total = 0;
    // Split at spaces only, so that "me@example.com" is found as typed.
    const auto q = fold(query);
    for (std::size_t i = 0; i < q.size();) {
        const std::size_t end = std::min(q.find(U' ', i), q.size());
        const auto word = q.substr(i, end - i);
        i = end + 1;
        if (word.empty())
            continue;
        int best = 0;
        for (const auto& t : texts)
            if (const int s = word_score(word, t.text, t.parts); s > 0)
                best = std::max(best, s * 10 + t.weight);
        if (best == 0)
            return 0;
        total += best;
    }
    return total;
}

bool url_matches(std::string_view saved, std::string_view page)
{
    if (page.find("://") == page.npos)
        return false; // the page's real address always has a scheme
    const auto s = parse_url(saved), p = parse_url(page);
    if (!s || !p || s->host != p->host)
        return false;
    if (s->scheme == "http" && p->scheme == "https" && s->port == "80" && p->port == "443")
        return true; // the site has moved to HTTPS since it was saved
    return s->scheme == p->scheme && s->port == p->port;
}

}
