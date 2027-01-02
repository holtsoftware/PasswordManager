#include "cbor.hpp"
#include "error.hpp"

#include <limits>

namespace pm {

bool valid_utf8(std::string_view s) noexcept
{
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        const int extra = c < 0x80 ? 0 : (c >> 5) == 6 ? 1 : (c >> 4) == 14 ? 2 : (c >> 3) == 30 ? 3 : -1;
        if (extra < 0 || s.size() - i <= static_cast<std::size_t>(extra))
            return false;
        std::uint32_t cp = extra == 0 ? c : c & (0x3Fu >> extra);
        for (int k = 1; k <= extra; ++k) {
            const auto n = static_cast<unsigned char>(s[i + static_cast<std::size_t>(k)]);
            if ((n >> 6) != 2)
                return false;
            cp = cp << 6 | (n & 0x3Fu);
        }
        constexpr std::uint32_t smallest[] = {0, 0x80, 0x800, 0x10000};
        if (cp < smallest[extra] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += static_cast<std::size_t>(extra) + 1;
    }
    return true;
}

}

namespace pm::cbor {
namespace {
[[noreturn]] void corrupt() { throw Error(PM_ERR_CORRUPT); }
}

void Writer::head(unsigned major, std::uint64_t value)
{
    const auto type = static_cast<std::uint8_t>(major << 5);
    int size = 0;
    if (value < 24) {
        out_.push_back(static_cast<std::uint8_t>(type | value));
        return;
    }
    if (value <= 0xFF) { out_.push_back(type | 24); size = 1; }
    else if (value <= 0xFFFF) { out_.push_back(type | 25); size = 2; }
    else if (value <= 0xFFFFFFFF) { out_.push_back(type | 26); size = 4; }
    else { out_.push_back(type | 27); size = 8; }
    while (size-- > 0)
        out_.push_back(static_cast<std::uint8_t>(value >> (8 * size)));
}

void Writer::integer(std::int64_t v)
{
    if (v >= 0)
        head(0, static_cast<std::uint64_t>(v));
    else
        head(1, static_cast<std::uint64_t>(-(v + 1)));
}

void Writer::bytes(std::span<const std::uint8_t> v)
{
    head(2, v.size());
    raw(v);
}

void Writer::text(std::string_view v)
{
    head(3, v.size());
    out_.insert(out_.end(), v.begin(), v.end());
}

void Writer::boolean(bool v) { out_.push_back(v ? 0xF5 : 0xF4); }

std::span<const std::uint8_t> Reader::take(std::uint64_t n)
{
    if (n > in_.size())
        corrupt();
    const auto out = in_.first(static_cast<std::size_t>(n));
    in_ = in_.subspan(static_cast<std::size_t>(n));
    return out;
}

std::uint64_t Reader::head(unsigned major)
{
    const std::uint8_t first = take(1)[0];
    const unsigned info = first & 31u;
    if (static_cast<unsigned>(first >> 5) != major || info > 27)
        corrupt();
    if (info < 24)
        return info;
    std::uint64_t value = 0;
    for (std::uint8_t b : take(std::uint64_t{1} << (info - 24)))
        value = value << 8 | b;
    return value;
}

std::int64_t Reader::integer()
{
    if (in_.empty())
        corrupt();
    const unsigned major = in_[0] >> 5;
    if (major > 1)
        corrupt();
    const std::uint64_t v = head(major);
    if (v > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        corrupt();
    return major == 0 ? static_cast<std::int64_t>(v) : -static_cast<std::int64_t>(v) - 1;
}

std::span<const std::uint8_t> Reader::bytes() { return take(head(2)); }

std::string_view Reader::text()
{
    const auto v = take(head(3));
    const std::string_view s(reinterpret_cast<const char*>(v.data()), v.size());
    if (!valid_utf8(s))
        corrupt();
    return s;
}

bool Reader::boolean()
{
    const std::uint8_t b = take(1)[0];
    if (b != 0xF4 && b != 0xF5)
        corrupt();
    return b == 0xF5;
}

// Checked against the bytes left, so a tiny file can't claim billions of items.
std::size_t Reader::count(unsigned major, std::size_t min_item_size)
{
    const std::uint64_t n = head(major);
    if (n > in_.size() / min_item_size)
        corrupt();
    return static_cast<std::size_t>(n);
}

std::size_t Reader::array() { return count(4, 1); }
std::size_t Reader::map() { return count(5, 2); }

void Reader::skip_item(int depth)
{
    if (depth > 16 || in_.empty())
        corrupt();
    switch (in_[0] >> 5) {
    case 0:
    case 1: integer(); break;
    case 2: bytes(); break;
    case 3: text(); break;
    case 4:
        for (std::size_t n = array(); n > 0; --n)
            skip_item(depth + 1);
        break;
    case 5:
        for (std::size_t n = map(); n > 0; --n) {
            skip_item(depth + 1);
            skip_item(depth + 1);
        }
        break;
    case 7: boolean(); break;
    default: corrupt();
    }
}

std::span<const std::uint8_t> Reader::skip()
{
    const auto before = in_;
    skip_item(0);
    return before.first(before.size() - in_.size());
}

void Reader::finish() const
{
    if (!in_.empty())
        corrupt();
}

}
