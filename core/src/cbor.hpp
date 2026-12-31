#pragma once
#include <cstdint>
#include <openssl/crypto.h>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pm {

// Wipes memory before giving it back, for vectors that can hold secrets while they grow.
template <class T>
struct WipingAllocator {
    using value_type = T;
    WipingAllocator() = default;
    template <class U>
    WipingAllocator(const WipingAllocator<U>&) noexcept {}
    T* allocate(std::size_t n) { return std::allocator<T>().allocate(n); }
    void deallocate(T* p, std::size_t n) noexcept
    {
        OPENSSL_cleanse(p, n * sizeof(T));
        std::allocator<T>().deallocate(p, n);
    }
    template <class U>
    bool operator==(const WipingAllocator<U>&) const noexcept { return true; }
};
using SecretBytes = std::vector<std::uint8_t, WipingAllocator<std::uint8_t>>;

bool valid_utf8(std::string_view s) noexcept;

}

// The small part of CBOR (RFC 8949) the vault format uses: integers, byte and text strings, booleans,
// and arrays and maps of known length. Anything else is rejected as corrupt.
namespace pm::cbor {

class Writer {
public:
    void integer(std::int64_t v);
    void bytes(std::span<const std::uint8_t> v);
    void text(std::string_view v);
    void boolean(bool v);
    void array(std::size_t count) { head(4, count); }
    void map(std::size_t count) { head(5, count); }
    void raw(std::span<const std::uint8_t> v) { out_.insert(out_.end(), v.begin(), v.end()); }
    const SecretBytes& data() const noexcept { return out_; }

private:
    void head(unsigned major, std::uint64_t value);
    SecretBytes out_;
};

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> in) noexcept : in_(in) {}
    std::int64_t integer();
    std::span<const std::uint8_t> bytes();
    std::string_view text();
    bool boolean();
    std::size_t array();
    std::size_t map();
    std::span<const std::uint8_t> skip(); // returns the skipped item's encoding
    void finish() const;                  // throws if anything is left

private:
    std::uint64_t head(unsigned major);
    std::span<const std::uint8_t> take(std::uint64_t n);
    std::size_t count(unsigned major, std::size_t min_item_size);
    void skip_item(int depth);
    std::span<const std::uint8_t> in_;
};

}
