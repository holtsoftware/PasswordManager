#include "secure_buffer.hpp"

#include <algorithm>
#include <cstdint>
#include <new>
#include <openssl/crypto.h>
#include <utility>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace pm {
namespace {

std::size_t page_size()
{
#ifdef _WIN32
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    return info.dwPageSize;
#else
    return static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
#endif
}

}

SecureBuffer::SecureBuffer(std::size_t size) : size_(size)
{
    if (size == 0)
        return;
    const std::size_t page = page_size();
    if (size > SIZE_MAX - page)
        throw std::bad_alloc();
    mapped_ = (size + page - 1) / page * page;
    // Locking can fail if the user's limit is reached. The memory is still wiped, so carry on.
#ifdef _WIN32
    void* p = VirtualAlloc(nullptr, mapped_, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p)
        throw std::bad_alloc();
    (void)VirtualLock(p, mapped_);
#else
    void* p = mmap(nullptr, mapped_, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        throw std::bad_alloc();
    (void)mlock(p, mapped_);
#ifdef MADV_DONTDUMP
    (void)madvise(p, mapped_, MADV_DONTDUMP);
#endif
#endif
    data_ = static_cast<std::uint8_t*>(p);
}

SecureBuffer::SecureBuffer(std::span<const std::uint8_t> data) : SecureBuffer(data.size())
{
    std::copy(data.begin(), data.end(), data_);
}

SecureBuffer::SecureBuffer(SecureBuffer&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0)),
      mapped_(std::exchange(other.mapped_, 0))
{
}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& other) noexcept
{
    if (this != &other) {
        release();
        data_ = std::exchange(other.data_, nullptr);
        size_ = std::exchange(other.size_, 0);
        mapped_ = std::exchange(other.mapped_, 0);
    }
    return *this;
}

SecureBuffer::~SecureBuffer() { release(); }

void SecureBuffer::release() noexcept
{
    if (!data_)
        return;
    OPENSSL_cleanse(data_, mapped_);
#ifdef _WIN32
    VirtualUnlock(data_, mapped_);
    VirtualFree(data_, 0, MEM_RELEASE);
#else
    munmap(data_, mapped_); // also unlocks
#endif
    data_ = nullptr;
}

}
