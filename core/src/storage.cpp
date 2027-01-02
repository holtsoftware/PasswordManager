#include "storage.hpp"
#include "error.hpp"
#include "model.hpp"

#include <fstream>
#include <system_error>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace pm {
namespace fs = std::filesystem;
namespace {

constexpr std::string_view temp_prefix = ".pmtmp-";

void check(const std::error_code& ec)
{
    if (ec)
        throw Error(ec == std::errc::no_such_file_or_directory ? PM_ERR_NOT_FOUND : PM_ERR_STORAGE);
}

#ifndef _WIN32
// Writes with owner-only permissions and flushes to disk before the rename makes it visible.
void write_new(const fs::path& path, crypto::View data)
{
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        throw Error(PM_ERR_STORAGE);
    bool ok = true;
    while (ok && !data.empty()) {
        const ssize_t n = ::write(fd, data.data(), data.size());
        if (n < 0 && errno == EINTR)
            continue;
        ok = n > 0;
        if (ok)
            data = data.subspan(static_cast<std::size_t>(n));
    }
    ok = ok && ::fsync(fd) == 0;
    ok = ::close(fd) == 0 && ok;
    if (!ok)
        throw Error(PM_ERR_STORAGE);
}
#else
void write_new(const fs::path& path, crypto::View data)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        throw Error(PM_ERR_STORAGE);
    DWORD written = 0;
    const bool ok = data.size() <= max_file_size
        && WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr)
        && written == data.size() && FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok)
        throw Error(PM_ERR_STORAGE);
}
#endif

}

fs::path utf8_path(std::string_view utf8)
{
    return fs::path(std::u8string(utf8.begin(), utf8.end()));
}

crypto::Bytes read_file(const fs::path& path, std::size_t max)
{
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    check(ec);
    if (size > max_file_size)
        throw Error(PM_ERR_CORRUPT);
    crypto::Bytes out(std::min<std::size_t>(static_cast<std::size_t>(size), max));
    std::ifstream in(path, std::ios::binary);
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    if (!in)
        throw Error(PM_ERR_STORAGE);
    return out;
}

void write_file(const fs::path& path, crypto::View data)
{
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    check(ec);
    const fs::path temp = path.parent_path() / (std::string(temp_prefix) + to_hex(random_id()));
    try {
        write_new(temp, data);
        fs::rename(temp, path, ec);
        check(ec);
    } catch (...) {
        fs::remove(temp, ec);
        throw;
    }
#ifndef _WIN32
    // Makes the rename itself survive a power cut. Not all file systems support it.
    if (const int dir = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dir >= 0) {
        (void)::fsync(dir);
        ::close(dir);
    }
#endif
}

std::vector<FileInfo> FolderStorage::list()
{
    std::vector<FileInfo> out;
    std::error_code ec;
    if (!fs::is_directory(root_, ec))
        throw Error(PM_ERR_OFFLINE); // such as a drive that isn't mounted
    for (const std::string folder : {"", "entries"}) {
        const fs::path dir = folder.empty() ? root_ : root_ / folder;
        if (!folder.empty() && !fs::exists(dir, ec))
            continue;
        fs::directory_iterator it(dir, ec);
        check(ec);
        for (; it != fs::directory_iterator(); it.increment(ec)) {
            check(ec);
            std::error_code gone; // a file can disappear while listing
            const auto name = it->path().filename().u8string();
            const std::string utf8(name.begin(), name.end());
            if (utf8.starts_with(temp_prefix) || !it->is_regular_file(gone))
                continue;
            const auto size = it->file_size(gone);
            const auto time = static_cast<long long>(it->last_write_time(gone).time_since_epoch().count()); // 128 bits on Android
            if (!gone)
                out.push_back({folder.empty() ? utf8 : folder + "/" + utf8,
                               std::to_string(size) + ":" + std::to_string(time)});
        }
        check(ec);
    }
    return out;
}

crypto::Bytes FolderStorage::read(const std::string& path) { return read_file(root_ / utf8_path(path)); }

void FolderStorage::write(const std::string& path, crypto::View data)
{
    write_file(root_ / utf8_path(path), data);
}

void FolderStorage::remove(const std::string& path)
{
    std::error_code ec;
    fs::remove(root_ / utf8_path(path), ec);
    check(ec);
}

#ifdef _WIN32
FolderLock::FolderLock(const fs::path& file)
{
    HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        throw Error(GetLastError() == ERROR_SHARING_VIOLATION ? PM_ERR_IN_USE : PM_ERR_STORAGE);
    handle_ = reinterpret_cast<std::intptr_t>(h);
}
FolderLock::~FolderLock() { CloseHandle(reinterpret_cast<HANDLE>(handle_)); }
#else
FolderLock::FolderLock(const fs::path& file)
{
    const int fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        throw Error(PM_ERR_STORAGE);
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd);
        throw Error(PM_ERR_IN_USE);
    }
    handle_ = fd;
}
FolderLock::~FolderLock() { ::close(static_cast<int>(handle_)); }
#endif

}
