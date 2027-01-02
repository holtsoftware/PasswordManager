#pragma once
#include "crypto.hpp"
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace pm {

struct FileInfo {
    std::string path; // relative, with '/' separators
    std::string tag;  // changes whenever the file's contents do
};

// Where a vault is kept. Only ever sees encrypted files.
class Storage {
public:
    virtual ~Storage() = default;
    virtual std::vector<FileInfo> list() = 0;
    virtual crypto::Bytes read(const std::string& path) = 0; // Error(PM_ERR_NOT_FOUND) if missing
    virtual void write(const std::string& path, crypto::View data) = 0; // replaces the whole file
    virtual void remove(const std::string& path) = 0; // no error if missing
};

inline constexpr std::size_t max_file_size = 64 * 1024 * 1024;

std::filesystem::path utf8_path(std::string_view utf8);
crypto::Bytes read_file(const std::filesystem::path& path, std::size_t max = max_file_size);
void write_file(const std::filesystem::path& path, crypto::View data); // all or nothing

class FolderStorage : public Storage {
public:
    explicit FolderStorage(std::filesystem::path root) : root_(std::move(root)) {}
    std::vector<FileInfo> list() override;
    crypto::Bytes read(const std::string& path) override;
    void write(const std::string& path, crypto::View data) override;
    void remove(const std::string& path) override;

private:
    std::filesystem::path root_;
};

// Stops two programs from using the same local copy at once. Error(PM_ERR_IN_USE) if it's taken.
class FolderLock {
public:
    explicit FolderLock(const std::filesystem::path& file);
    ~FolderLock();
    FolderLock(const FolderLock&) = delete;
    FolderLock& operator=(const FolderLock&) = delete;

private:
    std::intptr_t handle_;
};

}
