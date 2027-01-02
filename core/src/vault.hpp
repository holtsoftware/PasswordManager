#pragma once
#include "model.hpp"
#include "storage.hpp"
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace pm {

enum class ChangeKind { Added, Updated, Removed };
struct Change {
    Id id;
    ChangeKind kind;
};
struct SyncResult {
    std::vector<Change> changes;
    std::vector<std::string> warnings;
};

struct VaultConfig {
    std::filesystem::path data_dir;  // this vault's local copy, one folder per vault
    std::filesystem::path cache_dir; // search index
    std::function<std::int64_t()> now; // milliseconds, UTC. The system clock unless a test sets it.
};

// An open vault. Every function can be called from any thread.
//
// Local copy (data_dir):  vault.meta, device.id, sync.state, entries/<entry-id>
// Storage:                vault.meta, entries/<entry-id>.<device-id>
class Vault {
public:
    struct Created {
        std::unique_ptr<Vault> vault;
        SecureBuffer secret_key;
    };
    static Created create(VaultConfig config, std::shared_ptr<Storage> storage, std::string name,
                          crypto::View password);
    static std::unique_ptr<Vault> open(VaultConfig config, std::shared_ptr<Storage> storage);
    ~Vault();

    void unlock(crypto::View password, const SecureBuffer& secret_key);
    void unlock_with_key(const SecureBuffer& vault_key);
    void lock();
    bool locked() const;
    Id id() const { return vault_id_; }
    std::string name() const;
    void set_name(std::string name);

    void check_password(crypto::View password, const SecureBuffer& secret_key) const;
    void change_password(crypto::View old_password, const SecureBuffer& secret_key, crypto::View new_password);
    SecureBuffer replace_secret_key(crypto::View password, const SecureBuffer& old_key);
    void replace_vault_key(crypto::View password, const SecureBuffer& secret_key); // syncs first
    SecureBuffer export_key() const;

    // Titles, usernames, URLs and tags of all entries, erased ones left out.
    std::map<Id, Info> infos() const;
    Entry load(const Id& id) const;
    // Saves `edited` as the newest version of the entry. What it replaces goes into the history.
    void save(const Id& id, Entry edited);
    void trash(const Id& id);
    void restore(const Id& id);
    void empty_trash();
    void remove(const Id& id); // erases it with its history, without the trash
    bool remove_if_unchanged(const Id& id, const Version& version); // the same, only if this is still its newest version
    // Saves an entry that comes from another vault, and so was encrypted with another key.
    void add(const Id& id, Entry entry, crypto::View fields, const std::vector<OldVersion>& history);

    SecretBytes open_fields(const Id& id, const Entry& entry) const;
    void set_fields(const Id& id, Entry& entry, const std::vector<Field>& fields) const;
    std::vector<OldVersion> open_history(const Id& id, const Entry& entry) const;

    SyncResult sync();
    void cancel_sync() { cancel_ = true; }

private:
    friend struct FuzzAccess; // core/fuzz
    struct Meta {
        crypto::Argon2Params params;
        crypto::Bytes password_salt;
        Id key_id{};
        crypto::Bytes wrapped_key;
        crypto::Bytes sealed; // name and older keys
    };
    struct MetaContents {
        std::string name;
        std::int64_t modified = 0;
        std::map<Id, SecureBuffer> old_keys;
        std::vector<Unknown> unknown;
    };
    struct Indexed {
        Info info;
        crypto::Bytes tag; // the local file this was read from
    };
    struct Remote {
        std::string tag;
        Version version; // of what the file holds now
        Version newest;  // the newest ever seen in this file
        Id key_id{};
    };

    Vault(VaultConfig config, std::shared_ptr<Storage> storage);
    void require_unlocked() const;
    std::int64_t now() const { return config_.now(); }
    std::int64_t next_time(std::int64_t previous) const { return std::max(now(), previous + 1); }

    static Id parse_meta(crypto::View file, Meta& out);
    static crypto::Bytes meta_prefix(const Id& vault, const Meta& meta);
    crypto::Bytes encode_meta(const Meta& meta) const;
    SecureBuffer unwrap(const Meta& meta, crypto::View password, const SecureBuffer& secret_key) const;
    void wrap(Meta& meta, const SecureBuffer& vault_key, crypto::View password, const SecureBuffer& secret_key) const;
    MetaContents open_meta(const Meta& meta, const SecureBuffer& vault_key) const;
    void seal_meta(Meta& meta, const MetaContents& contents, const SecureBuffer& vault_key) const;
    void save_meta();
    void finish_unlock(Meta meta, SecureBuffer key);
    bool pending_meta(Meta& out) const;

    const SecureBuffer& key_for(const Id& key_id) const;
    EntryKey entry_key(const Id& id) const { return {key_, vault_id_, id}; }
    crypto::Bytes encode_file(const Id& id, const Entry& entry) const;
    Entry decode_file(crypto::View file, const Id& id, const Id& device, Id* key_id = nullptr) const;
    std::filesystem::path local_path(const Id& id) const;
    void store(const Id& id, const Entry& entry);
    Entry load_locked(const Id& id) const;
    void save_version(const Id& id, State state, bool to_trash);
    void erase(const Id& id);
    void load_index();
    void save_index() noexcept;
    void load_sync_state();
    void save_sync_state();
    std::string remote_path(const Id& entry, const Id& device) const;
    void sync_meta();
    void clear() noexcept;

    VaultConfig config_;
    std::shared_ptr<Storage> storage_;
    std::unique_ptr<FolderLock> folder_lock_;
    Id vault_id_{}, device_id_{};

    mutable std::mutex mutex_; // guards everything below. Never held while using storage_.
    std::mutex sync_mutex_;    // one sync at a time. Taken before mutex_.
    std::atomic<bool> cancel_ = false;
    Meta meta_;
    MetaContents contents_;
    SecureBuffer key_; // empty when locked
    std::map<Id, Indexed> index_;
    bool index_changed_ = false;
    std::map<std::pair<Id, Id>, Remote> remotes_; // by entry and device
    // Entries whose local history has versions the storage may lack, so they must be uploaded even
    // though the storage already has their newest version.
    std::set<Id> unsynced_history_;
};

}
