#include "vault.hpp"
#include "error.hpp"

#include <algorithm>
#include <chrono>
#include <set>

namespace pm {
namespace fs = std::filesystem;
using crypto::Bytes;
using crypto::Purpose;
using crypto::View;

namespace {

// Both file types start with 7 letters and a format version.
constexpr std::string_view meta_magic = "PMVAULT";
constexpr std::string_view entry_magic = "PMENTRY";
constexpr std::uint8_t format_version = 1;
constexpr std::size_t magic_size = 8;
constexpr std::size_t meta_prefix_size = magic_size + 16 + crypto::password_salt_size + 12 + 16;
constexpr std::size_t wrapped_size = crypto::seal_overhead + crypto::key_size;
constexpr std::size_t entry_prefix_size = magic_size + 16 * 4;
constexpr std::size_t pad_to = 1024;
constexpr std::int64_t day_ms = 24 * 60 * 60 * 1000;
constexpr std::int64_t trash_ms = 30 * day_ms;

const std::string meta_path = "vault.meta";
const std::string pending_meta_path = "vault.meta.new";

void put(Bytes& out, View v) { out.insert(out.end(), v.begin(), v.end()); }

void put_magic(Bytes& out, std::string_view magic)
{
    out.insert(out.end(), magic.begin(), magic.end());
    out.push_back(format_version);
}

void put_u32(Bytes& out, std::uint32_t v)
{
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>(v >> shift));
}

class Cursor {
public:
    explicit Cursor(View in) : in_(in) {}
    View take(std::size_t n)
    {
        if (n > in_.size())
            throw Error(PM_ERR_CORRUPT);
        const View out = in_.first(n);
        in_ = in_.subspan(n);
        return out;
    }
    Id id()
    {
        Id out;
        std::ranges::copy(take(out.size()), out.begin());
        return out;
    }
    std::uint32_t u32()
    {
        std::uint32_t v = 0;
        for (auto b : take(4))
            v = v << 8 | b;
        return v;
    }
    void magic(std::string_view expected)
    {
        const View m = take(magic_size);
        if (!std::equal(expected.begin(), expected.end(), m.begin()))
            throw Error(PM_ERR_CORRUPT);
        if (m.back() != format_version)
            throw Error(m.back() > format_version ? PM_ERR_UNSUPPORTED_VERSION : PM_ERR_CORRUPT);
    }
    View rest() { return take(in_.size()); }

private:
    View in_;
};

Id to_id(View v)
{
    Cursor c(v);
    const Id id = c.id();
    if (!c.rest().empty())
        throw Error(PM_ERR_CORRUPT);
    return id;
}

std::int64_t system_now()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

SecureBuffer copy(const SecureBuffer& b) { return SecureBuffer(b.span()); }

void write_version(cbor::Writer& w, const Version& v)
{
    w.integer(v.modified);
    w.bytes(v.by);
    w.integer(static_cast<int>(v.state));
}

Version read_version(cbor::Reader& r)
{
    Version v;
    v.modified = r.integer();
    v.by = to_id(r.bytes());
    const auto s = r.integer();
    if (s < 0 || s > 2)
        throw Error(PM_ERR_CORRUPT);
    v.state = static_cast<State>(s);
    return v;
}

}

// ---------- Opening ----------

Vault::Vault(VaultConfig config, std::shared_ptr<Storage> storage)
    : config_(std::move(config)), storage_(std::move(storage))
{
    if (!config_.now)
        config_.now = system_now;
    std::error_code ec;
    fs::create_directories(config_.data_dir, ec);
    if (ec)
        throw Error(PM_ERR_STORAGE);
#ifndef _WIN32
    fs::permissions(config_.data_dir, fs::perms::owner_all, ec);
#endif
    folder_lock_ = std::make_unique<FolderLock>(config_.data_dir / "lock");
}

Vault::~Vault() { lock(); }

Vault::Created Vault::create(VaultConfig config, std::shared_ptr<Storage> storage, std::string name, View password)
{
    if (password.empty())
        throw Error(PM_ERR_INVALID_ARG);
    std::unique_ptr<Vault> v(new Vault(std::move(config), std::move(storage)));
    if (fs::exists(v->config_.data_dir / meta_path))
        throw Error(PM_ERR_CONFLICT);
    try {
        v->storage_->read(meta_path);
        throw Error(PM_ERR_CONFLICT); // never replace an existing vault
    } catch (const Error& e) {
        if (e.status() != PM_ERR_NOT_FOUND)
            throw;
    }

    v->vault_id_ = random_id();
    v->device_id_ = random_id();
    SecureBuffer secret_key = crypto::random_key();
    SecureBuffer vault_key = crypto::random_key();
    Meta meta;
    meta.key_id = random_id();
    MetaContents contents;
    contents.name = std::move(name);
    contents.modified = v->now();
    v->wrap(meta, vault_key, password, secret_key);
    v->seal_meta(meta, contents, vault_key);

    write_file(v->config_.data_dir / "device.id", v->device_id_);
    const Bytes file = v->encode_meta(meta);
    v->storage_->write(meta_path, file);
    write_file(v->config_.data_dir / meta_path, file);
    v->finish_unlock(std::move(meta), std::move(vault_key));
    return {std::move(v), std::move(secret_key)};
}

std::unique_ptr<Vault> Vault::open(VaultConfig config, std::shared_ptr<Storage> storage)
{
    std::unique_ptr<Vault> v(new Vault(std::move(config), std::move(storage)));
    const fs::path local = v->config_.data_dir / meta_path;
    Bytes file;
    if (fs::exists(local)) {
        file = read_file(local);
        v->vault_id_ = parse_meta(file, v->meta_);
    } else { // first time on this device
        file = v->storage_->read(meta_path);
        v->vault_id_ = parse_meta(file, v->meta_);
        write_file(local, file);
    }
    const fs::path device = v->config_.data_dir / "device.id";
    if (fs::exists(device)) {
        v->device_id_ = to_id(read_file(device));
    } else {
        v->device_id_ = random_id();
        write_file(device, v->device_id_);
    }
    return v;
}

// ---------- vault.meta ----------

Id Vault::parse_meta(View file, Meta& out)
{
    Cursor c(file);
    c.magic(meta_magic);
    const Id vault = c.id();
    const View salt = c.take(crypto::password_salt_size);
    out.password_salt.assign(salt.begin(), salt.end());
    out.params.memory_kib = c.u32();
    out.params.passes = c.u32();
    out.params.lanes = c.u32();
    if (!out.params.acceptable())
        throw Error(PM_ERR_CORRUPT);
    out.key_id = c.id();
    const View wrapped = c.take(wrapped_size);
    out.wrapped_key.assign(wrapped.begin(), wrapped.end());
    const View sealed = c.rest();
    out.sealed.assign(sealed.begin(), sealed.end());
    return vault;
}

Bytes Vault::meta_prefix(const Id& vault, const Meta& meta)
{
    Bytes out;
    out.reserve(meta_prefix_size);
    put_magic(out, meta_magic);
    put(out, vault);
    put(out, meta.password_salt);
    put_u32(out, meta.params.memory_kib);
    put_u32(out, meta.params.passes);
    put_u32(out, meta.params.lanes);
    put(out, meta.key_id);
    return out;
}

Bytes Vault::encode_meta(const Meta& meta) const
{
    Bytes out = meta_prefix(vault_id_, meta);
    put(out, meta.wrapped_key);
    put(out, meta.sealed);
    return out;
}

SecureBuffer Vault::unwrap(const Meta& meta, View password, const SecureBuffer& secret_key) const
{
    const auto unlock_key
        = crypto::derive_unlock_key(password, secret_key, meta.password_salt, vault_id_, meta.params);
    try {
        return crypto::open(unlock_key, Purpose::VaultKey, meta_prefix(vault_id_, meta), meta.wrapped_key);
    } catch (const Error& e) {
        throw Error(e.status() == PM_ERR_CORRUPT ? PM_ERR_WRONG_CREDENTIALS : e.status());
    }
}

void Vault::wrap(Meta& meta, const SecureBuffer& vault_key, View password, const SecureBuffer& secret_key) const
{
    meta.password_salt.resize(crypto::password_salt_size);
    crypto::random_bytes(meta.password_salt);
    const auto unlock_key
        = crypto::derive_unlock_key(password, secret_key, meta.password_salt, vault_id_, meta.params);
    meta.wrapped_key = crypto::seal(unlock_key, Purpose::VaultKey, meta_prefix(vault_id_, meta), vault_key.span());
}

Vault::MetaContents Vault::open_meta(const Meta& meta, const SecureBuffer& vault_key) const
{
    Bytes context = meta_prefix(vault_id_, meta);
    put(context, meta.wrapped_key);
    const auto plain = crypto::open(vault_key, Purpose::Meta, context, meta.sealed);
    MetaContents out;
    cbor::Reader r(plain.span());
    for (std::size_t n = r.map(); n > 0; --n) {
        const auto key = r.text();
        if (key == "name") out.name = r.text();
        else if (key == "modified") out.modified = r.integer();
        else if (key == "keys") {
            for (std::size_t k = r.map(); k > 0; --k) {
                const Id id = to_id(r.bytes());
                out.old_keys.insert_or_assign(id, SecureBuffer(r.bytes()));
            }
        } else {
            const auto raw = r.skip();
            out.unknown.push_back({std::string(key), SecretBytes(raw.begin(), raw.end())});
        }
    }
    r.finish();
    return out;
}

void Vault::seal_meta(Meta& meta, const MetaContents& contents, const SecureBuffer& vault_key) const
{
    cbor::Writer w;
    w.map(3 + contents.unknown.size());
    w.text("name"); w.text(contents.name);
    w.text("modified"); w.integer(contents.modified);
    w.text("keys"); w.map(contents.old_keys.size());
    for (const auto& [id, key] : contents.old_keys) {
        w.bytes(id);
        w.bytes(key.span());
    }
    for (const auto& u : contents.unknown) {
        w.text(u.key);
        w.raw(u.value);
    }
    Bytes context = meta_prefix(vault_id_, meta);
    put(context, meta.wrapped_key);
    meta.sealed = crypto::seal(vault_key, Purpose::Meta, context, w.data());
}

// Reseals and saves meta_ after contents_ or the wrapped key changed. The next sync uploads it.
void Vault::save_meta()
{
    contents_.modified = next_time(contents_.modified);
    seal_meta(meta_, contents_, key_);
    write_file(config_.data_dir / meta_path, encode_meta(meta_));
}

// ---------- Locking ----------

bool Vault::locked() const
{
    const std::lock_guard guard(mutex_);
    return key_.size() == 0;
}

void Vault::require_unlocked() const
{
    if (key_.size() == 0)
        throw Error(PM_ERR_LOCKED);
}

// A vault.meta from storage with a replaced vault key, waiting for the credentials that open it.
bool Vault::pending_meta(Meta& out) const
{
    const fs::path path = config_.data_dir / pending_meta_path;
    if (!fs::exists(path))
        return false;
    try {
        return parse_meta(read_file(path), out) == vault_id_;
    } catch (const Error&) {
        return false;
    }
}

void Vault::unlock(View password, const SecureBuffer& secret_key)
{
    const std::lock_guard guard(mutex_);
    if (key_.size() != 0)
        return;
    Meta pending;
    if (pending_meta(pending)) {
        try {
            SecureBuffer key = unwrap(pending, password, secret_key);
            // Only accept a new key if it brings our current one along, so local entries stay readable.
            if (open_meta(pending, key).old_keys.contains(meta_.key_id)) {
                write_file(config_.data_dir / meta_path, encode_meta(pending));
                fs::remove(config_.data_dir / pending_meta_path);
                finish_unlock(std::move(pending), std::move(key));
                return;
            }
        } catch (const Error& e) {
            // Also covers a file made up by the storage: the current one below still works.
            if (e.status() != PM_ERR_WRONG_CREDENTIALS && e.status() != PM_ERR_CORRUPT)
                throw;
        }
    }
    finish_unlock(meta_, unwrap(meta_, password, secret_key));
}

void Vault::unlock_with_key(const SecureBuffer& vault_key)
{
    const std::lock_guard guard(mutex_);
    if (key_.size() != 0)
        return;
    if (vault_key.size() != crypto::key_size)
        throw Error(PM_ERR_INVALID_ARG);
    try {
        open_meta(meta_, vault_key);
    } catch (const Error& e) {
        throw Error(e.status() == PM_ERR_CORRUPT ? PM_ERR_WRONG_CREDENTIALS : e.status());
    }
    finish_unlock(meta_, copy(vault_key));
}

void Vault::finish_unlock(Meta meta, SecureBuffer key)
{
    contents_ = open_meta(meta, key);
    meta_ = std::move(meta);
    key_ = std::move(key);
    try {
        load_sync_state();
        load_index();
    } catch (...) {
        clear();
        throw;
    }
}

void Vault::clear() noexcept
{
    key_ = SecureBuffer();
    contents_ = MetaContents();
    index_.clear();
    remotes_.clear();
    unsynced_history_.clear();
}

void Vault::lock()
{
    const std::lock_guard guard(mutex_);
    if (key_.size() == 0)
        return;
    save_index();
    clear();
}

std::string Vault::name() const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    return contents_.name;
}

void Vault::set_name(std::string name)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    contents_.name = std::move(name);
    save_meta();
}

void Vault::check_password(View password, const SecureBuffer& secret_key) const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    unwrap(meta_, password, secret_key);
}

void Vault::change_password(View old_password, const SecureBuffer& secret_key, View new_password)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    if (new_password.empty())
        throw Error(PM_ERR_INVALID_ARG);
    unwrap(meta_, old_password, secret_key);
    Meta meta = meta_;
    wrap(meta, key_, new_password, secret_key);
    meta_ = std::move(meta);
    save_meta();
}

SecureBuffer Vault::replace_secret_key(View password, const SecureBuffer& old_key)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    unwrap(meta_, password, old_key);
    SecureBuffer fresh = crypto::random_key();
    Meta meta = meta_;
    wrap(meta, key_, password, fresh);
    meta_ = std::move(meta);
    save_meta();
    return fresh;
}

void Vault::replace_vault_key(View password, const SecureBuffer& secret_key)
{
    sync(); // avoids replacing it on two devices at once
    {
        const std::lock_guard guard(mutex_);
        require_unlocked();
        unwrap(meta_, password, secret_key);
        // Read everything with the old key before switching.
        std::map<Id, Entry> entries;
        for (const auto& [id, item] : index_)
            entries.emplace(id, load_locked(id));

        SecureBuffer fresh = crypto::random_key();
        contents_.old_keys.insert_or_assign(meta_.key_id, copy(key_));
        Meta meta = meta_;
        meta.key_id = random_id();
        wrap(meta, fresh, password, secret_key);
        const SecureBuffer old = std::move(key_);
        key_ = std::move(fresh);
        meta_ = std::move(meta);
        save_meta(); // from here on, both old and new files can be read

        for (auto& [id, entry] : entries) {
            const EntryKey from{old, vault_id_, id}, to = entry_key(id);
            if (!entry.fields.empty())
                entry.fields = to.seal(Purpose::Fields, from.open(Purpose::Fields, entry.fields).span());
            if (!entry.history.empty())
                entry.history = to.seal(Purpose::History, from.open(Purpose::History, entry.history).span());
            store(id, entry);
        }
        save_sync_state();
        save_index();
    }
    sync();
}

SecureBuffer Vault::export_key() const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    return copy(key_);
}

// ---------- Entry files ----------

const SecureBuffer& Vault::key_for(const Id& key_id) const
{
    if (key_id == meta_.key_id)
        return key_;
    const auto it = contents_.old_keys.find(key_id);
    if (it == contents_.old_keys.end())
        throw Error(PM_ERR_KEY_CHANGED);
    return it->second;
}

Bytes Vault::encode_file(const Id& id, const Entry& entry) const
{
    Bytes out;
    put_magic(out, entry_magic);
    put(out, vault_id_);
    put(out, id);
    put(out, device_id_);
    put(out, meta_.key_id);

    // Padded, so the file size says little about what's inside.
    const SecretBytes body = encode_entry(entry);
    SecretBytes plain((body.size() + 4 + pad_to - 1) / pad_to * pad_to);
    for (int i = 0; i < 4; ++i)
        plain[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(body.size() >> (24 - 8 * i));
    std::ranges::copy(body, plain.begin() + 4);
    put(out, crypto::seal(key_, Purpose::Entry, out, plain));
    return out;
}

// Returns the entry with layer 2 under the current key, whichever key the file used.
Entry Vault::decode_file(View file, const Id& id, const Id& device, Id* key_id_out) const
{
    Cursor c(file);
    c.magic(entry_magic);
    if (c.id() != vault_id_ || c.id() != id || c.id() != device)
        throw Error(PM_ERR_CORRUPT);
    const Id key_id = c.id();
    if (key_id_out)
        *key_id_out = key_id;
    const SecureBuffer& key = key_for(key_id);
    const auto plain = crypto::open(key, Purpose::Entry, file.first(entry_prefix_size), c.rest());
    Cursor p(plain.span());
    const std::uint32_t size = p.u32();
    Entry entry = decode_entry(p.take(size));
    if (key_id != meta_.key_id) {
        const EntryKey from{key, vault_id_, id}, to = entry_key(id);
        if (!entry.fields.empty())
            entry.fields = to.seal(Purpose::Fields, from.open(Purpose::Fields, entry.fields).span());
        if (!entry.history.empty())
            entry.history = to.seal(Purpose::History, from.open(Purpose::History, entry.history).span());
    }
    return entry;
}

fs::path Vault::local_path(const Id& id) const { return config_.data_dir / "entries" / to_hex(id); }

void Vault::store(const Id& id, const Entry& entry)
{
    const Bytes file = encode_file(id, entry);
    write_file(local_path(id), file);
    const View tag = View(file).subspan(entry_prefix_size, crypto::salt_size);
    index_[id] = {entry.info, Bytes(tag.begin(), tag.end())};
    index_changed_ = true;
}

Entry Vault::load_locked(const Id& id) const
{
    if (!index_.contains(id))
        throw Error(PM_ERR_NOT_FOUND);
    return decode_file(read_file(local_path(id)), id, device_id_);
}

// ---------- Entries ----------

std::map<Id, Info> Vault::infos() const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    std::map<Id, Info> out;
    for (const auto& [id, item] : index_)
        if (item.info.version.state != State::Erased)
            out.emplace(id, item.info);
    return out;
}

Entry Vault::load(const Id& id) const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    Entry e = load_locked(id);
    if (e.info.version.state == State::Erased)
        throw Error(PM_ERR_NOT_FOUND);
    return e;
}

void Vault::save(const Id& id, Entry edited)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    const EntryKey key = entry_key(id);
    // Fails here, before anything is written, if the parts belong to another entry or key.
    if (edited.fields.empty())
        edited.fields = key.seal(Purpose::Fields, encode_fields({}));
    else
        key.open(Purpose::Fields, edited.fields);
    // The history always comes from what is saved, which may be newer than what was edited.
    edited.history.clear();
    std::int64_t previous_time = 0;
    std::optional<Entry> previous;
    if (index_.contains(id)) {
        previous = load_locked(id);
        previous_time = previous->info.version.modified;
        if (previous->info.version.state == State::Erased) // has nothing to keep
            previous.reset();
    }
    edited.info.version = {next_time(previous_time), device_id_, State::Active};
    if (previous)
        add_history(edited, *previous, key);
    else
        edited.history = key.seal(Purpose::History, encode_history({}));
    store(id, edited);
}

void Vault::save_version(const Id& id, State state, bool to_trash)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    const Entry previous = load_locked(id);
    const State now_state = previous.info.version.state;
    if (now_state == State::Erased)
        throw Error(PM_ERR_NOT_FOUND);
    if ((now_state == State::Deleted) == to_trash)
        return;
    Entry next = previous;
    next.info.version = {next_time(previous.info.version.modified), device_id_, state};
    add_history(next, previous, entry_key(id));
    store(id, next);
}

void Vault::trash(const Id& id) { save_version(id, State::Deleted, true); }
void Vault::restore(const Id& id) { save_version(id, State::Active, false); }

// Same time and device as the deletion, so every device that erases it gets the same version.
void Vault::erase(const Id& id)
{
    Entry marker;
    marker.info.version = index_.at(id).info.version;
    marker.info.version.state = State::Erased;
    store(id, marker);
}

void Vault::remove(const Id& id)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    if (!index_.contains(id) || index_.at(id).info.version.state == State::Erased)
        throw Error(PM_ERR_NOT_FOUND);
    erase(id);
    save_index();
}

bool Vault::remove_if_unchanged(const Id& id, const Version& version)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    if (!index_.contains(id) || index_.at(id).info.version != version)
        return false;
    erase(id);
    save_index();
    return true;
}

void Vault::add(const Id& id, Entry entry, View fields, const std::vector<OldVersion>& history)
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    const EntryKey key = entry_key(id);
    entry.fields = key.seal(Purpose::Fields, fields);
    entry.history = key.seal(Purpose::History, encode_history(history));
    // It may have been here before: erased if it was moved away, or still there if moving it here was interrupted.
    std::optional<Entry> previous;
    if (index_.contains(id))
        previous = load_locked(id);
    entry.info.version = {next_time(previous ? previous->info.version.modified : 0), device_id_, State::Active};
    if (previous && previous->info.version.state != State::Erased)
        add_history(entry, *previous, key);
    store(id, entry);
}

void Vault::empty_trash()
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    std::vector<Id> ids;
    for (const auto& [id, item] : index_)
        if (item.info.version.state == State::Deleted)
            ids.push_back(id);
    for (const auto& id : ids)
        erase(id);
    save_index();
}

SecretBytes Vault::open_fields(const Id& id, const Entry& entry) const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    if (entry.fields.empty())
        return encode_fields({});
    const auto plain = entry_key(id).open(Purpose::Fields, entry.fields);
    return SecretBytes(plain.span().begin(), plain.span().end());
}

void Vault::set_fields(const Id& id, Entry& entry, const std::vector<Field>& fields) const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    entry.fields = entry_key(id).seal(Purpose::Fields, encode_fields(fields));
}

std::vector<OldVersion> Vault::open_history(const Id& id, const Entry& entry) const
{
    const std::lock_guard guard(mutex_);
    require_unlocked();
    if (entry.history.empty())
        return {};
    return decode_history(entry_key(id).open(Purpose::History, entry.history).span());
}

// ---------- Index ----------

void Vault::load_index()
{
    index_.clear();
    index_changed_ = false;
    std::map<Id, Indexed> saved;
    const fs::path path = config_.cache_dir / (to_hex(vault_id_) + ".index");
    try {
        const auto plain = crypto::open(key_, Purpose::Index, vault_id_, read_file(path));
        cbor::Reader r(plain.span());
        for (std::size_t n = r.map(); n > 0; --n) {
            const Id id = to_id(r.bytes());
            Indexed item;
            for (std::size_t m = r.map(); m > 0; --m) {
                const auto key = r.text();
                if (read_info(r, key, item.info))
                    continue;
                if (key == "tag") {
                    const auto v = r.bytes();
                    item.tag.assign(v.begin(), v.end());
                } else r.skip();
            }
            saved.insert_or_assign(id, std::move(item));
        }
        r.finish();
    } catch (const Error&) {
        saved.clear(); // disposable: rebuilt below
    }

    std::error_code ec;
    for (fs::directory_iterator it(config_.data_dir / "entries", ec), end; !ec && it != end; it.increment(ec)) {
        const auto id = id_from_hex(it->path().filename().string());
        if (!id)
            continue;
        constexpr std::size_t head_size = entry_prefix_size + crypto::salt_size;
        const Bytes head = read_file(it->path(), head_size);
        const View tag = View(head).subspan(std::min(entry_prefix_size, head.size()));
        const auto found = saved.find(*id);
        if (found != saved.end() && std::ranges::equal(found->second.tag, tag)) {
            index_.insert(saved.extract(found));
            continue;
        }
        // One damaged file must not keep the rest of the vault closed. Sync fetches it again.
        try {
            index_[*id] = {decode_file(read_file(it->path()), *id, device_id_).info, Bytes(tag.begin(), tag.end())};
        } catch (const Error& e) {
            if (e.status() != PM_ERR_CORRUPT)
                throw;
            for (auto r = remotes_.begin(); r != remotes_.end(); ++r)
                if (r->first.first == *id)
                    r->second.tag.clear();
        }
        index_changed_ = true;
    }
    if (ec && ec != std::errc::no_such_file_or_directory)
        throw Error(PM_ERR_STORAGE);
    if (!saved.empty())
        index_changed_ = true;
}

void Vault::save_index() noexcept
{
    if (!index_changed_ || config_.cache_dir.empty())
        return;
    try {
        cbor::Writer w;
        w.map(index_.size());
        for (const auto& [id, item] : index_) {
            w.bytes(id);
            w.map(info_items + 1);
            write_info(w, item.info);
            w.text("tag"); w.bytes(item.tag);
        }
        write_file(config_.cache_dir / (to_hex(vault_id_) + ".index"),
                   crypto::seal(key_, Purpose::Index, vault_id_, w.data()));
        index_changed_ = false;
    } catch (...) {
        // Only a cache. It is rebuilt from the entries at the next unlock.
    }
}

// ---------- Sync ----------

void Vault::load_sync_state()
{
    remotes_.clear();
    unsynced_history_.clear();
    try {
        const auto plain
            = crypto::open(key_for(meta_.key_id), Purpose::SyncState, vault_id_, read_file(config_.data_dir / "sync.state"));
        cbor::Reader r(plain.span());
        for (std::size_t n = r.array(); n > 0; --n) {
            if (r.array() != 10)
                throw Error(PM_ERR_CORRUPT);
            const Id entry = to_id(r.bytes());
            const Id device = to_id(r.bytes());
            Remote remote;
            remote.tag = r.text();
            remote.version = read_version(r);
            remote.newest = read_version(r);
            remote.key_id = to_id(r.bytes());
            remotes_.insert_or_assign({entry, device}, std::move(remote));
        }
        for (std::size_t n = r.array(); n > 0; --n)
            unsynced_history_.insert(to_id(r.bytes()));
        r.finish();
    } catch (const Error&) {
        // The next sync reads every file again, and uploads every entry in case it has history to share.
        remotes_.clear();
        std::error_code ec;
        for (fs::directory_iterator it(config_.data_dir / "entries", ec), end; !ec && it != end; it.increment(ec))
            if (const auto id = id_from_hex(it->path().filename().string()))
                unsynced_history_.insert(*id);
    }
}

void Vault::save_sync_state()
{
    cbor::Writer w;
    w.array(remotes_.size());
    for (const auto& [where, remote] : remotes_) {
        w.array(10);
        w.bytes(where.first);
        w.bytes(where.second);
        w.text(remote.tag);
        write_version(w, remote.version);
        write_version(w, remote.newest);
        w.bytes(remote.key_id);
    }
    w.array(unsynced_history_.size());
    for (const auto& id : unsynced_history_)
        w.bytes(id);
    write_file(config_.data_dir / "sync.state", crypto::seal(key_, Purpose::SyncState, vault_id_, w.data()));
}

std::string Vault::remote_path(const Id& entry, const Id& device) const
{
    return "entries/" + to_hex(entry) + "." + to_hex(device);
}

void Vault::sync_meta()
{
    Bytes remote;
    try {
        remote = storage_->read(meta_path);
    } catch (const Error& e) {
        if (e.status() != PM_ERR_NOT_FOUND)
            throw;
    }
    Bytes upload;
    {
        const std::lock_guard guard(mutex_);
        require_unlocked();
        const Bytes ours = encode_meta(meta_);
        if (remote == ours)
            return;
        bool take_remote = false;
        MetaContents contents;
        Meta meta;
        if (!remote.empty()) {
            if (parse_meta(remote, meta) != vault_id_)
                throw Error(PM_ERR_CONFLICT); // another vault: never touch it
            if (meta.key_id == meta_.key_id) {
                contents = open_meta(meta, key_);
                take_remote = contents.modified > contents_.modified
                    || (contents.modified == contents_.modified && remote > ours);
            } else if (!contents_.old_keys.contains(meta.key_id)) {
                write_file(config_.data_dir / pending_meta_path, remote);
                throw Error(PM_ERR_KEY_CHANGED);
            } // else it has a key we already replaced, so ours is newer
        }
        if (take_remote) {
            write_file(config_.data_dir / meta_path, remote);
            meta_ = std::move(meta);
            contents_ = std::move(contents);
            return;
        }
        upload = ours;
    }
    storage_->write(meta_path, upload);
}

SyncResult Vault::sync()
{
    const std::lock_guard one_sync(sync_mutex_);
    cancel_ = false;
    const auto check_cancel = [&] {
        if (cancel_)
            throw Error(PM_ERR_CANCELLED);
    };
    SyncResult result;
    {
        const std::lock_guard guard(mutex_);
        require_unlocked();
    }
    sync_meta();

    // 1. Find which files changed.
    struct Listed {
        Id entry, device;
        std::string path, tag;
    };
    std::vector<Listed> changed;
    std::set<std::pair<Id, Id>> present;
    for (auto& file : storage_->list()) {
        constexpr std::string_view folder = "entries/";
        if (file.path.size() != folder.size() + 65 || !file.path.starts_with(folder) || file.path[folder.size() + 32] != '.')
            continue; // not ours, such as another program's conflict copy
        const auto entry = id_from_hex(std::string_view(file.path).substr(folder.size(), 32));
        const auto device = id_from_hex(std::string_view(file.path).substr(folder.size() + 33));
        if (!entry || !device)
            continue;
        present.insert({*entry, *device});
        const std::lock_guard guard(mutex_);
        const auto known = remotes_.find({*entry, *device});
        if (known == remotes_.end() || known->second.tag != file.tag)
            changed.push_back({*entry, *device, file.path, file.tag});
    }
    // 2. Read and merge them.
    std::map<Id, std::optional<State>> before; // state of each entry before this sync
    std::set<Id> touched;
    for (const auto& file : changed) {
        check_cancel();
        Bytes data;
        try {
            data = storage_->read(file.path);
        } catch (const Error& e) {
            if (e.status() == PM_ERR_NOT_FOUND)
                continue; // removed since it was listed
            throw;
        }
        const std::lock_guard guard(mutex_);
        require_unlocked();
        Entry theirs;
        Id key_id;
        try {
            theirs = decode_file(data, file.entry, file.device, &key_id);
        } catch (const Error& e) {
            if (e.status() != PM_ERR_CORRUPT && e.status() != PM_ERR_UNSUPPORTED_VERSION
                && e.status() != PM_ERR_KEY_CHANGED)
                throw;
            result.warnings.push_back(std::string("Could not read ") + file.path + ": " + pm_status_message(e.status()));
            continue;
        }
        if (theirs.info.version.modified > now() + day_ms)
            result.warnings.push_back("An entry was changed in the future. Check the clock on your other devices.");

        const auto item = index_.find(file.entry);
        if (item == index_.end()) {
            before.try_emplace(file.entry, std::nullopt);
            store(file.entry, theirs);
            touched.insert(file.entry);
        } else if (const Version ours = item->second.info.version;
                   ours != theirs.info.version || file.device != device_id_) {
            const bool stored = std::ranges::any_of(remotes_, [&](const auto& known) {
                return known.first.first == file.entry && known.second.version == ours;
            });
            // Our own edit is about to become history that only this device has. Record that first, so
            // it is still shared if we stop before uploading.
            if (!stored && ours < theirs.info.version && unsynced_history_.insert(file.entry).second)
                save_sync_state();
            // Also when the versions are equal, as their history can have versions ours lacks.
            const Entry merged = merge(load_locked(file.entry), theirs, entry_key(file.entry));
            before.try_emplace(file.entry, ours.state);
            if (merged.info.version != ours)
                touched.insert(file.entry);
            store(file.entry, merged);
        }

        // Only now, so that a failure above means the file is read again next time.
        Remote& remote = remotes_[{file.entry, file.device}];
        if (theirs.info.version < remote.newest) {
            unsynced_history_.insert(file.entry);
            result.warnings.push_back("The storage returned an older version of " + file.path);
        }
        remote.tag = file.tag;
        remote.version = theirs.info.version;
        remote.newest = std::max(remote.newest, theirs.info.version);
        remote.key_id = key_id;
    }

    // Missing files. Checked after merging, as an erased marker explains why its other files are gone.
    {
        const std::lock_guard guard(mutex_);
        require_unlocked();
        for (auto it = remotes_.begin(); it != remotes_.end();) {
            if (present.contains(it->first)) {
                ++it;
                continue;
            }
            const auto item = index_.find(it->first.first);
            const bool erased = item != index_.end() && item->second.info.version.state == State::Erased;
            if (!erased) {
                unsynced_history_.insert(it->first.first);
                result.warnings.push_back("A file is missing from the storage: "
                                          + remote_path(it->first.first, it->first.second));
            }
            it = remotes_.erase(it);
        }
    }

    // 3. Erase what has been in the trash for too long.
    std::vector<std::pair<std::pair<Id, Id>, Bytes>> uploads;
    {
        const std::lock_guard guard(mutex_);
        require_unlocked();
        std::vector<Id> expired;
        for (const auto& [id, item] : index_)
            if (item.info.version.state == State::Deleted && item.info.version.modified < now() - trash_ms)
                expired.push_back(id);
        for (const auto& id : expired) {
            before.try_emplace(id, State::Deleted);
            touched.insert(id);
            erase(id);
        }

        // 4. Upload entries whose newest version isn't in the storage yet, or whose own file has an old key.
        std::set<Id> stored;
        for (const auto& [where, remote] : remotes_)
            if (const auto item = index_.find(where.first); item != index_.end() && item->second.info.version == remote.version)
                stored.insert(where.first);
        for (const auto& [id, item] : index_) {
            const auto own = remotes_.find({id, device_id_});
            const bool old_key = own != remotes_.end() && own->second.key_id != meta_.key_id;
            if (!stored.contains(id) || old_key || unsynced_history_.contains(id))
                uploads.push_back({{id, device_id_}, encode_file(id, load_locked(id))});
        }
    }
    for (const auto& [where, data] : uploads) {
        check_cancel();
        storage_->write(remote_path(where.first, where.second), data);
        const std::lock_guard guard(mutex_);
        require_unlocked();
        Remote& remote = remotes_[where];
        remote.tag.clear(); // read back at the next sync, to learn its tag
        Id key_id;
        remote.version = decode_file(data, where.first, where.second, &key_id).info.version;
        remote.newest = std::max(remote.newest, remote.version);
        remote.key_id = key_id;
        // Unless the entry was edited meanwhile, which uploads it again anyway.
        unsynced_history_.erase(where.first);
    }

    // 5. Once an erased marker is stored, remove the files that still have the contents.
    std::vector<std::pair<Id, Id>> removals;
    {
        const std::lock_guard guard(mutex_);
        require_unlocked();
        std::map<Id, Version> markers;
        for (const auto& [where, remote] : remotes_)
            if (remote.version.state == State::Erased)
                markers.insert_or_assign(where.first, std::max(markers[where.first], remote.version));
        for (const auto& [where, remote] : remotes_)
            if (const auto m = markers.find(where.first);
                m != markers.end() && remote.version.state != State::Erased && remote.version < m->second)
                removals.push_back(where);
    }
    for (const auto& where : removals) {
        check_cancel();
        storage_->remove(remote_path(where.first, where.second));
        const std::lock_guard guard(mutex_);
        remotes_.erase(where);
    }

    const std::lock_guard guard(mutex_);
    require_unlocked();
    for (const auto& id : touched) {
        const State state = index_.at(id).info.version.state;
        const auto old = before.at(id);
        const bool was_visible = old && *old != State::Erased;
        const bool visible = state != State::Erased;
        if (visible)
            result.changes.push_back({id, was_visible ? ChangeKind::Updated : ChangeKind::Added});
        else if (was_visible)
            result.changes.push_back({id, ChangeKind::Removed});
    }
    save_sync_state();
    save_index();
    return result;
}

}
