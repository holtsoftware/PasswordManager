#include "enpass.hpp"
#include "error.hpp"
#include "generator.hpp"
#include "otp.hpp"
#include "passkey.hpp"
#include "pmcore.h"
#include "search.hpp"
#include "secret_key.hpp"
#include "vault.hpp"

#include <algorithm>
#include <set>
#include <map>
#include <chrono>
#include <memory>
#include <new>
#include <ranges>

using namespace pm;

struct pm_secret { SecureBuffer data; };
struct pm_storage { std::shared_ptr<Storage> impl; };
struct pm_vault { std::shared_ptr<Vault> impl; };
struct pm_changes { SyncResult result; };
struct pm_list {
    struct Item { Id id; Info info; int score = 0; };
    std::vector<Item> items;
};
struct pm_sink {
    std::vector<FileInfo>* files = nullptr;
    crypto::Bytes* data = nullptr;
};
struct pm_passkey_answer {
    PasskeyAnswer answer;
    crypto::Bytes credential_id, user_id;
};
struct pm_import {
    std::shared_ptr<Vault> vault;
    ImportResult result;
    std::vector<bool> duplicate;
};
struct pm_entry {
    std::shared_ptr<Vault> vault;
    Id id{};
    Entry entry;
    std::vector<Field> fields; // without values: those stay encrypted in `entry`
    bool read_only = false;
};

namespace {

// Runs `f`, turning every exception into a status. Nothing may escape into C, C# or Rust.
template <class F>
pm_status guard(F&& f) noexcept
{
    try {
        f();
        return PM_OK;
    } catch (const Error& e) {
        return e.status();
    } catch (const std::bad_alloc&) {
        return PM_ERR_NO_MEMORY;
    } catch (const std::filesystem::filesystem_error&) {
        return PM_ERR_STORAGE;
    } catch (...) {
        return PM_ERR_INTERNAL;
    }
}

void need(bool ok)
{
    if (!ok)
        throw Error(PM_ERR_INVALID_ARG);
}

template <class... T>
void need_all(const T*... p) { need((... && (p != nullptr))); }

std::string text(pm_str s)
{
    need(s.data || s.len == 0);
    const std::string_view v(s.data ? s.data : "", s.len);
    need(valid_utf8(v));
    return std::string(v);
}

pm_str str(std::string_view s) { return {s.data(), s.size()}; }
Id to_id(const pm_id& id) { return std::to_array(id.bytes); }
pm_id from_id(const Id& id)
{
    pm_id out;
    std::ranges::copy(id, out.bytes);
    return out;
}

pm_secret* secret(crypto::View v) { return new pm_secret{SecureBuffer(v)}; }
std::string_view chars(const pm_secret* s) { return {reinterpret_cast<const char*>(s->data.data()), s->data.size()}; }

VaultConfig config(const pm_config* c)
{
    need(c && c->struct_size >= sizeof(pm_config) && c->data_dir.len > 0);
    VaultConfig out;
    out.data_dir = utf8_path(text(c->data_dir));
    out.cache_dir = utf8_path(text(c->cache_dir));
    return out;
}

class CallbackStorage : public Storage {
public:
    explicit CallbackStorage(const pm_storage_callbacks& c) : c_(c) {}
    CallbackStorage(const CallbackStorage&) = delete;
    CallbackStorage& operator=(const CallbackStorage&) = delete;
    ~CallbackStorage() override
    {
        if (c_.destroy)
            c_.destroy(c_.user_data);
    }
    std::vector<FileInfo> list() override
    {
        std::vector<FileInfo> out;
        pm_sink sink{&out, nullptr};
        check(c_.list(c_.user_data, &sink));
        return out;
    }
    crypto::Bytes read(const std::string& path) override
    {
        crypto::Bytes out;
        pm_sink sink{nullptr, &out};
        check(c_.read(c_.user_data, str(path), &sink));
        return out;
    }
    void write(const std::string& path, crypto::View d) override
    {
        check(c_.write(c_.user_data, str(path), {d.data(), d.size()}));
    }
    void remove(const std::string& path) override { check(c_.remove(c_.user_data, str(path))); }

private:
    static void check(pm_status s)
    {
        if (s != PM_OK)
            throw Error(s);
    }
    pm_storage_callbacks c_;
};

std::unique_ptr<pm_entry> make_entry(std::shared_ptr<Vault> vault, const Id& id, Entry entry)
{
    auto e = std::make_unique<pm_entry>();
    e->vault = std::move(vault);
    e->id = id;
    e->entry = std::move(entry);
    e->fields = decode_fields(e->vault->open_fields(id, e->entry));
    for (auto& f : e->fields)
        f.value = {};
    return e;
}

void need_editable(const pm_entry* e)
{
    need(e && !e->read_only);
}

std::vector<Field> open_fields(const pm_entry* e) { return decode_fields(e->vault->open_fields(e->id, e->entry)); }

Field& find_field(std::vector<Field>& fields, const pm_id* id)
{
    const auto it = std::ranges::find(fields, to_id(*id), &Field::id);
    if (it == fields.end())
        throw Error(PM_ERR_NOT_FOUND);
    return *it;
}

PasswordOptions options(const pm_password_options& o)
{
    need(o.struct_size >= sizeof o);
    return {o.length, o.lower, o.upper, o.digits, o.symbols, o.avoid_ambiguous};
}
PassphraseOptions options(const pm_passphrase_options& o)
{
    need(o.struct_size >= sizeof o);
    return {o.words, o.uppercase, o.digits, text(o.separator)};
}

void set_fields(pm_entry* e, std::vector<Field> fields)
{
    e->vault->set_fields(e->id, e->entry, fields);
    // Kept in step, so that passkeys can be found without decrypting every entry.
    e->entry.info.passkeys.clear();
    for (const auto& f : fields)
        if (f.kind == "passkey")
            if (auto rp = decode_passkey(f.value).rp_id; std::ranges::find(e->entry.info.passkeys, rp) == e->entry.info.passkeys.end())
                e->entry.info.passkeys.push_back(std::move(rp));
    for (auto& f : fields)
        f.value = {};
    e->fields = std::move(fields);
}

Id add_field(pm_entry* e, std::string kind, bool is_secret, SecretBytes value)
{
    auto fields = open_fields(e);
    Field f;
    f.id = random_id();
    f.kind = std::move(kind);
    f.secret = is_secret;
    f.value = std::move(value);
    const Id id = f.id;
    fields.push_back(std::move(f));
    set_fields(e, std::move(fields));
    return id;
}

Otp read_otp(const pm_entry* e, const pm_id* id)
{
    auto fields = open_fields(e);
    const Field& f = find_field(fields, id);
    need(f.kind == "otp");
    return parse_otp({reinterpret_cast<const char*>(f.value.data()), f.value.size()});
}

std::vector<std::string> texts(const pm_str* items, std::size_t count)
{
    need(items || count == 0);
    std::vector<std::string> out;
    for (std::size_t i = 0; i < count; ++i)
        out.push_back(text(items[i]));
    return out;
}

pm_str at(const std::vector<std::string>& items, std::size_t i) { return i < items.size() ? str(items[i]) : pm_str{nullptr, 0}; }

// The category that something is in, or all zero: another device may have removed it in the meantime.
Id category_of(const std::map<Id, Info>& all, const Info& info)
{
    const auto it = all.find(info.category);
    return it != all.end() && it->second.type == category_type && it->second.version.state == State::Active ? it->first : Id{};
}
// Two devices can each move one category into the other. The same one ends up on top everywhere.
bool breaks_loop(const std::map<Id, Info>& all, const Id& id)
{
    std::set<Id> seen;
    Id lowest = id;
    for (Id up = category_of(all, all.at(id)); up != Id{} && seen.insert(up).second; up = category_of(all, all.at(up))) {
        if (up == id)
            return lowest == id;
        lowest = std::min(lowest, up);
    }
    return false;
}

template <class Keep>
std::unique_ptr<pm_list> list_where(const pm_vault* v, Keep&& keep)
{
    auto out = std::make_unique<pm_list>();
    const auto all = v->impl->infos();
    for (const auto& [id, info] : all)
        if (keep(info)) {
            Info copy = info;
            copy.category = info.type == category_type && breaks_loop(all, id) ? Id{} : category_of(all, info);
            out->items.push_back({id, std::move(copy)});
        }
    return out;
}

void sort_by_title(pm_list& list)
{
    std::vector<std::pair<std::string, pm_list::Item>> keyed;
    for (auto& i : list.items)
        keyed.emplace_back(fold_case(i.info.title), std::move(i));
    std::ranges::stable_sort(keyed, {}, &std::pair<std::string, pm_list::Item>::first);
    list.items.clear();
    for (auto& k : keyed)
        list.items.push_back(std::move(k.second));
}

bool active(const Info& i) { return i.version.state == State::Active; }
bool active_item(const Info& i) { return active(i) && is_item(i); }
bool active_template(const Info& i) { return active(i) && i.type == template_type; }

crypto::View view(pm_bytes b)
{
    need(b.data || b.len == 0);
    return {b.data, b.len};
}

std::string check_request(const pm_passkey_request* r)
{
    need(r && r->struct_size >= sizeof(pm_passkey_request) && (r->credential_ids || r->credential_id_count == 0));
    std::string rp = text(r->rp_id);
    const std::string origin = text(r->origin);
    need(rp_id_allowed(origin, rp, r->app_verified) && (r->challenge.len > 0 || r->client_data_hash.len > 0));
    need(r->client_data_hash.len == 0 || (r->client_data_hash.len == 32 && !is_app_origin(origin)));
    return rp;
}

// `origin` has to outlive it.
PasskeyRequest to_request(const pm_passkey_request* r, const std::string& origin)
{
    return {origin, view(r->challenge), r->user_verified, r->app_verified, view(r->client_data_hash)};
}

bool lists(const pm_passkey_request* r, const Passkey& k)
{
    for (std::size_t i = 0; i < r->credential_id_count; ++i)
        if (crypto::equal(view(r->credential_ids[i]), k.credential_id))
            return true;
    return false;
}

// This entry's passkeys for a website, newest first.
std::vector<Passkey> passkeys(const Vault& v, const Id& id, const std::string& rp)
{
    std::vector<Passkey> out;
    for (const auto& f : decode_fields(v.open_fields(id, v.load(id))))
        if (f.kind == "passkey")
            if (auto k = decode_passkey(f.value); k.rp_id == rp)
                out.insert(out.begin(), std::move(k));
    return out;
}

bool has_passkey(const Info& i, const std::string& rp)
{
    return active(i) && std::ranges::find(i.passkeys, rp) != i.passkeys.end();
}

Entry from_history(const pm_entry* e, std::size_t index)
{
    auto history = e->vault->open_history(e->id, e->entry);
    if (index >= history.size())
        throw Error(PM_ERR_NOT_FOUND);
    Entry out;
    out.info = history[index].info;
    out.unknown = history[index].unknown;
    e->vault->set_fields(e->id, out, decode_fields(history[index].fields));
    return out;
}

}

extern "C" {

// ---------- Secrets ----------

pm_status pm_secret_create(pm_bytes data, pm_secret** out)
{
    return guard([&] {
        need(out && (data.data || data.len == 0));
        *out = secret({data.data, data.len});
    });
}
pm_bytes pm_secret_data(const pm_secret* s) { return s ? pm_bytes{s->data.data(), s->data.size()} : pm_bytes{nullptr, 0}; }
void pm_secret_free(pm_secret* s) { delete s; }

// ---------- Storage ----------

pm_status pm_storage_open_folder(pm_str path, pm_storage** out)
{
    return guard([&] {
        need(out && path.len > 0);
        *out = new pm_storage{std::make_shared<FolderStorage>(utf8_path(text(path)))};
    });
}
pm_status pm_storage_create_custom(const pm_storage_callbacks* c, pm_storage** out)
{
    return guard([&] {
        need(out && c && c->struct_size >= sizeof(pm_storage_callbacks) && c->list && c->read && c->write && c->remove);
        *out = new pm_storage{std::make_shared<CallbackStorage>(*c)};
    });
}
pm_status pm_sink_add_file(pm_sink* sink, pm_str path, pm_str tag)
{
    return guard([&] {
        need(sink && sink->files);
        sink->files->push_back({text(path), text(tag)});
    });
}
pm_status pm_sink_write(pm_sink* sink, pm_bytes data)
{
    return guard([&] {
        need(sink && sink->data && (data.data || data.len == 0));
        if (data.len > max_file_size - sink->data->size())
            throw Error(PM_ERR_CORRUPT);
        sink->data->insert(sink->data->end(), data.data, data.data + data.len);
    });
}
void pm_storage_free(pm_storage* s) { delete s; }

// ---------- Vault ----------

pm_status pm_vault_create(const pm_config* c, pm_storage* storage, pm_str name, const pm_secret* password,
                          pm_secret** out_key, pm_vault** out)
{
    return guard([&] {
        need_all(storage, password, out_key, out);
        auto created = Vault::create(config(c), storage->impl, text(name), password->data.span());
        auto key = std::make_unique<pm_secret>(std::move(created.secret_key));
        *out = new pm_vault{std::move(created.vault)};
        *out_key = key.release();
    });
}
pm_status pm_vault_open(const pm_config* c, pm_storage* storage, pm_vault** out)
{
    return guard([&] {
        need_all(storage, out);
        *out = new pm_vault{Vault::open(config(c), storage->impl)};
    });
}
pm_status pm_vault_unlock(pm_vault* v, const pm_secret* password, const pm_secret* key)
{
    return guard([&] {
        need_all(v, password, key);
        v->impl->unlock(password->data.span(), key->data);
    });
}
pm_status pm_vault_lock(pm_vault* v)
{
    return guard([&] { need_all(v); v->impl->lock(); });
}
bool pm_vault_is_locked(const pm_vault* v)
{
    bool locked = true;
    (void)guard([&] { need_all(v); locked = v->impl->locked(); });
    return locked;
}
void pm_vault_close(pm_vault* v)
{
    if (v)
        (void)guard([&] { v->impl->lock(); });
    delete v;
}
pm_status pm_vault_get_id(const pm_vault* v, pm_id* out)
{
    return guard([&] { need_all(v, out); *out = from_id(v->impl->id()); });
}
pm_status pm_vault_get_name(const pm_vault* v, pm_secret** out)
{
    return guard([&] {
        need_all(v, out);
        const std::string name = v->impl->name();
        *out = secret({reinterpret_cast<const std::uint8_t*>(name.data()), name.size()});
    });
}
pm_status pm_vault_set_name(pm_vault* v, pm_str name)
{
    return guard([&] { need_all(v); v->impl->set_name(text(name)); });
}
pm_status pm_vault_check_password(pm_vault* v, const pm_secret* password, const pm_secret* key)
{
    return guard([&] { need_all(v, password, key); v->impl->check_password(password->data.span(), key->data); });
}
pm_status pm_vault_change_password(pm_vault* v, const pm_secret* old_password, const pm_secret* key, const pm_secret* new_password)
{
    return guard([&] {
        need_all(v, old_password, key, new_password);
        v->impl->change_password(old_password->data.span(), key->data, new_password->data.span());
    });
}
pm_status pm_vault_replace_secret_key(pm_vault* v, const pm_secret* password, const pm_secret* old_key, pm_secret** out)
{
    return guard([&] {
        need_all(v, password, old_key, out);
        *out = new pm_secret{v->impl->replace_secret_key(password->data.span(), old_key->data)};
    });
}
pm_status pm_vault_replace_vault_key(pm_vault* v, const pm_secret* password, const pm_secret* key)
{
    return guard([&] {
        need_all(v, password, key);
        v->impl->replace_vault_key(password->data.span(), key->data);
    });
}
pm_status pm_vault_export_key(pm_vault* v, pm_secret** out)
{
    return guard([&] { need_all(v, out); *out = new pm_secret{v->impl->export_key()}; });
}
pm_status pm_vault_unlock_with_key(pm_vault* v, const pm_secret* key)
{
    return guard([&] { need_all(v, key); v->impl->unlock_with_key(key->data); });
}
pm_status pm_vault_link(pm_vault* main, pm_vault* other)
{
    return guard([&] {
        need_all(main, other);
        const Id id = other->impl->id();
        need(id != main->impl->id());
        const SecureBuffer key = other->impl->export_key();
        const std::string name = other->impl->name();
        const auto all = main->impl->infos();
        if (all.contains(id)) {
            const Entry saved = main->impl->load(id);
            const auto fields = decode_fields(main->impl->open_fields(id, saved));
            if (active(saved.info) && saved.info.title == name && fields.size() == 1 && std::ranges::equal(fields[0].value, key.span()))
                return;
            main->impl->remove(id); // old keys aren't kept in the history
        }
        Entry e;
        e.info.type = vault_key_type;
        e.info.title = name;
        Field f;
        f.id = random_id();
        f.kind = vault_key_type;
        f.value.assign(key.span().begin(), key.span().end());
        main->impl->set_fields(id, e, {f});
        main->impl->save(id, std::move(e));
    });
}
pm_status pm_vault_unlock_linked(pm_vault* main, pm_vault* other)
{
    return guard([&] {
        need_all(main, other);
        const Id id = other->impl->id();
        const Entry saved = main->impl->load(id);
        const auto fields = decode_fields(main->impl->open_fields(id, saved));
        if (!active(saved.info) || saved.info.type != vault_key_type || fields.size() != 1)
            throw Error(PM_ERR_NOT_FOUND);
        SecureBuffer key(fields[0].value.size());
        std::ranges::copy(fields[0].value, key.data());
        other->impl->unlock_with_key(key);
    });
}
pm_status pm_vault_unlink(pm_vault* main, const pm_id* other)
{
    return guard([&] { need_all(main, other); main->impl->remove(to_id(*other)); });
}
pm_status pm_secret_key_format(const pm_secret* key, pm_secret** out)
{
    return guard([&] { need_all(key, out); *out = new pm_secret{format_secret_key(key->data)}; });
}
pm_status pm_secret_key_parse(const pm_secret* t, pm_secret** out)
{
    return guard([&] { need_all(t, out); *out = new pm_secret{parse_secret_key(chars(t))}; });
}

// ---------- Sync ----------

pm_status pm_vault_sync(pm_vault* v, pm_changes** out)
{
    return guard([&] { need_all(v, out); *out = new pm_changes{v->impl->sync()}; });
}
pm_status pm_vault_cancel_sync(pm_vault* v)
{
    return guard([&] { need_all(v); v->impl->cancel_sync(); });
}
size_t pm_changes_count(const pm_changes* c) { return c ? c->result.changes.size() : 0; }
pm_status pm_changes_get(const pm_changes* c, size_t i, pm_id* id, pm_change_kind* kind)
{
    return guard([&] {
        need_all(c, id, kind);
        need(i < c->result.changes.size());
        *id = from_id(c->result.changes[i].id);
        *kind = static_cast<pm_change_kind>(c->result.changes[i].kind);
    });
}
size_t pm_changes_warning_count(const pm_changes* c) { return c ? c->result.warnings.size() : 0; }
pm_str pm_changes_warning(const pm_changes* c, size_t i) { return c ? at(c->result.warnings, i) : pm_str{nullptr, 0}; }
void pm_changes_free(pm_changes* c) { delete c; }

// ---------- Listing and searching ----------

pm_status pm_vault_list(pm_vault* v, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        auto list = list_where(v, active_item);
        sort_by_title(*list);
        *out = list.release();
    });
}
pm_status pm_vault_list_trash(pm_vault* v, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        auto list = list_where(v, [](const Info& i) { return i.version.state == State::Deleted && i.type != category_type; });
        std::ranges::stable_sort(list->items, [](const auto& a, const auto& b) { return a.info.version > b.info.version; });
        *out = list.release();
    });
}
pm_status pm_vault_search(pm_vault* v, pm_str query, size_t max, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        const std::string q = text(query);
        auto list = list_where(v, active_item);
        sort_by_title(*list);
        if (q.find_first_not_of(' ') != q.npos) {
            std::vector<std::pair<int, pm_list::Item>> scored;
            for (auto& i : list->items)
                if (const int s = search_score(q, i.info); s > 0)
                    scored.emplace_back(s, std::move(i));
            std::ranges::stable_sort(scored, std::greater{}, &std::pair<int, pm_list::Item>::first);
            list->items.clear();
            for (auto& s : scored) {
                s.second.score = s.first;
                list->items.push_back(std::move(s.second));
            }
        }
        if (max > 0 && list->items.size() > max)
            list->items.erase(list->items.begin() + static_cast<std::ptrdiff_t>(max), list->items.end());
        *out = list.release();
    });
}
pm_status pm_vault_find_for_url(pm_vault* v, pm_str url, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        const std::string page = text(url);
        auto list = list_where(v, [&](const Info& i) {
            return active_item(i) && std::ranges::any_of(i.urls, [&](const auto& u) { return url_matches(u, page); });
        });
        sort_by_title(*list);
        *out = list.release();
    });
}
pm_status pm_vault_list_categories(pm_vault* v, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        auto list = list_where(v, [](const Info& i) { return active(i) && i.type == category_type; });
        sort_by_title(*list);
        *out = list.release();
    });
}
pm_status pm_vault_list_templates(pm_vault* v, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        auto list = list_where(v, active_template);
        sort_by_title(*list);
        *out = list.release();
    });
}
pm_status pm_vault_remove_category(pm_vault* v, const pm_id* id)
{
    return guard([&] {
        need_all(v, id);
        const auto all = v->impl->infos();
        const auto it = all.find(to_id(*id));
        if (it == all.end() || !active(it->second) || it->second.type != category_type)
            throw Error(PM_ERR_NOT_FOUND);
        const Id up = breaks_loop(all, it->first) ? Id{} : category_of(all, it->second);
        // Last, so that nothing is left without a category if this stops halfway.
        for (const auto& [other, info] : all)
            if (active(info) && info.category == it->first && other != it->first) {
                Entry e = v->impl->load(other);
                e.info.category = up;
                v->impl->save(other, std::move(e));
            }
        v->impl->trash(it->first);
    });
}
size_t pm_list_count(const pm_list* l) { return l ? l->items.size() : 0; }
pm_status pm_list_get(const pm_list* l, size_t i, pm_summary* out)
{
    return guard([&] {
        need_all(l, out);
        need(i < l->items.size());
        const auto& [id, info, score] = l->items[i];
        *out = {from_id(id), str(info.type), str(info.title), at(info.usernames, 0), at(info.urls, 0), from_id(info.category), info.version.modified, score};
    });
}
void pm_list_free(pm_list* l) { delete l; }

// ---------- Entries ----------

pm_status pm_entry_new(pm_vault* v, pm_str type, pm_entry** out)
{
    return guard([&] {
        need_all(v, out);
        Entry e;
        e.info.type = text(type);
        *out = make_entry(v->impl, random_id(), std::move(e)).release();
    });
}
pm_status pm_entry_new_from_template(pm_vault* v, const pm_id* id, pm_entry** out)
{
    return guard([&] {
        need_all(v, id, out);
        const Entry from = v->impl->load(to_id(*id));
        if (!active_template(from.info))
            throw Error(PM_ERR_NOT_FOUND);
        Entry e;
        e.info.type = "login";
        e.info.usernames = from.info.usernames;
        e.info.urls = from.info.urls;
        e.info.tags = from.info.tags;
        e.info.category = category_of(v->impl->infos(), from.info);
        auto fields = decode_fields(v->impl->open_fields(to_id(*id), from));
        for (auto& f : fields)
            f.id = random_id();
        auto made = make_entry(v->impl, random_id(), std::move(e));
        set_fields(made.get(), std::move(fields));
        *out = made.release();
    });
}
pm_status pm_template_new_from_entry(const pm_entry* e, pm_entry** out)
{
    return guard([&] {
        need_all(e, out);
        Entry t;
        t.info.type = template_type;
        t.info.title = e->entry.info.title;
        t.info.tags = e->entry.info.tags;
        t.info.category = category_of(e->vault->infos(), e->entry.info);
        auto fields = e->fields; // these have no values
        std::erase_if(fields, [](const Field& f) { return f.kind == "otp" || f.kind == "passkey"; });
        for (auto& f : fields) {
            f.id = random_id();
            f.unknown.clear();
        }
        auto made = make_entry(e->vault, random_id(), std::move(t));
        set_fields(made.get(), std::move(fields));
        *out = made.release();
    });
}
pm_status pm_entry_category(const pm_entry* e, pm_id* out)
{
    return guard([&] { need_all(e, out); *out = from_id(category_of(e->vault->infos(), e->entry.info)); });
}
pm_status pm_entry_set_category(pm_entry* e, const pm_id* category)
{
    return guard([&] {
        need_editable(e);
        const Id to = category ? to_id(*category) : Id{};
        if (to != Id{}) {
            const auto all = e->vault->infos();
            Info wanted;
            wanted.category = to;
            if (category_of(all, wanted) == Id{})
                throw Error(PM_ERR_NOT_FOUND);
            std::set<Id> seen;
            if (e->entry.info.type == category_type) // not into itself, or anything inside of it
                for (Id up = to; up != Id{} && seen.insert(up).second; up = category_of(all, all.at(up)))
                    need(up != e->id);
        }
        e->entry.info.category = to;
    });
}
pm_status pm_entry_load(pm_vault* v, const pm_id* id, pm_entry** out)
{
    return guard([&] {
        need_all(v, id, out);
        *out = make_entry(v->impl, to_id(*id), v->impl->load(to_id(*id))).release();
    });
}
pm_status pm_entry_save(pm_entry* e)
{
    return guard([&] {
        need_editable(e);
        e->vault->save(e->id, e->entry);
        e->entry = e->vault->load(e->id); // for the new time and history
    });
}
void pm_entry_free(pm_entry* e) { delete e; }
pm_id pm_entry_id(const pm_entry* e) { return from_id(e ? e->id : Id{}); }
pm_str pm_entry_type(const pm_entry* e) { return e ? str(e->entry.info.type) : pm_str{nullptr, 0}; }
int64_t pm_entry_modified_ms(const pm_entry* e) { return e ? e->entry.info.version.modified : 0; }
pm_str pm_entry_title(const pm_entry* e) { return e ? str(e->entry.info.title) : pm_str{nullptr, 0}; }
pm_status pm_entry_set_title(pm_entry* e, pm_str title)
{
    return guard([&] { need_editable(e); e->entry.info.title = text(title); });
}

#define PM_TEXT_LIST(name, plural, member)                                                         \
    size_t pm_entry_##name##_count(const pm_entry* e) { return e ? e->entry.info.member.size() : 0; } \
    pm_str pm_entry_##name(const pm_entry* e, size_t i) { return e ? at(e->entry.info.member, i) : pm_str{nullptr, 0}; } \
    pm_status pm_entry_set_##plural(pm_entry* e, const pm_str* items, size_t count)                 \
    {                                                                                               \
        return guard([&] { need_editable(e); e->entry.info.member = texts(items, count); });        \
    }
PM_TEXT_LIST(username, usernames, usernames)
PM_TEXT_LIST(url, urls, urls)
PM_TEXT_LIST(tag, tags, tags)
#undef PM_TEXT_LIST

size_t pm_entry_field_count(const pm_entry* e) { return e ? e->fields.size() : 0; }
pm_status pm_entry_field_info(const pm_entry* e, size_t i, pm_field_info* out)
{
    return guard([&] {
        need_all(e, out);
        need(i < e->fields.size());
        *out = {from_id(e->fields[i].id), str(e->fields[i].kind), str(e->fields[i].label), e->fields[i].secret};
    });
}
pm_status pm_entry_get_field(const pm_entry* e, const pm_id* id, pm_secret** out)
{
    return guard([&] {
        need_all(e, id, out);
        auto fields = open_fields(e);
        *out = secret(find_field(fields, id).value);
    });
}
pm_status pm_entry_add_field(pm_entry* e, pm_str kind, bool is_secret, const pm_secret* value, pm_id* out)
{
    return guard([&] {
        need_editable(e);
        need_all(value, out);
        *out = from_id(add_field(e, text(kind), is_secret, SecretBytes(value->data.span().begin(), value->data.span().end())));
    });
}
pm_status pm_entry_set_field(pm_entry* e, const pm_id* id, const pm_secret* value)
{
    return guard([&] {
        need_editable(e);
        need_all(id, value);
        auto fields = open_fields(e);
        find_field(fields, id).value.assign(value->data.span().begin(), value->data.span().end());
        set_fields(e, std::move(fields));
    });
}
pm_status pm_entry_set_field_label(pm_entry* e, const pm_id* id, pm_str label)
{
    return guard([&] {
        need_editable(e);
        need_all(id);
        auto fields = open_fields(e);
        find_field(fields, id).label = text(label);
        set_fields(e, std::move(fields));
    });
}
pm_status pm_entry_move_field(pm_entry* e, const pm_id* id, size_t index)
{
    return guard([&] {
        need_editable(e);
        need_all(id);
        auto fields = open_fields(e);
        need(index < fields.size());
        const auto from = fields.begin() + (&find_field(fields, id) - fields.data());
        const auto to = fields.begin() + static_cast<std::ptrdiff_t>(index);
        if (from < to)
            std::rotate(from, from + 1, to + 1);
        else
            std::rotate(to, from, from + 1);
        set_fields(e, std::move(fields));
    });
}
pm_status pm_entry_remove_field(pm_entry* e, const pm_id* id)
{
    return guard([&] {
        need_editable(e);
        need_all(id);
        auto fields = open_fields(e);
        find_field(fields, id);
        std::erase_if(fields, [&](const Field& f) { return f.id == to_id(*id); });
        set_fields(e, std::move(fields));
    });
}
pm_status pm_entry_history_count(const pm_entry* e, size_t* out)
{
    return guard([&] { need_all(e, out); *out = e->vault->open_history(e->id, e->entry).size(); });
}
pm_status pm_entry_load_history(const pm_entry* e, size_t i, pm_entry** out)
{
    return guard([&] {
        need_all(e, out);
        auto old = make_entry(e->vault, e->id, from_history(e, i));
        old->read_only = true;
        *out = old.release();
    });
}
pm_status pm_entry_restore_history(pm_entry* e, size_t i)
{
    return guard([&] {
        need_editable(e);
        Entry old = from_history(e, i);
        old.info.version = e->entry.info.version;
        old.history = e->entry.history;
        auto made = make_entry(e->vault, e->id, std::move(old));
        e->entry = std::move(made->entry);
        e->fields = std::move(made->fields);
    });
}
pm_status pm_vault_trash_entry(pm_vault* v, const pm_id* id)
{
    return guard([&] { need_all(v, id); v->impl->trash(to_id(*id)); });
}
pm_status pm_vault_restore_entry(pm_vault* v, const pm_id* id)
{
    return guard([&] { need_all(v, id); v->impl->restore(to_id(*id)); });
}
pm_status pm_vault_empty_trash(pm_vault* v)
{
    return guard([&] { need_all(v); v->impl->empty_trash(); });
}

// The category of `to` with the same name and place as this one of `from`.
static Id matching_category(Vault& from, const Info& info, Vault& to)
{
    const auto theirs = from.infos();
    std::vector<std::string> path; // from the inside out
    std::set<Id> seen;
    for (Id c = category_of(theirs, info); c != Id{} && seen.insert(c).second; c = category_of(theirs, theirs.at(c)))
        path.push_back(theirs.at(c).title);
    const auto ours = to.infos();
    Id around{};
    for (const auto& name : path | std::views::reverse) {
        const auto it = std::ranges::find_if(ours, [&](const auto& item) {
            const Info& i = item.second;
            return active(i) && i.type == category_type && category_of(ours, i) == around && fold_case(i.title) == fold_case(name);
        });
        if (it != ours.end()) {
            around = it->first;
            continue;
        }
        Entry made;
        made.info.type = category_type;
        made.info.title = name;
        made.info.category = around;
        const Id id = random_id();
        to.save(id, std::move(made));
        around = id; // new, so nothing in `ours` is inside of it
    }
    return around;
}
pm_status pm_vault_move_entry(pm_vault* v, const pm_id* id, pm_vault* to)
{
    return guard([&] {
        need_all(v, id, to);
        Vault& from = *v->impl;
        need(from.id() != to->impl->id());
        if (to->impl->locked())
            throw Error(PM_ERR_LOCKED);
        const Id entry_id = to_id(*id);
        for (;;) {
            Entry e = from.load(entry_id);
            if (!active(e.info) || (!is_item(e.info) && e.info.type != template_type))
                throw Error(PM_ERR_NOT_FOUND);
            const Version version = e.info.version;
            const auto fields = from.open_fields(entry_id, e);
            const auto history = from.open_history(entry_id, e);
            e.info.category = matching_category(from, e.info, *to->impl);
            to->impl->add(entry_id, std::move(e), fields, history);
            if (from.remove_if_unchanged(entry_id, version)) // only once it is safely in the other vault
                return;
            // A sync just brought a newer version, which has to come along.
        }
    });
}

// ---------- 2FA codes ----------

pm_status pm_entry_add_otp(pm_entry* e, const pm_secret* uri_or_key, pm_id* out)
{
    return guard([&] {
        need_editable(e);
        need_all(uri_or_key, out);
        *out = from_id(add_field(e, "otp", true, format_otp(parse_otp(chars(uri_or_key)))));
    });
}
pm_status pm_entry_otp_info(const pm_entry* e, const pm_id* id, pm_otp_info* out)
{
    return guard([&] {
        need_all(e, id, out);
        const Otp otp = read_otp(e, id);
        *out = {otp.digits, otp.time_based ? otp.period : 0};
    });
}
pm_status pm_entry_totp_code(const pm_entry* e, const pm_id* id, int64_t now_ms, pm_secret** out, uint32_t* left)
{
    return guard([&] {
        need_all(e, id, out, left);
        need(now_ms >= 0);
        const Otp otp = read_otp(e, id);
        need(otp.time_based);
        const auto seconds = static_cast<std::uint64_t>(now_ms / 1000);
        *out = secret(otp_code(otp, seconds / otp.period));
        *left = otp.period - static_cast<std::uint32_t>(seconds % otp.period);
    });
}
pm_status pm_entry_hotp_next(pm_entry* e, const pm_id* id, pm_secret** out)
{
    return guard([&] {
        need_editable(e);
        need_all(id, out);
        Otp otp = read_otp(e, id);
        need(!otp.time_based);
        const auto code = otp_code(otp, otp.counter);
        ++otp.counter;
        auto fields = open_fields(e);
        find_field(fields, id).value = format_otp(otp);
        set_fields(e, std::move(fields));
        // Saved before the code is handed out, so it's never given twice.
        if (const auto s = pm_entry_save(e); s != PM_OK)
            throw Error(s);
        *out = secret(code);
    });
}

// ---------- Passkeys ----------

pm_status pm_passkey_find(pm_vault* v, const pm_passkey_request* r, pm_list** out)
{
    return guard([&] {
        need_all(v, out);
        const std::string rp = check_request(r);
        auto list = list_where(v, [&](const Info& i) { return has_passkey(i, rp); });
        if (r->credential_id_count > 0)
            std::erase_if(list->items, [&](const auto& item) {
                return std::ranges::none_of(passkeys(*v->impl, item.id, rp), [&](const Passkey& k) { return lists(r, k); });
            });
        sort_by_title(*list);
        *out = list.release();
    });
}
pm_status pm_passkey_create(pm_vault* v, const pm_passkey_request* r, const pm_id* entry, pm_passkey_answer** out)
{
    return guard([&] {
        need_all(v, out);
        const std::string rp = check_request(r), origin = text(r->origin);
        for (const auto& [id, info] : v->impl->infos())
            if (has_passkey(info, rp))
                for (const auto& k : passkeys(*v->impl, id, rp))
                    if (lists(r, k))
                        throw Error(PM_ERR_CONFLICT);

        const Passkey key = create_passkey(rp, view(r->user_id), text(r->user_name), text(r->user_display_name));
        auto a = std::make_unique<pm_passkey_answer>();
        a->answer = answer_create(key, to_request(r, origin));
        a->credential_id = key.credential_id;
        a->user_id = key.user_id;

        std::unique_ptr<pm_entry> e;
        if (entry) {
            e = make_entry(v->impl, to_id(*entry), v->impl->load(to_id(*entry)));
        } else {
            Entry fresh;
            fresh.info.type = "login";
            fresh.info.title = r->rp_name.len > 0 ? text(r->rp_name) : rp;
            if (!key.user_name.empty())
                fresh.info.usernames = {key.user_name};
            fresh.info.urls = {"https://" + rp};
            e = make_entry(v->impl, random_id(), std::move(fresh));
        }
        add_field(e.get(), "passkey", true, encode_passkey(key));
        // Saved first: a website must never have a passkey that we lost.
        e->vault->save(e->id, e->entry);
        *out = a.release();
    });
}
pm_status pm_passkey_get(pm_vault* v, const pm_passkey_request* r, const pm_id* entry, pm_passkey_answer** out)
{
    return guard([&] {
        need_all(v, entry, out);
        const std::string rp = check_request(r), origin = text(r->origin);
        for (const auto& k : passkeys(*v->impl, to_id(*entry), rp)) {
            if (r->credential_id_count > 0 && !lists(r, k))
                continue;
            auto a = std::make_unique<pm_passkey_answer>();
            a->answer = answer_get(k, to_request(r, origin));
            a->credential_id = k.credential_id;
            a->user_id = k.user_id;
            *out = a.release();
            return;
        }
        throw Error(PM_ERR_NOT_FOUND);
    });
}
pm_bytes pm_passkey_answer_part(const pm_passkey_answer* a, pm_passkey_part part)
{
    if (!a)
        return {nullptr, 0};
    const crypto::Bytes* const parts[] = {&a->credential_id, &a->answer.client_data_json, &a->answer.authenticator_data,
                                          &a->answer.attestation_object, &a->answer.public_key, &a->answer.signature, &a->user_id};
    if (part < 0 || static_cast<std::size_t>(part) >= std::size(parts))
        return {nullptr, 0};
    return {parts[part]->data(), parts[part]->size()};
}
void pm_passkey_answer_free(pm_passkey_answer* a) { delete a; }

// ---------- Importing ----------

pm_status pm_import_read_enpass(pm_vault* v, pm_bytes json, pm_import** out)
{
    return guard([&] {
        need_all(v, json.data, out);
        auto import = std::make_unique<pm_import>();
        const auto existing = v->impl->infos();
        import->vault = v->impl;
        import->result = read_enpass({reinterpret_cast<const char*>(json.data), json.len});
        const auto& items = import->result.items;
        for (std::size_t i = 0; i < items.size(); ++i) {
            const auto same = [&](const Info& other) { return looks_same(items[i].info, other); };
            const bool in_vault = std::ranges::any_of(existing, [&](const auto& e) { return active_item(e.second) && same(e.second); });
            const bool in_file = std::any_of(items.begin(), items.begin() + static_cast<std::ptrdiff_t>(i),
                                             [&](const Imported& e) { return !e.trashed && same(e.info); });
            import->duplicate.push_back(in_vault || in_file);
        }
        *out = import.release();
    });
}
size_t pm_import_count(const pm_import* i) { return i ? i->result.items.size() : 0; }
pm_status pm_import_get(const pm_import* i, size_t n, pm_import_item* out)
{
    return guard([&] {
        need_all(i, out);
        need(n < i->result.items.size());
        const auto& item = i->result.items[n];
        *out = {str(item.info.type), str(item.info.title), at(item.info.usernames, 0), at(item.info.urls, 0), item.trashed, i->duplicate[n]};
    });
}
size_t pm_import_warning_count(const pm_import* i) { return i ? i->result.warnings.size() : 0; }
pm_str pm_import_warning(const pm_import* i, size_t n) { return i ? at(i->result.warnings, n) : pm_str{nullptr, 0}; }
pm_status pm_import_run(const pm_import* i, bool trashed, bool duplicates, size_t* out)
{
    return guard([&] {
        need_all(i, out);
        *out = 0;
        for (std::size_t n = 0; n < i->result.items.size(); ++n) {
            const auto& item = i->result.items[n];
            if ((item.trashed && !trashed) || (i->duplicate[n] && !duplicates))
                continue;
            const Id id = random_id();
            Entry e;
            e.info = item.info;
            i->vault->set_fields(id, e, item.fields);
            i->vault->save(id, std::move(e));
            if (item.trashed)
                i->vault->trash(id);
            ++*out;
        }
    });
}
void pm_import_free(pm_import* i) { delete i; }

// ---------- Generating passwords ----------

pm_status pm_generate_password(const pm_password_options* o, pm_secret** out)
{
    return guard([&] { need_all(o, out); *out = new pm_secret{generate_password(options(*o))}; });
}
pm_status pm_generate_passphrase(const pm_passphrase_options* o, pm_secret** out)
{
    return guard([&] { need_all(o, out); *out = new pm_secret{generate_passphrase(options(*o))}; });
}
pm_status pm_password_bits(const pm_password_options* o, uint32_t* out)
{
    return guard([&] { need_all(o, out); *out = password_bits(options(*o)); });
}
pm_status pm_passphrase_bits(const pm_passphrase_options* o, uint32_t* out)
{
    return guard([&] { need_all(o, out); *out = passphrase_bits(options(*o)); });
}

}
