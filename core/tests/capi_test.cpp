// The C API as an app uses it. What is behind it has its own tests.
#include "pmcore.h"

#include <catch2/catch_test_macros.hpp>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <set>
#include <string>

namespace fs = std::filesystem;

namespace {

pm_str str(std::string_view s) { return {s.data(), s.size()}; }
pm_bytes bytes(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }
std::string text(pm_str s) { return s.len ? std::string(s.data, s.len) : std::string(); }

template <class T, void (*Free)(T*)>
struct Owned {
    T* p = nullptr;
    Owned() = default;
    Owned(const Owned&) = delete;
    Owned& operator=(const Owned&) = delete;
    ~Owned() { reset(); }
    void reset() { Free(p); p = nullptr; }
    T** out() { reset(); return &p; }
    operator T*() const { return p; }
};
using Secret = Owned<pm_secret, pm_secret_free>;
using Vault = Owned<pm_vault, pm_vault_close>;
using Entry = Owned<pm_entry, pm_entry_free>;
using List = Owned<pm_list, pm_list_free>;
using Changes = Owned<pm_changes, pm_changes_free>;
using Storage = Owned<pm_storage, pm_storage_free>;
using Answer = Owned<pm_passkey_answer, pm_passkey_answer_free>;
using Import = Owned<pm_import, pm_import_free>;

std::string text(const pm_secret* s)
{
    const pm_bytes b = pm_secret_data(s);
    return std::string(reinterpret_cast<const char*>(b.data), b.len);
}

struct Pass : Secret {
    explicit Pass(std::string_view s) { REQUIRE(pm_secret_create(bytes(s), out()) == PM_OK); }
};

struct Folder {
    fs::path root = fs::temp_directory_path() / ("pmcapi-" + std::to_string(std::random_device()()) + std::to_string(std::random_device()()));
    std::string shared = (root / "shared").string();
    Folder() { fs::create_directories(shared); }
    ~Folder() { std::error_code e; fs::remove_all(root, e); }
};

struct Device {
    std::string data;
    Storage storage;
    Vault vault;
    Device(const Folder& f, const std::string& name) : data((f.root / name).string())
    {
        REQUIRE(pm_storage_open_folder(str(f.shared), storage.out()) == PM_OK);
    }
    pm_config config() const { return {sizeof(pm_config), str(data), {nullptr, 0}}; }
    void create(Secret& key)
    {
        const pm_config c = config();
        REQUIRE(pm_vault_create(&c, storage, str("Home"), Pass("password"), key.out(), vault.out()) == PM_OK);
    }
    void open(const pm_secret* key, std::string_view password = "password")
    {
        const pm_config c = config();
        vault.reset();
        REQUIRE(pm_vault_open(&c, storage, vault.out()) == PM_OK);
        REQUIRE(pm_vault_unlock(vault, Pass(password), key) == PM_OK);
    }
    void sync(Changes* changes = nullptr)
    {
        Changes own;
        REQUIRE(pm_vault_sync(vault, (changes ? *changes : own).out()) == PM_OK);
    }
    pm_id add(std::string_view title, std::string_view password = {})
    {
        Entry e;
        REQUIRE(pm_entry_new(vault, str("login"), e.out()) == PM_OK);
        REQUIRE(pm_entry_set_title(e, str(title)) == PM_OK);
        pm_id field{};
        if (!password.empty())
            REQUIRE(pm_entry_add_field(e, str("password"), true, Pass(password), &field) == PM_OK);
        REQUIRE(pm_entry_save(e) == PM_OK);
        return pm_entry_id(e);
    }
    std::size_t count(pm_status (*list)(pm_vault*, pm_list**) = pm_vault_list)
    {
        List l;
        REQUIRE(list(vault, l.out()) == PM_OK);
        return pm_list_count(l);
    }
};

bool same(const pm_id& a, const pm_id& b) { return std::memcmp(a.bytes, b.bytes, 16) == 0; }

}

TEST_CASE("C API: an entry's lists and fields are saved, and out-of-range indexes are harmless")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    Entry e;
    REQUIRE(pm_entry_new(d.vault, str("card"), e.out()) == PM_OK);
    CHECK(pm_entry_modified_ms(e) == 0);
    const pm_str names[] = {str("one"), str("two")}, urls[] = {str("https://example.com")}, tags[] = {str("work"), str("bank")};
    REQUIRE(pm_entry_set_title(e, str("Card")) == PM_OK);
    REQUIRE(pm_entry_set_usernames(e, names, 2) == PM_OK);
    REQUIRE(pm_entry_set_urls(e, urls, 1) == PM_OK);
    REQUIRE(pm_entry_set_tags(e, tags, 2) == PM_OK);
    pm_id pin{}, note{};
    REQUIRE(pm_entry_add_field(e, str("pin"), true, Pass("1234"), &pin) == PM_OK);
    REQUIRE(pm_entry_add_field(e, str("note"), false, Pass("hello"), &note) == PM_OK);
    REQUIRE(pm_entry_save(e) == PM_OK);

    const pm_id id = pm_entry_id(e);
    Entry again;
    REQUIRE(pm_entry_load(d.vault, &id, again.out()) == PM_OK);
    CHECK(text(pm_entry_type(again)) == "card");
    CHECK(pm_entry_modified_ms(again) > 0);
    CHECK(pm_entry_username_count(again) == 2);
    CHECK(text(pm_entry_username(again, 1)) == "two");
    CHECK(pm_entry_url_count(again) == 1);
    CHECK(text(pm_entry_url(again, 0)) == "https://example.com");
    CHECK(pm_entry_tag_count(again) == 2);
    CHECK(text(pm_entry_tag(again, 0)) == "work");
    CHECK((pm_entry_username(again, 2).len == 0 && pm_entry_url(again, 9).len == 0 && pm_entry_tag(again, 9).len == 0));

    REQUIRE(pm_entry_remove_field(again, &pin) == PM_OK);
    CHECK(pm_entry_remove_field(again, &pin) == PM_ERR_NOT_FOUND);
    REQUIRE(pm_entry_save(again) == PM_OK);
    REQUIRE(pm_entry_load(d.vault, &id, e.out()) == PM_OK);
    REQUIRE(pm_entry_field_count(e) == 1);
    pm_field_info info{};
    REQUIRE(pm_entry_field_info(e, 0, &info) == PM_OK);
    CHECK((same(info.id, note) && text(info.kind) == "note" && !info.is_secret));
    CHECK(pm_entry_field_info(e, 1, &info) != PM_OK);
    Secret value;
    CHECK(pm_entry_get_field(e, &pin, value.out()) == PM_ERR_NOT_FOUND);

    const pm_id nobody{};
    Entry missing;
    CHECK(pm_entry_load(d.vault, &nobody, missing.out()) == PM_ERR_NOT_FOUND);
}

TEST_CASE("C API: passwords, keys and the vault's name can be changed")
{
    Folder f;
    Device a(f, "a"), b(f, "b");
    Secret key;
    a.create(key);
    const pm_id id = a.add("GitHub", "secret");
    a.sync();
    b.open(key);
    b.sync();
    CHECK(b.count() == 1);
    pm_id va{}, vb{};
    REQUIRE((pm_vault_get_id(a.vault, &va) == PM_OK && pm_vault_get_id(b.vault, &vb) == PM_OK));
    CHECK(same(va, vb));

    Secret other;
    REQUIRE(pm_secret_create(bytes(std::string(32, 'x')), other.out()) == PM_OK);
    CHECK(pm_vault_check_password(a.vault, Pass("password"), key) == PM_OK);
    CHECK(pm_vault_check_password(a.vault, Pass("Password"), key) == PM_ERR_WRONG_CREDENTIALS);
    CHECK(pm_vault_check_password(a.vault, Pass("password"), other) == PM_ERR_WRONG_CREDENTIALS);

    REQUIRE(pm_vault_set_name(a.vault, str("Work")) == PM_OK);
    CHECK(pm_vault_change_password(a.vault, Pass("nope"), key, Pass("second")) == PM_ERR_WRONG_CREDENTIALS);
    REQUIRE(pm_vault_change_password(a.vault, Pass("password"), key, Pass("second")) == PM_OK);
    Secret new_key;
    REQUIRE(pm_vault_replace_secret_key(a.vault, Pass("second"), key, new_key.out()) == PM_OK);
    CHECK(pm_vault_check_password(a.vault, Pass("second"), key) == PM_ERR_WRONG_CREDENTIALS);
    REQUIRE(pm_vault_replace_vault_key(a.vault, Pass("second"), new_key) == PM_OK);
    a.sync();

    a.open(new_key, "second");
    Secret name, value;
    REQUIRE(pm_vault_get_name(a.vault, name.out()) == PM_OK);
    CHECK(text(name) == "Work");
    Device c(f, "c"); // a new device needs the new password and key
    const pm_config config = c.config();
    REQUIRE(pm_vault_open(&config, c.storage, c.vault.out()) == PM_OK);
    CHECK(pm_vault_unlock(c.vault, Pass("password"), key) == PM_ERR_WRONG_CREDENTIALS);
    REQUIRE(pm_vault_unlock(c.vault, Pass("second"), new_key) == PM_OK);
    c.sync();
    Entry e;
    REQUIRE(pm_entry_load(c.vault, &id, e.out()) == PM_OK);
    pm_field_info info{};
    REQUIRE(pm_entry_field_info(e, 0, &info) == PM_OK);
    REQUIRE(pm_entry_get_field(e, &info.id, value.out()) == PM_OK);
    CHECK(text(value) == "secret");
}

TEST_CASE("C API: a locked vault gives nothing away, and its exported key opens it again")
{
    Folder f;
    Device d(f, "a");
    Secret key, exported;
    d.create(key);
    const pm_id id = d.add("GitHub", "secret");
    REQUIRE(pm_vault_export_key(d.vault, exported.out()) == PM_OK);
    REQUIRE(pm_vault_lock(d.vault) == PM_OK);
    CHECK(pm_vault_is_locked(d.vault));
    List list;
    Entry e;
    Secret s;
    Changes changes;
    CHECK(pm_vault_list(d.vault, list.out()) == PM_ERR_LOCKED);
    CHECK(pm_vault_search(d.vault, str("git"), 0, list.out()) == PM_ERR_LOCKED);
    CHECK(pm_entry_load(d.vault, &id, e.out()) == PM_ERR_LOCKED);
    CHECK(pm_vault_export_key(d.vault, s.out()) == PM_ERR_LOCKED);
    CHECK(pm_vault_check_password(d.vault, Pass("password"), key) == PM_ERR_LOCKED);
    CHECK(pm_vault_sync(d.vault, changes.out()) == PM_ERR_LOCKED);

    Secret wrong;
    REQUIRE(pm_secret_create(bytes(std::string(pm_secret_data(exported).len, 'x')), wrong.out()) == PM_OK);
    CHECK(pm_vault_unlock_with_key(d.vault, wrong) != PM_OK);
    CHECK(pm_vault_is_locked(d.vault));
    REQUIRE(pm_vault_unlock_with_key(d.vault, exported) == PM_OK);
    CHECK(d.count() == 1);
}

TEST_CASE("C API: a sync reports what changed")
{
    Folder f;
    Device a(f, "a"), b(f, "b");
    Secret key;
    a.create(key);
    const pm_id id = a.add("One");
    a.sync();
    b.open(key);
    Changes c;
    const auto expect = [&](pm_change_kind kind) {
        b.sync(&c);
        REQUIRE(pm_changes_count(c) == 1);
        pm_id changed{};
        pm_change_kind got = -1;
        REQUIRE(pm_changes_get(c, 0, &changed, &got) == PM_OK);
        CHECK((same(changed, id) && got == kind));
        CHECK(pm_changes_get(c, 1, &changed, &got) != PM_OK);
        CHECK((pm_changes_warning_count(c) == 0 && pm_changes_warning(c, 0).len == 0));
    };
    expect(PM_CHANGE_ADDED);
    Entry e;
    REQUIRE(pm_entry_load(a.vault, &id, e.out()) == PM_OK);
    REQUIRE(pm_entry_set_title(e, str("Two")) == PM_OK);
    REQUIRE(pm_entry_save(e) == PM_OK);
    a.sync();
    expect(PM_CHANGE_UPDATED);
    REQUIRE(pm_vault_trash_entry(a.vault, &id) == PM_OK);
    a.sync();
    expect(PM_CHANGE_UPDATED); // it is in the trash, not gone
    CHECK((b.count() == 0 && b.count(pm_vault_list_trash) == 1));
    REQUIRE(pm_vault_restore_entry(b.vault, &id) == PM_OK);
    CHECK((b.count() == 1 && b.count(pm_vault_list_trash) == 0));
    REQUIRE(pm_vault_trash_entry(b.vault, &id) == PM_OK);
    b.sync();
    a.sync();
    REQUIRE(pm_vault_empty_trash(a.vault) == PM_OK);
    a.sync();
    expect(PM_CHANGE_REMOVED);
    CHECK((b.count() == 0 && b.count(pm_vault_list_trash) == 0));
    CHECK(pm_vault_cancel_sync(b.vault) == PM_OK); // nothing running: harmless
    b.sync();
}

TEST_CASE("C API: a counter-based code is never given twice")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    Entry e;
    pm_id otp{};
    REQUIRE(pm_entry_new(d.vault, str("login"), e.out()) == PM_OK);
    // The key and codes from RFC 4226.
    REQUIRE(pm_entry_add_otp(e, Pass("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"), &otp) == PM_OK);
    REQUIRE(pm_entry_save(e) == PM_OK);
    Secret code;
    REQUIRE(pm_entry_hotp_next(e, &otp, code.out()) == PM_OK);
    CHECK(text(code) == "755224");
    const pm_id id = pm_entry_id(e);
    REQUIRE(pm_entry_load(d.vault, &id, e.out()) == PM_OK); // the counter was saved
    REQUIRE(pm_entry_hotp_next(e, &otp, code.out()) == PM_OK);
    CHECK(text(code) == "287082");
    std::uint32_t left = 0;
    CHECK(pm_entry_totp_code(e, &otp, 0, code.out(), &left) != PM_OK);
}

TEST_CASE("C API: passkeys sync, belong to one site, and go when they are removed")
{
    Folder f;
    Device a(f, "a"), b(f, "b");
    Secret key;
    a.create(key);
    const pm_id login = a.add("Example", "secret");
    pm_passkey_request r{};
    r.struct_size = sizeof r;
    r.origin = str("https://example.com");
    r.rp_id = str("example.com");
    r.challenge = bytes("challenge");
    r.user_id = bytes("user");
    Answer first, second, got;
    REQUIRE(pm_passkey_create(a.vault, &r, &login, first.out()) == PM_OK);
    r.user_id = bytes("someone else");
    REQUIRE(pm_passkey_create(a.vault, &r, &login, second.out()) == PM_OK);
    CHECK(a.count() == 1); // both in the entry that was named
    a.sync();
    b.open(key);
    b.sync();

    const auto part = [](const pm_passkey_answer* x, pm_passkey_part p) {
        const pm_bytes v = pm_passkey_answer_part(x, p);
        return std::string(reinterpret_cast<const char*>(v.data), v.len);
    };
    REQUIRE(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_OK); // no list: the newest
    CHECK(part(got, PM_PASSKEY_USER_ID) == "someone else");
    const pm_bytes wanted = pm_passkey_answer_part(first, PM_PASSKEY_CREDENTIAL_ID);
    r.credential_ids = &wanted;
    r.credential_id_count = 1;
    REQUIRE(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_OK);
    CHECK(part(got, PM_PASSKEY_USER_ID) == "user");
    const pm_bytes unknown = bytes("unknown");
    r.credential_ids = &unknown;
    List list;
    REQUIRE(pm_passkey_find(b.vault, &r, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 0);
    CHECK(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_ERR_NOT_FOUND);

    r.credential_ids = nullptr;
    r.credential_id_count = 0;
    r.origin = str("android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    CHECK(pm_passkey_find(b.vault, &r, list.out()) == PM_ERR_INVALID_ARG); // an app nobody checked
    CHECK(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_ERR_INVALID_ARG);
    CHECK(pm_passkey_create(b.vault, &r, &login, got.out()) == PM_ERR_INVALID_ARG);
    r.app_verified = true;
    CHECK(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_OK);
    r.client_data_hash = bytes("12345678901234567890123456789012");
    CHECK(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_ERR_INVALID_ARG); // only for browsers
    r.app_verified = false;
    r.origin = str("https://example.com");
    REQUIRE(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_OK);
    CHECK(part(got, PM_PASSKEY_CLIENT_DATA_JSON).empty());
    const pm_bytes challenge = r.challenge;
    r.challenge = {}; // iOS only gives the hash
    CHECK(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_OK);
    r.client_data_hash = {};
    CHECK(pm_passkey_get(b.vault, &r, &login, got.out()) == PM_ERR_INVALID_ARG); // but one of them is needed
    r.challenge = challenge;
    r.origin = str("https://other.example");
    r.rp_id = str("other.example");
    REQUIRE(pm_passkey_find(b.vault, &r, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 0);

    r.origin = str("https://example.com");
    r.rp_id = str("example.com");
    Entry e;
    REQUIRE(pm_entry_load(b.vault, &login, e.out()) == PM_OK);
    for (std::size_t i = pm_entry_field_count(e); i-- > 0;) {
        pm_field_info info{};
        REQUIRE(pm_entry_field_info(e, i, &info) == PM_OK);
        if (text(info.kind) == "passkey")
            REQUIRE(pm_entry_remove_field(e, &info.id) == PM_OK);
    }
    REQUIRE(pm_entry_save(e) == PM_OK);
    REQUIRE(pm_passkey_find(b.vault, &r, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 0);

    REQUIRE(pm_vault_lock(b.vault) == PM_OK);
    CHECK(pm_passkey_find(b.vault, &r, list.out()) == PM_ERR_LOCKED);
    CHECK(pm_passkey_create(b.vault, &r, nullptr, got.out()) == PM_ERR_LOCKED);
}

TEST_CASE("C API: bad passkey requests are refused")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    pm_passkey_request good{};
    good.struct_size = sizeof good;
    good.origin = str("https://example.com");
    good.rp_id = str("example.com");
    good.challenge = bytes("challenge");
    good.user_id = bytes("user");
    Answer a;
    auto r = good;
    r.struct_size = 4;
    CHECK(pm_passkey_create(d.vault, &r, nullptr, a.out()) == PM_ERR_INVALID_ARG);
    r = good;
    r.challenge = {nullptr, 0};
    CHECK(pm_passkey_create(d.vault, &r, nullptr, a.out()) == PM_ERR_INVALID_ARG);
    r = good;
    r.credential_id_count = 1; // but no list
    CHECK(pm_passkey_create(d.vault, &r, nullptr, a.out()) == PM_ERR_INVALID_ARG);
    r = good;
    r.user_id = {nullptr, 0};
    CHECK(pm_passkey_create(d.vault, &r, nullptr, a.out()) == PM_ERR_INVALID_ARG);
    const std::string long_id(65, 'x');
    r.user_id = bytes(long_id);
    CHECK(pm_passkey_create(d.vault, &r, nullptr, a.out()) == PM_ERR_INVALID_ARG);
    CHECK(pm_passkey_create(d.vault, nullptr, nullptr, a.out()) == PM_ERR_INVALID_ARG);
    CHECK(d.count() == 0); // nothing half-made was saved
    CHECK(pm_passkey_answer_part(nullptr, 0).data == nullptr);
}

TEST_CASE("C API: importing goes through the whole path")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    Import import;
    CHECK(pm_import_read_enpass(d.vault, bytes("nonsense"), import.out()) != PM_OK);
    REQUIRE(pm_import_read_enpass(d.vault, bytes(R"({"items":[
        {"title":"Shop","fields":[{"type":"username","value":"me"},{"type":"password","value":"pw"}]},
        {"title":"Shop","fields":[{"type":"username","value":"me"}]},
        {"title":"Old","trashed":1,"fields":[]}]})"), import.out()) == PM_OK);
    REQUIRE(pm_import_count(import) == 3);
    pm_import_item item{};
    REQUIRE(pm_import_get(import, 0, &item) == PM_OK);
    CHECK((text(item.title) == "Shop" && text(item.username) == "me" && !item.trashed && !item.likely_duplicate));
    REQUIRE(pm_import_get(import, 1, &item) == PM_OK);
    CHECK(item.likely_duplicate);
    REQUIRE(pm_import_get(import, 2, &item) == PM_OK);
    CHECK(item.trashed);
    CHECK(pm_import_get(import, 3, &item) != PM_OK);
    CHECK(pm_import_warning(import, pm_import_warning_count(import)).len == 0);
    CHECK(d.count() == 0); // only read so far
    std::size_t imported = 0;
    REQUIRE(pm_import_run(import, false, false, &imported) == PM_OK);
    CHECK((imported == 1 && d.count() == 1));
}

TEST_CASE("C API: fields can be renamed and moved, and stay that way")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    Entry e;
    REQUIRE(pm_entry_new(d.vault, str("login"), e.out()) == PM_OK);
    pm_id ids[3];
    for (auto& id : ids)
        REQUIRE(pm_entry_add_field(e, str("password"), true, Pass(std::string(1, static_cast<char>('a' + (&id - ids)))), &id) == PM_OK);
    const auto order = [&] { // the values, in order
        std::string out;
        for (std::size_t i = 0; i < pm_entry_field_count(e); ++i) {
            pm_field_info info{};
            Secret value;
            REQUIRE(pm_entry_field_info(e, i, &info) == PM_OK);
            REQUIRE(pm_entry_get_field(e, &info.id, value.out()) == PM_OK);
            out += text(value);
        }
        return out;
    };
    REQUIRE(pm_entry_move_field(e, &ids[0], 2) == PM_OK);
    CHECK(order() == "bca");
    REQUIRE(pm_entry_move_field(e, &ids[0], 1) == PM_OK);
    CHECK(order() == "bac");
    REQUIRE(pm_entry_move_field(e, &ids[0], 1) == PM_OK);
    CHECK(order() == "bac");
    REQUIRE(pm_entry_move_field(e, &ids[2], 0) == PM_OK);
    CHECK(order() == "cba");
    const pm_id nobody{};
    CHECK(pm_entry_move_field(e, &ids[0], 3) == PM_ERR_INVALID_ARG);
    CHECK(pm_entry_move_field(e, &nobody, 0) == PM_ERR_NOT_FOUND);

    pm_field_info info{};
    REQUIRE(pm_entry_field_info(e, 0, &info) == PM_OK);
    CHECK(info.label.len == 0);
    REQUIRE(pm_entry_set_field_label(e, &ids[2], str("Wi-Fi")) == PM_OK);
    CHECK(pm_entry_set_field_label(e, &ids[2], str("\xff")) == PM_ERR_INVALID_ARG);
    CHECK(pm_entry_set_field_label(e, &nobody, str("x")) == PM_ERR_NOT_FOUND);
    REQUIRE(pm_entry_save(e) == PM_OK);
    const pm_id id = pm_entry_id(e);
    REQUIRE(pm_entry_load(d.vault, &id, e.out()) == PM_OK);
    CHECK(order() == "cba");
    REQUIRE(pm_entry_field_info(e, 0, &info) == PM_OK);
    CHECK((text(info.label) == "Wi-Fi" && text(info.kind) == "password" && info.is_secret));
}

TEST_CASE("C API: categories form a tree, and stay whole when one is removed")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    const auto add = [&](const char* type, const char* title, const pm_id* in) {
        Entry e;
        REQUIRE(pm_entry_new(d.vault, str(type), e.out()) == PM_OK);
        REQUIRE(pm_entry_set_title(e, str(title)) == PM_OK);
        REQUIRE(pm_entry_set_category(e, in) == PM_OK);
        REQUIRE(pm_entry_save(e) == PM_OK);
        return pm_entry_id(e);
    };
    const pm_id none{};
    const pm_id work = add("category", "Work", nullptr), servers = add("category", "Servers", &work);
    const pm_id web = add("category", "Web", &servers), login = add("login", "Router", &servers);
    const auto parent = [&](const pm_id& id) {
        Entry e;
        pm_id out{};
        REQUIRE(pm_entry_load(d.vault, &id, e.out()) == PM_OK);
        REQUIRE(pm_entry_category(e, &out) == PM_OK);
        return out;
    };
    List list;
    pm_summary s{};
    REQUIRE(pm_vault_list(d.vault, list.out()) == PM_OK); // only what isn't a category
    REQUIRE(pm_list_count(list) == 1);
    REQUIRE(pm_list_get(list, 0, &s) == PM_OK);
    CHECK((same(s.id, login) && same(s.category, servers)));
    REQUIRE(pm_vault_search(d.vault, str("work"), 0, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 0);
    REQUIRE(pm_vault_list_categories(d.vault, list.out()) == PM_OK);
    REQUIRE(pm_list_count(list) == 3);
    REQUIRE(pm_list_get(list, 0, &s) == PM_OK); // by title
    CHECK((same(s.id, servers) && same(s.category, work)));

    Entry e;
    REQUIRE(pm_entry_load(d.vault, &work, e.out()) == PM_OK);
    CHECK(pm_entry_set_category(e, &work) == PM_ERR_INVALID_ARG);
    CHECK(pm_entry_set_category(e, &web) == PM_ERR_INVALID_ARG); // it is inside of Work
    CHECK(pm_entry_set_category(e, &login) == PM_ERR_NOT_FOUND); // not a category
    CHECK(pm_vault_remove_category(d.vault, &login) == PM_ERR_NOT_FOUND);

    REQUIRE(pm_vault_remove_category(d.vault, &servers) == PM_OK);
    CHECK((same(parent(web), work) && same(parent(login), work)));
    REQUIRE(pm_vault_list_trash(d.vault, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 0); // a category can't be restored from there
    REQUIRE(pm_vault_remove_category(d.vault, &work) == PM_OK);
    CHECK((same(parent(web), none) && same(parent(login), none)));
    CHECK(pm_vault_remove_category(d.vault, &work) == PM_ERR_NOT_FOUND);
}

TEST_CASE("C API: categories moved into each other on two devices don't disappear")
{
    Folder f;
    Device a(f, "a"), b(f, "b");
    Secret key;
    a.create(key);
    pm_id ids[2];
    for (auto& id : ids) {
        Entry e;
        REQUIRE(pm_entry_new(a.vault, str("category"), e.out()) == PM_OK);
        REQUIRE(pm_entry_save(e) == PM_OK);
        id = pm_entry_id(e);
    }
    Changes changes;
    REQUIRE(pm_vault_sync(a.vault, changes.out()) == PM_OK);
    b.open(key);
    REQUIRE(pm_vault_sync(b.vault, changes.out()) == PM_OK);
    const auto move = [](Device& d, const pm_id& id, const pm_id& to) {
        Entry e;
        REQUIRE(pm_entry_load(d.vault, &id, e.out()) == PM_OK);
        REQUIRE(pm_entry_set_category(e, &to) == PM_OK);
        REQUIRE(pm_entry_save(e) == PM_OK);
    };
    move(a, ids[0], ids[1]);
    move(b, ids[1], ids[0]);
    for (Device* d : {&a, &b, &a})
        REQUIRE(pm_vault_sync(d->vault, changes.out()) == PM_OK);
    std::string top[2];
    for (Device* d : {&a, &b}) {
        List list;
        REQUIRE(pm_vault_list_categories(d->vault, list.out()) == PM_OK);
        REQUIRE(pm_list_count(list) == 2);
        int on_top = 0;
        for (std::size_t i = 0; i < 2; ++i) {
            pm_summary s{};
            REQUIRE(pm_list_get(list, i, &s) == PM_OK);
            if (same(s.category, pm_id{})) {
                ++on_top;
                top[d == &b] = std::string(reinterpret_cast<const char*>(s.id.bytes), 16);
            }
        }
        CHECK(on_top == 1);
    }
    CHECK(top[0] == top[1]);
}

TEST_CASE("C API: an entry can be moved to another vault and back")
{
    Folder f, g;
    Device a(f, "a"), phone(f, "phone"), b(g, "b");
    Secret a_key, b_key;
    a.create(a_key);
    b.create(b_key);
    const auto category = [](Device& d, std::string_view name, const pm_id* in) {
        Entry e;
        REQUIRE(pm_entry_new(d.vault, str("category"), e.out()) == PM_OK);
        REQUIRE(pm_entry_set_title(e, str(name)) == PM_OK);
        REQUIRE(pm_entry_set_category(e, in) == PM_OK);
        REQUIRE(pm_entry_save(e) == PM_OK);
        return pm_entry_id(e);
    };
    const pm_id work = category(a, "Work", nullptr), servers = category(a, "Servers", &work);
    const pm_id other_work = category(b, "work", nullptr);
    const pm_id id = a.add("Old title", "hunter2");
    {
        Entry e;
        REQUIRE(pm_entry_load(a.vault, &id, e.out()) == PM_OK);
        REQUIRE(pm_entry_set_title(e, str("New title")) == PM_OK);
        REQUIRE(pm_entry_set_category(e, &servers) == PM_OK);
        REQUIRE(pm_entry_save(e) == PM_OK);
    }
    a.sync();
    phone.open(a_key);
    phone.sync();
    CHECK(phone.count() == 1);

    const auto check = [&](Device& d) {
        Entry e, old;
        REQUIRE(pm_entry_load(d.vault, &id, e.out()) == PM_OK);
        CHECK(text(pm_entry_title(e)) == "New title");
        size_t n = 0;
        REQUIRE(pm_entry_history_count(e, &n) == PM_OK);
        REQUIRE(n == 1);
        REQUIRE(pm_entry_load_history(e, 0, old.out()) == PM_OK);
        CHECK(text(pm_entry_title(old)) == "Old title");
        for (const pm_entry* x : {static_cast<const pm_entry*>(e), static_cast<const pm_entry*>(old)}) {
            pm_field_info field{};
            REQUIRE(pm_entry_field_info(x, 0, &field) == PM_OK);
            Secret value;
            REQUIRE(pm_entry_get_field(x, &field.id, value.out()) == PM_OK);
            CHECK(text(value) == "hunter2");
        }
        pm_id in{};
        REQUIRE(pm_entry_category(e, &in) == PM_OK);
        return in;
    };

    const pm_id missing{};
    CHECK(pm_vault_move_entry(a.vault, &id, a.vault) == PM_ERR_INVALID_ARG);
    CHECK(pm_vault_move_entry(a.vault, &missing, b.vault) == PM_ERR_NOT_FOUND);
    CHECK(pm_vault_move_entry(a.vault, &work, b.vault) == PM_ERR_NOT_FOUND); // a category
    REQUIRE(pm_vault_lock(b.vault) == PM_OK);
    CHECK(pm_vault_move_entry(a.vault, &id, b.vault) == PM_ERR_LOCKED);
    CHECK(a.count() == 1);
    REQUIRE(pm_vault_unlock(b.vault, Pass("password"), b_key) == PM_OK);

    REQUIRE(pm_vault_move_entry(a.vault, &id, b.vault) == PM_OK);
    CHECK((a.count() == 0 && a.count(pm_vault_list_trash) == 0 && b.count() == 1));
    CHECK(pm_vault_move_entry(a.vault, &id, b.vault) == PM_ERR_NOT_FOUND);
    CHECK(b.count(pm_vault_list_categories) == 2); // "work" was there, "Servers" is new
    const pm_id made = check(b);
    Entry c;
    REQUIRE(pm_entry_load(b.vault, &made, c.out()) == PM_OK);
    CHECK(text(pm_entry_title(c)) == "Servers");
    pm_id around{};
    REQUIRE(pm_entry_category(c, &around) == PM_OK);
    CHECK(same(around, other_work));

    // It is gone from the user's other devices, and comes back there when it is moved back.
    a.sync();
    phone.sync();
    CHECK((phone.count() == 0 && phone.count(pm_vault_list_trash) == 0));
    REQUIRE(pm_vault_move_entry(b.vault, &id, a.vault) == PM_OK);
    CHECK((a.count() == 1 && b.count() == 0));
    CHECK(same(check(a), servers)); // no second one is made
    CHECK(a.count(pm_vault_list_categories) == 2);
    a.sync();
    phone.sync();
    CHECK(phone.count() == 1);
    CHECK(same(check(phone), servers));

    // Something in the trash stays where it is.
    REQUIRE(pm_vault_trash_entry(a.vault, &id) == PM_OK);
    CHECK(pm_vault_move_entry(a.vault, &id, b.vault) == PM_ERR_NOT_FOUND);
}

TEST_CASE("C API: a main vault opens the vaults that are linked to it")
{
    Folder f, g, h;
    Device main(f, "main"), phone(f, "phone"), other(g, "other"), stranger(h, "stranger");
    Secret main_key, other_key, stranger_key;
    main.create(main_key);
    other.create(other_key);
    stranger.create(stranger_key);
    other.add("Inside");
    CHECK(pm_vault_link(main.vault, main.vault) == PM_ERR_INVALID_ARG);
    REQUIRE(pm_vault_link(main.vault, other.vault) == PM_OK);
    REQUIRE(pm_vault_link(main.vault, other.vault) == PM_OK);
    CHECK((main.count() == 0 && main.count(pm_vault_list_trash) == 0)); // never shown as an entry

    REQUIRE(pm_vault_lock(other.vault) == PM_OK);
    CHECK(pm_vault_link(main.vault, other.vault) == PM_ERR_LOCKED);
    REQUIRE(pm_vault_unlock_linked(main.vault, other.vault) == PM_OK);
    CHECK(other.count() == 1);
    REQUIRE(pm_vault_lock(stranger.vault) == PM_OK);
    CHECK(pm_vault_unlock_linked(main.vault, stranger.vault) == PM_ERR_NOT_FOUND);

    // Another password for the other vault changes nothing here.
    REQUIRE(pm_vault_change_password(other.vault, Pass("password"), other_key, Pass("a new password")) == PM_OK);
    REQUIRE(pm_vault_lock(other.vault) == PM_OK);
    REQUIRE(pm_vault_unlock_linked(main.vault, other.vault) == PM_OK);

    // A new vault key does, until it is linked again.
    REQUIRE(pm_vault_replace_vault_key(other.vault, Pass("a new password"), other_key) == PM_OK);
    REQUIRE(pm_vault_lock(other.vault) == PM_OK);
    CHECK(pm_vault_unlock_linked(main.vault, other.vault) == PM_ERR_WRONG_CREDENTIALS);
    REQUIRE(pm_vault_unlock(other.vault, Pass("a new password"), other_key) == PM_OK);
    REQUIRE(pm_vault_link(main.vault, other.vault) == PM_OK);

    // It works on the user's other devices too.
    main.sync();
    phone.open(main_key);
    phone.sync();
    REQUIRE(pm_vault_lock(other.vault) == PM_OK);
    REQUIRE(pm_vault_unlock_linked(phone.vault, other.vault) == PM_OK);

    pm_id id{};
    REQUIRE(pm_vault_get_id(other.vault, &id) == PM_OK);
    REQUIRE(pm_vault_unlink(main.vault, &id) == PM_OK);
    CHECK(pm_vault_unlink(main.vault, &id) == PM_ERR_NOT_FOUND);
    REQUIRE(pm_vault_lock(other.vault) == PM_OK);
    CHECK(pm_vault_unlock_linked(main.vault, other.vault) == PM_ERR_NOT_FOUND);
    main.sync();
    phone.sync();
    CHECK(pm_vault_unlock_linked(phone.vault, other.vault) == PM_ERR_NOT_FOUND);

    REQUIRE(pm_vault_lock(main.vault) == PM_OK);
    CHECK(pm_vault_unlock_linked(main.vault, other.vault) == PM_ERR_LOCKED);
    CHECK(pm_vault_unlock_linked(nullptr, other.vault) == PM_ERR_INVALID_ARG);
}

TEST_CASE("C API: search results from several vaults can be merged by their score")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    d.add("Bank");
    d.add("My bank account");
    List list;
    pm_summary first{}, second{};
    REQUIRE(pm_vault_search(d.vault, str("bank"), 0, list.out()) == PM_OK);
    REQUIRE(pm_list_get(list, 0, &first) == PM_OK);
    REQUIRE(pm_list_get(list, 1, &second) == PM_OK);
    CHECK((text(first.title) == "Bank" && first.score > second.score && second.score > 0));
    REQUIRE(pm_vault_list(d.vault, list.out()) == PM_OK);
    REQUIRE(pm_list_get(list, 0, &first) == PM_OK);
    CHECK(first.score == 0);
}

TEST_CASE("C API: templates give new entries their fields, and never take secrets from an entry")
{
    Folder f;
    Device d(f, "a");
    Secret key;
    d.create(key);
    Entry e, t, made;
    REQUIRE(pm_entry_new(d.vault, str("login"), e.out()) == PM_OK);
    REQUIRE(pm_entry_set_title(e, str("Office")) == PM_OK);
    const pm_str user = str("me"), tag = str("network");
    REQUIRE(pm_entry_set_usernames(e, &user, 1) == PM_OK);
    REQUIRE(pm_entry_set_tags(e, &tag, 1) == PM_OK);
    pm_id field{}, otp{};
    REQUIRE(pm_entry_add_field(e, str("password"), true, Pass("secret"), &field) == PM_OK);
    REQUIRE(pm_entry_set_field_label(e, &field, str("Wi-Fi")) == PM_OK);
    REQUIRE(pm_entry_add_otp(e, Pass("GEZDGNBVGY3TQOJQ"), &otp) == PM_OK);

    REQUIRE(pm_template_new_from_entry(e, t.out()) == PM_OK);
    CHECK((text(pm_entry_title(t)) == "Office" && text(pm_entry_type(t)) == "template"));
    CHECK((pm_entry_username_count(t) == 0 && pm_entry_tag_count(t) == 1));
    REQUIRE(pm_entry_field_count(t) == 1); // not the 2FA code
    pm_field_info info{};
    REQUIRE(pm_entry_field_info(t, 0, &info) == PM_OK);
    CHECK((text(info.label) == "Wi-Fi" && info.is_secret));
    const pm_id in_template = info.id;
    Secret value;
    REQUIRE(pm_entry_get_field(t, &in_template, value.out()) == PM_OK);
    CHECK(text(value).empty());
    REQUIRE(pm_entry_set_field(t, &in_template, Pass("default")) == PM_OK);
    REQUIRE(pm_entry_save(t) == PM_OK);

    const pm_id id = pm_entry_id(t);
    REQUIRE(pm_entry_new_from_template(d.vault, &id, made.out()) == PM_OK);
    CHECK((text(pm_entry_type(made)) == "login" && pm_entry_title(made).len == 0 && text(pm_entry_tag(made, 0)) == "network"));
    REQUIRE(pm_entry_field_info(made, 0, &info) == PM_OK);
    CHECK((text(info.label) == "Wi-Fi" && !same(info.id, in_template)));
    REQUIRE(pm_entry_get_field(made, &info.id, value.out()) == PM_OK);
    CHECK(text(value) == "default");

    List list;
    REQUIRE(pm_vault_list(d.vault, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 0);
    REQUIRE(pm_vault_list_templates(d.vault, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 1);
    REQUIRE(pm_vault_trash_entry(d.vault, &id) == PM_OK);
    CHECK(pm_entry_new_from_template(d.vault, &id, made.out()) == PM_ERR_NOT_FOUND);
    REQUIRE(pm_vault_list_trash(d.vault, list.out()) == PM_OK);
    CHECK(pm_list_count(list) == 1); // so it can be restored
}

TEST_CASE("C API: passphrases have the right number of words and don't repeat")
{
    std::set<std::string> seen;
    pm_passphrase_options options{sizeof(pm_passphrase_options), 6, false, false, str("-")};
    for (int i = 0; i < 20; ++i) {
        Secret s;
        REQUIRE(pm_generate_passphrase(&options, s.out()) == PM_OK);
        CHECK(text(s).size() >= 6 * 3 + 5);
        seen.insert(text(s));
    }
    CHECK(seen.size() == 20);
    Secret s;
    std::uint32_t bits = 0;
    REQUIRE(pm_passphrase_bits(&options, &bits) == PM_OK);
    CHECK(bits == 77);
    options.words = 0;
    CHECK(pm_generate_passphrase(&options, s.out()) == PM_ERR_INVALID_ARG);
    CHECK(pm_passphrase_bits(&options, &bits) == PM_ERR_INVALID_ARG);
    CHECK(pm_generate_passphrase(nullptr, s.out()) == PM_ERR_INVALID_ARG);
}

// The vault that the Android test opens. To make it again after a change of the format:
// PM_MAKE_VAULT=packaging/android/test-vault build/core/pmcore_capi_tests "Make the vault for the Android test"
#ifdef _MSC_VER
#pragma warning(disable : 4996) // getenv is fine here: nothing changes the environment
#endif
TEST_CASE("Make the vault for the Android test", "[.]")
{
    const char* folder = std::getenv("PM_MAKE_VAULT");
    REQUIRE(folder);
    fs::remove_all(folder);
    fs::create_directories(folder);
    Folder f;
    f.shared = folder;
    Device d(f, "maker");
    Secret key, formatted;
    const pm_config c = d.config();
    REQUIRE(pm_vault_create(&c, d.storage, str("Shared"), Pass("only-a-test-password"), key.out(), d.vault.out()) == PM_OK);
    d.add("Folder login", "from-the-folder");
    d.sync();
    REQUIRE(pm_secret_key_format(key, formatted.out()) == PM_OK);
    std::ofstream(std::string(folder) + ".key", std::ios::binary) << text(formatted) << '\n';
}

TEST_CASE("C API: the vault for the Android test can be opened")
{
    std::ifstream in(PM_TEST_VAULT ".key");
    if (!in)
        SKIP("The source code isn't on this device");
    std::string line;
    std::getline(in, line);
    while (!line.empty() && line.back() == '\r')
        line.pop_back();
    Folder f;
    fs::copy(PM_TEST_VAULT, f.shared, fs::copy_options::recursive);
    Device d(f, "reader");
    Secret key;
    REQUIRE(pm_secret_key_parse(Pass(line), key.out()) == PM_OK);
    d.open(key, "only-a-test-password");
    d.sync();
    List list;
    REQUIRE(pm_vault_list(d.vault, list.out()) == PM_OK);
    REQUIRE(pm_list_count(list) == 1);
    pm_summary s{};
    REQUIRE(pm_list_get(list, 0, &s) == PM_OK);
    CHECK(text(s.title) == "Folder login");
}
