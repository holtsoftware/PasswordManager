#include "error.hpp"
#include "vault.hpp"

#include <catch2/catch_test_macros.hpp>
#include <random>
#include <set>

using namespace pm;
namespace fs = std::filesystem;

namespace {

crypto::View view(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }

template <class F>
pm_status status_of(F&& f)
{
    try { f(); } catch (const Error& e) { return e.status(); }
    return PM_OK;
}

class MemoryStorage : public Storage {
public:
    std::map<std::string, crypto::Bytes> files;
    int reads = 0, writes = 0;
    int fail_after = -1; // storage calls until everything fails
    std::vector<FileInfo> list() override
    {
        step();
        std::vector<FileInfo> out;
        for (const auto& [p, d] : files)
            out.push_back({p, to_hex(Id{d[80], d[81], d[82], d[83], d[84], d[85]}) + std::to_string(d.size())});
        return out;
    }
    crypto::Bytes read(const std::string& p) override
    {
        step();
        ++reads;
        if (!files.contains(p)) throw Error(PM_ERR_NOT_FOUND);
        return files.at(p);
    }
    void write(const std::string& p, crypto::View d) override
    {
        step();
        ++writes;
        files[p].assign(d.begin(), d.end());
    }
    void remove(const std::string& p) override { step(); files.erase(p); }

private:
    void step()
    {
        if (fail_after == 0) throw Error(PM_ERR_OFFLINE);
        if (fail_after > 0) --fail_after;
    }
};

struct World {
    fs::path root = fs::temp_directory_path() / ("pmtest-" + to_hex(random_id()));
    std::shared_ptr<MemoryStorage> storage = std::make_shared<MemoryStorage>();
    SecureBuffer secret;
    std::int64_t time = 1'800'000'000'000;
    std::map<std::string, std::int64_t> skew;
    ~World() { std::error_code ec; fs::remove_all(root, ec); }
    VaultConfig config(const std::string& device)
    {
        return {root / device / "data", root / device / "cache", [this, device] { return time + skew[device]; }};
    }
    std::unique_ptr<Vault> create(const std::string& device)
    {
        auto c = Vault::create(config(device), storage, "Test", view("password"));
        secret = std::move(c.secret_key);
        return std::move(c.vault);
    }
    std::unique_ptr<Vault> open(const std::string& device)
    {
        auto v = Vault::open(config(device), storage);
        v->unlock(view("password"), secret);
        return v;
    }
};

Id add(Vault& v, const std::string& title, const std::string& password)
{
    const Id id = random_id();
    Entry e;
    e.info.type = "login";
    e.info.title = title;
    e.info.usernames = {"user"};
    Field f;
    f.id = random_id();
    f.kind = "password";
    f.value.assign(password.begin(), password.end());
    std::vector<Field> fields;
    fields.push_back(f);
    v.set_fields(id, e, fields);
    v.save(id, e);
    return id;
}

void set_password(Vault& v, const Id& id, const std::string& password)
{
    Entry e = v.load(id);
    auto fields = decode_fields(v.open_fields(id, e));
    fields.at(0).value.assign(password.begin(), password.end());
    v.set_fields(id, e, fields);
    v.save(id, e);
}

std::string password_in(crypto::View encoded)
{
    const auto f = decode_fields(encoded);
    return std::string(f.at(0).value.begin(), f.at(0).value.end());
}
std::string password_of(const Vault& v, const Id& id) { return password_in(v.open_fields(id, v.load(id))); }
std::vector<std::string> old_passwords(const Vault& v, const Id& id)
{
    std::vector<std::string> out;
    for (const auto& h : v.open_history(id, v.load(id)))
        out.push_back(password_in(h.fields));
    return out;
}
using Strings = std::vector<std::string>;

}

TEST_CASE("A vault can be created, closed and opened again")
{
    World w;
    Id id;
    {
        auto v = w.create("a");
        id = add(*v, "GitHub", "hunter2");
        CHECK(status_of([&] { Vault::open(w.config("a"), w.storage); }) == PM_ERR_IN_USE);
    }
    auto v = Vault::open(w.config("a"), w.storage);
    CHECK(v->locked());
    CHECK(status_of([&] { v->infos(); }) == PM_ERR_LOCKED);
    CHECK(status_of([&] { v->unlock(view("wrong"), w.secret); }) == PM_ERR_WRONG_CREDENTIALS);
    CHECK(status_of([&] { v->unlock(view("password"), crypto::random_key()); }) == PM_ERR_WRONG_CREDENTIALS);
    v->unlock(view("password"), w.secret);
    CHECK(v->name() == "Test");
    CHECK(v->infos().at(id).title == "GitHub");
    CHECK(password_of(*v, id) == "hunter2");
    const auto key = v->export_key();
    v->lock();
    CHECK(status_of([&] { v->load(id); }) == PM_ERR_LOCKED);
    v->unlock_with_key(key);
    CHECK(password_of(*v, id) == "hunter2");
}

TEST_CASE("Creating never replaces an existing vault")
{
    World w;
    w.create("a");
    CHECK(status_of([&] { Vault::create(w.config("b"), w.storage, "x", view("p")); }) == PM_ERR_CONFLICT);
}

TEST_CASE("Nothing readable is written anywhere")
{
    World w;
    {
        auto v = w.create("a");
        const Id id = add(*v, "SECRETTITLE", "SECRETPASSWORD");
        set_password(*v, id, "SECRETOTHER");
        v->sync();
    }
    const auto clean = [](crypto::View d) {
        const std::string_view s(reinterpret_cast<const char*>(d.data()), d.size());
        return s.find("SECRET") == s.npos && s.find("Test") == s.npos && s.find("login") == s.npos;
    };
    for (const auto& [path, data] : w.storage->files) CHECK(clean(data));
    int files = 0;
    for (const auto& f : fs::recursive_directory_iterator(w.root))
        if (f.is_regular_file()) { ++files; CHECK(clean(read_file(f.path()))); }
    CHECK(files >= 5);
}

TEST_CASE("Devices see each other's changes, and an idle sync does nothing")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    const Id id = add(*a, "GitHub", "one");
    a->sync();
    auto r = b->sync();
    REQUIRE(r.changes.size() == 1);
    CHECK(r.changes[0].kind == ChangeKind::Added);
    CHECK(password_of(*b, id) == "one");
    w.time += 1000;
    set_password(*b, id, "two");
    b->sync();
    r = a->sync();
    REQUIRE(r.changes.size() == 1);
    CHECK(r.changes[0].kind == ChangeKind::Updated);
    CHECK(password_of(*a, id) == "two");
    CHECK(old_passwords(*a, id) == Strings{"one"});
    a->sync(); b->sync();
    w.storage->reads = w.storage->writes = 0;
    CHECK(a->sync().changes.empty());
    CHECK(b->sync().changes.empty());
    CHECK(w.storage->writes == 0);
    CHECK(w.storage->reads == 2); // vault.meta only
}

TEST_CASE("Conflicting edits: the newest wins and the other is kept")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    const Id id = add(*a, "GitHub", "base");
    a->sync(); b->sync();
    w.time += 1000; set_password(*a, id, "from a");
    w.time += 1000; set_password(*b, id, "from b");
    a->sync(); b->sync(); a->sync(); b->sync();
    for (auto* v : {a.get(), b.get()}) {
        CHECK(password_of(*v, id) == "from b");
        CHECK(old_passwords(*v, id) == Strings{"from a", "base"});
    }
}

TEST_CASE("An edit beats the version it replaced even when clocks are wrong")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    w.skew["a"] = 3'600'000;
    const Id id = add(*a, "GitHub", "one");
    a->sync(); b->sync();
    set_password(*b, id, "two"); // b's clock is an hour behind a's
    b->sync(); a->sync();
    CHECK(password_of(*a, id) == "two");
}

TEST_CASE("History keeps the newest ten versions")
{
    World w;
    auto a = w.create("a");
    const Id id = add(*a, "x", "0");
    for (int i = 1; i <= 14; ++i) set_password(*a, id, std::to_string(i));
    CHECK(old_passwords(*a, id) == Strings{"13", "12", "11", "10", "9", "8", "7", "6", "5", "4"});
}

TEST_CASE("Trash: restore, expiry and erasing everywhere")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    const Id id = add(*a, "GitHub", "one");
    a->sync(); b->sync();
    set_password(*b, id, "two"); b->sync(); a->sync(); // both devices now have a file
    a->trash(id); a->sync(); b->sync();
    CHECK(b->infos().at(id).version.state == State::Deleted);
    b->restore(id); b->sync(); a->sync();
    CHECK(a->infos().at(id).version.state == State::Active);
    CHECK(password_of(*a, id) == "two");
    a->trash(id); a->sync(); b->sync();
    w.time += std::int64_t{29} * 24 * 3600 * 1000;
    b->sync();
    CHECK(b->infos().contains(id));
    w.time += std::int64_t{2} * 24 * 3600 * 1000;
    const auto r = b->sync();
    REQUIRE(r.changes.size() == 1);
    CHECK(r.changes[0].kind == ChangeKind::Removed);
    CHECK_FALSE(b->infos().contains(id));
    CHECK(status_of([&] { b->load(id); }) == PM_ERR_NOT_FOUND);
    int entry_files = 0;
    for (const auto& [p, d] : w.storage->files) entry_files += p.starts_with("entries/");
    CHECK(entry_files == 1); // only the marker is left
    const auto ra = a->sync();
    CHECK(ra.warnings.empty());
    CHECK_FALSE(a->infos().contains(id));
    a->sync(); b->sync();
    CHECK_FALSE(b->infos().contains(id));
}

TEST_CASE("A newer edit brings back an erased entry")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    const Id id = add(*a, "GitHub", "one");
    a->sync(); b->sync();
    a->trash(id); a->empty_trash();
    w.time += 5000; set_password(*b, id, "edited offline");
    a->sync(); b->sync(); a->sync();
    CHECK(password_of(*a, id) == "edited offline");
    CHECK(password_of(*b, id) == "edited offline");
}

TEST_CASE("A missing file is not a deletion, and is uploaded again")
{
    World w;
    auto a = w.create("a");
    const Id id = add(*a, "GitHub", "one");
    a->sync();
    std::erase_if(w.storage->files, [](const auto& f) { return f.first.starts_with("entries/"); });
    CHECK(a->sync().warnings.size() == 1);
    CHECK(password_of(*a, id) == "one");
    CHECK(w.storage->files.size() == 2);
}

TEST_CASE("Old, damaged and foreign files are reported and never lose data")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    const Id id = add(*a, "GitHub", "one");
    a->sync(); b->sync();
    const auto old_files = w.storage->files;
    w.time += 1000; set_password(*a, id, "two");
    a->sync(); b->sync();
    w.storage->files = old_files; // the storage goes back in time
    CHECK(b->sync().warnings.size() == 1);
    CHECK(password_of(*b, id) == "two");
    a->sync();
    CHECK(password_of(*a, id) == "two");

    auto& file = std::find_if(w.storage->files.begin(), w.storage->files.end(),
                              [](const auto& f) { return f.first.starts_with("entries/"); })->second;
    file[200] ^= 1; file[80] ^= 1;
    w.storage->files["entries/notes.txt"] = crypto::Bytes(200);
    CHECK(b->sync().warnings.size() == 1);
    CHECK(password_of(*b, id) == "two");
}

TEST_CASE("A swapped file is rejected")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    add(*a, "one", "1"); add(*a, "two", "2");
    a->sync();
    auto first = std::next(w.storage->files.begin(), 0), second = std::next(first);
    REQUIRE(first->first.starts_with("entries/"));
    std::swap(first->second, second->second);
    CHECK(b->sync().warnings.size() == 2);
    CHECK(b->infos().empty());
}

TEST_CASE("Changing the password and secret key reaches other devices")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    CHECK(status_of([&] { a->change_password(view("wrong"), w.secret, view("new")); }) == PM_ERR_WRONG_CREDENTIALS);
    a->change_password(view("password"), w.secret, view("new"));
    const auto fresh = a->replace_secret_key(view("new"), w.secret);
    a->sync(); b->sync(); b->lock();
    CHECK(status_of([&] { b->unlock(view("password"), w.secret); }) == PM_ERR_WRONG_CREDENTIALS);
    CHECK(status_of([&] { b->unlock(view("new"), w.secret); }) == PM_ERR_WRONG_CREDENTIALS);
    b->unlock(view("new"), fresh);
    CHECK_FALSE(b->locked());
}

TEST_CASE("Replacing the vault key keeps every entry readable")
{
    World w;
    auto a = w.create("a");
    auto b = w.open("b");
    const Id one = add(*a, "one", "1");
    set_password(*a, one, "1b");
    a->sync(); b->sync();
    const auto old_key = a->export_key();
    const Id two = add(*b, "two", "2"); // not synced yet when the key changes
    a->replace_vault_key(view("password"), w.secret);
    CHECK_FALSE(crypto::equal(a->export_key().span(), old_key.span()));
    CHECK(old_passwords(*a, one) == Strings{"1"});
    CHECK(status_of([&] { b->sync(); }) == PM_ERR_KEY_CHANGED);
    b->lock();
    b->unlock(view("password"), w.secret);
    b->sync(); a->sync();
    for (auto* v : {a.get(), b.get()}) {
        CHECK(password_of(*v, one) == "1b");
        CHECK(password_of(*v, two) == "2");
    }
    b->lock();
    CHECK(status_of([&] { b->unlock_with_key(old_key); }) == PM_ERR_WRONG_CREDENTIALS);
    auto c = w.open("c");
    c->sync();
    CHECK(c->infos().size() == 2);
}

TEST_CASE("A lost or damaged index or sync state is rebuilt")
{
    World w;
    Id id;
    { auto a = w.create("a"); id = add(*a, "GitHub", "one"); a->sync(); }
    for (const auto& f : fs::directory_iterator(w.root / "a" / "cache")) write_file(f.path(), view("junk"));
    fs::remove(w.root / "a" / "data" / "sync.state");
    auto a = w.open("a");
    CHECK(a->infos().at(id).title == "GitHub");
    CHECK(a->sync().warnings.empty());
}

TEST_CASE("Data from a newer app version survives an edit")
{
    World w;
    auto a = w.create("a");
    const Id id = add(*a, "GitHub", "one");
    Entry e = a->load(id);
    e.unknown.push_back({"future", {0x82, 0x01, 0xF5}});
    a->save(id, e);
    set_password(*a, id, "two");
    e = a->load(id);
    REQUIRE(e.unknown.size() == 1);
    CHECK(e.unknown[0].value == SecretBytes{0x82, 0x01, 0xF5});
}

TEST_CASE("Random edits on unreliable storage always end up the same, with nothing lost")
{
    const Strings names{"a", "b", "c"};
    for (unsigned seed = 0; seed < 12; ++seed) {
        CAPTURE(seed);
        std::mt19937 rng(seed);
        const auto pick = [&](std::size_t n) { return rng() % n; };
        World w;
        std::vector<std::unique_ptr<Vault>> v;
        v.push_back(w.create("a"));
        v.push_back(w.open("b"));
        v.push_back(w.open("c"));
        for (const auto& n : names) w.skew[n] = static_cast<std::int64_t>(pick(20'000)) - 10'000;
        std::map<Id, std::set<std::string>> written;
        for (int step = 0; step < 60; ++step) {
            w.time += static_cast<std::int64_t>(pick(3000));
            Vault& d = *v[pick(3)];
            std::vector<Id> active;
            for (const auto& [id, info] : d.infos())
                if (info.version.state == State::Active) active.push_back(id);
            const auto action = pick(10);
            const std::string pw = std::to_string(step);
            if (action < 1 || active.empty()) written[add(d, "t" + pw, pw)].insert(pw);
            else if (action < 4) {
                const Id id = active[pick(active.size())];
                if (written[id].size() < 9) { set_password(d, id, pw); written[id].insert(pw); }
            } else if (action < 5) d.trash(active[pick(active.size())]);
            else {
                w.storage->fail_after = pick(2) ? -1 : static_cast<int>(pick(12));
                (void)status_of([&] { d.sync(); });
                w.storage->fail_after = -1;
            }
        }
        for (int i = 0; i < 3; ++i) for (auto& d : v) d->sync();
        for (auto& d : v) {
            REQUIRE(d->infos().size() == written.size());
            for (const auto& [id, passwords] : written) {
                CHECK(d->infos().at(id).version == v[0]->infos().at(id).version);
                std::set<std::string> found{password_of(*d, id)};
                for (const auto& p : old_passwords(*d, id)) found.insert(p);
                CHECK(found == passwords);
            }
        }
    }
}

TEST_CASE("Folder storage works end to end")
{
    World w;
    fs::create_directories(w.root / fs::path(u8"synced \u00e9"));
    auto storage = std::make_shared<FolderStorage>(w.root / fs::path(u8"synced \u00e9"));
    auto made = Vault::create(w.config("a"), storage, "Test", view("password"));
    const Id id = add(*made.vault, "GitHub", "one");
    made.vault->sync();
    auto b = Vault::open(w.config("b"), storage);
    b->unlock(view("password"), made.secret_key);
    CHECK(b->sync().changes.size() == 1);
    CHECK(password_of(*b, id) == "one");
    FolderStorage missing(w.root / "nope");
    CHECK(status_of([&] { missing.list(); }) == PM_ERR_OFFLINE);
}

TEST_CASE("CBOR rejects malformed input")
{
    const auto bad = [](crypto::Bytes in) {
        return status_of([&] { cbor::Reader r(in); r.skip(); r.finish(); }) == PM_ERR_CORRUPT;
    };
    CHECK(bad({}));
    CHECK(bad({0x18}));                                                       // cut off
    CHECK(bad({0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));       // huge length
    CHECK(bad({0x9A, 0xFF, 0xFF, 0xFF, 0xFF}));                               // huge array
    CHECK(bad({0x9F, 0xFF}));                                                 // unknown length
    CHECK(bad({0x62, 0xC3, 0x28}));                                           // bad UTF-8
    CHECK(bad({0x01, 0x01}));                                                 // extra data
    CHECK(bad({0xFB, 0, 0, 0, 0, 0, 0, 0, 0}));                               // floating point
    CHECK(bad(crypto::Bytes(100, 0x81)));                                     // nested too deep
    CHECK_FALSE(bad({0xA1, 0x61, 0x61, 0x82, 0x01, 0xF5}));
}
