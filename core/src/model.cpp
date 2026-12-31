#include "model.hpp"
#include "error.hpp"

#include <algorithm>

namespace pm {
namespace {

using cbor::Reader;
using cbor::Writer;

Id read_id(Reader& r)
{
    const auto v = r.bytes();
    Id id;
    if (v.size() != id.size())
        throw Error(PM_ERR_CORRUPT);
    std::ranges::copy(v, id.begin());
    return id;
}

void write_list(Writer& w, const std::vector<std::string>& items)
{
    w.array(items.size());
    for (const auto& s : items)
        w.text(s);
}

std::vector<std::string> read_list(Reader& r)
{
    std::vector<std::string> out(r.array());
    for (auto& s : out)
        s = r.text();
    return out;
}

void write_unknown(Writer& w, const std::vector<Unknown>& unknown)
{
    for (const auto& u : unknown) {
        w.text(u.key);
        w.raw(u.value);
    }
}

void read_unknown(Reader& r, std::string_view key, std::vector<Unknown>& unknown)
{
    const auto raw = r.skip();
    unknown.push_back({std::string(key), SecretBytes(raw.begin(), raw.end())});
}

}

Id random_id()
{
    Id id;
    crypto::random_bytes(id);
    return id;
}

std::string to_hex(const Id& id)
{
    std::string s;
    for (auto b : id) {
        s += "0123456789abcdef"[b >> 4];
        s += "0123456789abcdef"[b & 15];
    }
    return s;
}

std::optional<Id> id_from_hex(std::string_view s)
{
    Id id{};
    if (s.size() != id.size() * 2)
        return std::nullopt;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const auto v = std::string_view("0123456789abcdef").find(s[i]);
        if (v == std::string_view::npos)
            return std::nullopt;
        id[i / 2] = static_cast<std::uint8_t>(id[i / 2] << 4 | v);
    }
    return id;
}

void write_info(Writer& w, const Info& info)
{
    w.text("modified"); w.integer(info.version.modified);
    w.text("by"); w.bytes(info.version.by);
    w.text("state"); w.integer(static_cast<int>(info.version.state));
    w.text("type"); w.text(info.type);
    w.text("title"); w.text(info.title);
    w.text("usernames"); write_list(w, info.usernames);
    w.text("urls"); write_list(w, info.urls);
    w.text("tags"); write_list(w, info.tags);
    w.text("category"); w.bytes(info.category);
    w.text("passkeys"); write_list(w, info.passkeys);
}

bool read_info(Reader& r, std::string_view key, Info& info)
{
    if (key == "modified") {
        info.version.modified = r.integer();
        // Leaves room for later edits to count up from it.
        if (info.version.modified < 0 || info.version.modified > std::int64_t{1} << 53)
            throw Error(PM_ERR_CORRUPT);
    } else if (key == "by") {
        info.version.by = read_id(r);
    } else if (key == "state") {
        const auto v = r.integer();
        if (v < 0 || v > 2)
            throw Error(PM_ERR_UNSUPPORTED_VERSION);
        info.version.state = static_cast<State>(v);
    } else if (key == "type") {
        info.type = r.text();
    } else if (key == "title") {
        info.title = r.text();
    } else if (key == "usernames") {
        info.usernames = read_list(r);
    } else if (key == "urls") {
        info.urls = read_list(r);
    } else if (key == "tags") {
        info.tags = read_list(r);
    } else if (key == "category") {
        info.category = read_id(r);
    } else if (key == "passkeys") {
        info.passkeys = read_list(r);
    } else {
        return false;
    }
    return true;
}

SecretBytes encode_fields(const std::vector<Field>& fields)
{
    Writer w;
    w.array(fields.size());
    for (const auto& f : fields) {
        w.map(5 + f.unknown.size());
        w.text("id"); w.bytes(f.id);
        w.text("kind"); w.text(f.kind);
        w.text("label"); w.text(f.label);
        w.text("secret"); w.boolean(f.secret);
        w.text("value"); w.bytes(f.value);
        write_unknown(w, f.unknown);
    }
    return w.data();
}

std::vector<Field> decode_fields(crypto::View in)
{
    Reader r(in);
    std::vector<Field> out;
    for (std::size_t n = r.array(); n > 0; --n) {
        Field f;
        for (std::size_t m = r.map(); m > 0; --m) {
            const auto key = r.text();
            if (key == "id") f.id = read_id(r);
            else if (key == "kind") f.kind = r.text();
            else if (key == "label") f.label = r.text();
            else if (key == "secret") f.secret = r.boolean();
            else if (key == "value") {
                const auto v = r.bytes();
                f.value.assign(v.begin(), v.end());
            } else read_unknown(r, key, f.unknown);
        }
        out.push_back(std::move(f));
    }
    r.finish();
    return out;
}

SecretBytes encode_history(const std::vector<OldVersion>& history)
{
    Writer w;
    w.array(history.size());
    for (const auto& v : history) {
        w.map(info_items + 1 + v.unknown.size());
        write_info(w, v.info);
        w.text("fields"); w.bytes(v.fields);
        write_unknown(w, v.unknown);
    }
    return w.data();
}

std::vector<OldVersion> decode_history(crypto::View in)
{
    Reader r(in);
    std::vector<OldVersion> out;
    for (std::size_t n = r.array(); n > 0; --n) {
        OldVersion v;
        for (std::size_t m = r.map(); m > 0; --m) {
            const auto key = r.text();
            if (read_info(r, key, v.info))
                continue;
            if (key == "fields") {
                const auto f = r.bytes();
                v.fields.assign(f.begin(), f.end());
            } else read_unknown(r, key, v.unknown);
        }
        out.push_back(std::move(v));
    }
    r.finish();
    return out;
}

SecretBytes encode_entry(const Entry& e)
{
    Writer w;
    w.map(info_items + 2 + e.unknown.size());
    write_info(w, e.info);
    w.text("fields"); w.bytes(e.fields);
    w.text("history"); w.bytes(e.history);
    write_unknown(w, e.unknown);
    return w.data();
}

Entry decode_entry(crypto::View in)
{
    Reader r(in);
    Entry e;
    for (std::size_t m = r.map(); m > 0; --m) {
        const auto key = r.text();
        if (read_info(r, key, e.info))
            continue;
        if (key == "fields") {
            const auto v = r.bytes();
            e.fields.assign(v.begin(), v.end());
        } else if (key == "history") {
            const auto v = r.bytes();
            e.history.assign(v.begin(), v.end());
        } else read_unknown(r, key, e.unknown);
    }
    r.finish();
    return e;
}

crypto::Bytes EntryKey::seal(crypto::Purpose p, crypto::View plain) const
{
    crypto::Bytes context(vault.begin(), vault.end());
    context.insert(context.end(), entry.begin(), entry.end());
    return crypto::seal(key, p, context, plain);
}

SecureBuffer EntryKey::open(crypto::Purpose p, crypto::View sealed) const
{
    crypto::Bytes context(vault.begin(), vault.end());
    context.insert(context.end(), entry.begin(), entry.end());
    return crypto::open(key, p, context, sealed);
}

void add_history(Entry& next, const Entry& previous, const EntryKey& key)
{
    if (next.info.version.state == State::Erased)
        return;
    std::vector<OldVersion> all;
    const auto add_all = [&](const Entry& e) {
        if (e.history.empty())
            return;
        for (auto& v : decode_history(key.open(crypto::Purpose::History, e.history).span()))
            all.push_back(std::move(v));
    };
    add_all(next);
    // A deleted version's contents are already in its history as the active version before it.
    if (previous.info.version.state == State::Active && !previous.info.version.same_edit(next.info.version)) {
        OldVersion old{previous.info, {}, previous.unknown};
        const auto fields = key.open(crypto::Purpose::Fields, previous.fields);
        old.fields.assign(fields.span().begin(), fields.span().end());
        all.push_back(std::move(old));
    }
    add_all(previous);

    std::ranges::stable_sort(all, [](const auto& a, const auto& b) { return a.info.version > b.info.version; });
    std::vector<OldVersion> kept;
    for (auto& v : all) {
        if (kept.size() == max_history)
            break;
        if (v.info.version.same_edit(next.info.version)
            || (!kept.empty() && kept.back().info.version.same_edit(v.info.version)))
            continue;
        kept.push_back(std::move(v));
    }
    next.history = key.seal(crypto::Purpose::History, encode_history(kept));
}

Entry merge(const Entry& a, const Entry& b, const EntryKey& key)
{
    const bool a_wins = a.info.version >= b.info.version;
    Entry winner = a_wins ? a : b;
    add_history(winner, a_wins ? b : a, key);
    return winner;
}

}
