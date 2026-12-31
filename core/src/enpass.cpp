#include "enpass.hpp"
#include "error.hpp"
#include "otp.hpp"
#include "search.hpp"

#include <algorithm>
#include <map>
#include <nlohmann/json.hpp>

namespace pm {
namespace {

// Wipes its memory, as the export is full of passwords.
using WipedString = std::basic_string<char, std::char_traits<char>, WipingAllocator<char>>;
using Json = nlohmann::basic_json<std::map, std::vector, WipedString, bool, std::int64_t, std::uint64_t, double, WipingAllocator>;

std::string_view text(const Json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string())
        return {};
    return it->get_ref<const WipedString&>();
}

// Enpass has used both true/false and 1/0.
bool flag(const Json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end())
        return false;
    return it->is_boolean() ? it->get<bool>() : it->is_number_integer() && it->get<std::int64_t>() != 0;
}

const Json* list(const Json& object, const char* key)
{
    const auto it = object.find(key);
    return it != object.end() && it->is_array() ? &*it : nullptr;
}

std::string_view trim(std::string_view s)
{
    const auto first = s.find_first_not_of(" \t\r\n");
    return first == s.npos ? std::string_view() : s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

void add_unique(std::vector<std::string>& items, std::string_view s)
{
    if (s = trim(s); !s.empty() && std::ranges::find(items, s) == items.end())
        items.emplace_back(s);
}

std::string entry_type(std::string_view category)
{
    if (category.empty() || category == "login" || category == "password") return "login";
    if (category == "creditcard") return "card";
    return std::string(category);
}

Field field(std::string kind, bool secret, std::string_view value)
{
    Field f;
    f.id = random_id();
    f.kind = std::move(kind);
    f.secret = secret;
    f.value.assign(value.begin(), value.end());
    return f;
}

}

bool looks_same(const Info& a, const Info& b)
{
    const auto key = [](std::vector<std::string> items) {
        for (auto& i : items)
            i = fold_case(i);
        std::ranges::sort(items);
        return items;
    };
    return fold_case(a.title) == fold_case(b.title) && key(a.usernames) == key(b.usernames) && key(a.urls) == key(b.urls);
}

ImportResult read_enpass(std::string_view json)
{
    if (json.starts_with("\xEF\xBB\xBF"))
        json.remove_prefix(3);
    // Stops deeply nested input from using up the stack.
    const Json::parser_callback_t limit = [](int depth, Json::parse_event_t, Json&) {
        if (depth > 32)
            throw Error(PM_ERR_CORRUPT);
        return true;
    };
    const Json root = Json::parse(json, limit, false);
    const Json* items = root.is_object() ? list(root, "items") : nullptr;
    if (!items)
        throw Error(PM_ERR_CORRUPT);

    std::map<std::string, std::string, std::less<>> folders;
    if (const Json* all = list(root, "folders"))
        for (const auto& f : *all)
            if (f.is_object())
                folders.emplace(text(f, "uuid"), trim(text(f, "title")));

    ImportResult out;
    bool had_history = false;
    for (const auto& item : *items) {
        if (!item.is_object()) {
            out.warnings.push_back("An item could not be read.");
            continue;
        }
        Imported entry;
        Info& info = entry.info;
        info.title = trim(text(item, "title"));
        info.type = entry_type(text(item, "category"));
        entry.trashed = flag(item, "trashed");
        const std::string name = info.title.empty() ? "(no title)" : info.title;

        if (const Json* ids = list(item, "folders"))
            for (const auto& id : *ids)
                if (id.is_string())
                    if (const auto f = folders.find(std::string_view(id.get_ref<const WipedString&>())); f != folders.end())
                        add_unique(info.tags, f->second);
        if (flag(item, "favorite"))
            add_unique(info.tags, "Favorite");

        if (const Json* fields = list(item, "fields")) {
            for (const auto& f : *fields) {
                if (!f.is_object() || flag(f, "deleted"))
                    continue;
                had_history = had_history || (list(f, "history") && !list(f, "history")->empty());
                const auto type = text(f, "type"), value = text(f, "value"), label = trim(text(f, "label"));
                if (type == "section" || trim(value).empty())
                    continue;
                // Several fields of one kind keep their own label, so that none is mistaken for another.
                const bool has_password = std::ranges::any_of(entry.fields, [](const Field& x) { return x.kind == "password"; });
                if (type == "username" || type == "email") {
                    add_unique(info.usernames, value);
                } else if (type == "url") {
                    add_unique(info.urls, value);
                } else if (type == "password" && !has_password) {
                    entry.fields.push_back(field("password", true, value));
                } else if (type == "totp") {
                    try {
                        const auto uri = format_otp(parse_otp(trim(value)));
                        entry.fields.push_back(field("otp", true, {reinterpret_cast<const char*>(uri.data()), uri.size()}));
                    } catch (const Error&) {
                        entry.fields.push_back(field("2FA setup key", true, value));
                        out.warnings.push_back(name + ": the 2FA setup key isn't valid, so it was kept as plain text.");
                    }
                } else {
                    const std::string_view kind = !label.empty() ? label : !type.empty() ? type : "text";
                    // Never under a name that this app treats in a special way.
                    const bool reserved = kind == "password" || kind == "otp" || kind == "note" || kind == "recovery_codes";
                    entry.fields.push_back(field(std::string(kind) + (reserved ? " (Enpass)" : ""),
                                                 flag(f, "sensitive") || type == "password" || type == "pin", value));
                }
            }
        }
        if (const auto note = text(item, "note"); !trim(note).empty())
            entry.fields.push_back(field("note", false, note));
        if (const Json* files = list(item, "attachments"); files && !files->empty())
            out.warnings.push_back(name + ": " + std::to_string(files->size()) + " attachment(s) not imported.");
        out.items.push_back(std::move(entry));
    }
    if (had_history)
        out.warnings.push_back("Older passwords that Enpass kept for its fields are not imported.");
    return out;
}

}
