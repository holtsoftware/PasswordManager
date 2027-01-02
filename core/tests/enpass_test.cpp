#include "enpass.hpp"
#include "error.hpp"

#include <algorithm>
#include <catch2/catch_test_macros.hpp>

using namespace pm;

// Made-up data in the layout of an Enpass export.
static const char* const sample = R"({
  "folders": [{"title": "Work", "uuid": "f1", "parent_uuid": ""}],
  "items": [
    {"title": "GitHub", "category": "login", "favorite": 1, "trashed": 0, "folders": ["f1", "gone"], "note": "Line 1\nLine 2",
     "attachments": [{"name": "a.png", "data": "AAAA"}],
     "fields": [
       {"label": "Username", "type": "username", "value": "adam", "sensitive": 0, "deleted": 0},
       {"label": "E-mail", "type": "email", "value": "adam@example.com"},
       {"label": "Password", "type": "password", "value": " p\u00e4ss ", "sensitive": 1, "history": [{"value": "SECRETOLD"}]},
       {"label": "Second password", "type": "password", "value": "other", "sensitive": 1},
       {"label": "Website", "type": "url", "value": "https://github.com"},
       {"label": "Phone", "type": "phone", "value": ""},
       {"label": "ADDITIONAL", "type": "section", "value": ""},
       {"label": "Code", "type": "totp", "value": "JBSW Y3DP EHPK 3PXP"},
       {"label": "otp", "type": "text", "value": "just text"},
       {"label": "Removed", "type": "text", "value": "x", "deleted": 1}]},
    {"title": "Card", "category": "creditcard", "fields": [{"label": "Number", "type": "ccNumber", "value": "4111", "sensitive": 1}]},
    {"title": "Broken", "trashed": 1, "fields": [{"label": "Code", "type": "totp", "value": "SECRET not valid!"}]}
  ]})";

// By its label, or its kind if it has none.
static std::string value(const Imported& e, std::string_view name)
{
    const auto f = std::ranges::find_if(e.fields, [&](const Field& x) { return (x.label.empty() ? x.kind : x.label) == name; });
    return f == e.fields.end() ? "(missing)" : std::string(f->value.begin(), f->value.end());
}

TEST_CASE("An Enpass export is read completely, and what's left out is reported")
{
    const auto r = read_enpass(sample);
    REQUIRE(r.items.size() == 3);
    const auto& g = r.items[0];
    CHECK(g.info.title == "GitHub");
    CHECK(g.info.type == "login");
    CHECK(g.info.usernames == std::vector<std::string>{"adam", "adam@example.com"});
    CHECK(g.info.urls == std::vector<std::string>{"https://github.com"});
    CHECK(g.info.tags == std::vector<std::string>{"Work", "Favorite"});
    CHECK(value(g, "password") == " p\xC3\xA4ss "); // spaces can be part of a password
    CHECK(value(g, "Second password") == "other");
    CHECK(value(g, "note") == "Line 1\nLine 2");
    CHECK(value(g, "otp").starts_with("otpauth://totp/?secret=JBSWY3DPEHPK3PXP&"));
    // A field that is only called "otp" isn't treated as one.
    CHECK(std::ranges::count(g.fields, "otp", &Field::kind) == 1);
    const auto named = std::ranges::find(g.fields, "otp", &Field::label);
    REQUIRE(named != g.fields.end());
    CHECK((named->kind == "text" && !named->secret && std::string(named->value.begin(), named->value.end()) == "just text"));
    CHECK(value(g, "Removed") == "(missing)");
    CHECK(g.fields.size() == 5);
    CHECK_FALSE(g.trashed);
    CHECK(r.items[1].info.type == "card");
    CHECK(r.items[1].fields.at(0).secret);
    CHECK(r.items[2].trashed);
    CHECK(value(r.items[2], "2FA setup key") == "SECRET not valid!");
    CHECK(r.warnings.size() == 3); // attachment, invalid key, old passwords
    for (const auto& w : r.warnings)
        CHECK(w.find("SECRET") == w.npos);
}

TEST_CASE("Files that aren't an Enpass export are rejected")
{
    const std::string deep = "{\"items\":" + std::string(100'000, '[') + std::string(100'000, ']') + "}";
    for (std::string_view s : {std::string_view(""), std::string_view("[]"), std::string_view("{}"), std::string_view("{\"items\":{}}"),
                               std::string_view("{\"items\":["), std::string_view("{\"items\":[\"\xff\"]}"), std::string_view(deep)}) {
        pm_status status = PM_OK;
        try { read_enpass(s); } catch (const Error& e) { status = e.status(); }
        CHECK(status == PM_ERR_CORRUPT);
    }
    CHECK(read_enpass("\xEF\xBB\xBF{\"items\":[1,{}]}").items.size() == 1);
}

TEST_CASE("Likely duplicates are recognized")
{
    const Info a{{}, "login", "GitHub", {"adam", "b"}, {"https://github.com"}, {}, {}};
    Info b{{}, "login", "github", {"B", "Adam"}, {"https://github.com"}, {"tag"}, {}};
    CHECK(looks_same(a, b));
    b.usernames = {"eve"};
    CHECK_FALSE(looks_same(a, b));
}
