#pragma once
#include "cbor.hpp"
#include "crypto.hpp"
#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// What a vault contains, and how it is encoded. See PLAN.md, "Vault data".
namespace pm {

using Id = std::array<std::uint8_t, 16>;
Id random_id();
std::string to_hex(const Id& id);
std::optional<Id> id_from_hex(std::string_view s);

enum class State : std::uint8_t { Active = 0, Deleted = 1, Erased = 2 };

// The order decides which version wins a merge, the same way on every device.
struct Version {
    std::int64_t modified = 0; // UTC, milliseconds
    Id by{};
    State state = State::Active;
    auto operator<=>(const Version&) const = default;
    bool same_edit(const Version& o) const { return modified == o.modified && by == o.by; }
};

// Map items written by a newer app version. Kept as they are, so saving doesn't lose them.
struct Unknown {
    std::string key;
    SecretBytes value;
};

struct Field {
    Id id{};
    std::string kind;
    std::string label; // what the user calls it. Empty for the usual name of its kind
    bool secret = true;
    SecretBytes value;
    std::vector<Unknown> unknown;
};

// The parts of an entry that can be read once the vault is unlocked.
struct Info {
    Version version;
    std::string type, title;
    std::vector<std::string> usernames, urls, tags;
    std::vector<std::string> passkeys; // the websites (RP IDs) this entry has passkeys for
    Id category{}; // the entry of the category this is in. All zero for none
};

// Categories and templates are entries too, so that they sync and merge like the rest. A category's name is
// its title, and its `category` is the one it is inside of. A template's `category` is for what is made from it.
inline constexpr std::string_view category_type = "category", template_type = "template";
// The key of another vault, which this one opens. The entry has that vault's ID, so there is only ever one for it.
inline constexpr std::string_view vault_key_type = "vault_key";
inline bool is_item(const Info& i) { return i.type != category_type && i.type != template_type && i.type != vault_key_type; }

struct Entry {
    Info info;
    crypto::Bytes fields;  // layer 2: sealed encode_fields()
    crypto::Bytes history; // layer 2: sealed encode_history()
    std::vector<Unknown> unknown;
};

struct OldVersion {
    Info info;
    SecretBytes fields; // encode_fields()
    std::vector<Unknown> unknown;
};

inline constexpr std::size_t max_history = 10;

SecretBytes encode_fields(const std::vector<Field>& fields);
std::vector<Field> decode_fields(crypto::View in);
SecretBytes encode_history(const std::vector<OldVersion>& history);
std::vector<OldVersion> decode_history(crypto::View in);
SecretBytes encode_entry(const Entry& entry);
Entry decode_entry(crypto::View in);
inline constexpr std::size_t info_items = 10;
void write_info(cbor::Writer& w, const Info& info); // info_items map items
bool read_info(cbor::Reader& r, std::string_view key, Info& info);

// Seals and opens the layer 2 parts of one entry.
struct EntryKey {
    const SecureBuffer& key;
    Id vault, entry;
    crypto::Bytes seal(crypto::Purpose p, crypto::View plain) const;
    SecureBuffer open(crypto::Purpose p, crypto::View sealed) const;
};

// Combines two copies of an entry. The newest wins, and the other goes into its history.
Entry merge(const Entry& a, const Entry& b, const EntryKey& key);
// Puts `previous` and its history into the history of `next`, which replaces it.
void add_history(Entry& next, const Entry& previous, const EntryKey& key);

}
