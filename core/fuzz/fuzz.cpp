// Feeds random data to everything that reads files or text from outside. The first byte picks a reader.
#include "enpass.hpp"
#include "error.hpp"
#include "model.hpp"
#include "otp.hpp"
#include "passkey.hpp"
#include "search.hpp"
#include "secret_key.hpp"
#include "vault.hpp"

#include <filesystem>
#include <map>

namespace pm {

struct FuzzStorage : Storage {
    std::map<std::string, crypto::Bytes> files;
    std::vector<FileInfo> list() override { return {}; }
    crypto::Bytes read(const std::string& p) override
    {
        if (!files.contains(p)) throw Error(PM_ERR_NOT_FOUND);
        return files.at(p);
    }
    void write(const std::string& p, crypto::View d) override { files[p].assign(d.begin(), d.end()); }
    void remove(const std::string& p) override { files.erase(p); }
};

// Reaches the readers for whole files.
struct FuzzAccess {
    static constexpr std::size_t entry_prefix_size = 8 + 16 * 4; // as in vault.cpp
    std::filesystem::path root = std::filesystem::temp_directory_path() / ("pmfuzz-" + to_hex(random_id()));
    std::unique_ptr<Vault> vault;
    Id entry{}, device{};
    crypto::Bytes prefix; // of a real entry file

    FuzzAccess()
    {
        const std::string_view password = "password";
        vault = std::move(Vault::create({root / "data", root / "cache", [] { return std::int64_t{1}; }}, std::make_shared<FuzzStorage>(), "Fuzz",
                                        {reinterpret_cast<const std::uint8_t*>(password.data()), password.size()}).vault);
        device = vault->device_id_;
        Entry e;
        e.info.type = "login";
        const auto file = vault->encode_file(entry, e);
        prefix.assign(file.begin(), file.begin() + entry_prefix_size);
        // Throws if these wouldn't get past the first checks, as then nothing would be tested.
        this->file(file);
        const auto body = encode_entry(e);
        crypto::Bytes plain{0, 0, static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
        plain.insert(plain.end(), body.begin(), body.end());
        contents(plain);
    }
    ~FuzzAccess() { vault.reset(); std::error_code e; std::filesystem::remove_all(root, e); }

    static void meta(crypto::View in)
    {
        Vault::Meta m;
        const Id id = Vault::parse_meta(in, m);
        // What was read must write back the same.
        const auto again = Vault::meta_prefix(id, m);
        if (in.size() < again.size() || !std::equal(again.begin(), again.end(), in.begin())) __builtin_trap();
    }
    void file(crypto::View in) { vault->decode_file(in, entry, device); }
    void contents(crypto::View in) // as if someone with the key wrote it
    {
        auto f = prefix;
        const auto sealed = crypto::seal(vault->key_, crypto::Purpose::Entry, prefix, in);
        f.insert(f.end(), sealed.begin(), sealed.end());
        vault->decode_file(f, entry, device);
    }
};

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    static pm::FuzzAccess fuzz;
    if (size == 0)
        return 0;
    const pm::crypto::View in(data + 1, size - 1);
    const std::string_view text(reinterpret_cast<const char*>(in.data()), in.size());
    try {
        switch (data[0] % 11) {
        case 0: pm::encode_entry(pm::decode_entry(in)); break;
        case 1: pm::encode_fields(pm::decode_fields(in)); break;
        case 2: pm::encode_history(pm::decode_history(in)); break;
        case 3: { // what we write must read back the same
            const auto once = pm::format_otp(pm::parse_otp(text));
            if (pm::format_otp(pm::parse_otp({reinterpret_cast<const char*>(once.data()), once.size()})) != once) __builtin_trap();
            break;
        }
        case 8: pm::FuzzAccess::meta(in); break;
        case 9: fuzz.file(in); break;
        case 10: fuzz.contents(in); break;
        case 4: pm::parse_secret_key(text); break;
        case 7:
            pm::rp_id_allowed(text, "example.com");
            pm::rp_id_allowed(text, "example.com", true);
            pm::encode_passkey(pm::decode_passkey(in));
            break;
        case 6: pm::read_enpass(text); break;
        case 5:
            if (pm::valid_utf8(text)) {
                pm::url_matches("https://github.com", text);
                pm::search_score(text, {{}, "login", "GitHub", {"adam"}, {"https://github.com"}, {}, {}});
            }
            break;
        }
    } catch (const pm::Error&) {
    }
    return 0;
}
