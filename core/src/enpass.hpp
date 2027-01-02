#pragma once
#include "model.hpp"
#include <string>
#include <vector>

namespace pm {

struct Imported {
    Info info;
    std::vector<Field> fields;
    bool trashed = false;
};
struct ImportResult {
    std::vector<Imported> items;
    std::vector<std::string> warnings; // everything that couldn't be brought over. Never has secrets.
};

// Reads the JSON file that Enpass's desktop app exports. Throws Error(PM_ERR_CORRUPT) if it isn't one.
ImportResult read_enpass(std::string_view json);

// Whether two entries look like the same login: same title, usernames and websites.
bool looks_same(const Info& a, const Info& b);

}
