#pragma once
#include "model.hpp"
#include <string>
#include <string_view>

namespace pm {

// Lower case for Latin, Greek and Cyrillic letters, so searching ignores case.
std::string fold_case(std::string_view utf8);

// How well an entry matches a search. 0 means it doesn't: every word of the query has to match.
int search_score(std::string_view query, const Info& info);

// Whether an entry saved for `saved` may be filled in at `page`. Strict on purpose: the same host (apart
// from a leading "www."), the same port, and never a page without HTTPS for a login saved with it.
bool url_matches(std::string_view saved, std::string_view page);

}
