// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string_view>

#include "json.hpp"

// A deliberately small CEL subset for external_oauth site matching. It covers
// the claim checks that make sense for an OAuth identity:
//
//   email_verified
//   role == "admin"
//   groups.contains("staff")
//   email.endsWith("@example.com")
//   "ops" in groups
//   !(role == "guest") && email_verified
//
// Only top-level claims are addressable. Missing claims are null: they compare
// unequal to everything and are false in boolean position.
namespace sha::expression {

// Throws std::invalid_argument with a position when the expression is invalid.
void validate(std::string_view expression);

// Throws std::invalid_argument when the expression is invalid; returns false
// when the claims do not satisfy it.
bool evaluate(std::string_view expression, const json::Value& claims);

}  // namespace sha::expression
