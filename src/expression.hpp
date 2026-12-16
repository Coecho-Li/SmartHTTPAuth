// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string_view>

#include "json.hpp"

// A CEL subset for external_oauth site matching. It supports the claim checks
// that make sense for an OAuth identity:
//
//   literals: true, false, null, numbers, "strings", [lists]
//   operators: ! - * / % + - < <= > >= == != in && || ?:
//   access: claim, claim.field, list[index], map["key"]
//   functions: size(x), has(claim.path)
//   methods: s.contains(x), s.startsWith(x), s.endsWith(x), s.matches(re),
//            list.exists(v, pred), all(v, pred), exists_one(v, pred),
//            map(v, expr), filter(v, pred), size()
//
// Examples:
//
//   email_verified
//   role == "admin"
//   groups.contains("staff")
//   email.endsWith("@example.com")
//   "ops" in groups
//   !(role == "guest") && email_verified
//   groups.exists(g, g.startsWith("team-"))
//
// The language is not fully CEL: timestamps, durations, bytes, protobuf
// messages and custom functions are not implemented. Missing claims are null:
// they compare unequal to everything but null and are false in boolean
// position. `in` and `contains` never raise on mismatched types; arithmetic on
// non-numbers yields null.
namespace sha::expression {

// Throws std::invalid_argument with a position when the expression is invalid.
void validate(std::string_view expression);

// Throws std::invalid_argument when the expression is invalid; returns false
// when the claims do not satisfy it.
bool evaluate(std::string_view expression, const json::Value& claims);

}  // namespace sha::expression
