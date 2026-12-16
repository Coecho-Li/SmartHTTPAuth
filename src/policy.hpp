// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sha::policy {

struct Rule {
    std::string path;
    std::optional<int> threshold;
    std::optional<std::vector<std::string>> allow_groups;
    std::optional<std::vector<std::string>> allow_users;
    bool allow_relax = false;
};

struct Policy {
    int default_threshold = 0;
    std::vector<Rule> rules;  // sorted by path length (desc) after build()
};

// Builds a validated policy. Throws std::invalid_argument on invalid rules.
Policy build(int default_threshold, std::vector<Rule> rules);

enum class Outcome {
    Allow,
    ScoreTooLow,
    AclDenied,
};

struct Evaluation {
    Outcome outcome;
    int required_threshold;
};

// Normalizes a request path: strips query/fragment, percent-decodes,
// collapses slashes, resolves dot segments. Throws on invalid input.
std::string normalize_path(std::string_view raw);

// Evaluates score and ACL for a request path. `enforce_threshold` is false
// for basic sites, where points are not part of the model but ACLs still
// apply. Throws if the path is invalid.
Evaluation evaluate(const Policy& policy,
                    std::string_view raw_path,
                    int score,
                    const std::vector<std::string>& groups,
                    std::string_view username,
                    bool enforce_threshold = true);

}  // namespace sha::policy
