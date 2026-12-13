// SPDX-License-Identifier: GPL-3.0-or-later
#include "policy.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <stdexcept>
#include <utility>

namespace sha::policy {

namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool starts_with(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() &&
           value.compare(0, prefix.size(), prefix) == 0;
}

// Rejects invalid, overlong, surrogate and out-of-range UTF-8 sequences.
// Percent-decoded paths must be valid UTF-8 before they are matched.
bool valid_utf8(std::string_view value) {
    std::size_t i = 0;
    while (i < value.size()) {
        const unsigned char lead = static_cast<unsigned char>(value[i]);
        if (lead < 0x80) {
            ++i;
            continue;
        }

        std::size_t extra = 0;
        unsigned int codepoint = 0;
        if ((lead & 0xE0) == 0xC0) {
            extra = 1;
            codepoint = lead & 0x1Fu;
        } else if ((lead & 0xF0) == 0xE0) {
            extra = 2;
            codepoint = lead & 0x0Fu;
        } else if ((lead & 0xF8) == 0xF0) {
            extra = 3;
            codepoint = lead & 0x07u;
        } else {
            return false;
        }
        if (i + extra >= value.size()) {
            return false;
        }
        for (std::size_t k = 1; k <= extra; ++k) {
            const unsigned char next = static_cast<unsigned char>(value[i + k]);
            if ((next & 0xC0) != 0x80) {
                return false;
            }
            codepoint = (codepoint << 6) | (next & 0x3Fu);
        }

        if (extra == 1 && codepoint < 0x80) {
            return false;
        }
        if (extra == 2 && codepoint < 0x800) {
            return false;
        }
        if (extra == 3 && codepoint < 0x10000) {
            return false;
        }
        if (codepoint > 0x10FFFF) {
            return false;
        }
        if (codepoint >= 0xD800 && codepoint <= 0xDFFF) {
            return false;
        }
        i += extra + 1;
    }
    return true;
}

bool matches(std::string_view rule_path, std::string_view request_path) {
    if (rule_path == "/") {
        return true;
    }
    if (request_path == rule_path) {
        return true;
    }
    if (rule_path.back() == '/') {
        return request_path.size() > rule_path.size() &&
               starts_with(request_path, rule_path);
    }
    return request_path.size() > rule_path.size() &&
           starts_with(request_path, rule_path) &&
           request_path[rule_path.size()] == '/';
}

std::string percent_decode(std::string_view raw) {
    std::string decoded;
    decoded.reserve(raw.size());

    for (std::size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c != '%') {
            decoded.push_back(c);
            continue;
        }
        if (i + 2 >= raw.size()) {
            throw std::invalid_argument("invalid percent escape in path");
        }
        const int high = hex_value(raw[i + 1]);
        const int low = hex_value(raw[i + 2]);
        if (high < 0 || low < 0) {
            throw std::invalid_argument("invalid percent escape in path");
        }
        decoded.push_back(static_cast<char>((high << 4) | low));
        i += 2;
    }

    return decoded;
}

bool is_ancestor(std::string_view ancestor, std::string_view path) {
    if (ancestor == path) {
        return false;
    }
    return matches(ancestor, path);
}

}  // namespace

std::string normalize_path(std::string_view raw) {
    const std::size_t cut = raw.find_first_of("?#");
    if (cut != std::string_view::npos) {
        raw = raw.substr(0, cut);
    }

    const std::string decoded = percent_decode(raw);
    if (decoded.find('\0') != std::string::npos) {
        throw std::invalid_argument("NUL byte in path");
    }
    if (!valid_utf8(decoded)) {
        throw std::invalid_argument("path is not valid UTF-8");
    }
    if (decoded.empty()) {
        return "/";
    }
    if (decoded.front() != '/') {
        throw std::invalid_argument("path must be absolute");
    }

    std::vector<std::string_view> segments;
    std::size_t start = 1;
    for (std::size_t i = 1; i <= decoded.size(); ++i) {
        if (i != decoded.size() && decoded[i] != '/') {
            continue;
        }
        const std::string_view segment(decoded.data() + start, i - start);
        if (segment.empty() || segment == ".") {
            // collapse empty segments and current directory
        } else if (segment == "..") {
            if (segments.empty()) {
                throw std::invalid_argument("path escapes root");
            }
            segments.pop_back();
        } else {
            segments.push_back(segment);
        }
        start = i + 1;
    }

    std::string normalized;
    for (const auto segment : segments) {
        normalized.push_back('/');
        normalized.append(segment);
    }
    if (normalized.empty()) {
        return "/";
    }
    // Preserve a meaningful trailing slash so that "/admin" (the subtree plus
    // itself) and "/admin/" (strict descendants) stay distinguishable.
    if (decoded.back() == '/') {
        normalized.push_back('/');
    }
    return normalized;
}

Policy build(int default_threshold, std::vector<Rule> rules) {
    if (default_threshold < 0) {
        throw std::invalid_argument("default threshold must be >= 0");
    }

    for (Rule& rule : rules) {
        if (rule.path.find_first_of("?#") != std::string::npos) {
            throw std::invalid_argument("policy path must not contain query or fragment: " +
                                        rule.path);
        }
        rule.path = normalize_path(rule.path);
        if (rule.threshold.has_value() && *rule.threshold < 0) {
            throw std::invalid_argument("threshold must be >= 0: " + rule.path);
        }
    }

    for (std::size_t i = 0; i < rules.size(); ++i) {
        for (std::size_t j = i + 1; j < rules.size(); ++j) {
            if (rules[i].path == rules[j].path) {
                throw std::invalid_argument("duplicate policy path: " + rules[i].path);
            }
        }
    }

    std::sort(rules.begin(), rules.end(), [](const Rule& left, const Rule& right) {
        if (left.path.size() != right.path.size()) {
            return left.path.size() > right.path.size();
        }
        return left.path < right.path;
    });

    for (std::size_t i = 0; i < rules.size(); ++i) {
        const Rule& rule = rules[i];
        if (!rule.threshold.has_value()) {
            continue;
        }

        int parent = default_threshold;
        for (std::size_t j = 0; j < rules.size(); ++j) {
            if (i == j || !rules[j].threshold.has_value()) {
                continue;
            }
            if (is_ancestor(rules[j].path, rule.path)) {
                parent = *rules[j].threshold;
                break;
            }
        }

        if (*rule.threshold < parent && !rule.allow_relax) {
            throw std::invalid_argument(
                "policy path " + rule.path + " lowers the threshold from " +
                std::to_string(parent) + " to " + std::to_string(*rule.threshold) +
                " without [[policy.paths::allow_relax]]");
        }
    }

    Policy policy;
    policy.default_threshold = default_threshold;
    policy.rules = std::move(rules);
    return policy;
}

Evaluation evaluate(const Policy& policy,
                    std::string_view raw_path,
                    int score,
                    const std::vector<std::string>& groups,
                    std::string_view username,
                    bool enforce_threshold) {
    const std::string path = normalize_path(raw_path);

    const Rule* threshold_rule = nullptr;
    const Rule* groups_rule = nullptr;
    const Rule* users_rule = nullptr;

    for (const Rule& rule : policy.rules) {
        if (!matches(rule.path, path)) {
            continue;
        }
        if (threshold_rule == nullptr && rule.threshold.has_value()) {
            threshold_rule = &rule;
        }
        if (groups_rule == nullptr && rule.allow_groups.has_value()) {
            groups_rule = &rule;
        }
        if (users_rule == nullptr && rule.allow_users.has_value()) {
            users_rule = &rule;
        }
        if (threshold_rule != nullptr && groups_rule != nullptr &&
            users_rule != nullptr) {
            break;
        }
    }

    const int required =
        threshold_rule != nullptr ? *threshold_rule->threshold : policy.default_threshold;

    const std::vector<std::string>* allowed_groups =
        groups_rule != nullptr ? &*groups_rule->allow_groups : nullptr;
    const std::vector<std::string>* allowed_users =
        users_rule != nullptr ? &*users_rule->allow_users : nullptr;

    const bool has_group_restriction =
        allowed_groups != nullptr && !allowed_groups->empty();
    const bool has_user_restriction =
        allowed_users != nullptr && !allowed_users->empty();

    if (has_group_restriction || has_user_restriction) {
        bool allowed = false;
        if (has_group_restriction) {
            for (const std::string& group : *allowed_groups) {
                if (std::find(groups.begin(), groups.end(), group) != groups.end()) {
                    allowed = true;
                    break;
                }
            }
        }
        if (!allowed && has_user_restriction) {
            for (const std::string& user : *allowed_users) {
                if (user.size() == username.size() &&
                    std::equal(user.begin(), user.end(), username.begin(),
                               [](char left, char right) {
                                   return std::tolower(static_cast<unsigned char>(left)) ==
                                          std::tolower(static_cast<unsigned char>(right));
                               })) {
                    allowed = true;
                    break;
                }
            }
        }
        if (!allowed) {
            return {Outcome::AclDenied, required};
        }
    }

    if (enforce_threshold && score < required) {
        return {Outcome::ScoreTooLow, required};
    }

    return {Outcome::Allow, required};
}

}  // namespace sha::policy
