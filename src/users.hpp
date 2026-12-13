// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <map>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "config.hpp"

namespace sha::users {

struct User {
    std::string id;              // stable identifier inside the namespace
    std::string username;        // display form, original case
    std::string username_lower;  // lookup key
    std::string password_hash;
    std::string email;
    bool email_verified = false;
    bool disabled = false;
    std::vector<std::string> groups;
};

class UserSourceError : public std::runtime_error {
   public:
    using std::runtime_error::runtime_error;
};

// Usernames compare case-insensitively (ASCII folding); display keeps the
// original spelling.
std::string lowercase_ascii(std::string_view value);

class UserSource {
   public:
    virtual ~UserSource() = default;

    // `username_lower` is lowercased internally, so callers may pass any case.
    virtual std::optional<User> find(std::string_view username_lower) const = 0;
    virtual std::vector<User> list() const = 0;

    // File-backed sources re-parse when the mtime changes; failures keep the
    // previous data and are reported through last_error().
    virtual void reload_if_changed() {}
    virtual std::optional<std::string> last_error() const { return std::nullopt; }
};

// Builds the source for a namespace. Throws UserSourceError when the data
// cannot be loaded (missing file, bad columns, duplicate users, ...).
std::unique_ptr<UserSource> make_source(const config::Namespace& ns);

// Exposed for tests and for the CLI importer.
std::unique_ptr<UserSource> make_csv_source(const std::string& path,
                                            const std::map<std::string, std::string>& columns);
std::unique_ptr<UserSource> make_txt_source(const std::string& path);

}  // namespace sha::users
