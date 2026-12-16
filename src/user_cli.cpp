// SPDX-License-Identifier: GPL-3.0-or-later
#include "user_cli.hpp"

#include "cli.hpp"
#include "config.hpp"
#include "crypto.hpp"
#include "store_users.hpp"
#include "time_util.hpp"
#include "users.hpp"

#include <cstdio>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace sha {

namespace {

int fail(const std::string& message) {
    std::fprintf(stderr, "error: %s\n", message.c_str());
    return 1;
}

int usage_error(const std::string& message) {
    std::fprintf(stderr, "error: %s\n", message.c_str());
    return 2;
}

struct Opened {
    config::Config config;
    const config::Namespace* ns = nullptr;
    std::unique_ptr<store::SqlUserStore> store;
};

// Loads the configuration and opens the writable namespace selected with
// --namespace. Prints the error and returns nullopt on failure.
std::optional<Opened> open_namespace(const Options& options) {
    if (options.namespace_name.empty()) {
        usage_error("--namespace is required");
        return std::nullopt;
    }

    Opened opened;
    try {
        opened.config = config::load_config(options.config);
    } catch (const config::ConfigError& error) {
        std::fprintf(stderr, "configuration is invalid (%s):\n", options.config.c_str());
        for (const auto& message : error.messages()) {
            std::fprintf(stderr, "  - %s\n", message.c_str());
        }
        return std::nullopt;
    } catch (const std::exception& error) {
        fail(error.what());
        return std::nullopt;
    }

    opened.ns = opened.config.find_namespace(options.namespace_name);
    if (opened.ns == nullptr) {
        fail("unknown namespace " + options.namespace_name);
        return std::nullopt;
    }

    switch (opened.ns->store) {
        case config::Store::Sqlite:
        case config::Store::Mysql:
        case config::Store::Postgres:
            break;
        case config::Store::Csv:
        case config::Store::Txt:
        case config::Store::Inline:
            fail("namespace " + opened.ns->name + " is not an editable SQL store");
            return std::nullopt;
    }

    try {
        opened.store = store::open_user_store(*opened.ns);
    } catch (const std::exception& error) {
        fail(error.what());
        return std::nullopt;
    }
    return opened;
}

std::optional<std::string> read_password() {
    std::string password;
    if (!std::getline(std::cin, password)) {
        return std::nullopt;
    }
    if (!password.empty() && password.back() == '\r') {
        password.pop_back();
    }
    return password;
}

std::string join(const std::vector<std::string>& values, char separator) {
    std::string out;
    for (const std::string& value : values) {
        if (!out.empty()) {
            out.push_back(separator);
        }
        out += value;
    }
    return out;
}

int user_add(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    if (options.username.empty()) {
        return usage_error("--username is required");
    }

    const auto password = read_password();
    if (!password.has_value()) {
        return usage_error("read the password from stdin");
    }
    if (static_cast<int>(password->size()) < opened->ns->password_min_length) {
        return fail("password must be at least " +
                    std::to_string(opened->ns->password_min_length) + " characters");
    }

    users::User user;
    user.id = "u-" + crypto::random_token(9);
    user.username = options.username;
    user.username_lower = users::lowercase_ascii(options.username);
    user.password_hash = crypto::hash_password(*password);
    user.groups = options.groups;

    try {
        if (!opened->store->create_user(user.id, user.username, user.password_hash, user.groups,
                                        now_ms())) {
            return fail("user " + user.username_lower + " already exists");
        }
    } catch (const std::exception& error) {
        return fail(error.what());
    }

    std::printf("created user %s (id %s)\n", user.username_lower.c_str(), user.id.c_str());
    return 0;
}

int user_passwd(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    if (options.username.empty()) {
        return usage_error("--username is required");
    }

    const auto password = read_password();
    if (!password.has_value()) {
        return usage_error("read the password from stdin");
    }
    if (static_cast<int>(password->size()) < opened->ns->password_min_length) {
        return fail("password must be at least " +
                    std::to_string(opened->ns->password_min_length) + " characters");
    }

    try {
        if (!opened->store->set_password(options.username, crypto::hash_password(*password),
                                         now_ms())) {
            return fail("user " + users::lowercase_ascii(options.username) + " does not exist");
        }
    } catch (const std::exception& error) {
        return fail(error.what());
    }

    std::printf("password updated for %s\n",
                users::lowercase_ascii(options.username).c_str());
    return 0;
}

int user_reset_totp(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    if (options.username.empty()) {
        return usage_error("--username is required");
    }
    const auto user = opened->store->find(options.username);
    if (!user.has_value()) {
        return fail("user " + users::lowercase_ascii(options.username) + " does not exist");
    }
    opened->store->delete_totp(user->id);
    std::printf("reset TOTP for %s\n", user->username_lower.c_str());
    return 0;
}

int user_import(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    if (options.from_namespace.empty()) {
        return usage_error("--from-namespace is required");
    }
    const config::Namespace* source_ns = opened->config.find_namespace(options.from_namespace);
    if (source_ns == nullptr) {
        return fail("unknown namespace " + options.from_namespace);
    }
    if (source_ns->name == opened->ns->name) {
        return fail("the source and target namespaces are the same");
    }
    if (source_ns->type == config::NamespaceType::External) {
        return fail("namespace " + source_ns->name + " has no local users to import");
    }

    std::unique_ptr<users::UserSource> source;
    try {
        source = users::make_source(*source_ns);
    } catch (const std::exception& error) {
        return fail(error.what());
    }

    const std::int64_t now = now_ms();
    std::size_t created = 0;
    std::size_t updated = 0;
    std::size_t skipped = 0;
    std::size_t unsupported = 0;
    for (const users::User& user : source->list()) {
        if (!crypto::is_supported_hash(user.password_hash)) {
            ++unsupported;
        }
        try {
            const bool exists = opened->store->find(user.username_lower).has_value();
            if (exists && !options.force) {
                ++skipped;
                continue;
            }
            if (!exists) {
                if (!opened->store->create_user("u-" + crypto::random_token(9), user.username,
                                                user.password_hash, user.groups, now)) {
                    ++skipped;
                    continue;
                }
                ++created;
            } else {
                opened->store->set_password(user.username_lower, user.password_hash, now);
                opened->store->set_groups(user.username_lower, user.groups);
                ++updated;
            }
            if (!user.email.empty()) {
                opened->store->set_email(user.username_lower, user.email, user.email_verified,
                                         now);
            }
            if (user.disabled) {
                opened->store->set_disabled(user.username_lower, true, now);
            }
        } catch (const std::exception& error) {
            return fail("importing " + user.username_lower + ": " + error.what());
        }
    }

    std::printf("imported %zu, updated %zu, skipped %zu\n", created, updated, skipped);
    if (unsupported != 0) {
        std::fprintf(stderr,
                     "warning: %zu imported hash(es) are not Argon2; those users cannot sign in "
                     "until their password is set again\n",
                     unsupported);
    }
    return 0;
}

int user_list(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }

    try {
        const std::vector<users::User> users = opened->store->list();
        for (const users::User& user : users) {
            std::printf("%-24s %-4s %s\n", user.username.c_str(),
                        user.disabled ? "off" : "on", join(user.groups, ',').c_str());
        }
        std::printf("%zu user(s)\n", users.size());
    } catch (const std::exception& error) {
        return fail(error.what());
    }
    return 0;
}

int user_set_disabled(const Options& options, bool disabled) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    if (options.username.empty()) {
        return usage_error("--username is required");
    }

    try {
        if (!opened->store->set_disabled(options.username, disabled, now_ms())) {
            return fail("user " + users::lowercase_ascii(options.username) + " does not exist");
        }
    } catch (const std::exception& error) {
        return fail(error.what());
    }

    std::printf("%s %s\n", disabled ? "disabled" : "enabled",
                users::lowercase_ascii(options.username).c_str());
    return 0;
}

int user_set_email(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    if (options.username.empty()) {
        return usage_error("--username is required");
    }
    if (options.email.empty()) {
        return usage_error("--email is required");
    }
    // Not a full RFC 5322 parser: reject the mistakes an operator actually
    // makes (spaces, missing domain, header injection) and leave the rest.
    bool valid = options.email.size() <= 254;
    std::size_t at = std::string::npos;
    for (std::size_t i = 0; valid && i < options.email.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(options.email[i]);
        if (c <= 0x20 || c == 0x7f || c == '<' || c == '>' || c == ',' || c == ';') {
            valid = false;
        } else if (c == '@') {
            if (at != std::string::npos) {
                valid = false;
            }
            at = i;
        }
    }
    if (!valid || at == std::string::npos || at == 0 || at + 1 >= options.email.size() ||
        options.email.find('.', at) == std::string::npos) {
        return fail("invalid e-mail address: " + options.email);
    }

    try {
        if (!opened->store->set_email(options.username, options.email,
                                      !options.email_unverified, now_ms())) {
            return fail("user " + users::lowercase_ascii(options.username) + " does not exist");
        }
    } catch (const std::exception& error) {
        return fail(error.what());
    }

    std::printf("mailbox for %s set to %s (%s)\n",
                users::lowercase_ascii(options.username).c_str(), options.email.c_str(),
                options.email_unverified ? "unverified" : "verified");
    return 0;
}

}  // namespace

int run_user_command(const Options& options) {
    const std::string& subcommand = options.subcommand;
    if (subcommand == "add") {
        return user_add(options);
    }
    if (subcommand == "passwd") {
        return user_passwd(options);
    }
    if (subcommand == "email") {
        return user_set_email(options);
    }
    if (subcommand == "list") {
        return user_list(options);
    }
    if (subcommand == "disable") {
        return user_set_disabled(options, true);
    }
    if (subcommand == "import") {
        return user_import(options);
    }
    if (subcommand == "reset-totp") {
        return user_reset_totp(options);
    }
    if (subcommand == "enable") {
        return user_set_disabled(options, false);
    }
    return usage_error("unknown user subcommand: " + subcommand);
}

int run_init_db(const Options& options) {
    const auto opened = open_namespace(options);
    if (!opened) {
        return 1;
    }
    std::printf("initialized namespace %s (%s)\n", opened->ns->name.c_str(),
                std::string(config::to_string(opened->ns->store)).c_str());
    return 0;
}

}  // namespace sha
