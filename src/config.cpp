// SPDX-License-Identifier: GPL-3.0-or-later
#include "config.hpp"

#include "expression.hpp"

#include <toml++/toml.hpp>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <set>
#include <utility>

namespace sha::config {

namespace {

using Errors = std::vector<std::string>;

void add(Errors& errors, std::string message) {
    errors.push_back(std::move(message));
}

std::string join(const std::vector<std::string>& parts, std::string_view separator) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) {
            out.append(separator);
        }
        out.append(parts[i]);
    }
    return out;
}

std::optional<std::string> get_string(const toml::table& table,
                                      std::string_view key,
                                      const std::string& where,
                                      Errors& errors) {
    const toml::node* node = table.get(key);
    if (node == nullptr) {
        return std::nullopt;
    }
    if (const auto value = node->value<std::string>()) {
        return *value;
    }
    add(errors, where + "." + std::string(key) + " must be a string");
    return std::nullopt;
}

std::optional<std::string> require_string(const toml::table& table,
                                          std::string_view key,
                                          const std::string& where,
                                          Errors& errors) {
    if (table.get(key) == nullptr) {
        add(errors, where + "." + std::string(key) + " is required");
        return std::nullopt;
    }
    return get_string(table, key, where, errors);
}

std::optional<std::int64_t> get_int(const toml::table& table,
                                    std::string_view key,
                                    const std::string& where,
                                    Errors& errors) {
    const toml::node* node = table.get(key);
    if (node == nullptr) {
        return std::nullopt;
    }
    if (const auto value = node->value<std::int64_t>()) {
        return *value;
    }
    add(errors, where + "." + std::string(key) + " must be an integer");
    return std::nullopt;
}

std::optional<std::int64_t> require_int(const toml::table& table,
                                        std::string_view key,
                                        const std::string& where,
                                        Errors& errors) {
    if (table.get(key) == nullptr) {
        add(errors, where + "." + std::string(key) + " is required");
        return std::nullopt;
    }
    return get_int(table, key, where, errors);
}

std::optional<bool> get_bool(const toml::table& table,
                             std::string_view key,
                             const std::string& where,
                             Errors& errors) {
    const toml::node* node = table.get(key);
    if (node == nullptr) {
        return std::nullopt;
    }
    if (const auto value = node->value<bool>()) {
        return *value;
    }
    add(errors, where + "." + std::string(key) + " must be a boolean");
    return std::nullopt;
}

std::optional<std::vector<std::string>> get_string_array(const toml::table& table,
                                                         std::string_view key,
                                                         const std::string& where,
                                                         Errors& errors) {
    const toml::node* node = table.get(key);
    if (node == nullptr) {
        return std::nullopt;
    }
    const toml::array* array = node->as_array();
    if (array == nullptr) {
        add(errors, where + "." + std::string(key) + " must be an array of strings");
        return std::nullopt;
    }
    std::vector<std::string> values;
    values.reserve(array->size());
    for (const auto& element : *array) {
        if (const auto value = element.value<std::string>()) {
            values.push_back(*value);
        } else {
            add(errors, where + "." + std::string(key) + " must contain only strings");
            return std::nullopt;
        }
    }
    return values;
}

const toml::table* get_table(const toml::table& table,
                             std::string_view key,
                             const std::string& where,
                             Errors& errors) {
    const toml::node* node = table.get(key);
    if (node == nullptr) {
        return nullptr;
    }
    const toml::table* nested = node->as_table();
    if (nested == nullptr) {
        add(errors, where + "." + std::string(key) + " must be a table");
    }
    return nested;
}

std::optional<std::chrono::seconds> parse_duration(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }

    std::size_t end = text.size();
    std::int64_t multiplier = 1;
    if (!std::isdigit(static_cast<unsigned char>(text.back()))) {
        switch (text.back()) {
            case 's':
                multiplier = 1;
                break;
            case 'm':
                multiplier = 60;
                break;
            case 'h':
                multiplier = 60 * 60;
                break;
            case 'd':
                multiplier = 24 * 60 * 60;
                break;
            case 'w':
                multiplier = 7 * 24 * 60 * 60;
                break;
            default:
                return std::nullopt;
        }
        --end;
    }

    if (end == 0) {
        return std::nullopt;
    }

    std::int64_t value = 0;
    for (std::size_t i = 0; i < end; ++i) {
        const char c = text[i];
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            return std::nullopt;
        }
        value = value * 10 + (c - '0');
        if (value > 10'000'000) {
            return std::nullopt;
        }
    }
    if (value <= 0) {
        return std::nullopt;
    }
    return std::chrono::seconds(value * multiplier);
}

std::optional<std::chrono::seconds> get_duration(const toml::table& table,
                                                 std::string_view key,
                                                 const std::string& where,
                                                 Errors& errors) {
    const auto text = get_string(table, key, where, errors);
    if (!text.has_value()) {
        return std::nullopt;
    }
    const auto duration = parse_duration(*text);
    if (!duration.has_value()) {
        add(errors, where + "." + std::string(key) +
                        " must be a duration such as \"30s\", \"15m\", \"12h\", \"7d\" or \"2w\"");
    }
    return duration;
}

std::optional<SiteMode> parse_mode(std::string_view text) {
    if (text == "basic") {
        return SiteMode::Basic;
    }
    if (text == "mixed") {
        return SiteMode::Mixed;
    }
    if (text == "external_oauth") {
        return SiteMode::ExternalOAuth;
    }
    return std::nullopt;
}

std::optional<NamespaceType> parse_namespace_type(std::string_view text) {
    if (text == "basic") {
        return NamespaceType::Basic;
    }
    if (text == "mixed") {
        return NamespaceType::Mixed;
    }
    if (text == "external") {
        return NamespaceType::External;
    }
    return std::nullopt;
}

std::optional<Enforcement> parse_enforcement(std::string_view text) {
    if (text == "auth_request") {
        return Enforcement::AuthRequest;
    }
    if (text == "ticket") {
        return Enforcement::Ticket;
    }
    return std::nullopt;
}

std::optional<Store> parse_store(std::string_view text) {
    if (text == "sqlite") {
        return Store::Sqlite;
    }
    if (text == "mysql") {
        return Store::Mysql;
    }
    if (text == "postgres") {
        return Store::Postgres;
    }
    if (text == "csv") {
        return Store::Csv;
    }
    if (text == "txt") {
        return Store::Txt;
    }
    if (text == "inline") {
        return Store::Inline;
    }
    return std::nullopt;
}

std::optional<ProviderMode> parse_provider_mode(std::string_view text) {
    if (text == "factor") {
        return ProviderMode::Factor;
    }
    if (text == "identity") {
        return ProviderMode::Identity;
    }
    return std::nullopt;
}

void parse_server(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* server = get_table(root, "server", "server", errors);
    if (server == nullptr) {
        return;
    }
    if (auto listen = get_string(*server, "listen", "server", errors)) {
        config.server.listen = *listen;
    }
    if (const toml::node* node = server->get("admin_listen")) {
        if (const auto value = node->value<std::string>()) {
            if (value->empty()) {
                config.server.admin_listen.reset();
            } else {
                config.server.admin_listen = *value;
            }
        } else {
            add(errors, "server.admin_listen must be a string");
        }
    }
    if (auto data_dir = get_string(*server, "data_dir", "server", errors)) {
        config.server.data_dir = *data_dir;
    }
    if (auto allow = get_bool(*server, "admin_allow_remote", "server", errors)) {
        config.server.admin_allow_remote = *allow;
    }
    if (auto token = get_string(*server, "admin_token", "server", errors)) {
        config.server.admin_token = *token;
    }
    if (auto allow = get_bool(*server, "admin_allow_sensitive_changes", "server", errors)) {
        config.server.admin_allow_sensitive_changes = *allow;
    }
    if (auto trust = get_bool(*server, "trust_forwarded_headers", "server", errors)) {
        config.server.trust_forwarded_headers = *trust;
    }
    if (auto mode = get_string(*server, "forwarded_for", "server", errors)) {
        if (*mode == "first") {
            config.server.forwarded_for = ForwardedForMode::First;
        } else if (*mode == "last") {
            config.server.forwarded_for = ForwardedForMode::Last;
        } else {
            add(errors, "server.forwarded_for must be one of: first, last");
        }
    }
    if (auto require = get_bool(*server, "require_forwarded_for", "server", errors)) {
        config.server.require_forwarded_for = *require;
    }
    if (auto public_url = get_string(*server, "public_url", "server", errors)) {
        config.server.public_url = *public_url;
    }
    if (auto log_format = get_string(*server, "log_format", "server", errors)) {
        if (*log_format == "text") {
            config.server.log_format = LogFormat::Text;
        } else if (*log_format == "json") {
            config.server.log_format = LogFormat::Json;
        } else {
            add(errors, "server.log_format must be one of: text, json");
        }
    }
}

void parse_system(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* system = get_table(root, "system", "system", errors);
    if (system == nullptr) {
        return;
    }
    if (auto driver = get_string(*system, "driver", "system", errors)) {
        if (*driver == "sqlite") {
            config.system.driver = SystemStoreDriver::Sqlite;
        } else if (*driver == "mysql") {
            config.system.driver = SystemStoreDriver::Mysql;
        } else if (*driver == "postgres") {
            config.system.driver = SystemStoreDriver::Postgres;
        } else {
            add(errors, "system.driver must be one of: sqlite, mysql, postgres");
        }
    }
    if (auto dsn = get_string(*system, "dsn", "system", errors)) {
        if (dsn->empty()) {
            add(errors, "system.dsn must not be empty");
        } else {
            config.system.dsn = *dsn;
        }
    }
}

void parse_session(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* session = get_table(root, "session", "session", errors);
    if (session == nullptr) {
        return;
    }
    if (auto backend = get_string(*session, "backend", "session", errors)) {
        if (*backend == "server") {
            config.session.backend = SessionBackend::Server;
        } else if (*backend == "stateless" || *backend == "hybrid") {
            // The stateless and hybrid models are still design options. Refuse
            // them instead of silently running server-side sessions.
            add(errors, "session.backend \"" + *backend +
                            "\" is not implemented yet; only \"server\" is supported");
        } else {
            add(errors, "session.backend must be one of: server (stateless and hybrid are "
                        "not implemented yet)");
        }
    }
    if (auto idle = get_duration(*session, "idle", "session", errors)) {
        config.session.idle = *idle;
    }
    if (auto absolute = get_duration(*session, "absolute", "session", errors)) {
        config.session.absolute = *absolute;
    }
    if (auto remember = get_duration(*session, "remember", "session", errors)) {
        config.session.remember = *remember;
    }
    if (auto slide = get_duration(*session, "slide_interval", "session", errors)) {
        config.session.slide_interval = *slide;
    }
    if (auto scope = get_string(*session, "cookie_scope", "session", errors)) {
        if (*scope == "site") {
            config.session.cookie_scope = SessionCookieScope::Site;
        } else if (*scope == "namespace") {
            config.session.cookie_scope = SessionCookieScope::Namespace;
        } else {
            add(errors, "session.cookie_scope must be one of: site, namespace");
        }
    }
}

void parse_ticket(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* ticket = get_table(root, "ticket", "ticket", errors);
    if (ticket == nullptr) {
        return;
    }
    if (auto key = get_string(*ticket, "key", "ticket", errors)) {
        if (key->empty()) {
            add(errors, "ticket.key must not be empty");
        } else {
            config.ticket.key_path = *key;
        }
    }
    if (auto ttl = get_duration(*ticket, "ttl", "ticket", errors)) {
        if (ttl->count() <= 0) {
            add(errors, "ticket.ttl must be positive");
        } else {
            config.ticket.ttl = *ttl;
        }
    }
    if (auto freshness = get_duration(*ticket, "freshness", "ticket", errors)) {
        if (freshness->count() <= 0) {
            add(errors, "ticket.freshness must be positive");
        } else {
            config.ticket.freshness = *freshness;
        }
    }
}

void parse_security(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* security = get_table(root, "security", "security", errors);
    if (security == nullptr) {
        return;
    }
    if (auto length = get_int(*security, "password_min_length", "security", errors)) {
        if (*length < 1 || *length > 256) {
            add(errors, "security.password_min_length must be between 1 and 256");
        } else {
            config.security.password_min_length = static_cast<int>(*length);
        }
    }
    if (auto value = get_bool(*security, "enumeration_protection", "security", errors)) {
        config.security.enumeration_protection = *value;
    }
    if (auto backend = get_string(*security, "rate_limit_backend", "security", errors)) {
        if (*backend == "memory") {
            config.security.rate_limit_backend = RateLimitBackend::Memory;
        } else if (*backend == "database") {
            config.security.rate_limit_backend = RateLimitBackend::Database;
        } else {
            add(errors, "security.rate_limit_backend must be memory or database");
        }
    }
    if (auto attempts = get_int(*security, "rate_limit_attempts", "security", errors)) {
        if (*attempts < 1) {
            add(errors, "security.rate_limit_attempts must be >= 1");
        } else {
            config.security.rate_limit_attempts = static_cast<int>(*attempts);
        }
    }
    if (auto window = get_duration(*security, "rate_limit_window", "security", errors)) {
        config.security.rate_limit_window = *window;
    }
    if (auto value = get_bool(*security, "login_rate_limit_by_user", "security", errors)) {
        config.security.login_rate_limit_by_user = *value;
    }
    if (auto value = get_bool(*security, "rebind_requires_step_up", "security", errors)) {
        config.security.rebind_requires_step_up = *value;
    }
    if (auto uv = get_string(*security, "webauthn_user_verification", "security", errors)) {
        if (*uv == "preferred") {
            config.security.webauthn_user_verification = WebAuthnUserVerification::Preferred;
        } else if (*uv == "required") {
            config.security.webauthn_user_verification = WebAuthnUserVerification::Required;
        } else {
            add(errors,
                "security.webauthn_user_verification must be one of: preferred, required");
        }
    }
}

void parse_audit(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* audit = get_table(root, "audit", "audit", errors);
    if (audit == nullptr) {
        return;
    }
    if (auto retention = get_duration(*audit, "retention", "audit", errors)) {
        config.audit.retention = *retention;
    }
    if (auto file = get_string(*audit, "file", "audit", errors)) {
        if (file->empty()) {
            config.audit.file.reset();
        } else {
            config.audit.file = *file;
        }
    }
}

void parse_smtp(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* smtp = get_table(root, "smtp", "smtp", errors);
    if (smtp == nullptr) {
        return;
    }
    Smtp settings;
    if (auto host = require_string(*smtp, "host", "smtp", errors)) {
        settings.host = *host;
    }
    if (auto port = get_int(*smtp, "port", "smtp", errors)) {
        if (*port < 1 || *port > 65535) {
            add(errors, "smtp.port must be between 1 and 65535");
        } else {
            settings.port = static_cast<int>(*port);
        }
    }
    if (auto from = require_string(*smtp, "from", "smtp", errors)) {
        settings.from = *from;
    }
    if (auto starttls = get_bool(*smtp, "starttls", "smtp", errors)) {
        settings.starttls = *starttls;
    }
    if (auto username = get_string(*smtp, "username_env", "smtp", errors)) {
        settings.username_env = *username;
    }
    if (auto password = get_string(*smtp, "password_env", "smtp", errors)) {
        settings.password_env = *password;
    }
    if (settings.username_env.empty() != settings.password_env.empty()) {
        add(errors, "smtp.username_env and smtp.password_env must be set together");
    }
    if (!settings.from.empty()) {
        const bool bare = settings.from.find('@') != std::string::npos &&
                          settings.from.find(' ') == std::string::npos &&
                          settings.from.find('<') == std::string::npos &&
                          settings.from.find('>') == std::string::npos;
        if (!bare) {
            add(errors, "smtp.from must be a bare e-mail address");
        }
    }
    config.smtp = std::move(settings);
}

void parse_points(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* points = get_table(root, "points", "points", errors);
    if (points == nullptr) {
        return;
    }
    for (auto&& [key, node] : *points) {
        const std::string name(key.str());
        const auto value = node.value<std::int64_t>();
        if (!value.has_value()) {
            add(errors, "points." + name + " must be an integer");
            continue;
        }
        if (*value < 1) {
            add(errors, "points." + name + " must be >= 1");
            continue;
        }
        config.points[name] = static_cast<int>(*value);
    }
}

void parse_namespaces(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* namespaces = get_table(root, "namespaces", "namespaces", errors);
    if (namespaces == nullptr) {
        return;
    }

    for (auto&& [key, node] : *namespaces) {
        const std::string name(key.str());
        const std::string where = "namespaces." + name;
        const toml::table* table = node.as_table();
        if (table == nullptr) {
            add(errors, where + " must be a table");
            continue;
        }

        Namespace ns;
        ns.name = name;

        const auto type = require_string(*table, "type", where, errors);
        if (!type.has_value()) {
            continue;
        }
        const auto parsed_type = parse_namespace_type(*type);
        if (!parsed_type.has_value()) {
            add(errors, where + ".type must be one of: basic, mixed, external");
            continue;
        }
        ns.type = *parsed_type;
        // The global minimum is the default; a namespace may override it.
        ns.password_min_length = config.security.password_min_length;

        if (auto length = get_int(*table, "password_min_length", where, errors)) {
            if (*length < 1 || *length > 256) {
                add(errors, where + ".password_min_length must be between 1 and 256");
            } else {
                ns.password_min_length = static_cast<int>(*length);
            }
        }

        if (ns.type == NamespaceType::External) {
            if (table->contains("driver")) {
                add(errors, where + ": external namespaces must not set driver");
            }
            if (auto provider = require_string(*table, "provider", where, errors)) {
                ns.provider = *provider;
            }
            config.namespaces.emplace(name, std::move(ns));
            continue;
        }

        const auto driver = require_string(*table, "driver", where, errors);
        if (!driver.has_value()) {
            config.namespaces.emplace(name, std::move(ns));
            continue;
        }
        const auto store = parse_store(*driver);
        if (!store.has_value()) {
            add(errors, where + ".driver must be one of: sqlite, mysql, postgres, csv, txt, inline");
            config.namespaces.emplace(name, std::move(ns));
            continue;
        }
        ns.store = *store;

        const bool sql = ns.store == Store::Sqlite || ns.store == Store::Mysql ||
                         ns.store == Store::Postgres;
        if (sql) {
            if (auto dsn = require_string(*table, "dsn", where, errors)) {
                ns.dsn = *dsn;
            }
        } else if (ns.store == Store::Csv || ns.store == Store::Txt) {
            if (auto path = require_string(*table, "path", where, errors)) {
                ns.path = *path;
            }
            if (ns.store == Store::Csv) {
                if (const toml::table* columns = get_table(*table, "columns", where, errors)) {
                    for (auto&& [column_key, column_node] : *columns) {
                        const auto value = column_node.value<std::string>();
                        if (!value.has_value()) {
                            add(errors, where + ".columns." + std::string(column_key.str()) +
                                            " must be a string");
                            continue;
                        }
                        ns.columns[std::string(column_key.str())] = *value;
                    }
                }
            }
        } else if (ns.store == Store::Inline) {
            const toml::table* user = get_table(*table, "user", where, errors);
            if (user == nullptr) {
                add(errors, where + ".user is required for inline namespaces");
            } else {
                InlineUser inline_user;
                if (auto username = require_string(*user, "username", where + ".user", errors)) {
                    inline_user.username = *username;
                }
                if (auto hash = require_string(*user, "password_hash", where + ".user", errors)) {
                    inline_user.password_hash = *hash;
                }
                if (auto groups = get_string_array(*user, "groups", where + ".user", errors)) {
                    inline_user.groups = *groups;
                }
                ns.inline_user = std::move(inline_user);
            }
        }

        if (ns.type == NamespaceType::Mixed && !sql) {
            add(errors, where + ": mixed namespaces require an sql driver (sqlite, mysql, postgres)");
        }

        config.namespaces.emplace(name, std::move(ns));
    }
}

void parse_providers(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* oauth = get_table(root, "oauth", "oauth", errors);
    if (oauth == nullptr) {
        return;
    }
    const toml::table* providers = get_table(*oauth, "providers", "oauth.providers", errors);
    if (providers == nullptr) {
        return;
    }

    for (auto&& [key, node] : *providers) {
        const std::string name(key.str());
        const std::string where = "oauth.providers." + name;
        const toml::table* table = node.as_table();
        if (table == nullptr) {
            add(errors, where + " must be a table");
            continue;
        }

        Provider provider;
        provider.name = name;
        if (auto issuer = get_string(*table, "issuer", where, errors)) {
            provider.issuer = *issuer;
        }
        if (auto url = get_string(*table, "authorize_url", where, errors)) {
            provider.authorize_url = *url;
        }
        if (auto url = get_string(*table, "token_url", where, errors)) {
            provider.token_url = *url;
        }
        if (auto url = get_string(*table, "userinfo_url", where, errors)) {
            provider.userinfo_url = *url;
        }
        if (auto client_id = require_string(*table, "client_id", where, errors)) {
            provider.client_id = *client_id;
        }
        if (auto secret = get_string(*table, "client_secret_env", where, errors)) {
            provider.client_secret_env = *secret;
        }
        if (auto scopes = get_string_array(*table, "scopes", where, errors)) {
            provider.scopes = *scopes;
        }
        if (auto points = get_int(*table, "points", where, errors)) {
            if (*points < 1) {
                add(errors, where + ".points must be >= 1");
            } else {
                provider.points = static_cast<int>(*points);
            }
        }
        if (auto mode = get_string(*table, "mode", where, errors)) {
            const auto parsed = parse_provider_mode(*mode);
            if (!parsed.has_value()) {
                add(errors, where + ".mode must be factor or identity");
            } else {
                provider.mode = *parsed;
            }
        }
        if (auto auto_link = get_bool(*table, "allow_auto_link", where, errors)) {
            provider.auto_link = *auto_link;
            if (*auto_link) {
                add(errors, where + ".allow_auto_link is not implemented yet; bind the " +
                                "account explicitly from /auth/manage");
            }
        }
        if (auto claim = get_string(*table, "claim_username", where, errors)) {
            provider.claim_username = *claim;
        }
        if (auto claim = get_string(*table, "claim_groups", where, errors)) {
            provider.claim_groups = *claim;
        }
        if (auto insecure = get_bool(*table, "allow_insecure_tls", where, errors)) {
            provider.allow_insecure_tls = *insecure;
        }

        config.providers.emplace(name, std::move(provider));
    }
}

void parse_sso(const toml::table& root, Config& config, Errors& errors) {
    const toml::table* sso = get_table(root, "sso", "sso", errors);
    if (sso == nullptr) {
        return;
    }
    for (auto&& [key, node] : *sso) {
        const std::string name(key.str());
        const std::string where = "sso." + name;
        const toml::table* table = node.as_table();
        if (table == nullptr) {
            add(errors, where + " must be a table");
            continue;
        }
        SsoGroup group;
        group.name = name;
        if (auto domain = require_string(*table, "domain", where, errors)) {
            if (domain->size() < 2 || domain->front() != '.') {
                add(errors, where + ".domain must start with a dot, for example \".example.com\"");
            } else {
                group.domain = *domain;
            }
        }
        config.sso_groups.emplace(name, std::move(group));
    }
}

policy::Policy parse_policy(const toml::table& site_table,
                            const std::string& where,
                            Errors& errors) {
    const toml::table* table = get_table(site_table, "policy", where, errors);
    if (table == nullptr) {
        if (!site_table.contains("policy")) {
            add(errors, where + ".policy is required, including a default threshold");
        }
        return {};
    }

    int default_threshold = 0;
    if (const auto value = require_int(*table, "default", where + ".policy", errors)) {
        if (*value < 0) {
            add(errors, where + ".policy.default must be >= 0");
        } else {
            default_threshold = static_cast<int>(*value);
        }
    }

    std::vector<policy::Rule> rules;

    const auto parse_rule = [&](const toml::table& rule_table, bool relax,
                                const std::string& rule_where) {
        policy::Rule rule;
        rule.allow_relax = relax;
        const auto path = require_string(rule_table, "path", rule_where, errors);
        if (!path.has_value()) {
            return;
        }
        rule.path = *path;
        if (auto threshold = get_int(rule_table, "threshold", rule_where, errors)) {
            rule.threshold = static_cast<int>(*threshold);
        }
        if (auto groups = get_string_array(rule_table, "allow_groups", rule_where, errors)) {
            rule.allow_groups = *groups;
        }
        if (auto users = get_string_array(rule_table, "allow_users", rule_where, errors)) {
            rule.allow_users = *users;
        }
        if (relax && rule_table.contains("allow_relax")) {
            add(errors, rule_where +
                            ": allow_relax is implied by the [[\"policy.paths::allow_relax\"]] attribute");
        }
        if (!relax && rule_table.contains("allow_relax")) {
            add(errors, rule_where +
                            ".allow_relax is not a field; use [[\"policy.paths::allow_relax\"]]");
        }
        rules.push_back(std::move(rule));
    };

    const auto parse_rule_list = [&](const toml::node& node, bool relax,
                                     const std::string& rule_where) {
        if (const toml::array* array = node.as_array()) {
            for (std::size_t i = 0; i < array->size(); ++i) {
                const toml::node& element = (*array)[i];
                const toml::table* rule_table = element.as_table();
                if (rule_table == nullptr) {
                    add(errors, rule_where + "[" + std::to_string(i) + "] must be a table");
                    continue;
                }
                parse_rule(*rule_table, relax, rule_where + "[" + std::to_string(i) + "]");
            }
            return;
        }
        if (const toml::table* rule_table = node.as_table()) {
            parse_rule(*rule_table, relax, rule_where);
            return;
        }
        add(errors, rule_where + " must be an array of tables");
    };

    if (const toml::node* paths = table->get("paths")) {
        parse_rule_list(*paths, false, where + ".policy.paths");
    }
    if (const toml::node* relaxed = site_table.get("policy.paths::allow_relax")) {
        parse_rule_list(*relaxed, true, where + ".policy.paths::allow_relax");
    }

    try {
        return policy::build(default_threshold, std::move(rules));
    } catch (const std::invalid_argument& error) {
        add(errors, where + ".policy: " + error.what());
        return {};
    }
}

// RFC 7230 token characters, the only bytes allowed in a header name.
bool header_name_valid(std::string_view name) {
    if (name.empty()) {
        return false;
    }
    static constexpr std::string_view kExtra = "!#$%&'*+-.^_`|~";
    for (const char raw : name) {
        const auto c = static_cast<unsigned char>(raw);
        if (!std::isalnum(c) && kExtra.find(raw) == std::string_view::npos) {
            return false;
        }
    }
    return true;
}

bool has_control_chars(std::string_view value) {
    for (const char raw : value) {
        const auto c = static_cast<unsigned char>(raw);
        if (c < 0x20 || c == 0x7f) {
            return true;
        }
    }
    return false;
}

Site parse_site(const toml::table& table, const std::string& file, Errors& errors) {
    Site site;
    site.source = file;
    const std::string where = "site (" + file + ")";

    if (auto id = get_string(table, "id", where, errors)) {
        site.id = *id;
    } else {
        site.id = std::filesystem::path(file).stem().string();
    }

    if (auto hosts = get_string_array(table, "hosts", where, errors)) {
        site.hosts = *hosts;
    }
    if (auto listen = get_string(table, "listen", where, errors)) {
        if (listen->rfind("unix:", 0) != 0 && listen->rfind("tcp:", 0) != 0) {
            add(errors, where + ".listen must start with \"unix:\" or \"tcp:\"");
        } else {
            site.listen = *listen;
        }
    }
    if (auto mode = require_string(table, "mode", where, errors)) {
        const auto parsed = parse_mode(*mode);
        if (!parsed.has_value()) {
            add(errors, where + ".mode must be one of: basic, mixed, external_oauth");
        } else {
            site.mode = *parsed;
        }
    }
    if (auto ns = require_string(table, "namespace", where, errors)) {
        site.ns = *ns;
    }
    if (auto group = get_string(table, "sso_group", where, errors)) {
        if (!group->empty()) {
            site.sso_group = *group;
        }
    }
    if (auto enforcement = get_string(table, "enforcement", where, errors)) {
        const auto parsed = parse_enforcement(*enforcement);
        if (!parsed.has_value()) {
            add(errors, where + ".enforcement must be auth_request or ticket");
        } else {
            site.enforcement = *parsed;
        }
    }
    if (auto manage = get_string(table, "manage_path", where, errors)) {
        if (manage->empty() || manage->front() != '/') {
            add(errors, where + ".manage_path must be an absolute path");
        } else {
            site.manage_path = *manage;
        }
    }
    if (auto methods = get_string_array(table, "methods", where, errors)) {
        site.methods = *methods;
    }
    if (auto expression = get_string(table, "match", where, errors)) {
        site.match = *expression;
    }
    if (const toml::table* session = get_table(table, "session", where, errors)) {
        SessionOverrides overrides;
        bool any = false;
        if (session->contains("backend")) {
            add(errors, where +
                            ".session.backend is global; set it in the main [session] table");
        }
        if (auto idle = get_duration(*session, "idle", where + ".session", errors)) {
            overrides.idle = *idle;
            any = true;
        }
        if (auto absolute = get_duration(*session, "absolute", where + ".session", errors)) {
            overrides.absolute = *absolute;
            any = true;
        }
        if (auto remember = get_duration(*session, "remember", where + ".session", errors)) {
            overrides.remember = *remember;
            any = true;
        }
        if (auto slide = get_duration(*session, "slide_interval", where + ".session", errors)) {
            overrides.slide_interval = *slide;
            any = true;
        }
        if (any) {
            site.session = overrides;
        }
    }
    if (const toml::table* headers = get_table(table, "identity_headers", where, errors)) {
        for (auto&& [key, node] : *headers) {
            const auto value = node.value<std::string>();
            if (!value.has_value()) {
                add(errors, where + ".identity_headers." + std::string(key.str()) +
                                " must be a string");
                continue;
            }
            const std::string name(key.str());
            if (!header_name_valid(name)) {
                add(errors, where + ".identity_headers." + name +
                                " is not a valid HTTP header name");
                continue;
            }
            if (has_control_chars(*value)) {
                add(errors, where + ".identity_headers." + name +
                                " must not contain control characters");
                continue;
            }
            site.identity_headers.push_back({name, *value});
        }
    }

    site.policy = (site.mode == SiteMode::ExternalOAuth && !table.contains("policy"))
                      ? policy::build(0, {})
                      : parse_policy(table, where, errors);
    return site;
}

bool is_http_url(std::string_view url) {
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        return false;
    }
    const std::string_view scheme = url.substr(0, scheme_end);
    if (scheme != "http" && scheme != "https") {
        return false;
    }
    const std::string_view rest = url.substr(scheme_end + 3);
    const std::size_t authority_end = rest.find_first_of("/?#");
    const std::string_view authority =
        rest.substr(0, authority_end == std::string_view::npos ? rest.size() : authority_end);
    return !authority.empty() && authority.find('@') == std::string_view::npos;
}

bool is_https_url(std::string_view url) { return url.rfind("https://", 0) == 0; }

// True when `listen` names a loopback address. Accepts `host:port`,
// `tcp:host:port` and `[::1]:port`.
bool is_loopback_listen(std::string_view listen) {
    std::string text(listen);
    if (text.rfind("tcp:", 0) == 0) {
        text = text.substr(4);
    }
    std::string host;
    if (!text.empty() && text.front() == '[') {
        const std::size_t close = text.find(']');
        if (close == std::string::npos) {
            return false;
        }
        host = text.substr(1, close - 1);
    } else {
        const std::size_t colon = text.rfind(':');
        if (colon == std::string::npos) {
            return false;
        }
        host = text.substr(0, colon);
    }
    if (host == "localhost") {
        return true;
    }
    if (host == "::1") {
        return true;
    }
    // 127.0.0.0/8 is entirely loopback.
    return host.rfind("127.", 0) == 0;
}

void validate(Config& config, Errors& errors) {
    if (config.system.driver != SystemStoreDriver::Sqlite &&
        !config.system.dsn.has_value()) {
        add(errors, "system.dsn is required for the chosen system store driver");
    }

    // The admin console has no login page: its boundary is the address it
    // listens on. Refuse to start with a non-loopback listener unless the
    // operator opted in and supplied a bearer token.
    if (config.server.admin_listen.has_value()) {
        const std::string& admin_listen = *config.server.admin_listen;
        if (!is_loopback_listen(admin_listen)) {
            if (!config.server.admin_allow_remote) {
                add(errors,
                    "server.admin_listen " + admin_listen +
                        " is not a loopback address; set server.admin_allow_remote = true "
                        "and server.admin_token to expose the console");
            } else if (config.server.admin_token.empty()) {
                add(errors,
                    "server.admin_allow_remote requires server.admin_token: the console has "
                    "no other authentication");
            }
        }
        if (!config.server.admin_token.empty() && config.server.admin_token.size() < 16) {
            add(errors, "server.admin_token must be at least 16 characters");
        }
    }

    std::set<std::string> site_ids;
    std::set<std::string> hosts;
    std::set<std::string> sockets;

    for (const Site& site : config.sites) {
        if (!site_ids.insert(site.id).second) {
            add(errors, "duplicate site id: " + site.id);
        }
        for (const std::string& host : site.hosts) {
            if (!hosts.insert(host).second) {
                add(errors, "host " + host + " is claimed by more than one site");
            }
        }
        if (site.listen.has_value() && !sockets.insert(*site.listen).second) {
            add(errors, "listen socket " + *site.listen + " is used by more than one site");
        }

        const Namespace* ns = config.find_namespace(site.ns);
        if (ns == nullptr) {
            add(errors, "site " + site.id + " references unknown namespace " + site.ns);
            continue;
        }

        switch (site.mode) {
            case SiteMode::Basic:
                if (ns->type != NamespaceType::Basic) {
                    add(errors, "site " + site.id + " uses mode basic but namespace " + ns->name +
                                    " is " + std::string(to_string(ns->type)));
                }
                if (site.enforcement == Enforcement::Ticket) {
                    add(errors, "site " + site.id +
                                    " uses enforcement ticket, which basic mode cannot support");
                }
                break;
            case SiteMode::Mixed: {
                if (ns->type != NamespaceType::Mixed) {
                    add(errors, "site " + site.id + " uses mode mixed but namespace " + ns->name +
                                    " is " + std::string(to_string(ns->type)));
                }
                if (site.methods.empty()) {
                    add(errors, "site " + site.id +
                                    " uses mode mixed and must list at least one method");
                }
                for (const std::string& method : site.methods) {
                    if (method.rfind("oauth:", 0) == 0) {
                        const std::string provider_name = method.substr(6);
                        const auto it = config.providers.find(provider_name);
                        if (it == config.providers.end()) {
                            add(errors, "site " + site.id + " uses unknown oauth provider " +
                                            provider_name);
                        } else if (it->second.mode == ProviderMode::Factor &&
                                   it->second.points < 1) {
                            add(errors, "site " + site.id + " uses oauth provider " +
                                            provider_name +
                                            " as a factor, but its points are not configured");
                        }
                        continue;
                    }
                    static const std::set<std::string> known = {
                        "password", "totp", "webauthn", "email_otp", "recovery"};
                    if (known.count(method) == 0) {
                        add(errors, "site " + site.id + " uses unknown method " + method);
                        continue;
                    }
                    if (config.points.count(method) == 0) {
                        add(errors, "site " + site.id + " uses method " + method +
                                        " but points." + method + " is not configured");
                    }
                    if (method == "email_otp" && !config.smtp.has_value()) {
                        add(errors, "site " + site.id +
                                        " enables email_otp but [smtp] is not configured");
                    }
                    // Every second factor stores secret material beside the
                    // database, so a data directory is required.
                    const bool needs_data_dir =
                        method == "totp" || method == "recovery" || method == "webauthn" ||
                        method == "email_otp";
                    if (needs_data_dir && config.server.data_dir.empty()) {
                        add(errors, "site " + site.id + " enables " + method +
                                        " but server.data_dir is not configured");
                    }
                }
                break;
            }
            case SiteMode::ExternalOAuth:
                if (ns->type != NamespaceType::External) {
                    add(errors, "site " + site.id +
                                    " uses mode external_oauth but namespace " + ns->name + " is " +
                                    std::string(to_string(ns->type)));
                }
                if (!site.match.has_value()) {
                    add(errors, "site " + site.id +
                                    " uses mode external_oauth and needs a match expression");
                } else {
                    try {
                        expression::validate(*site.match);
                    } catch (const std::exception& error) {
                        add(errors, "site " + site.id + " has an invalid match expression: " +
                                        error.what());
                    }
                }
                if (config.server.public_url.empty()) {
                    add(errors, "site " + site.id +
                                    " uses mode external_oauth but server.public_url is not set");
                }
                break;
        }

        if (site.sso_group.has_value() &&
            config.sso_groups.count(*site.sso_group) == 0) {
            add(errors, "site " + site.id + " references unknown sso group " + *site.sso_group);
        }
    }

    std::map<std::string, std::string> group_namespace;
    for (const Site& site : config.sites) {
        if (!site.sso_group.has_value()) {
            continue;
        }
        const auto [it, inserted] = group_namespace.emplace(*site.sso_group, site.ns);
        if (!inserted && it->second != site.ns) {
            add(errors, "sso group " + *site.sso_group + " is shared by sites in different namespaces (" +
                            it->second + " and " + site.ns + ")");
        }
    }

    bool has_external_namespace = false;
    for (const auto& [name, ns] : config.namespaces) {
        if (ns.type == NamespaceType::External) {
            has_external_namespace = true;
            if (config.providers.count(ns.provider) == 0) {
                add(errors, "namespace " + name + " references unknown oauth provider " +
                                ns.provider);
            }
        }
    }
    for (const auto& [name, provider] : config.providers) {
        const std::string where = "oauth.providers." + name;
        if (provider.authorize_url.empty()) {
            add(errors, where + ".authorize_url is required");
        } else if (!is_http_url(provider.authorize_url)) {
            add(errors, where + ".authorize_url must be an absolute http(s) URL");
        } else if (!is_https_url(provider.authorize_url) &&
                   !provider.allow_insecure_tls) {
            add(errors, where +
                            ".authorize_url must use https; plain http is only allowed with "
                            "allow_insecure_tls = true (testing)");
        }
        if (provider.token_url.empty()) {
            add(errors, where + ".token_url is required");
        } else if (!is_http_url(provider.token_url)) {
            add(errors, where + ".token_url must be an absolute http(s) URL");
        } else if (!is_https_url(provider.token_url) && !provider.allow_insecure_tls) {
            add(errors, where +
                            ".token_url must use https; plain http is only allowed with "
                            "allow_insecure_tls = true (testing)");
        }
        if (provider.userinfo_url.empty()) {
            add(errors, where + ".userinfo_url is required");
        } else if (!is_http_url(provider.userinfo_url)) {
            add(errors, where + ".userinfo_url must be an absolute http(s) URL");
        } else if (!is_https_url(provider.userinfo_url) &&
                   !provider.allow_insecure_tls) {
            add(errors, where +
                            ".userinfo_url must use https; plain http is only allowed with "
                            "allow_insecure_tls = true (testing)");
        }
        if (provider.claim_username.empty()) {
            add(errors, where + ".claim_username must not be empty");
        }
        if (provider.claim_groups.empty()) {
            add(errors, where + ".claim_groups must not be empty");
        }
    }
    if (has_external_namespace && !config.server.public_url.empty() &&
        !is_http_url(config.server.public_url)) {
        add(errors, "server.public_url must be an absolute http(s) URL");
    }
    if (has_external_namespace && config.providers.size() > 1) {
        add(errors,
            "external_oauth supports exactly one provider per instance, but " +
                std::to_string(config.providers.size()) + " are configured");
    }
}

}  // namespace

std::string_view to_string(SiteMode mode) {
    switch (mode) {
        case SiteMode::Basic:
            return "basic";
        case SiteMode::Mixed:
            return "mixed";
        case SiteMode::ExternalOAuth:
            return "external_oauth";
    }
    return "unknown";
}

std::string_view to_string(NamespaceType type) {
    switch (type) {
        case NamespaceType::Basic:
            return "basic";
        case NamespaceType::Mixed:
            return "mixed";
        case NamespaceType::External:
            return "external";
    }
    return "unknown";
}

std::string_view to_string(Enforcement enforcement) {
    switch (enforcement) {
        case Enforcement::AuthRequest:
            return "auth_request";
        case Enforcement::Ticket:
            return "ticket";
    }
    return "unknown";
}

std::string_view to_string(Store store) {
    switch (store) {
        case Store::Sqlite:
            return "sqlite";
        case Store::Mysql:
            return "mysql";
        case Store::Postgres:
            return "postgres";
        case Store::Csv:
            return "csv";
        case Store::Txt:
            return "txt";
        case Store::Inline:
            return "inline";
    }
    return "unknown";
}

ConfigError::ConfigError(std::vector<std::string> messages)
    : std::runtime_error(join(messages, "\n")), messages_(std::move(messages)) {}

SessionSettings effective_session(const Config& config, const Site& site) {
    SessionSettings merged = config.session;
    if (!site.session.has_value()) {
        return merged;
    }
    const SessionOverrides& overrides = *site.session;
    if (overrides.idle.has_value()) {
        merged.idle = *overrides.idle;
    }
    if (overrides.absolute.has_value()) {
        merged.absolute = *overrides.absolute;
    }
    if (overrides.remember.has_value()) {
        merged.remember = *overrides.remember;
    }
    if (overrides.slide_interval.has_value()) {
        merged.slide_interval = *overrides.slide_interval;
    }
    return merged;
}

const Site* Config::find_site(std::string_view id) const {
    for (const Site& site : sites) {
        if (site.id == id) {
            return &site;
        }
    }
    return nullptr;
}

const Namespace* Config::find_namespace(std::string_view name) const {
    const auto it = namespaces.find(std::string(name));
    return it == namespaces.end() ? nullptr : &it->second;
}

Config load_config(const std::string& main_path) {
    return load_config(main_path, "");
}

Config load_config(const std::string& main_path, const std::string& sites_dir_override) {
    Config config;
    config.main_path = main_path;
    Errors errors;

    toml::table root;
    try {
        root = toml::parse_file(main_path);
    } catch (const toml::parse_error& error) {
        throw ConfigError({std::string(main_path) + ": " + error.what()});
    }

    parse_server(root, config, errors);
    parse_system(root, config, errors);
    parse_session(root, config, errors);
    parse_ticket(root, config, errors);
    parse_security(root, config, errors);
    parse_audit(root, config, errors);
    parse_smtp(root, config, errors);
    parse_points(root, config, errors);
    parse_namespaces(root, config, errors);
    parse_providers(root, config, errors);
    parse_sso(root, config, errors);

    std::filesystem::path sites_dir;
    if (!sites_dir_override.empty()) {
        sites_dir = sites_dir_override;
    } else if (const toml::table* server = root["server"].as_table()) {
        if (auto configured = get_string(*server, "sites_dir", "server", errors)) {
            sites_dir = *configured;
        }
    }
    if (sites_dir.empty()) {
        sites_dir = std::filesystem::path(main_path).parent_path() / "sites.d";
    }
    config.sites_dir = sites_dir.string();

    if (!std::filesystem::is_directory(sites_dir)) {
        add(errors, "sites directory not found: " + sites_dir.string());
    } else {
        std::vector<std::filesystem::path> files;
        for (const auto& entry : std::filesystem::directory_iterator(sites_dir)) {
            if (!entry.is_regular_file()) {
                continue;
            }
            if (entry.path().extension() == ".toml") {
                files.push_back(entry.path());
            }
        }
        std::sort(files.begin(), files.end());

        if (files.empty()) {
            add(errors, "no site files (*.toml) found in " + sites_dir.string());
        }

        for (const auto& file : files) {
            toml::table table;
            try {
                table = toml::parse_file(file.string());
            } catch (const toml::parse_error& error) {
                add(errors, file.string() + ": " + error.what());
                continue;
            }
            config.sites.push_back(parse_site(table, file.string(), errors));
        }
    }

    validate(config, errors);

    if (!errors.empty()) {
        throw ConfigError(std::move(errors));
    }
    return config;
}

}  // namespace sha::config
