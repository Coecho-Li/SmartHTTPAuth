// SPDX-License-Identifier: GPL-3.0-or-later
#include "store_users.hpp"

#include "store_common.hpp"

#include <string>
#include <utility>
#include <vector>

namespace sha::store {

namespace {

using Statements = std::vector<std::string>;

// Schema DDL differs between dialects in types and index syntax only; column
// names and semantics are shared.
Statements schema_v1_statements(db::Dialect dialect) {
    switch (dialect) {
        case db::Dialect::Sqlite:
            return {
                R"sql(CREATE TABLE IF NOT EXISTS users (
    id                  TEXT PRIMARY KEY,
    username            TEXT NOT NULL,
    username_lower      TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    email               TEXT,
    email_verified      INTEGER NOT NULL DEFAULT 0,
    disabled            INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    password_changed_at INTEGER
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS user_groups (
    user_id             TEXT NOT NULL,
    group_name          TEXT NOT NULL,
    PRIMARY KEY (user_id, group_name)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS totp (
    user_id             TEXT PRIMARY KEY,
    secret_enc          TEXT NOT NULL,
    digits              INTEGER NOT NULL DEFAULT 6,
    period              INTEGER NOT NULL DEFAULT 30,
    confirmed_at        INTEGER,
    last_step           INTEGER
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    rp_id               TEXT NOT NULL,
    credential_id       TEXT NOT NULL,
    public_key          TEXT NOT NULL,
    sign_count          INTEGER NOT NULL DEFAULT 0,
    transports          TEXT,
    aaguid              TEXT,
    label               TEXT,
    created_at          INTEGER NOT NULL,
    last_used_at        INTEGER,
    UNIQUE (rp_id, credential_id)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id             TEXT NOT NULL,
    code_hash           TEXT NOT NULL,
    used_at             INTEGER,
    PRIMARY KEY (user_id, code_hash)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS oauth_identities (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    provider            TEXT NOT NULL,
    subject             TEXT NOT NULL,
    email               TEXT,
    linked_at           INTEGER NOT NULL,
    auto_linked         INTEGER NOT NULL DEFAULT 0,
    UNIQUE (provider, subject)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash          TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    expires_at          INTEGER NOT NULL,
    used_at             INTEGER,
    created_at          INTEGER NOT NULL
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS email_otp (
    user_id             TEXT PRIMARY KEY,
    code_hash           TEXT NOT NULL,
    expires_at          INTEGER NOT NULL,
    attempts            INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL
))sql",
                "CREATE INDEX IF NOT EXISTS idx_users_username_lower ON users (username_lower)",
                "CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups (group_name)",
                "CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes (user_id)",
                "CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON reset_tokens (user_id)",
            };
        case db::Dialect::Mysql:
            return {
                R"sql(CREATE TABLE IF NOT EXISTS users (
    id                  VARCHAR(64) NOT NULL,
    username            VARCHAR(255) NOT NULL,
    username_lower      VARCHAR(255) NOT NULL,
    password_hash       VARCHAR(255) NOT NULL,
    email               VARCHAR(320) NULL,
    email_verified      TINYINT NOT NULL DEFAULT 0,
    disabled            TINYINT NOT NULL DEFAULT 0,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    password_changed_at BIGINT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_users_username_lower (username_lower)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS user_groups (
    user_id             VARCHAR(64) NOT NULL,
    group_name          VARCHAR(255) COLLATE utf8mb4_bin NOT NULL,
    PRIMARY KEY (user_id, group_name),
    KEY idx_user_groups_group (group_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS totp (
    user_id             VARCHAR(64) NOT NULL,
    secret_enc          TEXT NOT NULL,
    digits              INT NOT NULL DEFAULT 6,
    period              INT NOT NULL DEFAULT 30,
    confirmed_at        BIGINT NULL,
    last_step           BIGINT NULL,
    PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id                  VARCHAR(64) NOT NULL,
    user_id             VARCHAR(64) NOT NULL,
    rp_id               VARCHAR(255) NOT NULL,
    credential_id       VARCHAR(255) NOT NULL,
    public_key          TEXT NOT NULL,
    sign_count          BIGINT NOT NULL DEFAULT 0,
    transports          VARCHAR(255) NULL,
    aaguid              VARCHAR(64) NULL,
    label               VARCHAR(255) NULL,
    created_at          BIGINT NOT NULL,
    last_used_at        BIGINT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_webauthn_credential (rp_id, credential_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id             VARCHAR(64) NOT NULL,
    code_hash           VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    used_at             BIGINT NULL,
    PRIMARY KEY (user_id, code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS oauth_identities (
    id                  VARCHAR(64) NOT NULL,
    user_id             VARCHAR(64) NOT NULL,
    provider            VARCHAR(64) NOT NULL,
    subject             VARCHAR(255) NOT NULL,
    email               VARCHAR(320) NULL,
    linked_at           BIGINT NOT NULL,
    auto_linked         TINYINT NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_oauth_identity (provider, subject)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash          VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id             VARCHAR(64) NOT NULL,
    expires_at          BIGINT NOT NULL,
    used_at             BIGINT NULL,
    created_at          BIGINT NOT NULL,
    PRIMARY KEY (token_hash),
    KEY idx_reset_tokens_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS email_otp (
    user_id             VARCHAR(64) NOT NULL,
    code_hash           VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at          BIGINT NOT NULL,
    attempts            INT NOT NULL DEFAULT 0,
    created_at          BIGINT NOT NULL,
    PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
            };
        case db::Dialect::Postgres:
            return {};
    }
    return {};
}

}  // namespace

void migrate_user_schema(db::Database& database) {
    migrate_schema(database, kUserSchemaVersion, schema_v1_statements(database.dialect()));
}

SqlUserStore::SqlUserStore(std::unique_ptr<db::Database> database, std::string namespace_name)
    : database_(std::move(database)), namespace_name_(std::move(namespace_name)) {}

users::User SqlUserStore::read_user(db::Statement& statement) const {
    users::User user;
    user.id = statement.column_text(0);
    user.username = statement.column_text(1);
    user.username_lower = statement.column_text(2);
    user.password_hash = statement.column_text(3);
    user.email = statement.column_text(4);
    user.email_verified = statement.column_int(5) != 0;
    user.disabled = statement.column_int(6) != 0;
    return user;
}

std::vector<std::string> SqlUserStore::read_groups(std::string_view user_id) const {
    auto statement = database_->prepare(
        "SELECT group_name FROM user_groups WHERE user_id = ? ORDER BY group_name");
    statement->bind(1, user_id);
    std::vector<std::string> groups;
    while (statement->step()) {
        groups.push_back(statement->column_text(0));
    }
    return groups;
}

std::optional<users::User> SqlUserStore::find(std::string_view username_lower) const {
    const std::string key = users::lowercase_ascii(username_lower);

    std::lock_guard lock(mutex_);
    users::User user;
    {
        auto statement = database_->prepare(
            "SELECT id, username, username_lower, password_hash, email, email_verified, disabled "
            "FROM users WHERE username_lower = ?");
        statement->bind(1, key);
        if (!statement->step()) {
            return std::nullopt;
        }
        user = read_user(*statement);
    }
    // The statement must be finished before another one runs on the same
    // connection (MySQL rejects interleaved result sets).
    user.groups = read_groups(user.id);
    return user;
}

std::vector<users::User> SqlUserStore::list() const {
    std::lock_guard lock(mutex_);
    std::vector<users::User> result;
    {
        auto statement = database_->prepare(
            "SELECT id, username, username_lower, password_hash, email, email_verified, disabled "
            "FROM users ORDER BY username_lower");
        while (statement->step()) {
            result.push_back(read_user(*statement));
        }
    }

    for (users::User& user : result) {
        user.groups = read_groups(user.id);
    }
    return result;
}

std::size_t SqlUserStore::count() const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("SELECT COUNT(*) FROM users");
    if (!statement->step()) {
        return 0;
    }
    return static_cast<std::size_t>(statement->column_int(0));
}

std::optional<std::string> SqlUserStore::user_id_for(std::string_view username_lower) const {
    auto statement = database_->prepare("SELECT id FROM users WHERE username_lower = ?");
    statement->bind(1, users::lowercase_ascii(username_lower));
    if (!statement->step()) {
        return std::nullopt;
    }
    return statement->column_text(0);
}

void SqlUserStore::replace_groups(const std::string& user_id,
                                  const std::vector<std::string>& groups) {
    {
        auto remove = database_->prepare("DELETE FROM user_groups WHERE user_id = ?");
        remove->bind(1, user_id);
        remove->step();
    }
    for (const std::string& group : groups) {
        auto insert =
            database_->prepare("INSERT INTO user_groups (user_id, group_name) VALUES (?, ?)");
        insert->bind(1, user_id);
        insert->bind(2, group);
        insert->step();
    }
}

bool SqlUserStore::create_user(const std::string& id,
                               std::string_view username,
                               std::string_view password_hash,
                               const std::vector<std::string>& groups,
                               std::int64_t now) {
    std::lock_guard lock(mutex_);
    const std::string key = users::lowercase_ascii(username);
    {
        auto exists = database_->prepare("SELECT 1 FROM users WHERE username_lower = ?");
        exists->bind(1, key);
        if (exists->step()) {
            return false;
        }
    }

    db::Transaction transaction(*database_);
    {
        auto insert = database_->prepare(
            "INSERT INTO users (id, username, username_lower, password_hash, email, "
            "email_verified, disabled, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, NULL, 0, 0, ?, ?)");
        insert->bind(1, id);
        insert->bind(2, username);
        insert->bind(3, key);
        insert->bind(4, password_hash);
        insert->bind(5, now);
        insert->bind(6, now);
        insert->step();
    }
    replace_groups(id, groups);
    transaction.commit();
    return true;
}

bool SqlUserStore::set_password(std::string_view username_lower,
                                std::string_view password_hash,
                                std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "UPDATE users SET password_hash = ?, updated_at = ?, password_changed_at = ? "
        "WHERE username_lower = ?");
    statement->bind(1, password_hash);
    statement->bind(2, now);
    statement->bind(3, now);
    statement->bind(4, users::lowercase_ascii(username_lower));
    statement->step();
    return database_->changes() > 0;
}

bool SqlUserStore::set_disabled(std::string_view username_lower, bool disabled,
                                std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "UPDATE users SET disabled = ?, updated_at = ? WHERE username_lower = ?");
    statement->bind(1, static_cast<std::int64_t>(disabled ? 1 : 0));
    statement->bind(2, now);
    statement->bind(3, users::lowercase_ascii(username_lower));
    statement->step();
    return database_->changes() > 0;
}

bool SqlUserStore::set_groups(std::string_view username_lower,
                              const std::vector<std::string>& groups) {
    std::lock_guard lock(mutex_);
    const auto id = user_id_for(username_lower);
    if (!id.has_value()) {
        return false;
    }
    db::Transaction transaction(*database_);
    replace_groups(*id, groups);
    transaction.commit();
    return true;
}

std::unique_ptr<SqlUserStore> open_sqlite_user_store(const std::string& path,
                                                     const std::string& namespace_name) {
    auto database = db::open_sqlite(path);
    migrate_user_schema(*database);
    return std::make_unique<SqlUserStore>(std::move(database), namespace_name);
}

std::unique_ptr<SqlUserStore> open_user_store(const config::Namespace& ns) {
    std::unique_ptr<db::Database> database;
    switch (ns.store) {
        case config::Store::Sqlite:
            database = db::open_sqlite(ns.dsn);
            break;
        case config::Store::Mysql:
            database = db::open_mysql(ns.dsn);
            break;
        case config::Store::Postgres:
            throw db::Error("namespace " + ns.name + ": postgres is not implemented yet");
        case config::Store::Csv:
        case config::Store::Txt:
        case config::Store::Inline:
            throw db::Error("namespace " + ns.name + " does not use an SQL store");
    }
    migrate_user_schema(*database);
    return std::make_unique<SqlUserStore>(std::move(database), ns.name);
}

}  // namespace sha::store
