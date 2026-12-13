// SPDX-License-Identifier: GPL-3.0-or-later
#include "store_users.hpp"

#include <string>
#include <utility>

namespace sha::store {

namespace {

// Portable across SQLite, MySQL and PostgreSQL: keep types and syntax simple.
constexpr std::string_view kSchemaV1 = R"sql(
CREATE TABLE IF NOT EXISTS users (
    id                 TEXT PRIMARY KEY,
    username           TEXT NOT NULL,
    username_lower     TEXT NOT NULL UNIQUE,
    password_hash      TEXT NOT NULL,
    email              TEXT,
    email_verified     INTEGER NOT NULL DEFAULT 0,
    disabled           INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    password_changed_at INTEGER
);

CREATE TABLE IF NOT EXISTS user_groups (
    user_id            TEXT NOT NULL,
    group_name         TEXT NOT NULL,
    PRIMARY KEY (user_id, group_name)
);

CREATE TABLE IF NOT EXISTS totp (
    user_id            TEXT PRIMARY KEY,
    secret_enc         TEXT NOT NULL,
    digits             INTEGER NOT NULL DEFAULT 6,
    period             INTEGER NOT NULL DEFAULT 30,
    confirmed_at       INTEGER,
    last_step          INTEGER
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL,
    rp_id              TEXT NOT NULL,
    credential_id      TEXT NOT NULL,
    public_key         TEXT NOT NULL,
    sign_count         INTEGER NOT NULL DEFAULT 0,
    transports         TEXT,
    aaguid             TEXT,
    label              TEXT,
    created_at         INTEGER NOT NULL,
    last_used_at       INTEGER,
    UNIQUE (rp_id, credential_id)
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id            TEXT NOT NULL,
    code_hash          TEXT NOT NULL,
    used_at            INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS oauth_identities (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL,
    provider           TEXT NOT NULL,
    subject            TEXT NOT NULL,
    email              TEXT,
    linked_at          INTEGER NOT NULL,
    auto_linked        INTEGER NOT NULL DEFAULT 0,
    UNIQUE (provider, subject)
);

CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash         TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL,
    expires_at         INTEGER NOT NULL,
    used_at            INTEGER,
    created_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS email_otp (
    user_id            TEXT PRIMARY KEY,
    code_hash          TEXT NOT NULL,
    expires_at         INTEGER NOT NULL,
    attempts           INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_username_lower ON users (username_lower);
CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups (group_name);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes (user_id);
CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON reset_tokens (user_id);
)sql";

std::int64_t read_schema_version(db::Database& database) {
    auto statement = database.prepare("SELECT value FROM meta WHERE key = ?");
    statement->bind(1, "schema_version");
    if (!statement->step()) {
        return 0;
    }
    const std::string value = statement->column_text(0);
    if (value.empty()) {
        return 0;
    }
    try {
        return std::stoll(value);
    } catch (const std::exception&) {
        throw db::Error("meta.schema_version is not a number: " + value);
    }
}

void write_schema_version(db::Database& database, std::int64_t version) {
    database.exec("DELETE FROM meta WHERE key = 'schema_version'");
    auto statement = database.prepare("INSERT INTO meta (key, value) VALUES (?, ?)");
    statement->bind(1, "schema_version").bind(2, std::to_string(version));
    statement->step();
}

}  // namespace

void migrate_user_schema(db::Database& database) {
    database.exec(
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)");

    const std::int64_t version = read_schema_version(database);
    if (version > kUserSchemaVersion) {
        throw db::Error("user schema version " + std::to_string(version) +
                        " is newer than this binary supports (" +
                        std::to_string(kUserSchemaVersion) + ")");
    }
    if (version >= kUserSchemaVersion) {
        return;
    }

    db::Transaction transaction(database);
    if (version < 1) {
        database.exec(kSchemaV1);
    }
    write_schema_version(database, kUserSchemaVersion);
    transaction.commit();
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
    auto statement =
        database_->prepare("SELECT group_name FROM user_groups WHERE user_id = ? ORDER BY group_name");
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
    auto statement = database_->prepare(
        "SELECT id, username, username_lower, password_hash, email, email_verified, disabled "
        "FROM users WHERE username_lower = ?");
    statement->bind(1, key);
    if (!statement->step()) {
        return std::nullopt;
    }

    users::User user = read_user(*statement);
    user.groups = read_groups(user.id);
    return user;
}

std::vector<users::User> SqlUserStore::list() const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT id, username, username_lower, password_hash, email, email_verified, disabled "
        "FROM users ORDER BY username_lower");

    std::vector<users::User> result;
    while (statement->step()) {
        users::User user = read_user(*statement);
        user.groups = read_groups(user.id);
        result.push_back(std::move(user));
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

std::unique_ptr<SqlUserStore> open_sqlite_user_store(const std::string& path,
                                                     const std::string& namespace_name) {
    auto database = db::open_sqlite(path);
    migrate_user_schema(*database);
    return std::make_unique<SqlUserStore>(std::move(database), namespace_name);
}

}  // namespace sha::store
