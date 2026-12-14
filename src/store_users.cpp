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
            return {
                R"sql(CREATE TABLE IF NOT EXISTS users (
    id                  TEXT PRIMARY KEY,
    username            TEXT NOT NULL,
    username_lower      TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    email               TEXT,
    email_verified      SMALLINT NOT NULL DEFAULT 0,
    disabled            SMALLINT NOT NULL DEFAULT 0,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    password_changed_at BIGINT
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
    confirmed_at        BIGINT,
    last_step           BIGINT
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    rp_id               TEXT NOT NULL,
    credential_id       TEXT NOT NULL,
    public_key          TEXT NOT NULL,
    sign_count          BIGINT NOT NULL DEFAULT 0,
    transports          TEXT,
    aaguid              TEXT,
    label               TEXT,
    created_at          BIGINT NOT NULL,
    last_used_at        BIGINT,
    UNIQUE (rp_id, credential_id)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id             TEXT NOT NULL,
    code_hash           TEXT NOT NULL,
    used_at             BIGINT,
    PRIMARY KEY (user_id, code_hash)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS oauth_identities (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    provider            TEXT NOT NULL,
    subject             TEXT NOT NULL,
    email               TEXT,
    linked_at           BIGINT NOT NULL,
    auto_linked         SMALLINT NOT NULL DEFAULT 0,
    UNIQUE (provider, subject)
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash          TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    expires_at          BIGINT NOT NULL,
    used_at             BIGINT,
    created_at          BIGINT NOT NULL
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS email_otp (
    user_id             TEXT PRIMARY KEY,
    code_hash           TEXT NOT NULL,
    expires_at          BIGINT NOT NULL,
    attempts            INTEGER NOT NULL DEFAULT 0,
    created_at          BIGINT NOT NULL
))sql",
                "CREATE INDEX IF NOT EXISTS idx_users_username_lower ON users (username_lower)",
                "CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups (group_name)",
                "CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes (user_id)",
                "CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON reset_tokens (user_id)",
            };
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

std::optional<users::User> SqlUserStore::find_by_email(std::string_view email) const {
    if (email.empty()) {
        return std::nullopt;
    }
    const std::string key = users::lowercase_ascii(email);

    std::lock_guard lock(mutex_);
    users::User user;
    {
        auto statement = database_->prepare(
            "SELECT id, username, username_lower, password_hash, email, email_verified, disabled "
            "FROM users WHERE LOWER(email) = ? AND email_verified = 1");
        statement->bind(1, key);
        if (!statement->step()) {
            return std::nullopt;
        }
        user = read_user(*statement);
    }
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

bool SqlUserStore::set_email(std::string_view username_lower, std::string_view email,
                             bool verified, std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "UPDATE users SET email = ?, email_verified = ?, updated_at = ? "
        "WHERE username_lower = ?");
    if (email.empty()) {
        statement->bind_null(1);
    } else {
        statement->bind(1, email);
    }
    statement->bind(2, static_cast<std::int64_t>(verified ? 1 : 0));
    statement->bind(3, now);
    statement->bind(4, users::lowercase_ascii(username_lower));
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

std::optional<users::User> SqlUserStore::find_by_id(std::string_view id) const {
    std::lock_guard lock(mutex_);
    users::User user;
    {
        auto statement = database_->prepare(
            "SELECT id, username, username_lower, password_hash, email, email_verified, disabled "
            "FROM users WHERE id = ?");
        statement->bind(1, id);
        if (!statement->step()) {
            return std::nullopt;
        }
        user = read_user(*statement);
    }
    user.groups = read_groups(user.id);
    return user;
}

std::optional<TotpRecord> SqlUserStore::find_totp(std::string_view user_id) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT user_id, secret_enc, digits, period, confirmed_at, last_step FROM totp "
        "WHERE user_id = ?");
    statement->bind(1, user_id);
    if (!statement->step()) {
        return std::nullopt;
    }
    TotpRecord record;
    record.user_id = statement->column_text(0);
    record.secret_enc = statement->column_text(1);
    record.digits = static_cast<int>(statement->column_int(2));
    record.period = static_cast<int>(statement->column_int(3));
    if (!statement->column_null(4)) {
        record.confirmed_at = statement->column_int(4);
    }
    if (!statement->column_null(5)) {
        record.last_step = statement->column_int(5);
    }
    return record;
}

void SqlUserStore::upsert_totp(const TotpRecord& record) {
    std::lock_guard lock(mutex_);
    // Clearing confirmed_at when the secret changes forces a fresh code before
    // the new secret is trusted.
    {
        auto remove = database_->prepare("DELETE FROM totp WHERE user_id = ?");
        remove->bind(1, record.user_id);
        remove->step();
    }
    auto insert = database_->prepare(
        "INSERT INTO totp (user_id, secret_enc, digits, period, confirmed_at, last_step) "
        "VALUES (?, ?, ?, ?, ?, ?)");
    insert->bind(1, record.user_id);
    insert->bind(2, record.secret_enc);
    insert->bind(3, static_cast<std::int64_t>(record.digits));
    insert->bind(4, static_cast<std::int64_t>(record.period));
    if (record.confirmed_at.has_value()) {
        insert->bind(5, *record.confirmed_at);
    } else {
        insert->bind_null(5);
    }
    if (record.last_step.has_value()) {
        insert->bind(6, *record.last_step);
    } else {
        insert->bind_null(6);
    }
    insert->step();
}

void SqlUserStore::confirm_totp(std::string_view user_id, std::int64_t confirmed_at) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("UPDATE totp SET confirmed_at = ? WHERE user_id = ?");
    statement->bind(1, confirmed_at);
    statement->bind(2, user_id);
    statement->step();
}

void SqlUserStore::set_totp_last_step(std::string_view user_id, std::int64_t last_step) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("UPDATE totp SET last_step = ? WHERE user_id = ?");
    statement->bind(1, last_step);
    statement->bind(2, user_id);
    statement->step();
}

void SqlUserStore::delete_totp(std::string_view user_id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM totp WHERE user_id = ?");
    statement->bind(1, user_id);
    statement->step();
}

std::optional<EmailOtpRecord> SqlUserStore::find_email_otp(std::string_view user_id) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT user_id, code_hash, expires_at, attempts, created_at FROM email_otp "
        "WHERE user_id = ?");
    statement->bind(1, user_id);
    if (!statement->step()) {
        return std::nullopt;
    }
    EmailOtpRecord record;
    record.user_id = statement->column_text(0);
    record.code_hash = statement->column_text(1);
    record.expires_at = statement->column_int(2);
    record.attempts = static_cast<int>(statement->column_int(3));
    record.created_at = statement->column_int(4);
    return record;
}

void SqlUserStore::upsert_email_otp(const EmailOtpRecord& record) {
    std::lock_guard lock(mutex_);
    // Replace (rather than update) so a reused user id can never inherit an
    // attempt counter from an older code.
    {
        auto remove = database_->prepare("DELETE FROM email_otp WHERE user_id = ?");
        remove->bind(1, record.user_id);
        remove->step();
    }
    auto insert = database_->prepare(
        "INSERT INTO email_otp (user_id, code_hash, expires_at, attempts, created_at) "
        "VALUES (?, ?, ?, ?, ?)");
    insert->bind(1, record.user_id);
    insert->bind(2, record.code_hash);
    insert->bind(3, record.expires_at);
    insert->bind(4, static_cast<std::int64_t>(record.attempts));
    insert->bind(5, record.created_at);
    insert->step();
}

void SqlUserStore::set_email_otp_attempts(std::string_view user_id, int attempts) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("UPDATE email_otp SET attempts = ? WHERE user_id = ?");
    statement->bind(1, static_cast<std::int64_t>(attempts));
    statement->bind(2, user_id);
    statement->step();
}

void SqlUserStore::delete_email_otp(std::string_view user_id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM email_otp WHERE user_id = ?");
    statement->bind(1, user_id);
    statement->step();
}

std::optional<ResetTokenRecord> SqlUserStore::find_reset_token(
    std::string_view token_hash) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT token_hash, user_id, expires_at, created_at FROM reset_tokens "
        "WHERE token_hash = ?");
    statement->bind(1, token_hash);
    if (!statement->step()) {
        return std::nullopt;
    }
    ResetTokenRecord record;
    record.token_hash = statement->column_text(0);
    record.user_id = statement->column_text(1);
    record.expires_at = statement->column_int(2);
    record.created_at = statement->column_int(3);
    return record;
}

std::optional<ResetTokenRecord> SqlUserStore::find_reset_token_for_user(
    std::string_view user_id) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT token_hash, user_id, expires_at, created_at FROM reset_tokens "
        "WHERE user_id = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1");
    statement->bind(1, user_id);
    if (!statement->step()) {
        return std::nullopt;
    }
    ResetTokenRecord record;
    record.token_hash = statement->column_text(0);
    record.user_id = statement->column_text(1);
    record.expires_at = statement->column_int(2);
    record.created_at = statement->column_int(3);
    return record;
}

void SqlUserStore::insert_reset_token(const ResetTokenRecord& record) {
    std::lock_guard lock(mutex_);
    // Only the newest link may work, and expired rows are of no use to anyone.
    {
        auto remove = database_->prepare(
            "DELETE FROM reset_tokens WHERE user_id = ? OR expires_at <= ?");
        remove->bind(1, record.user_id);
        remove->bind(2, record.created_at);
        remove->step();
    }
    auto insert = database_->prepare(
        "INSERT INTO reset_tokens (token_hash, user_id, expires_at, created_at) "
        "VALUES (?, ?, ?, ?)");
    insert->bind(1, record.token_hash);
    insert->bind(2, record.user_id);
    insert->bind(3, record.expires_at);
    insert->bind(4, record.created_at);
    insert->step();
}

std::optional<std::string> SqlUserStore::consume_reset_token(std::string_view token_hash,
                                                             std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto select = database_->prepare(
        "SELECT user_id FROM reset_tokens WHERE token_hash = ? AND used_at IS NULL "
        "AND expires_at > ?");
    select->bind(1, token_hash);
    select->bind(2, now);
    if (!select->step()) {
        return std::nullopt;
    }
    const std::string user_id = select->column_text(0);
    auto update = database_->prepare(
        "UPDATE reset_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL");
    update->bind(1, now);
    update->bind(2, token_hash);
    update->step();
    if (database_->changes() == 0) {
        return std::nullopt;
    }
    return user_id;
}

void SqlUserStore::delete_reset_tokens(std::string_view user_id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM reset_tokens WHERE user_id = ?");
    statement->bind(1, user_id);
    statement->step();
}

void SqlUserStore::replace_recovery_codes(std::string_view user_id,
                                          const std::vector<std::string>& code_hashes,
                                          std::int64_t now) {
    std::lock_guard lock(mutex_);
    db::Transaction transaction(*database_);
    {
        auto remove = database_->prepare("DELETE FROM recovery_codes WHERE user_id = ?");
        remove->bind(1, user_id);
        remove->step();
    }
    for (const std::string& hash : code_hashes) {
        auto insert = database_->prepare(
            "INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES (?, ?, ?)");
        insert->bind(1, user_id);
        insert->bind(2, hash);
        insert->bind_null(3);
        insert->step();
    }
    (void)now;
    transaction.commit();
}

bool SqlUserStore::consume_recovery_code(std::string_view user_id,
                                         std::string_view code_hash,
                                         std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? "
        "AND used_at IS NULL");
    statement->bind(1, now);
    statement->bind(2, user_id);
    statement->bind(3, code_hash);
    statement->step();
    return database_->changes() > 0;
}

std::size_t SqlUserStore::count_unused_recovery_codes(std::string_view user_id) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL");
    statement->bind(1, user_id);
    if (!statement->step()) {
        return 0;
    }
    return static_cast<std::size_t>(statement->column_int(0));
}

void SqlUserStore::delete_recovery_codes(std::string_view user_id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM recovery_codes WHERE user_id = ?");
    statement->bind(1, user_id);
    statement->step();
}

std::vector<WebAuthnCredential> SqlUserStore::list_webauthn(std::string_view user_id,
                                                           std::string_view rp_id) const {
    std::lock_guard lock(mutex_);
    const bool all = rp_id.empty();
    auto statement = database_->prepare(
        all ? "SELECT id, user_id, rp_id, credential_id, public_key, sign_count, transports, "
              "aaguid, label, created_at, last_used_at FROM webauthn_credentials "
              "WHERE user_id = ? ORDER BY created_at"
            : "SELECT id, user_id, rp_id, credential_id, public_key, sign_count, transports, "
              "aaguid, label, created_at, last_used_at FROM webauthn_credentials "
              "WHERE user_id = ? AND rp_id = ? ORDER BY created_at");
    statement->bind(1, user_id);
    if (!all) {
        statement->bind(2, rp_id);
    }
    std::vector<WebAuthnCredential> result;
    while (statement->step()) {
        WebAuthnCredential credential;
        credential.id = statement->column_text(0);
        credential.user_id = statement->column_text(1);
        credential.rp_id = statement->column_text(2);
        credential.credential_id = statement->column_text(3);
        credential.public_key = statement->column_text(4);
        credential.sign_count = statement->column_int(5);
        credential.transports = statement->column_text(6);
        credential.aaguid = statement->column_text(7);
        credential.label = statement->column_text(8);
        credential.created_at = statement->column_int(9);
        if (!statement->column_null(10)) {
            credential.last_used_at = statement->column_int(10);
        }
        result.push_back(std::move(credential));
    }
    return result;
}

void SqlUserStore::insert_webauthn(const WebAuthnCredential& credential) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "INSERT INTO webauthn_credentials (id, user_id, rp_id, credential_id, public_key, "
        "sign_count, transports, aaguid, label, created_at, last_used_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    statement->bind(1, credential.id);
    statement->bind(2, credential.user_id);
    statement->bind(3, credential.rp_id);
    statement->bind(4, credential.credential_id);
    statement->bind(5, credential.public_key);
    statement->bind(6, credential.sign_count);
    statement->bind(7, credential.transports);
    statement->bind(8, credential.aaguid);
    statement->bind(9, credential.label);
    statement->bind(10, credential.created_at);
    statement->bind(11, credential.last_used_at);
    statement->step();
}

void SqlUserStore::update_webauthn(std::string_view id, std::int64_t sign_count,
                                   std::int64_t last_used_at, std::string_view label) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ?, label = ? "
        "WHERE id = ?");
    statement->bind(1, sign_count);
    statement->bind(2, last_used_at);
    statement->bind(3, label);
    statement->bind(4, id);
    statement->step();
}

void SqlUserStore::delete_webauthn(std::string_view id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM webauthn_credentials WHERE id = ?");
    statement->bind(1, id);
    statement->step();
}

std::optional<OAuthIdentity> SqlUserStore::find_oauth_identity(std::string_view provider,
                                                              std::string_view subject) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT id, user_id, provider, subject, email, linked_at, auto_linked "
        "FROM oauth_identities WHERE provider = ? AND subject = ?");
    statement->bind(1, provider);
    statement->bind(2, subject);
    if (!statement->step()) {
        return std::nullopt;
    }
    OAuthIdentity identity;
    identity.id = statement->column_text(0);
    identity.user_id = statement->column_text(1);
    identity.provider = statement->column_text(2);
    identity.subject = statement->column_text(3);
    if (!statement->column_null(4)) {
        identity.email = statement->column_text(4);
    }
    identity.linked_at = statement->column_int(5);
    identity.auto_linked = statement->column_int(6) != 0;
    return identity;
}

std::vector<OAuthIdentity> SqlUserStore::list_oauth_identities(
    std::string_view user_id) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT id, user_id, provider, subject, email, linked_at, auto_linked "
        "FROM oauth_identities WHERE user_id = ? ORDER BY linked_at");
    statement->bind(1, user_id);
    std::vector<OAuthIdentity> result;
    while (statement->step()) {
        OAuthIdentity identity;
        identity.id = statement->column_text(0);
        identity.user_id = statement->column_text(1);
        identity.provider = statement->column_text(2);
        identity.subject = statement->column_text(3);
        if (!statement->column_null(4)) {
            identity.email = statement->column_text(4);
        }
        identity.linked_at = statement->column_int(5);
        identity.auto_linked = statement->column_int(6) != 0;
        result.push_back(std::move(identity));
    }
    return result;
}

void SqlUserStore::insert_oauth_identity(const OAuthIdentity& identity) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "INSERT INTO oauth_identities (id, user_id, provider, subject, email, linked_at, "
        "auto_linked) VALUES (?, ?, ?, ?, ?, ?, ?)");
    statement->bind(1, identity.id);
    statement->bind(2, identity.user_id);
    statement->bind(3, identity.provider);
    statement->bind(4, identity.subject);
    statement->bind(5, identity.email);
    statement->bind(6, identity.linked_at);
    statement->bind(7, static_cast<std::int64_t>(identity.auto_linked ? 1 : 0));
    statement->step();
}

void SqlUserStore::delete_oauth_identity(std::string_view id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM oauth_identities WHERE id = ?");
    statement->bind(1, id);
    statement->step();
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
            database = db::open_postgres(ns.dsn);
            break;
        case config::Store::Csv:
        case config::Store::Txt:
        case config::Store::Inline:
            throw db::Error("namespace " + ns.name + " does not use an SQL store");
    }
    migrate_user_schema(*database);
    return std::make_unique<SqlUserStore>(std::move(database), ns.name);
}

}  // namespace sha::store
