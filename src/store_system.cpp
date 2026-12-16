// SPDX-License-Identifier: GPL-3.0-or-later
#include "store_system.hpp"

#include "store_common.hpp"

#include <string>
#include <utility>
#include <vector>

namespace sha::store {

namespace {

using Statements = std::vector<std::string>;

Statements system_schema_v1(db::Dialect dialect) {
    switch (dialect) {
        case db::Dialect::Sqlite:
            return {
                R"sql(CREATE TABLE IF NOT EXISTS sessions (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT,
    ns                  TEXT NOT NULL,
    site_id             TEXT,
    mode                TEXT NOT NULL,
    score               INTEGER NOT NULL DEFAULT 0,
    factors             TEXT,
    external_identity   TEXT,
    auth_time           INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,
    last_seen           INTEGER NOT NULL,
    absolute_exp        INTEGER NOT NULL,
    ip                  TEXT,
    user_agent          TEXT,
    revoked             INTEGER NOT NULL DEFAULT 0
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS audit_log (
    id                  TEXT PRIMARY KEY,
    ts                  INTEGER NOT NULL,
    site_id             TEXT,
    ns                  TEXT,
    user_id             TEXT,
    username            TEXT,
    event               TEXT NOT NULL,
    outcome             TEXT NOT NULL,
    ip                  TEXT,
    detail              TEXT
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS rate_limits (
    bucket              TEXT PRIMARY KEY,
    window_start        INTEGER NOT NULL,
    count               INTEGER NOT NULL
))sql",
                "CREATE INDEX IF NOT EXISTS idx_sessions_absolute_exp ON sessions (absolute_exp)",
                "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)",
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts)",
            };
        case db::Dialect::Mysql:
            return {
                R"sql(CREATE TABLE IF NOT EXISTS sessions (
    id                  VARCHAR(64) NOT NULL,
    user_id             VARCHAR(64) NULL,
    ns                  VARCHAR(64) NOT NULL,
    site_id             VARCHAR(64) NULL,
    mode                VARCHAR(16) NOT NULL,
    score               INT NOT NULL DEFAULT 0,
    factors             TEXT NULL,
    external_identity   TEXT NULL,
    auth_time           BIGINT NOT NULL,
    created_at          BIGINT NOT NULL,
    last_seen           BIGINT NOT NULL,
    absolute_exp        BIGINT NOT NULL,
    ip                  VARCHAR(64) NULL,
    user_agent          TEXT NULL,
    revoked             TINYINT NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_sessions_absolute_exp (absolute_exp),
    KEY idx_sessions_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS audit_log (
    id                  VARCHAR(64) NOT NULL,
    ts                  BIGINT NOT NULL,
    site_id             VARCHAR(64) NULL,
    ns                  VARCHAR(64) NULL,
    user_id             VARCHAR(64) NULL,
    username            VARCHAR(255) NULL,
    event               VARCHAR(64) NOT NULL,
    outcome             VARCHAR(32) NOT NULL,
    ip                  VARCHAR(64) NULL,
    detail              TEXT NULL,
    PRIMARY KEY (id),
    KEY idx_audit_ts (ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
                R"sql(CREATE TABLE IF NOT EXISTS rate_limits (
    bucket              VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    window_start        BIGINT NOT NULL,
    count               INT NOT NULL,
    PRIMARY KEY (bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4)sql",
            };
        case db::Dialect::Postgres:
            return {
                R"sql(CREATE TABLE IF NOT EXISTS sessions (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT,
    ns                  TEXT NOT NULL,
    site_id             TEXT,
    mode                TEXT NOT NULL,
    score               INTEGER NOT NULL DEFAULT 0,
    factors             TEXT,
    external_identity   TEXT,
    auth_time           BIGINT NOT NULL,
    created_at          BIGINT NOT NULL,
    last_seen           BIGINT NOT NULL,
    absolute_exp        BIGINT NOT NULL,
    ip                  TEXT,
    user_agent          TEXT,
    revoked             SMALLINT NOT NULL DEFAULT 0
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS audit_log (
    id                  TEXT PRIMARY KEY,
    ts                  BIGINT NOT NULL,
    site_id             TEXT,
    ns                  TEXT,
    user_id             TEXT,
    username            TEXT,
    event               TEXT NOT NULL,
    outcome             TEXT NOT NULL,
    ip                  TEXT,
    detail              TEXT
))sql",
                R"sql(CREATE TABLE IF NOT EXISTS rate_limits (
    bucket              TEXT PRIMARY KEY,
    window_start        BIGINT NOT NULL,
    count               INTEGER NOT NULL
))sql",
                "CREATE INDEX IF NOT EXISTS idx_sessions_absolute_exp ON sessions (absolute_exp)",
                "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)",
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts)",
            };
    }
    return {};
}

}  // namespace

void migrate_system_schema(db::Database& database) {
    migrate_schema(database, kSystemSchemaVersion, system_schema_v1(database.dialect()));
}

SystemStore::SystemStore(std::unique_ptr<db::Database> database)
    : database_(std::move(database)) {}

void SystemStore::bind_optional(db::Statement& statement, int index, const std::string& value) {
    if (value.empty()) {
        statement.bind_null(index);
    } else {
        statement.bind(index, value);
    }
}

void SystemStore::insert_session(const SessionRecord& record) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "INSERT INTO sessions (id, user_id, ns, site_id, mode, score, factors, "
        "external_identity, auth_time, created_at, last_seen, absolute_exp, ip, user_agent, "
        "revoked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    statement->bind(1, record.id);
    bind_optional(*statement, 2, record.user_id);
    statement->bind(3, record.ns);
    bind_optional(*statement, 4, record.site);
    statement->bind(5, record.mode)
        .bind(6, static_cast<std::int64_t>(record.score));
    bind_optional(*statement, 7, record.factors);
    bind_optional(*statement, 8, record.external_identity);
    statement->bind(9, record.auth_time)
        .bind(10, record.created_at)
        .bind(11, record.last_seen)
        .bind(12, record.absolute_exp);
    bind_optional(*statement, 13, record.ip);
    bind_optional(*statement, 14, record.user_agent);
    statement->bind(15, static_cast<std::int64_t>(record.revoked ? 1 : 0));
    statement->step();
}

SessionRecord SystemStore::read_session(db::Statement& statement) const {
    SessionRecord record;
    record.id = statement.column_text(0);
    if (!statement.column_null(1)) {
        record.user_id = statement.column_text(1);
    }
    record.ns = statement.column_text(2);
    if (!statement.column_null(3)) {
        record.site = statement.column_text(3);
    }
    record.mode = statement.column_text(4);
    record.score = static_cast<int>(statement.column_int(5));
    if (!statement.column_null(6)) {
        record.factors = statement.column_text(6);
    }
    if (!statement.column_null(7)) {
        record.external_identity = statement.column_text(7);
    }
    record.auth_time = statement.column_int(8);
    record.created_at = statement.column_int(9);
    record.last_seen = statement.column_int(10);
    record.absolute_exp = statement.column_int(11);
    if (!statement.column_null(12)) {
        record.ip = statement.column_text(12);
    }
    if (!statement.column_null(13)) {
        record.user_agent = statement.column_text(13);
    }
    record.revoked = statement.column_int(14) != 0;
    return record;
}

std::optional<SessionRecord> SystemStore::find_session(std::string_view id) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT id, user_id, ns, site_id, mode, score, factors, external_identity, auth_time, "
        "created_at, last_seen, absolute_exp, ip, user_agent, revoked "
        "FROM sessions WHERE id = ?");
    statement->bind(1, id);
    if (!statement->step()) {
        return std::nullopt;
    }
    return read_session(*statement);
}

bool SystemStore::touch_session(std::string_view id, std::int64_t last_seen) {
    std::lock_guard lock(mutex_);
    auto statement =
        database_->prepare("UPDATE sessions SET last_seen = ? WHERE id = ? AND revoked = 0");
    statement->bind(1, last_seen).bind(2, id);
    statement->step();
    return database_->changes() > 0;
}

bool SystemStore::update_session_factors(std::string_view id, int score,
                                         std::string_view factors) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "UPDATE sessions SET score = ?, factors = ? WHERE id = ? AND revoked = 0");
    statement->bind(1, static_cast<std::int64_t>(score));
    statement->bind(2, factors);
    statement->bind(3, id);
    statement->step();
    return database_->changes() > 0;
}

bool SystemStore::revoke_session(std::string_view id) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("UPDATE sessions SET revoked = 1 WHERE id = ?");
    statement->bind(1, id);
    statement->step();
    return database_->changes() > 0;
}

std::size_t SystemStore::revoke_user_sessions(std::string_view user_id,
                                              std::string_view keep_id) {
    std::lock_guard lock(mutex_);
    std::unique_ptr<db::Statement> statement;
    if (keep_id.empty()) {
        statement =
            database_->prepare("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0");
        statement->bind(1, user_id);
    } else {
        statement = database_->prepare(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id <> ? AND revoked = 0");
        statement->bind(1, user_id).bind(2, keep_id);
    }
    statement->step();
    return static_cast<std::size_t>(database_->changes());
}

std::size_t SystemStore::delete_expired_sessions(std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM sessions WHERE absolute_exp <= ?");
    statement->bind(1, now);
    statement->step();
    return static_cast<std::size_t>(database_->changes());
}

std::size_t SystemStore::count_sessions() const {
    std::lock_guard lock(mutex_);
    // Count what the dashboard and metrics call active sessions. Revoked rows
    // stay until the expiry sweep, but they no longer authenticate anyone.
    auto statement = database_->prepare("SELECT COUNT(*) FROM sessions WHERE revoked = 0");
    if (!statement->step()) {
        return 0;
    }
    return static_cast<std::size_t>(statement->column_int(0));
}

std::vector<SessionRecord> SystemStore::list_sessions(std::size_t limit) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT id, user_id, ns, site_id, mode, score, factors, external_identity, auth_time, "
        "created_at, last_seen, absolute_exp, ip, user_agent, revoked "
        "FROM sessions WHERE revoked = 0 ORDER BY last_seen DESC, id DESC LIMIT ?");
    statement->bind(1, static_cast<std::int64_t>(limit));

    std::vector<SessionRecord> records;
    while (statement->step()) {
        records.push_back(read_session(*statement));
    }
    return records;
}

void SystemStore::append_audit(const AuditEntry& entry) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "INSERT INTO audit_log (id, ts, site_id, ns, user_id, username, event, outcome, ip, "
        "detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    statement->bind(1, entry.id).bind(2, entry.ts);
    bind_optional(*statement, 3, entry.site);
    bind_optional(*statement, 4, entry.ns);
    bind_optional(*statement, 5, entry.user_id);
    bind_optional(*statement, 6, entry.username);
    statement->bind(7, entry.event).bind(8, entry.outcome);
    bind_optional(*statement, 9, entry.ip);
    bind_optional(*statement, 10, entry.detail);
    statement->step();
}

AuditEntry SystemStore::read_audit(db::Statement& statement) const {
    AuditEntry entry;
    entry.id = statement.column_text(0);
    entry.ts = statement.column_int(1);
    if (!statement.column_null(2)) {
        entry.site = statement.column_text(2);
    }
    if (!statement.column_null(3)) {
        entry.ns = statement.column_text(3);
    }
    if (!statement.column_null(4)) {
        entry.user_id = statement.column_text(4);
    }
    if (!statement.column_null(5)) {
        entry.username = statement.column_text(5);
    }
    entry.event = statement.column_text(6);
    entry.outcome = statement.column_text(7);
    if (!statement.column_null(8)) {
        entry.ip = statement.column_text(8);
    }
    if (!statement.column_null(9)) {
        entry.detail = statement.column_text(9);
    }
    return entry;
}

std::vector<AuditEntry> SystemStore::recent_audit(std::size_t limit) const {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare(
        "SELECT id, ts, site_id, ns, user_id, username, event, outcome, ip, detail "
        "FROM audit_log ORDER BY ts DESC, id DESC LIMIT ?");
    statement->bind(1, static_cast<std::int64_t>(limit));

    std::vector<AuditEntry> entries;
    while (statement->step()) {
        entries.push_back(read_audit(*statement));
    }
    return entries;
}

std::size_t SystemStore::prune_audit(std::int64_t before) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM audit_log WHERE ts < ?");
    statement->bind(1, before);
    statement->step();
    return static_cast<std::size_t>(database_->changes());
}

std::optional<RateBucket> SystemStore::get_rate(std::string_view bucket) const {
    std::lock_guard lock(mutex_);
    auto statement =
        database_->prepare("SELECT window_start, count FROM rate_limits WHERE bucket = ?");
    statement->bind(1, bucket);
    if (!statement->step()) {
        return std::nullopt;
    }
    RateBucket value;
    value.window_start = statement->column_int(0);
    value.count = statement->column_int(1);
    return value;
}

void SystemStore::set_rate(std::string_view bucket, const RateBucket& value) {
    std::lock_guard lock(mutex_);
    {
        auto update =
            database_->prepare("UPDATE rate_limits SET window_start = ?, count = ? WHERE bucket = ?");
        update->bind(1, value.window_start).bind(2, value.count).bind(3, bucket);
        update->step();
        if (database_->changes() > 0) {
            return;
        }
    }
    auto insert =
        database_->prepare("INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, ?)");
    insert->bind(1, bucket).bind(2, value.window_start).bind(3, value.count);
    insert->step();
}

void SystemStore::delete_rate(std::string_view bucket) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM rate_limits WHERE bucket = ?");
    statement->bind(1, bucket);
    statement->step();
}

std::int64_t SystemStore::record_rate_failure(std::string_view bucket, std::int64_t now,
                                              std::int64_t window_ms) {
    const std::int64_t cutoff = now - window_ms;
    {
        std::lock_guard lock(mutex_);
        // One statement so two nodes cannot both read and then overwrite the
        // counter. A row at or before the cutoff starts a fresh window.
        std::unique_ptr<db::Statement> statement;
        switch (database_->dialect()) {
            case db::Dialect::Sqlite:
            case db::Dialect::Postgres:
                statement = database_->prepare(
                    "INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1) "
                    "ON CONFLICT (bucket) DO UPDATE SET "
                    "count = CASE WHEN rate_limits.window_start <= ? THEN 1 "
                    "ELSE rate_limits.count + 1 END, "
                    "window_start = CASE WHEN rate_limits.window_start <= ? THEN ? "
                    "ELSE rate_limits.window_start END");
                statement->bind(1, bucket).bind(2, now).bind(3, cutoff).bind(4, cutoff);
                statement->bind(5, now);
                break;
            case db::Dialect::Mysql:
                statement = database_->prepare(
                    "INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1) "
                    "ON DUPLICATE KEY UPDATE "
                    "count = IF(window_start <= ?, 1, count + 1), "
                    "window_start = IF(window_start <= ?, ?, window_start)");
                statement->bind(1, bucket).bind(2, now).bind(3, cutoff).bind(4, cutoff);
                statement->bind(5, now);
                break;
        }
        statement->step();
    }
    const auto bucket_value = get_rate(bucket);
    return bucket_value.has_value() ? bucket_value->count : 1;
}

std::size_t SystemStore::prune_rates(std::int64_t cutoff) {
    std::lock_guard lock(mutex_);
    auto statement = database_->prepare("DELETE FROM rate_limits WHERE window_start < ?");
    statement->bind(1, cutoff);
    statement->step();
    return static_cast<std::size_t>(database_->changes());
}

std::unique_ptr<SystemStore> open_sqlite_system_store(const std::string& path) {
    auto database = db::open_sqlite(path);
    migrate_system_schema(*database);
    return std::make_unique<SystemStore>(std::move(database));
}

std::unique_ptr<SystemStore> open_mysql_system_store(const std::string& dsn) {
    auto database = db::open_mysql(dsn);
    migrate_system_schema(*database);
    return std::make_unique<SystemStore>(std::move(database));
}

std::unique_ptr<SystemStore> open_postgres_system_store(const std::string& dsn) {
    auto database = db::open_postgres(dsn);
    migrate_system_schema(*database);
    return std::make_unique<SystemStore>(std::move(database));
}

}  // namespace sha::store
