// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "db.hpp"

namespace sha::store {

// Schema version of the system database (sessions, audit, rate limits).
inline constexpr std::int64_t kSystemSchemaVersion = 1;

void migrate_system_schema(db::Database& database);

// One server-side session row. All timestamps are Unix milliseconds.
struct SessionRecord {
    std::string id;
    std::string user_id;  // empty for external-only identities
    std::string ns;
    std::string site;
    std::string mode;
    int score = 0;
    std::string factors;            // comma separated factor names, may be empty
    std::string external_identity;  // JSON object, may be empty
    std::int64_t auth_time = 0;
    std::int64_t created_at = 0;
    std::int64_t last_seen = 0;
    std::int64_t absolute_exp = 0;
    std::string ip;
    std::string user_agent;
    bool revoked = false;
};

struct AuditEntry {
    std::string id;
    std::int64_t ts = 0;
    std::string site;
    std::string ns;
    std::string user_id;
    std::string username;
    std::string event;
    std::string outcome;
    std::string ip;
    std::string detail;
};

struct RateBucket {
    std::int64_t window_start = 0;
    std::int64_t count = 0;
};

// Thin SQL layer over the system database. Policy (idle timeouts, sliding,
// remember-me) lives in sha::session; this class only reads and writes rows.
class SystemStore {
   public:
    explicit SystemStore(std::unique_ptr<db::Database> database);

    db::Database& database() { return *database_; }

    void insert_session(const SessionRecord& record);
    std::optional<SessionRecord> find_session(std::string_view id) const;

    // Returns false when the session does not exist or was revoked.
    bool touch_session(std::string_view id, std::int64_t last_seen);

    // Replaces the score and factor list after a successful step-up factor.
    bool update_session_factors(std::string_view id, int score, std::string_view factors);
    bool revoke_session(std::string_view id);

    // Revokes every session of a user except `keep_id` (may be empty).
    std::size_t revoke_user_sessions(std::string_view user_id, std::string_view keep_id);

    std::size_t delete_expired_sessions(std::int64_t now);
    // Active sessions only: revoked rows are kept for the expiry sweep but are
    // not counted here.
    std::size_t count_sessions() const;

    // Admin console: most recently seen sessions first, including ones that
    // are about to expire. Revoked rows are skipped.
    std::vector<SessionRecord> list_sessions(std::size_t limit) const;

    void append_audit(const AuditEntry& entry);
    std::vector<AuditEntry> recent_audit(std::size_t limit) const;
    std::size_t prune_audit(std::int64_t before);

    std::optional<RateBucket> get_rate(std::string_view bucket) const;
    void set_rate(std::string_view bucket, const RateBucket& value);
    void delete_rate(std::string_view bucket);

    // Atomically counts one failure for `bucket` in a fixed window, starting a
    // new window when the stored one is older than `window_ms`. Returns the
    // count after the increment. The upsert keeps concurrent instances from
    // losing failures.
    std::int64_t record_rate_failure(std::string_view bucket, std::int64_t now,
                                     std::int64_t window_ms);

    // Deletes windows that started before `cutoff`.
    std::size_t prune_rates(std::int64_t cutoff);

   private:
    void bind_optional(db::Statement& statement, int index, const std::string& value);

    SessionRecord read_session(db::Statement& statement) const;
    AuditEntry read_audit(db::Statement& statement) const;

    mutable std::mutex mutex_;
    std::unique_ptr<db::Database> database_;
};

// Opens (and migrates) the system database at `path` (SQLite) or `dsn`.
std::unique_ptr<SystemStore> open_sqlite_system_store(const std::string& path);
std::unique_ptr<SystemStore> open_mysql_system_store(const std::string& dsn);
std::unique_ptr<SystemStore> open_postgres_system_store(const std::string& dsn);

}  // namespace sha::store
