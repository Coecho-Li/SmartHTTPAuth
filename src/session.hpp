// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "config.hpp"
#include "store_system.hpp"

namespace sha::session {

// Lifetime rules for one site. Remember-me uses the longer pair.
struct Settings {
    std::chrono::milliseconds idle{std::chrono::hours(12)};
    std::chrono::milliseconds absolute{std::chrono::hours(24 * 7)};
    std::chrono::milliseconds remember_idle{std::chrono::hours(24 * 30)};
    std::chrono::milliseconds remember_absolute{std::chrono::hours(24 * 30)};
    std::chrono::milliseconds slide_interval{std::chrono::seconds(60)};
};

Settings settings_from(const config::SessionSettings& config);

// Describes a session that is about to be created.
struct NewSession {
    std::string user_id;
    std::string ns;
    std::string site;
    std::string mode;
    int score = 0;
    std::string factors;
    std::string external_identity;
    std::string ip;
    std::string user_agent;
    bool remember = false;
};

// Session validation failed or the session is gone.
enum class Status {
    Valid,
    Missing,
    Revoked,
    Expired,
};

// Issues, validates and revokes server-side sessions. A small LRU cache
// absorbs the per-request lookup; entries are re-read from the database once
// they are older than the slide interval so that revocations from other
// nodes are noticed.
class Manager {
   public:
    Manager(std::shared_ptr<store::SystemStore> store, Settings settings,
            std::map<std::string, Settings> by_site = {});

    // Creates a row and returns the new session id.
    std::string issue(const NewSession& session, std::int64_t now);

    // Validates a session id, sliding `last_seen` when due.
    Status validate(std::string_view id, std::int64_t now, store::SessionRecord* out);

    bool revoke(std::string_view id);

    // Drops the cached copy so the next validate() re-reads the row.
    void invalidate(std::string_view id);
    std::size_t revoke_user(std::string_view user_id, std::string_view keep_id);

    // Deletes expired rows and drops stale cache entries.
    std::size_t purge(std::int64_t now);

    void set_cache_capacity(std::size_t capacity);
    std::size_t cached() const;

    // Lifetime rules that apply to `site` (per-site overrides included).
    const Settings& settings_for(std::string_view site) const;

   private:
    struct CacheEntry {
        store::SessionRecord record;
        std::int64_t checked_at = 0;
        std::list<std::string>::iterator position;
    };

    void put(const store::SessionRecord& record, std::int64_t checked_at);
    void drop(std::string_view id);

    std::shared_ptr<store::SystemStore> store_;
    Settings defaults_;
    std::map<std::string, Settings> by_site_;

    mutable std::mutex mutex_;
    std::unordered_map<std::string, CacheEntry> cache_;
    std::list<std::string> order_;  // most recently used first
    std::size_t capacity_ = 4096;
};

}  // namespace sha::session
