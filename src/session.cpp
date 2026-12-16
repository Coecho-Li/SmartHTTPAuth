// SPDX-License-Identifier: GPL-3.0-or-later
#include "session.hpp"

#include "crypto.hpp"
#include "time_util.hpp"

#include <string>
#include <utility>

namespace sha::session {

namespace {

std::int64_t millis(std::chrono::milliseconds value) { return value.count(); }

}  // namespace

Settings settings_from(const config::SessionSettings& config) {
    Settings settings;
    settings.idle = config.idle;
    settings.absolute = config.absolute;
    settings.remember_idle = config.remember;
    settings.remember_absolute = config.remember;
    settings.slide_interval = config.slide_interval;
    return settings;
}

Manager::Manager(std::shared_ptr<store::SystemStore> store, Settings settings,
                 std::map<std::string, Settings> by_site)
    : store_(std::move(store)), defaults_(settings), by_site_(std::move(by_site)) {}

const Settings& Manager::settings_for(std::string_view site) const {
    if (!site.empty()) {
        const auto it = by_site_.find(std::string(site));
        if (it != by_site_.end()) {
            return it->second;
        }
    }
    return defaults_;
}

std::string Manager::issue(const NewSession& session, std::int64_t now) {
    store::SessionRecord record;
    record.id = crypto::random_token(32);
    record.user_id = session.user_id;
    record.ns = session.ns;
    record.site = session.site;
    record.mode = session.mode;
    record.score = session.score;
    record.factors = session.factors;
    record.external_identity = session.external_identity;
    record.auth_time = now;
    record.created_at = now;
    record.last_seen = now;

    const Settings& settings = settings_for(session.site);
    const auto absolute = session.remember ? settings.remember_absolute : settings.absolute;
    record.absolute_exp = now + millis(absolute);
    record.ip = session.ip;
    record.user_agent = session.user_agent;

    store_->insert_session(record);

    std::lock_guard lock(mutex_);
    put(record, now);
    return record.id;
}

Status Manager::validate(std::string_view id, std::int64_t now, store::SessionRecord* out) {
    std::lock_guard lock(mutex_);

    const auto cached = cache_.find(std::string(id));
    store::SessionRecord record;
    // Timestamp of the last time the database confirmed this row. Keeping it
    // (instead of `now`) on cache hits is what forces a periodic re-read.
    std::int64_t checked_at = now;

    if (cached != cache_.end() &&
        now - cached->second.checked_at <
            millis(settings_for(cached->second.record.site).slide_interval)) {
        record = cached->second.record;
        checked_at = cached->second.checked_at;
        order_.splice(order_.begin(), order_, cached->second.position);
    } else {
        const auto loaded = store_->find_session(id);
        if (!loaded.has_value()) {
            drop(id);
            return Status::Missing;
        }
        record = *loaded;
    }

    if (record.revoked) {
        drop(id);
        return Status::Revoked;
    }
    if (now >= record.absolute_exp) {
        drop(id);
        return Status::Expired;
    }

    const Settings& settings = settings_for(record.site);
    const std::int64_t lifetime = record.absolute_exp - record.created_at;
    // Classify against the site's normal absolute lifetime, not the global
    // remember value: a per-site normal cap can be longer than 30 days, and
    // such sessions must not be mistaken for "remember me".
    const bool remember = lifetime > millis(settings.absolute);
    const std::int64_t idle = millis(remember ? settings.remember_idle : settings.idle);
    if (now - record.last_seen >= idle) {
        drop(id);
        return Status::Expired;
    }

    // Slide at most once per slide interval; a rejected update means the row
    // was revoked in the meantime.
    if (now - record.last_seen >= millis(settings.slide_interval)) {
        if (!store_->touch_session(id, now)) {
            drop(id);
            return Status::Revoked;
        }
        record.last_seen = now;
        // A successful slide also re-confirmed the row.
        checked_at = now;
    }

    put(record, checked_at);
    if (out != nullptr) {
        *out = record;
    }
    return Status::Valid;
}

bool Manager::revoke(std::string_view id) {
    const bool revoked = store_->revoke_session(id);
    std::lock_guard lock(mutex_);
    drop(id);
    return revoked;
}

void Manager::invalidate(std::string_view id) {
    std::lock_guard lock(mutex_);
    drop(id);
}

std::size_t Manager::revoke_user(std::string_view user_id, std::string_view keep_id) {
    const std::size_t revoked = store_->revoke_user_sessions(user_id, keep_id);

    std::lock_guard lock(mutex_);
    for (auto it = cache_.begin(); it != cache_.end();) {
        if (it->second.record.user_id == user_id && it->first != keep_id) {
            order_.erase(it->second.position);
            it = cache_.erase(it);
        } else {
            ++it;
        }
    }
    return revoked;
}

std::size_t Manager::purge(std::int64_t now) {
    const std::size_t deleted = store_->delete_expired_sessions(now);

    std::lock_guard lock(mutex_);
    for (auto it = cache_.begin(); it != cache_.end();) {
        if (it->second.record.absolute_exp <= now) {
            order_.erase(it->second.position);
            it = cache_.erase(it);
        } else {
            ++it;
        }
    }
    return deleted;
}

void Manager::set_cache_capacity(std::size_t capacity) {
    std::lock_guard lock(mutex_);
    capacity_ = capacity == 0 ? 1 : capacity;
    while (cache_.size() > capacity_) {
        const std::string& victim = order_.back();
        cache_.erase(victim);
        order_.pop_back();
    }
}

std::size_t Manager::cached() const {
    std::lock_guard lock(mutex_);
    return cache_.size();
}

void Manager::put(const store::SessionRecord& record, std::int64_t checked_at) {
    const auto existing = cache_.find(record.id);
    if (existing != cache_.end()) {
        existing->second.record = record;
        existing->second.checked_at = checked_at;
        order_.splice(order_.begin(), order_, existing->second.position);
        return;
    }

    order_.push_front(record.id);
    CacheEntry entry;
    entry.record = record;
    entry.checked_at = checked_at;
    entry.position = order_.begin();
    cache_.emplace(record.id, std::move(entry));

    while (cache_.size() > capacity_) {
        const std::string& victim = order_.back();
        cache_.erase(victim);
        order_.pop_back();
    }
}

void Manager::drop(std::string_view id) {
    const auto it = cache_.find(std::string(id));
    if (it == cache_.end()) {
        return;
    }
    order_.erase(it->second.position);
    cache_.erase(it);
}

}  // namespace sha::session
