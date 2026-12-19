// SPDX-License-Identifier: GPL-3.0-or-later
#include "rate_limit.hpp"

#include <string>
#include <utility>

namespace sha {

MemoryRateLimiter::MemoryRateLimiter(std::int64_t max_attempts,
                                     std::chrono::milliseconds window)
    : max_attempts_(max_attempts < 1 ? 1 : max_attempts), window_ms_(window.count()) {}

bool MemoryRateLimiter::blocked(std::string_view key, std::int64_t now) const {
    std::lock_guard lock(mutex_);
    const auto it = entries_.find(std::string(key));
    if (it == entries_.end()) {
        return false;
    }
    if (now - it->second.window_start >= window_ms_) {
        return false;
    }
    return it->second.count >= max_attempts_;
}

bool MemoryRateLimiter::record_failure(std::string_view key, std::int64_t now) {
    std::lock_guard lock(mutex_);
    auto [it, inserted] = entries_.try_emplace(std::string(key));
    Entry& entry = it->second;
    if (inserted || now - entry.window_start >= window_ms_) {
        entry.window_start = now;
        entry.count = 0;
    }
    ++entry.count;
    return entry.count >= max_attempts_;
}

void MemoryRateLimiter::reset(std::string_view key) {
    std::lock_guard lock(mutex_);
    entries_.erase(std::string(key));
}

std::int64_t MemoryRateLimiter::retry_after(std::string_view key, std::int64_t now) const {
    std::lock_guard lock(mutex_);
    const auto it = entries_.find(std::string(key));
    if (it == entries_.end()) {
        return 0;
    }
    const std::int64_t elapsed = now - it->second.window_start;
    if (elapsed >= window_ms_) {
        return 0;
    }
    if (it->second.count < max_attempts_) {
        return 0;
    }
    const std::int64_t remaining = window_ms_ - elapsed;
    return remaining <= 0 ? 0 : (remaining + 999) / 1000;
}

std::size_t MemoryRateLimiter::purge(std::int64_t now) {
    std::lock_guard lock(mutex_);
    std::size_t removed = 0;
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (now - it->second.window_start >= window_ms_) {
            it = entries_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

DatabaseRateLimiter::DatabaseRateLimiter(store::SystemStore& store, std::int64_t max_attempts,
                                         std::chrono::milliseconds window)
    : store_(store),
      max_attempts_(max_attempts < 1 ? 1 : max_attempts),
      window_ms_(window.count()) {}

bool DatabaseRateLimiter::blocked(std::string_view key, std::int64_t now) const {
    const auto bucket = store_.get_rate(key);
    if (!bucket.has_value()) {
        return false;
    }
    if (now - bucket->window_start >= window_ms_) {
        return false;
    }
    return bucket->count >= max_attempts_;
}

bool DatabaseRateLimiter::record_failure(std::string_view key, std::int64_t now) {
    const std::int64_t count = store_.record_rate_failure(key, now, window_ms_);
    return count >= max_attempts_;
}

void DatabaseRateLimiter::reset(std::string_view key) { store_.delete_rate(key); }

std::int64_t DatabaseRateLimiter::retry_after(std::string_view key, std::int64_t now) const {
    const auto bucket = store_.get_rate(key);
    if (!bucket.has_value()) {
        return 0;
    }
    const std::int64_t elapsed = now - bucket->window_start;
    if (elapsed >= window_ms_ || bucket->count < max_attempts_) {
        return 0;
    }
    const std::int64_t remaining = window_ms_ - elapsed;
    return remaining <= 0 ? 0 : (remaining + 999) / 1000;
}

std::size_t DatabaseRateLimiter::purge(std::int64_t now) {
    return store_.prune_rates(now - window_ms_);
}

}  // namespace sha
