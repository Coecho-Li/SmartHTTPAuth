// SPDX-License-Identifier: GPL-3.0-or-later
#include "rate_limit.hpp"

#include <string>
#include <utility>

namespace sha {

RateLimiter::RateLimiter(std::int64_t max_attempts, std::chrono::milliseconds window)
    : max_attempts_(max_attempts < 1 ? 1 : max_attempts), window_ms_(window.count()) {}

bool RateLimiter::blocked(std::string_view key, std::int64_t now) const {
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

bool RateLimiter::record_failure(std::string_view key, std::int64_t now) {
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

void RateLimiter::reset(std::string_view key) {
    std::lock_guard lock(mutex_);
    entries_.erase(std::string(key));
}

std::size_t RateLimiter::purge(std::int64_t now) {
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

}  // namespace sha
