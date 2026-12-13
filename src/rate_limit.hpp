// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace sha {

// Fixed-window failure counter used to slow down password guessing. The
// default backend is memory; an SQL-backed implementation can share state
// between nodes later.
class RateLimiter {
   public:
    RateLimiter(std::int64_t max_attempts, std::chrono::milliseconds window);

    // True while the key is locked out.
    bool blocked(std::string_view key, std::int64_t now) const;

    // Records a failure and returns true when the key just got blocked.
    bool record_failure(std::string_view key, std::int64_t now);

    void reset(std::string_view key);

    // Drops windows that ended before `now`.
    std::size_t purge(std::int64_t now);

   private:
    struct Entry {
        std::int64_t window_start = 0;
        std::int64_t count = 0;
    };

    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;
    std::int64_t max_attempts_;
    std::int64_t window_ms_;
};

}  // namespace sha
