// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

#include "store_system.hpp"

namespace sha {

// Fixed-window failure counter used to slow down credential guessing. Auth
// flows call blocked/record_failure/reset; the memory implementation keeps
// windows in this process, while the database implementation shares them
// through the system store so several instances enforce the same limit.
class RateLimiter {
   public:
    virtual ~RateLimiter() = default;

    // True while the key is locked out.
    virtual bool blocked(std::string_view key, std::int64_t now) const = 0;

    // Records a failure and returns true when the key just got blocked.
    virtual bool record_failure(std::string_view key, std::int64_t now) = 0;

    virtual void reset(std::string_view key) = 0;

    // Seconds until the key is unlocked, or 0 when it is not blocked. Used for
    // the Retry-After header so clients back off instead of retrying.
    virtual std::int64_t retry_after(std::string_view key, std::int64_t now) const {
        (void)key;
        (void)now;
        return 0;
    }

    // Drops windows that ended before `now`.
    virtual std::size_t purge(std::int64_t now) = 0;
};

// Default, single-process backend.
class MemoryRateLimiter final : public RateLimiter {
   public:
    MemoryRateLimiter(std::int64_t max_attempts, std::chrono::milliseconds window);

    bool blocked(std::string_view key, std::int64_t now) const override;
    bool record_failure(std::string_view key, std::int64_t now) override;
    void reset(std::string_view key) override;
    std::int64_t retry_after(std::string_view key, std::int64_t now) const override;
    std::size_t purge(std::int64_t now) override;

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

// Shared backend for HA deployments. Reads and writes the `rate_limits` table;
// increments use a single upsert so concurrent instances cannot lose failures.
class DatabaseRateLimiter final : public RateLimiter {
   public:
    DatabaseRateLimiter(store::SystemStore& store, std::int64_t max_attempts,
                        std::chrono::milliseconds window);

    bool blocked(std::string_view key, std::int64_t now) const override;
    bool record_failure(std::string_view key, std::int64_t now) override;
    void reset(std::string_view key) override;
    std::int64_t retry_after(std::string_view key, std::int64_t now) const override;
    std::size_t purge(std::int64_t now) override;

   private:
    store::SystemStore& store_;
    std::int64_t max_attempts_;
    std::int64_t window_ms_;
};

}  // namespace sha
