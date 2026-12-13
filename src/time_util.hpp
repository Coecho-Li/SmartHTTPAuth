// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstdint>

namespace sha {

// Current wall-clock time in Unix milliseconds.
inline std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

inline std::int64_t to_ms(std::chrono::seconds value) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(value).count();
}

}  // namespace sha
