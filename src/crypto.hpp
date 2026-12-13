// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

namespace sha::crypto {

// Argon2id parameters used for new passwords.
// 新密码使用的 Argon2id 参数。
inline constexpr unsigned int kArgonTimeCost = 3;
inline constexpr unsigned int kArgonMemoryKiB = 64 * 1024;
inline constexpr unsigned int kArgonParallelism = 4;

enum class PasswordCheck {
    Match,
    Mismatch,
    Unsupported,  // unknown or malformed hash, caller must deny and audit
};

// Hashes a password with Argon2id and a fresh random salt.
// Throws std::runtime_error if the system CSPRNG or libargon2 fails.
std::string hash_password(std::string_view password);

// Verifies a password against an encoded hash. Never throws.
PasswordCheck verify_password(std::string_view password, std::string_view encoded);

// True when an encoded hash is not Argon2id or uses weaker parameters.
bool needs_rehash(std::string_view encoded);

// True when verify_password can handle the encoding at all.
bool is_supported_hash(std::string_view encoded);

}  // namespace sha::crypto
