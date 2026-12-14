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
// Legacy bcrypt/PBKDF2 values always need a rehash.
bool needs_rehash(std::string_view encoded);

// True when verify_password can handle the encoding at all.
bool is_supported_hash(std::string_view encoded);

// Cryptographically secure random bytes. Throws std::runtime_error when the
// kernel CSPRNG fails.
std::string random_bytes(std::size_t count);

// Random token of `bytes` entropy, base64url encoded without padding.
std::string random_token(std::size_t bytes = 32);

// Unpadded base64url. decode() throws std::invalid_argument on bad input.
std::string base64url_encode(std::string_view data);
std::string base64url_decode(std::string_view text);

// Raw 32 byte SHA-256 digest.
std::string sha256(std::string_view data);

// Lowercase hex SHA-256 digest.
std::string sha256_hex(std::string_view data);

// Comparison whose running time does not depend on where the inputs differ.
bool constant_time_equal(std::string_view left, std::string_view right);

}  // namespace sha::crypto
