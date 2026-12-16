// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// RFC 4648 base32 and RFC 6238 TOTP. Secrets are raw bytes; the base32 form
// only exists for display and for authenticator apps.
namespace sha::otp {

std::string base32_encode(std::string_view bytes);

// Case-insensitive, ignores spaces and equals padding. Throws
// std::invalid_argument on invalid input.
std::string base32_decode(std::string_view text);

// 20 random bytes, the usual TOTP secret size.
std::string generate_secret();

// 30 second time step for `now` (Unix milliseconds).
std::int64_t step_at(std::int64_t now_ms);

// Six digit code for a step.
std::string code_at(std::string_view secret, std::int64_t step, int digits = 6);

enum class Verify {
    Ok,
    Invalid,
    Replayed,  // the code was already used (or an older step)
};

// Verifies a code with a +/-1 step window and enforces monotonic steps so a
// code cannot be replayed. On success `last_step` is advanced.
Verify verify(std::string_view secret,
              std::string_view code,
              std::int64_t now_ms,
              std::int64_t* last_step);

// otpauth:// URI for authenticator apps.
std::string otpauth_uri(std::string_view issuer,
                        std::string_view account,
                        std::string_view secret_base32,
                        int digits = 6,
                        int period = 30);

}  // namespace sha::otp
