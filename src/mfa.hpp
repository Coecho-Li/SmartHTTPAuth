// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "store_users.hpp"
#include "users.hpp"

namespace sha::mfa {

// What `begin_totp` hands to the user: the base32 secret for manual entry and
// an otpauth:// URI for authenticator apps.
struct Enrollment {
    std::string secret_base32;
    std::string uri;
};

enum class TotpStatus {
    Ok,
    Invalid,
    Replayed,
    NotEnrolled,
};

// A verification success carries the score contribution of the factor, which
// callers add to the session.
struct Check {
    TotpStatus status = TotpStatus::Invalid;
    bool ok() const { return status == TotpStatus::Ok; }
};

// Second-factor operations on one SQL namespace. The TOTP secret is sealed
// with a key file that lives in the data directory, so a database dump alone
// does not expose usable secrets.
//
// Namespace stores are thread safe; a Manager is safe to share between
// connections.
class Manager {
   public:
    // Loads (or creates) the key file; throws on I/O errors or a bad key.
    Manager(store::SqlUserStore& store, const std::string& key_path);

    bool totp_enrolled(std::string_view user_id) const;

    // Generates (or replaces) the user's TOTP secret. The enrollment is not
    // usable until confirm_totp() succeeds.
    Enrollment begin_totp(const users::User& user,
                          std::string_view issuer,
                          std::int64_t now);

    // Verifies the first code of a fresh enrollment. Returns false when the
    // user has no pending enrollment or the code does not match.
    bool confirm_totp(std::string_view user_id, std::string_view code, std::int64_t now);

    // Verifies a code for an enrolled user and advances the replay counter.
    TotpStatus verify_totp(std::string_view user_id, std::string_view code,
                           std::int64_t now);

    // Factors: does the user have any second factor besides the password?
    std::size_t recovery_codes_left(std::string_view user_id) const;

    // E-mail one-time codes. A code lives for `kEmailOtpTtl`, may be tried at
    // most `kEmailOtpMaxAttempts` times, and cannot be replaced before
    // `kEmailOtpCooldown` has passed. Only a keyed hash is stored.
    static constexpr std::chrono::seconds kEmailOtpTtl{600};
    static constexpr std::chrono::seconds kEmailOtpCooldown{60};
    static constexpr int kEmailOtpMaxAttempts = 5;

    enum class EmailOtpIssueStatus { Ok, Cooldown };

    struct EmailOtpIssue {
        EmailOtpIssueStatus status = EmailOtpIssueStatus::Cooldown;
        std::string code;  // plaintext, only returned once
        std::int64_t expires_at = 0;
    };

    enum class EmailOtpStatus { Ok, Invalid, Expired, NotIssued, TooMany };

    EmailOtpIssue issue_email_otp(std::string_view user_id, std::int64_t now);
    EmailOtpStatus verify_email_otp(std::string_view user_id, std::string_view code,
                                    std::int64_t now);
    void clear_email_otp(std::string_view user_id);

    // Replaces every recovery code and returns the new plaintext codes. The
    // caller must display them once; only hashes are stored.
    std::vector<std::string> regenerate_recovery_codes(std::string_view user_id,
                                                       std::int64_t now);

    // Consumes one recovery code. Comparison happens against stored SHA-256
    // hashes, so lookup is exact.
    bool consume_recovery_code(std::string_view user_id, std::string_view code,
                               std::int64_t now);

    // Removes every second factor (TOTP, recovery codes, WebAuthn) of a user.
    void reset_factors(std::string_view user_id);

    // Removes the TOTP enrollment only, leaving recovery codes intact.
    void unbind_totp(std::string_view user_id);

    static std::vector<std::string> generate_recovery_code_plaintext();

   private:
    store::SqlUserStore& store_;
    std::string key_;
};

}  // namespace sha::mfa
