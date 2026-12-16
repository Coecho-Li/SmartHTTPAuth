// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "db.hpp"
#include "users.hpp"

namespace sha::store {

// TOTP enrollment. `secret_enc` is sealed by sha::secret_box; the plaintext
// secret never touches the database.
struct TotpRecord {
    std::string user_id;
    std::string secret_enc;
    int digits = 6;
    int period = 30;
    std::optional<std::int64_t> confirmed_at;
    std::optional<std::int64_t> last_step;
};

// One pending e-mail one-time code per user. `code_hash` is a keyed SHA-256
// hex digest, so the six digit code is not readable from a database dump.
struct EmailOtpRecord {
    std::string user_id;
    std::string code_hash;
    std::int64_t expires_at = 0;
    int attempts = 0;
    std::int64_t created_at = 0;
};

// One pending password-reset link per user. `token_hash` is the SHA-256 hex
// digest of the random token, so the link in the mailbox cannot be recovered
// from a database dump.
struct ResetTokenRecord {
    std::string token_hash;
    std::string user_id;
    std::int64_t expires_at = 0;
    std::int64_t created_at = 0;
};

// A registered WebAuthn credential. `credential_id` and `public_key` are
// base64url encoded.
struct WebAuthnCredential {
    std::string id;
    std::string user_id;
    std::string rp_id;
    std::string credential_id;
    std::string public_key;
    std::int64_t sign_count = 0;
    std::string transports;
    std::string aaguid;
    std::string label;
    std::int64_t created_at = 0;
    std::int64_t last_used_at = 0;
};

// An OAuth account bound to a local user. Used by mixed sites that list
// `oauth:<provider>` as a second factor.
struct OAuthIdentity {
    std::string id;
    std::string user_id;
    std::string provider;
    std::string subject;
    std::string email;
    std::int64_t linked_at = 0;
    bool auto_linked = false;
};

// Current user-database schema version. Bumped together with migrations.
inline constexpr std::int64_t kUserSchemaVersion = 1;

// Creates or upgrades the user tables. Throws db::Error on failure or when
// the database was written by a newer binary.
void migrate_user_schema(db::Database& database);

class SqlUserStore final : public users::UserSource {
   public:
    SqlUserStore(std::unique_ptr<db::Database> database, std::string namespace_name);

    std::optional<users::User> find(std::string_view username_lower) const override;
    std::optional<users::User> find_by_id(std::string_view id) const;
    // Only verified addresses are considered, so an administrator-typed but
    // unverified mailbox cannot be used to take over an account.
    std::optional<users::User> find_by_email(std::string_view email) const;
    std::vector<users::User> list() const override;

    std::size_t count() const;

    // Admin console and CLI need direct access for mutations.
    db::Database& database() { return *database_; }
    const std::string& namespace_name() const { return namespace_name_; }

    // Mutations. They return false when the user does not exist (create_user
    // returns false when the username is already taken). Duplicate usernames
    // and constraint failures raise db::Error.
    bool create_user(const std::string& id,
                     std::string_view username,
                     std::string_view password_hash,
                     const std::vector<std::string>& groups,
                     std::int64_t now);
    bool set_password(std::string_view username_lower,
                      std::string_view password_hash,
                      std::int64_t now);
    bool set_disabled(std::string_view username_lower, bool disabled, std::int64_t now);
    // Pass an empty address to clear it. `verified` records that an
    // administrator asserted ownership of the mailbox.
    bool set_email(std::string_view username_lower, std::string_view email, bool verified,
                   std::int64_t now);
    bool set_groups(std::string_view username_lower,
                    const std::vector<std::string>& groups);

    // TOTP. Upsert keeps an existing confirmation when the secret changed, so
    // re-enrolling requires an explicit confirm_totp().
    std::optional<TotpRecord> find_totp(std::string_view user_id) const;
    void upsert_totp(const TotpRecord& record);
    void confirm_totp(std::string_view user_id, std::int64_t confirmed_at);
    void set_totp_last_step(std::string_view user_id, std::int64_t last_step);
    void delete_totp(std::string_view user_id);

    // E-mail one-time codes. A new code replaces the previous one, so two
    // codes are never valid at the same time.
    std::optional<EmailOtpRecord> find_email_otp(std::string_view user_id) const;
    void upsert_email_otp(const EmailOtpRecord& record);
    void set_email_otp_attempts(std::string_view user_id, int attempts);
    void delete_email_otp(std::string_view user_id);

    // Password reset links. insert_reset_token drops the user's previous
    // tokens so only the newest link works; consume_reset_token marks the
    // token used in the same statement, so a replayed link is refused even
    // when two requests race.
    std::optional<ResetTokenRecord> find_reset_token(std::string_view token_hash) const;
    // Newest unused, unexpired token of a user. Used to keep a freshly sent
    // link alive when the form is submitted twice.
    std::optional<ResetTokenRecord> find_reset_token_for_user(
        std::string_view user_id) const;
    void insert_reset_token(const ResetTokenRecord& record);
    std::optional<std::string> consume_reset_token(std::string_view token_hash,
                                                   std::int64_t now);
    void delete_reset_tokens(std::string_view user_id);

    // Recovery codes. Hashes are SHA-256 hex; the plaintext codes are only
    // returned to the caller once.
    void replace_recovery_codes(std::string_view user_id,
                                const std::vector<std::string>& code_hashes,
                                std::int64_t now);
    bool consume_recovery_code(std::string_view user_id,
                               std::string_view code_hash,
                               std::int64_t now);
    std::size_t count_unused_recovery_codes(std::string_view user_id) const;
    void delete_recovery_codes(std::string_view user_id);

    // WebAuthn credentials. With an empty rp_id every credential of the user
    // is listed.
    std::vector<WebAuthnCredential> list_webauthn(std::string_view user_id,
                                                 std::string_view rp_id) const;
    void insert_webauthn(const WebAuthnCredential& credential);
    void update_webauthn(std::string_view id, std::int64_t sign_count,
                         std::int64_t last_used_at, std::string_view label);
    void delete_webauthn(std::string_view id);

    // OAuth account bindings for mixed-site OAuth factors.
    std::optional<OAuthIdentity> find_oauth_identity(std::string_view provider,
                                                     std::string_view subject) const;
    std::vector<OAuthIdentity> list_oauth_identities(std::string_view user_id) const;
    void insert_oauth_identity(const OAuthIdentity& identity);
    void delete_oauth_identity(std::string_view id);

   private:
    users::User read_user(db::Statement& statement) const;
    std::vector<std::string> read_groups(std::string_view user_id) const;

    // Callers hold mutex_.
    std::optional<std::string> user_id_for(std::string_view username_lower) const;
    void replace_groups(const std::string& user_id, const std::vector<std::string>& groups);

    mutable std::mutex mutex_;
    std::unique_ptr<db::Database> database_;
    std::string namespace_name_;
};

std::unique_ptr<SqlUserStore> open_sqlite_user_store(const std::string& path,
                                                     const std::string& namespace_name);

// Opens the store configured for a namespace. CSV/TXT/inline namespaces are
// handled by sha::users::make_source and are rejected here.
std::unique_ptr<SqlUserStore> open_user_store(const config::Namespace& ns);

}  // namespace sha::store
