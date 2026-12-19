// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "config.hpp"
#include "json.hpp"
#include "mfa.hpp"
#include "rate_limit.hpp"
#include "session.hpp"
#include "store_system.hpp"
#include "users.hpp"

namespace sha::auth {

struct RequestContext {
    std::string ip;
    std::string user_agent;
    bool remember = false;
};

enum class LoginStatus {
    Ok,
    InvalidCredentials,
    Disabled,
    RateLimited,
    Internal,
};

struct LoginResult {
    LoginStatus status = LoginStatus::Internal;
    std::string session_id;
    std::string username;
    std::string detail;
};

enum class AuthzStatus {
    Allow,
    LoginRequired,  // missing/expired session, or score below the threshold
    Forbidden,      // ACL or policy denial
    RateLimited,    // too many failed credential attempts
    BadRequest,     // malformed path
};

// Outcome of a second-factor submission during login or step-up.
struct StepUpResult {
    enum class Status {
        Ok,
        NoSession,      // no valid session for this site
        NotConfigured,  // site or namespace has no MFA
        Invalid,        // wrong code
        Replayed,       // TOTP code already used
        RateLimited,
        Internal,
    };
    Status status = Status::Internal;
    int score = 0;
    std::string user_id;
    std::string detail;
};

// Enrollment results. The secret/codes are shown to the user exactly once.
struct EnrollResult {
    enum class Status {
        Ok,
        NoSession,
        NotConfigured,
        InvalidPassword,
        StepUpRequired,  // replacing an enrolled factor needs a fresh step-up
        RateLimited,
        Internal,
    };
    Status status = Status::Internal;
    mfa::Enrollment enrollment;
    std::string detail;
};

struct RecoveryResult {
    enum class Status { Ok, NoSession, NotConfigured, InvalidPassword, RateLimited, Internal };
    Status status = Status::Internal;
    std::vector<std::string> codes;
    std::string detail;
};

// Result of requesting an e-mail code. Delivery problems are reported as
// Internal with a detail that is safe to log.
struct EmailOtpSendResult {
    enum class Status {
        Ok,
        NoSession,
        NotConfigured,
        NoEmail,
        Cooldown,
        RateLimited,
        Internal,
    };
    Status status = Status::Internal;
    std::string detail;
    std::int64_t expires_at = 0;
};

// WebAuthn (passkey) helpers hand back the options JSON and the sealed state
// cookie the browser must carry through the ceremony.
struct WebAuthnOptionsResult {
    enum class Status {
        Ok,
        NoSession,
        NotConfigured,
        InvalidPassword,
        StepUpRequired,  // adding a factor needs a step-up with an existing one
        RateLimited,
        NoCredentials,
        Internal,
    };
    Status status = Status::Internal;
    std::string options_json;
    std::string state_cookie;
    std::string detail;
};

struct WebAuthnCredentialInfo {
    std::string id;  // database row id, used for removal
    std::string label;
    std::string rp_id;
    std::string transports;
    std::int64_t created_at = 0;
    std::int64_t last_used_at = 0;
};

struct PasswordChangeResult {
    enum class Status { Ok, NoSession, InvalidOldPassword, TooShort, RateLimited, Internal };
    Status status = Status::Internal;
    std::size_t revoked_sessions = 0;
    std::string detail;
};

// Password reset by e-mail link. The request always reports Ok when the site
// can send mail, whether or not the account exists, so the form cannot be used
// to enumerate users.
struct PasswordResetRequestResult {
    enum class Status { Ok, NotConfigured, RateLimited, Internal };
    Status status = Status::Internal;
    std::string detail;
};

struct PasswordResetResult {
    enum class Status { Ok, InvalidToken, TooShort, Internal };
    Status status = Status::Internal;
    // Sessions revoked after the password changed.
    std::size_t revoked_sessions = 0;
    std::string detail;
};

// Begins an external_oauth login: builds the authorization URL and the
// sealed cookie that carries the PKCE verifier and the return path.
struct OAuthStartResult {
    enum class Status { Ok, NotConfigured, Internal };
    Status status = Status::Internal;
    std::string url;
    std::string state_cookie;
    std::string detail;
};

// Completes an external_oauth login. The sealed cookie is verified against the
// `state` query parameter before the code is redeemed.
struct ExternalLoginResult {
    enum class Status { Ok, Rejected, InvalidRequest, RateLimited, NoSession, Internal };
    Status status = Status::Internal;
    std::string session_id;
    std::string site_id;
    std::string cookie_name;
    std::string redirect;
    std::string username;
    std::string detail;
    // True when the callback added an OAuth factor to an existing mixed-site
    // session instead of creating a new external session.
    bool added_factor = false;
};

struct OAuthIdentityInfo {
    std::string id;
    std::string provider;
    std::string subject;
    std::string email;
    std::int64_t linked_at = 0;
    bool auto_linked = false;
};

struct AuthzResult {
    AuthzStatus status = AuthzStatus::LoginRequired;
    users::User user;
    store::SessionRecord session;
    int required_threshold = 0;
    std::string detail;
};

// Ties configuration, user sources, the policy engine and sessions together.
// The HTTP layer only maps these results onto status codes and headers.
class Service {
   public:
    // Throws std::runtime_error when a namespace cannot be opened; the caller
    // reports the error and exits.
    Service(config::Config config, std::shared_ptr<store::SystemStore> system);
    ~Service();

    const config::Config& config() const { return config_; }
    const config::Site* site_for_host(std::string_view host) const;

    // Basic sites ignore points; mixed sites add the configured password
    // points to the session score.
    LoginResult login_password(const config::Site& site,
                               std::string_view username,
                               std::string_view password,
                               const RequestContext& context,
                               std::int64_t now);

    AuthzResult authorize(const config::Site& site,
                          std::string_view session_id,
                          std::string_view raw_path,
                          const RequestContext& context,
                          std::int64_t now);

    // Basic sites have no login page: credentials arrive on every request and
    // no session is created. Still applies the ACL from the policy.
    AuthzResult authorize_basic(const config::Site& site,
                                std::string_view username,
                                std::string_view password,
                                std::string_view raw_path,
                                const RequestContext& context,
                                std::int64_t now);

    // True when the site lists `method` in its methods.
    static bool method_enabled(const config::Site& site, std::string_view method);

    // Second-factor manager for the site, or nullptr when the site has no
    // usable MFA (not mixed, or the namespace is not SQL).
    mfa::Manager* mfa_for(const config::Site& site);

    // Verifies a TOTP code for the session user and adds the factor to the
    // session. The client must already hold a valid session (password proved).
    StepUpResult step_up_totp(const config::Site& site,
                              std::string_view session_id,
                              std::string_view code,
                              const RequestContext& context,
                              std::int64_t now);

    // Consumes a recovery code the same way.
    StepUpResult step_up_recovery(const config::Site& site,
                                  std::string_view session_id,
                                  std::string_view code,
                                  const RequestContext& context,
                                  std::int64_t now);

    // Sends a fresh e-mail code to the session user. The code itself never
    // leaves the process: it is presented only to the SMTP server.
    EmailOtpSendResult send_email_otp(const config::Site& site,
                                      std::string_view session_id,
                                      const RequestContext& context,
                                      std::int64_t now);

    // Verifies an e-mail code and adds the factor to the session.
    StepUpResult step_up_email_otp(const config::Site& site,
                                   std::string_view session_id,
                                   std::string_view code,
                                   const RequestContext& context,
                                   std::int64_t now);

    // Starts a WebAuthn registration. The password is re-checked so a stolen
    // session cannot silently add a new credential. `rp_id` and `origin` come
    // from the request host and scheme; the browser signs over them.
    WebAuthnOptionsResult begin_webauthn_registration(const config::Site& site,
                                                      std::string_view session_id,
                                                      std::string_view password,
                                                      std::string_view label,
                                                      std::string_view rp_id,
                                                      std::string_view origin,
                                                      const RequestContext& context,
                                                      std::int64_t now);

    // Starts a WebAuthn assertion for an already authenticated session.
    WebAuthnOptionsResult begin_webauthn_assertion(const config::Site& site,
                                                   std::string_view session_id,
                                                   std::string_view rp_id,
                                                   std::string_view origin,
                                                   const RequestContext& context,
                                                   std::int64_t now);

    // Completes either ceremony. The sealed state cookie carries the
    // challenge, relying party id, origin and user, so the callback needs no
    // server-side ceremony state.
    StepUpResult finish_webauthn_registration(const config::Site& site,
                                              std::string_view session_id,
                                              std::string_view state_cookie,
                                              std::string_view response_json,
                                              const RequestContext& context,
                                              std::int64_t now);

    StepUpResult finish_webauthn_assertion(const config::Site& site,
                                           std::string_view session_id,
                                           std::string_view state_cookie,
                                           std::string_view response_json,
                                           const RequestContext& context,
                                           std::int64_t now);

    // Credentials of a user for the self-service page (every relying party).
    std::vector<WebAuthnCredentialInfo> webauthn_credentials(const config::Site& site,
                                                            const users::User& user);

    // Removes one credential after re-checking the password.
    StepUpResult remove_webauthn_credential(const config::Site& site,
                                            std::string_view session_id,
                                            std::string_view password,
                                            std::string_view credential_row_id,
                                            const RequestContext& context,
                                            std::int64_t now);

    // Starts TOTP enrollment for the session user. The password is required
    // again so a stolen session cannot silently add a new factor.
    EnrollResult begin_totp_enrollment(const config::Site& site,
                                       std::string_view session_id,
                                       std::string_view password,
                                       const RequestContext& context,
                                       std::int64_t now);

    // Verifies the first code of the pending enrollment and adds the factor.
    StepUpResult confirm_totp_enrollment(const config::Site& site,
                                         std::string_view session_id,
                                         std::string_view code,
                                         const RequestContext& context,
                                         std::int64_t now);

    // Changes the password of the session user. `logout_others` revokes every
    // other session of the user (remember-me cookies included).
    PasswordChangeResult change_password(const config::Site& site,
                                         std::string_view session_id,
                                         std::string_view old_password,
                                         std::string_view new_password,
                                         bool logout_others,
                                         const RequestContext& context,
                                         std::int64_t now);

    // Removes the TOTP enrollment after re-checking the password.
    StepUpResult unbind_totp(const config::Site& site,
                             std::string_view session_id,
                             std::string_view password,
                             const RequestContext& context,
                             std::int64_t now);

    // Sends a one-time password-reset link to the account's verified e-mail
    // address. `identifier` is a username or an address. The token lives in
    // the user store, so the link also works when the sending instance is
    // restarted or another instance serves the click.
    PasswordResetRequestResult request_password_reset(const config::Site& site,
                                                      std::string_view identifier,
                                                      const RequestContext& context,
                                                      std::int64_t now);

    // Redeems a reset link. A token works once, for ten minutes, and every
    // session of the account is revoked when the password changes.
    PasswordResetResult reset_password(const config::Site& site,
                                       std::string_view token,
                                       std::string_view new_password,
                                       const RequestContext& context,
                                       std::int64_t now);

    // Path used for the self-service page threshold.
    static std::string manage_path(const config::Site& site);

    // Signed ticket for nginx's zero-subrequest mode, or nullopt when the site
    // uses auth_request (or the session is no longer valid).
    std::optional<std::string> ticket_value(const config::Site& site,
                                            std::string_view session_id,
                                            std::int64_t now);

    // Cookie that carries the ticket. Distinct from the session cookie.
    std::string ticket_cookie_name(const config::Site& site) const;

    // Creates the signing key (once) and exports every ticket site's policy
    // snapshot below <data_dir>/policy/. Returns false and fills `error` when
    // the files cannot be written.
    bool export_ticket_policies(std::string* error);

    // Replaces the recovery codes and returns the new plaintext codes.
    RecoveryResult regenerate_recovery_codes(const config::Site& site,
                                             std::string_view session_id,
                                             std::string_view password,
                                             const RequestContext& context,
                                             std::int64_t now);

    // External OAuth entry points. `complete_external_login` finds the site
    // from the sealed state cookie, so the callback does not depend on the
    // provider echoing a site identifier.
    //
    // `provider_name` selects a mixed site's `oauth:<provider>` method; it is
    // ignored for external_oauth sites. `session_id` is the existing mixed
    // site session and is empty for external_oauth.
    OAuthStartResult begin_external_login(const config::Site& site,
                                          std::string_view provider_name,
                                          std::string_view session_id,
                                          std::string_view redirect,
                                          std::int64_t now);
    ExternalLoginResult complete_external_login(std::string_view code,
                                                std::string_view state,
                                                std::string_view state_cookie,
                                                std::string_view session_id,
                                                const RequestContext& context,
                                                std::int64_t now);

    // Site id named by a sealed OAuth state cookie, or an empty string. The
    // callback uses this to read the right session cookie before completing a
    // mixed-site factor.
    std::string external_state_site(std::string_view state_cookie);

    // OAuth factor providers enabled by a mixed site, without the `oauth:`
    // prefix.
    std::vector<std::string> oauth_factor_providers(const config::Site& site) const;

    // Bound OAuth accounts of a user, for the self-service page.
    std::vector<OAuthIdentityInfo> oauth_identities(const config::Site& site,
                                                    const users::User& user);

    // Removes a binding after re-checking the password.
    StepUpResult remove_oauth_identity(const config::Site& site,
                                       std::string_view session_id,
                                       std::string_view password,
                                       std::string_view identity_id,
                                       const RequestContext& context,
                                       std::int64_t now);

    bool logout(std::string_view session_id);

    // Cookie shared by every site that uses the same sso_group/namespace.
    std::string cookie_name(const config::Site& site) const;

    // Optional Domain attribute for the shared cookie. Sites without an
    // sso_group (or with a group that declares no domain) stay host-only.
    std::string cookie_domain(const config::Site& site) const;

    std::vector<std::pair<std::string, std::string>> identity_headers(const config::Site& site,
                                                                      const users::User& user,
                                                                      int score) const;

    session::Manager& sessions() { return *sessions_; }
    store::SystemStore& system() { return *system_; }
    RateLimiter& login_limiter() { return *limiter_; }

    // Seconds until the login limiter for this address/site expires. Used for
    // the Retry-After header so a throttled client backs off instead of
    // hammering the endpoint.
    std::int64_t login_retry_after(const config::Site& site, std::string_view ip,
                                   std::string_view username, std::int64_t now);

    users::UserSource& source_for(std::string_view ns);

    // Blocks until queued background work (password-reset mail) has finished.
    // Tests use it to observe delivery; the HTTP server never needs to.
    void drain_background();

   private:
    void enqueue_background(std::function<void()> task);
    void audit(const config::Site& site,
               const users::User* user,
               std::string_view username,
               std::string_view event,
               std::string_view outcome,
               const RequestContext& context,
               std::string_view detail,
               std::int64_t now);

    int password_points() const;
    int points_for(std::string_view factor) const;
    int score_for(std::string_view factors) const;

    // Adds a factor to the session, recomputes the score from the configured
    // points and returns the new score.
    // Loads the session and its user for a factor operation. Returns the
    // session record and user when both are valid.
    bool load_session_user(const config::Site& site,
                           std::string_view session_id,
                           std::int64_t now,
                           store::SessionRecord* record,
                           users::User* user);

    bool verify_user_password(const config::Site& site,
                              const users::User& user,
                              std::string_view password,
                              const RequestContext& context,
                              std::int64_t now);

    // SQL user store behind a mixed site, or nullptr when the namespace is not
    // writable.
    store::SqlUserStore* sql_store_for(const config::Site& site);

    // Upgrades a legacy (bcrypt, PBKDF2, weaker Argon2) hash to Argon2id with
    // the current parameters after a successful verification. Read-only user
    // sources are left untouched.
    void maybe_rehash_password(const config::Site& site,
                               const users::User& user,
                               std::string_view password,
                               std::int64_t now);

    // Loads and validates a sealed WebAuthn ceremony state. Returns false and
    // fills `detail` on any mismatch.
    bool read_webauthn_state(std::string_view cookie,
                             const config::Site& site,
                             std::string_view purpose,
                             const users::User& user,
                             std::string_view session_id,
                             std::int64_t now,
                             json::Value* state,
                             std::string* detail);

    // Loads (or creates) the WebAuthn state key; callers hold
    // webauthn_mutex_.
    const std::string& webauthn_key_locked();

    int add_factor(const config::Site& site,
                   std::string_view session_id,
                   std::string_view factor,
                   const store::SessionRecord& record);

    config::Config config_;
    std::shared_ptr<store::SystemStore> system_;
    // Argon2 hash verified for unknown users so response timing does not reveal
    // whether an account exists. Empty when enumeration protection is off.
    std::string dummy_hash_;
    std::unique_ptr<session::Manager> sessions_;
    std::map<std::string, std::unique_ptr<users::UserSource>> sources_;
    std::unique_ptr<RateLimiter> limiter_;
    // Serializes score/factor rewrites so concurrent step-ups merge instead of
    // overwriting each other.
    std::mutex factor_mutex_;
    std::mutex mfa_mutex_;
    std::map<std::string, std::unique_ptr<mfa::Manager>> mfa_;
    std::mutex webauthn_mutex_;
    std::optional<std::string> webauthn_key_;
    std::mutex ticket_mutex_;
    std::optional<std::string> ticket_key_;
    std::mutex external_mutex_;
    std::optional<std::string> external_key_;

    // Optional JSON-lines audit copy (`[audit] file`). Writes are serialized
    // because the admin console and the listener share the service.
    std::mutex audit_mutex_;
    std::ofstream audit_file_;

    // Loads (or creates) the ticket signing key; callers hold ticket_mutex_.
    const std::string& ticket_key_locked();

    // Loads (or creates) the OAuth state encryption key; callers hold
    // external_mutex_.
    const std::string& external_key_locked();

    const config::Provider& provider_for(const config::Site& site) const;

    // Provider by configuration name, used by mixed-site OAuth factors.
    const config::Provider& provider_by_name(std::string_view name) const;

    // Single worker for mail delivery, so a slow SMTP server neither stalls
    // the auth listener nor makes a password-reset request measurably faster
    // for unknown accounts than for real ones.
    std::mutex background_mutex_;
    std::condition_variable background_cv_;
    std::deque<std::function<void()>> background_;
    std::size_t background_pending_ = 0;  // queued or running
    std::thread background_worker_;
    bool background_stop_ = false;
};

// Lowercases a Host header and strips the port.
std::string normalize_host(std::string_view host);

}  // namespace sha::auth
