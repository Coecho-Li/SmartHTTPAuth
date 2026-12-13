// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "config.hpp"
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

    bool logout(std::string_view session_id);

    // Cookie shared by every site that uses the same sso_group/namespace.
    std::string cookie_name(const config::Site& site) const;

    std::vector<std::pair<std::string, std::string>> identity_headers(const config::Site& site,
                                                                      const users::User& user,
                                                                      int score) const;

    session::Manager& sessions() { return *sessions_; }
    store::SystemStore& system() { return *system_; }
    RateLimiter& login_limiter() { return limiter_; }

    users::UserSource& source_for(std::string_view ns);

   private:
    void audit(const config::Site& site,
               const users::User* user,
               std::string_view username,
               std::string_view event,
               std::string_view outcome,
               const RequestContext& context,
               std::string_view detail,
               std::int64_t now);

    int password_points() const;

    config::Config config_;
    std::shared_ptr<store::SystemStore> system_;
    std::unique_ptr<session::Manager> sessions_;
    std::map<std::string, std::unique_ptr<users::UserSource>> sources_;
    RateLimiter limiter_;
};

// Lowercases a Host header and strips the port.
std::string normalize_host(std::string_view host);

}  // namespace sha::auth
