// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth.hpp"

#include "crypto.hpp"
#include "expression.hpp"
#include "json.hpp"
#include "log.hpp"
#include "metrics.hpp"
#include "oauth.hpp"
#include "secret_box.hpp"
#include "smtp.hpp"
#include "store_users.hpp"
#include "ticket.hpp"
#include "time_util.hpp"
#include "webauthn.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>

namespace sha::auth {

namespace {

std::map<std::string, session::Settings> site_session_settings(const config::Config& config) {
    std::map<std::string, session::Settings> settings;
    for (const config::Site& site : config.sites) {
        if (site.session.has_value()) {
            settings[site.id] =
                session::settings_from(config::effective_session(config, site));
        }
    }
    return settings;
}

std::string join_groups(const std::vector<std::string>& groups) {
    std::string out;
    for (const std::string& group : groups) {
        if (!out.empty()) {
            out.push_back(',');
        }
        out += group;
    }
    return out;
}

// User and group names can come from a database or an OAuth claim. Keep them
// from splitting or corrupting the identity header they are substituted into.
std::string strip_control_chars(std::string value) {
    std::string clean;
    clean.reserve(value.size());
    for (const char raw : value) {
        const auto c = static_cast<unsigned char>(raw);
        if (c >= 0x20 && c != 0x7f) {
            clean.push_back(raw);
        }
    }
    return clean;
}

std::string replace_all(std::string value, std::string_view needle, std::string_view replacement) {
    std::size_t position = 0;
    while ((position = value.find(needle, position)) != std::string::npos) {
        value.replace(position, needle.size(), replacement);
        position += replacement.size();
    }
    return value;
}

std::vector<std::string> split_factors(std::string_view factors) {
    std::vector<std::string> result;
    std::size_t start = 0;
    while (start <= factors.size()) {
        const std::size_t comma = factors.find(',', start);
        const std::size_t end = comma == std::string_view::npos ? factors.size() : comma;
        if (end > start) {
            result.emplace_back(factors.substr(start, end - start));
        }
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
    return result;
}

std::string join_factors(const std::vector<std::string>& factors) {
    std::string out;
    for (const std::string& factor : factors) {
        if (!out.empty()) {
            out.push_back(',');
        }
        out += factor;
    }
    return out;
}

// True when the session has proved something beyond the password. Used to
// decide whether replacing an enrolled second factor needs a step-up.
bool has_second_factor(std::string_view factors) {
    for (const std::string& factor : split_factors(factors)) {
        if (factor != "password") {
            return true;
        }
    }
    return false;
}

std::string json_string(const json::Value& object, std::string_view name) {
    const json::Value* value = object.find(name);
    if (value == nullptr || !value->is_string()) {
        throw std::runtime_error("missing " + std::string(name) + " in the WebAuthn state");
    }
    return std::string(value->as_string());
}

std::string credential_label(std::string_view label) {
    std::string text(label);
    if (text.empty()) {
        text = "Passkey";
    }
    if (text.size() > 128) {
        text.resize(128);
    }
    return text;
}

// Scopes below read the final status in their destructor, so early returns keep
// the counters correct without touching every branch.
struct AuthzMetric {
    const AuthzStatus& status;
    ~AuthzMetric() {
        switch (status) {
            case AuthzStatus::Allow:
                metrics::record_authz_allow();
                break;
            case AuthzStatus::LoginRequired:
                metrics::record_authz_login_required();
                break;
            case AuthzStatus::Forbidden:
                metrics::record_authz_forbidden();
                break;
            case AuthzStatus::RateLimited:
                metrics::record_authz_rate_limited();
                break;
            case AuthzStatus::BadRequest:
                metrics::record_authz_bad_request();
                break;
        }
    }
};

struct LoginMetric {
    const LoginStatus& status;
    ~LoginMetric() {
        if (status == LoginStatus::Ok) {
            metrics::record_login_ok();
        } else {
            metrics::record_login_failed();
        }
    }
};

struct StepUpMetric {
    const StepUpResult::Status& status;
    ~StepUpMetric() {
        if (status == StepUpResult::Status::Ok) {
            metrics::record_step_up_ok();
        } else {
            metrics::record_step_up_failed();
        }
    }
};

struct OAuthStartMetric {
    const OAuthStartResult::Status& status;
    ~OAuthStartMetric() {
        if (status == OAuthStartResult::Status::Ok) {
            metrics::record_oauth_start();
        }
    }
};

struct OAuthCallbackMetric {
    const ExternalLoginResult::Status& status;
    ~OAuthCallbackMetric() {
        if (status == ExternalLoginResult::Status::Ok) {
            metrics::record_oauth_ok();
        } else {
            metrics::record_oauth_failed();
        }
    }
};

}  // namespace

std::string normalize_host(std::string_view host) {
    std::string value(host);
    // Strip a trailing :port, but keep bracketed IPv6 addresses intact.
    const std::size_t colon = value.rfind(':');
    if (colon != std::string::npos && value.find(']') == std::string::npos) {
        const bool digits = colon + 1 < value.size() &&
                            std::all_of(value.begin() + static_cast<std::ptrdiff_t>(colon) + 1,
                                        value.end(),
                                        [](char c) { return c >= '0' && c <= '9'; });
        if (digits) {
            value.resize(colon);
        }
    }
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

Service::Service(config::Config config, std::shared_ptr<store::SystemStore> system)
    : config_(std::move(config)),
      system_(std::move(system)),
      sessions_(std::make_unique<session::Manager>(system_,
                                                   session::settings_from(config_.session),
                                                   site_session_settings(config_))),
      limiter_(config_.security.rate_limit_backend == config::RateLimitBackend::Database
                   ? std::unique_ptr<RateLimiter>(std::make_unique<DatabaseRateLimiter>(
                         *system_, config_.security.rate_limit_attempts,
                         config_.security.rate_limit_window))
                   : std::unique_ptr<RateLimiter>(std::make_unique<MemoryRateLimiter>(
                         config_.security.rate_limit_attempts,
                         config_.security.rate_limit_window))) {
    if (config_.security.enumeration_protection) {
        // One throwaway verification hash makes unknown users as expensive to
        // test as real ones.
        dummy_hash_ = crypto::hash_password(crypto::random_token(16));
    }
    for (const auto& [name, ns] : config_.namespaces) {
        if (ns.type == config::NamespaceType::External) {
            continue;  // no local user table
        }
        try {
            sources_.emplace(name, users::make_source(ns));
        } catch (const std::exception& error) {
            throw std::runtime_error("namespace " + name + ": " + error.what());
        }
    }
    if (config_.audit.file.has_value()) {
        audit_file_.open(*config_.audit.file, std::ios::app);
        if (!audit_file_) {
            throw std::runtime_error("cannot open audit.file " + *config_.audit.file);
        }
    }

    background_worker_ = std::thread([this] {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock lock(background_mutex_);
                background_cv_.wait(lock, [this] { return background_stop_ || !background_.empty(); });
                if (background_.empty()) {
                    return;  // stop requested and nothing left to run
                }
                task = std::move(background_.front());
                background_.pop_front();
            }
            try {
                task();
            } catch (const std::exception& error) {
                log::write(log::Level::Error, "background task failed", {{"error", error.what()}});
            } catch (...) {
                log::write(log::Level::Error, "background task failed", {{"error", "unknown"}});
            }
            {
                std::lock_guard lock(background_mutex_);
                --background_pending_;
            }
            background_cv_.notify_all();
        }
    });
}

Service::~Service() {
    {
        std::lock_guard lock(background_mutex_);
        background_stop_ = true;
    }
    background_cv_.notify_all();
    if (background_worker_.joinable()) {
        background_worker_.join();
    }
}

void Service::enqueue_background(std::function<void()> task) {
    {
        std::lock_guard lock(background_mutex_);
        if (background_stop_) {
            return;
        }
        background_.push_back(std::move(task));
        ++background_pending_;
    }
    background_cv_.notify_one();
}

void Service::drain_background() {
    std::unique_lock lock(background_mutex_);
    background_cv_.wait(lock, [this] { return background_pending_ == 0; });
}

users::UserSource& Service::source_for(std::string_view ns) {
    const auto it = sources_.find(std::string(ns));
    if (it == sources_.end()) {
        throw std::runtime_error("namespace " + std::string(ns) + " has no user source");
    }
    // SQL sources are live; file-backed CSV/TXT sources pick up external edits
    // here instead of requiring a service reload. The default implementation is
    // a no-op, and a failed reload keeps the previous data in place.
    it->second->reload_if_changed();
    return *it->second;
}

const config::Site* Service::site_for_host(std::string_view host) const {
    const std::string wanted = normalize_host(host);
    for (const config::Site& site : config_.sites) {
        for (const std::string& candidate : site.hosts) {
            if (normalize_host(candidate) == wanted) {
                return &site;
            }
        }
    }
    return nullptr;
}

std::string Service::cookie_name(const config::Site& site) const {
    // Sites only share a cookie when the operator asked for it: an explicit
    // sso_group, or the historical namespace-wide sharing enabled by
    // `session.cookie_scope = "namespace"`. The default keeps one cookie per
    // site, so a login on a weakly protected site cannot be replayed on its
    // neighbour.
    std::string stem;
    if (site.sso_group.has_value()) {
        stem = *site.sso_group;
    } else if (config_.session.cookie_scope == config::SessionCookieScope::Namespace) {
        stem = site.ns;
    } else {
        stem = site.id;
    }
    std::string name = "sha_";
    for (const char c : stem) {
        const bool valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '_';
        name.push_back(valid ? c : '_');
    }
    return name;
}

std::string Service::cookie_domain(const config::Site& site) const {
    if (!site.sso_group.has_value()) {
        return {};
    }
    const auto group = config_.sso_groups.find(*site.sso_group);
    return group == config_.sso_groups.end() ? std::string() : group->second.domain;
}

int Service::password_points() const {
    const auto it = config_.points.find("password");
    return it == config_.points.end() ? 0 : it->second;
}

void Service::audit(const config::Site& site,
                    const users::User* user,
                    std::string_view username,
                    std::string_view event,
                    std::string_view outcome,
                    const RequestContext& context,
                    std::string_view detail,
                    std::int64_t now) {
    store::AuditEntry entry;
    entry.id = crypto::random_token(16);
    entry.ts = now;
    entry.site = site.id;
    entry.ns = site.ns;
    if (user != nullptr) {
        entry.user_id = user->username_lower;
        entry.username = user->username;
    } else {
        entry.username = std::string(username);
    }
    entry.event = std::string(event);
    entry.outcome = std::string(outcome);
    entry.ip = context.ip;
    entry.detail = std::string(detail);
    try {
        system_->append_audit(entry);
    } catch (const std::exception&) {
        // Auditing must never take the service down.
    }
    if (audit_file_.is_open()) {
        json::Value line = json::Value::object();
        line.set("ts", json::Value(static_cast<double>(entry.ts)));
        line.set("event", json::Value(entry.event));
        if (!entry.site.empty()) {
            line.set("site", json::Value(entry.site));
        }
        if (!entry.ns.empty()) {
            line.set("ns", json::Value(entry.ns));
        }
        if (!entry.user_id.empty()) {
            line.set("user_id", json::Value(entry.user_id));
        }
        if (!entry.username.empty()) {
            line.set("username", json::Value(entry.username));
        }
        line.set("outcome", json::Value(entry.outcome));
        if (!entry.ip.empty()) {
            line.set("ip", json::Value(entry.ip));
        }
        if (!entry.detail.empty()) {
            line.set("detail", json::Value(entry.detail));
        }
        const std::lock_guard lock(audit_mutex_);
        if (audit_file_) {
            audit_file_ << line.dump() << '\n';
            audit_file_.flush();
        }
    }
}

std::int64_t Service::login_retry_after(const config::Site& site, std::string_view ip,
                                        std::string_view username, std::int64_t now) {
    const std::string key = "login|" + site.id + "|" + std::string(ip);
    std::int64_t wait = limiter_->retry_after(key, now);
    if (config_.security.login_rate_limit_by_user) {
        const std::string user_key =
            "login_user|" + site.id + "|" + users::lowercase_ascii(username);
        const std::int64_t user_wait = limiter_->retry_after(user_key, now);
        if (user_wait > wait) {
            wait = user_wait;
        }
    }
    return wait;
}

LoginResult Service::login_password(const config::Site& site,
                                    std::string_view username,
                                    std::string_view password,
                                    const RequestContext& context,
                                    std::int64_t now) {
    LoginResult result;
    LoginMetric login_metric{result.status};
    const std::string key = "login|" + site.id + "|" + context.ip;
    // Counting per account as well stops spraying from many addresses. It also
    // lets an attacker lock a known account for one window, so it is a
    // configurable trade-off (`security.login_rate_limit_by_user`).
    const bool per_user = config_.security.login_rate_limit_by_user;
    const std::string user_key =
        "login_user|" + site.id + "|" + users::lowercase_ascii(username);
    const auto blocked = [&] {
        if (limiter_->blocked(key, now)) {
            return true;
        }
        return per_user && limiter_->blocked(user_key, now);
    };
    const auto record_failure = [&] {
        limiter_->record_failure(key, now);
        if (per_user) {
            limiter_->record_failure(user_key, now);
        }
    };
    if (blocked()) {
        result.status = LoginStatus::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    users::UserSource& source = source_for(site.ns);
    const auto found = source.find(username);
    if (!found.has_value()) {
        if (!dummy_hash_.empty()) {
            (void)crypto::verify_password(password, dummy_hash_);
        }
        record_failure();
        audit(site, nullptr, username, "login", "failure", context, "unknown user", now);
        result.status = LoginStatus::InvalidCredentials;
        return result;
    }

    const crypto::PasswordCheck check = crypto::verify_password(password, found->password_hash);
    if (check != crypto::PasswordCheck::Match) {
        record_failure();
        audit(site, &*found, username, "login", "failure", context,
              check == crypto::PasswordCheck::Unsupported ? "unsupported hash" : "bad password",
              now);
        result.status = LoginStatus::InvalidCredentials;
        return result;
    }

    if (found->disabled) {
        audit(site, &*found, username, "login", "denied", context, "user disabled", now);
        if (config_.security.enumeration_protection) {
            // A disabled account must not stand out from a wrong password.
            result.status = LoginStatus::InvalidCredentials;
            result.detail = "bad password";
        } else {
            result.status = LoginStatus::Disabled;
            result.detail = "user disabled";
        }
        return result;
    }

    limiter_->reset(key);
    if (per_user) {
        limiter_->reset(user_key);
    }
    maybe_rehash_password(site, *found, password, now);

    session::NewSession new_session;
    new_session.user_id = found->username_lower;
    new_session.ns = site.ns;
    new_session.site = site.id;
    new_session.mode = std::string(config::to_string(site.mode));
    const bool counts = site.mode == config::SiteMode::Mixed;
    new_session.score = counts ? password_points() : 0;
    new_session.factors = counts ? std::string("password") : std::string();
    new_session.ip = context.ip;
    new_session.user_agent = context.user_agent;
    new_session.remember = context.remember;

    result.session_id = sessions_->issue(new_session, now);
    result.username = found->username;
    result.status = LoginStatus::Ok;
    metrics::record_session_created();
    audit(site, &*found, username, "login", "success", context, "password", now);
    return result;
}

AuthzResult Service::authorize(const config::Site& site,
                               std::string_view session_id,
                               std::string_view raw_path,
                               const RequestContext& /*context*/,
                               std::int64_t now) {
    AuthzResult result;
    AuthzMetric authz_metric{result.status};
    if (session_id.empty()) {
        result.detail = "no session";
        return result;
    }

    store::SessionRecord record;
    const session::Status status = sessions_->validate(session_id, now, &record);
    if (status != session::Status::Valid) {
        result.detail = status == session::Status::Revoked ? "revoked session"
                       : status == session::Status::Expired ? "expired session"
                                                            : "unknown session";
        return result;
    }
    const std::string_view mode = config::to_string(site.mode);
    const bool same_site = record.site == site.id && std::string_view(record.mode) == mode;
    const bool shared_group =
        site.sso_group.has_value() && record.ns == site.ns &&
        std::string_view(record.mode) == mode &&
        config_.sites.end() !=
            std::find_if(config_.sites.begin(), config_.sites.end(),
                         [&](const config::Site& other) {
                             return other.id == record.site &&
                                    other.sso_group == site.sso_group;
                         });
    const bool shared_namespace =
        config_.session.cookie_scope == config::SessionCookieScope::Namespace &&
        record.ns == site.ns && std::string_view(record.mode) == mode;
    if (!same_site && !shared_group && !shared_namespace) {
        // A session belongs to exactly one site unless the operator opted
        // into sharing (SSO group or namespace-wide cookies). Sharing a
        // namespace must not silently let a session issued for one site
        // satisfy another site's policy thresholds.
        result.detail = "session site mismatch";
        return result;
    }

    if (site.mode == config::SiteMode::ExternalOAuth) {
        if (record.user_id.empty() || record.external_identity.empty()) {
            result.status = AuthzStatus::Forbidden;
            result.detail = "session has no external identity";
            return result;
        }
        const config::Provider& provider = provider_for(site);
        json::Value claims;
        try {
            claims = json::Value::parse(record.external_identity);
        } catch (const std::exception&) {
            sessions_->revoke(session_id);
            result.status = AuthzStatus::Forbidden;
            result.detail = "stored external identity is malformed";
            return result;
        }
        if (site.match.has_value()) {
            try {
                if (!expression::evaluate(*site.match, claims)) {
                    result.status = AuthzStatus::Forbidden;
                    result.detail = "external identity does not match the site expression";
                    return result;
                }
            } catch (const std::exception& error) {
                result.status = AuthzStatus::Forbidden;
                result.detail = std::string("invalid match expression: ") + error.what();
                return result;
            }
        }

        users::User user;
        user.id = record.user_id;
        user.username = oauth::claim_string(claims, provider.claim_username);
        if (user.username.empty()) {
            user.username = oauth::claim_string(claims, "name");
        }
        if (user.username.empty()) {
            user.username = oauth::claim_string(claims, "email");
        }
        if (user.username.empty()) {
            user.username = record.user_id;
        }
        user.username_lower = users::lowercase_ascii(user.username);
        user.email = oauth::claim_string(claims, "email");
        const json::Value* verified = claims.find("email_verified");
        if (verified != nullptr) {
            user.email_verified = verified->is_bool()
                                      ? verified->as_bool()
                                      : verified->is_number() && verified->as_number() != 0;
        }
        user.groups = oauth::claim_string_list(claims, provider.claim_groups);

        // External sites ignore score thresholds but keep the optional ACL:
        // groups/users have to match when a path declares them.
        policy::Evaluation evaluation;
        try {
            evaluation = policy::evaluate(site.policy, raw_path, 0, user.groups, user.username,
                                          false);
        } catch (const std::exception& error) {
            result.status = AuthzStatus::BadRequest;
            result.detail = error.what();
            return result;
        }
        if (evaluation.outcome == policy::Outcome::AclDenied) {
            result.status = AuthzStatus::Forbidden;
            result.detail = "acl denied";
            return result;
        }

        result.user = std::move(user);
        result.session = record;
        result.status = AuthzStatus::Allow;
        return result;
    }
    if (record.user_id.empty()) {
        result.status = AuthzStatus::Forbidden;
        result.detail = "session has no local user";
        return result;
    }

    const auto user = source_for(site.ns).find(record.user_id);
    if (!user.has_value()) {
        sessions_->revoke(session_id);
        result.detail = "user no longer exists";
        return result;
    }
    if (user->disabled) {
        sessions_->revoke_user(user->username_lower, "");
        result.status = AuthzStatus::Forbidden;
        result.detail = "user disabled";
        return result;
    }

    policy::Evaluation evaluation;
    try {
        evaluation = policy::evaluate(site.policy, raw_path, record.score, user->groups,
                                      user->username,
                                      site.mode != config::SiteMode::Basic);
    } catch (const std::exception& error) {
        result.status = AuthzStatus::BadRequest;
        result.detail = error.what();
        return result;
    }

    result.user = *user;
    result.session = record;
    result.required_threshold = evaluation.required_threshold;
    result.session.user_id = user->username_lower;

    switch (evaluation.outcome) {
        case policy::Outcome::Allow:
            result.status = AuthzStatus::Allow;
            break;
        case policy::Outcome::ScoreTooLow:
            result.status = AuthzStatus::LoginRequired;
            result.detail = "score below threshold";
            break;
        case policy::Outcome::AclDenied:
            result.status = AuthzStatus::Forbidden;
            result.detail = "acl denied";
            break;
    }
    return result;
}

AuthzResult Service::authorize_basic(const config::Site& site,
                                     std::string_view username,
                                     std::string_view password,
                                     std::string_view raw_path,
                                     const RequestContext& context,
                                     std::int64_t now) {
    AuthzResult result;
    AuthzMetric authz_metric{result.status};
    const std::string key = "basic|" + site.id + "|" + context.ip;
    if (limiter_->blocked(key, now)) {
        result.status = AuthzStatus::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    users::UserSource& source = source_for(site.ns);
    const auto found = source.find(username);
    if (!found.has_value()) {
        if (!dummy_hash_.empty()) {
            (void)crypto::verify_password(password, dummy_hash_);
        }
        limiter_->record_failure(key, now);
        audit(site, nullptr, username, "login", "failure", context, "unknown user", now);
        result.detail = "unknown user";
        return result;
    }

    const crypto::PasswordCheck check = crypto::verify_password(password, found->password_hash);
    if (check != crypto::PasswordCheck::Match) {
        limiter_->record_failure(key, now);
        audit(site, &*found, username, "login", "failure", context,
              check == crypto::PasswordCheck::Unsupported ? "unsupported hash" : "bad password",
              now);
        result.detail = "bad password";
        return result;
    }

    if (found->disabled) {
        audit(site, &*found, username, "login", "denied", context, "user disabled", now);
        if (config_.security.enumeration_protection) {
            result.detail = "bad password";
        } else {
            result.status = AuthzStatus::Forbidden;
            result.detail = "user disabled";
        }
        return result;
    }

    limiter_->reset(key);
    maybe_rehash_password(site, *found, password, now);

    policy::Evaluation evaluation;
    try {
        evaluation = policy::evaluate(site.policy, raw_path, 0, found->groups, found->username,
                                      false);
    } catch (const std::exception& error) {
        result.status = AuthzStatus::BadRequest;
        result.detail = error.what();
        return result;
    }

    result.user = *found;
    result.required_threshold = evaluation.required_threshold;
    if (evaluation.outcome == policy::Outcome::AclDenied) {
        result.status = AuthzStatus::Forbidden;
        result.detail = "acl denied";
        return result;
    }
    result.status = AuthzStatus::Allow;
    return result;
}

bool Service::method_enabled(const config::Site& site, std::string_view method) {
    return std::find(site.methods.begin(), site.methods.end(), method) != site.methods.end();
}

int Service::points_for(std::string_view factor) const {
    if (factor.rfind("oauth:", 0) == 0) {
        const auto provider = config_.providers.find(std::string(factor.substr(6)));
        return provider == config_.providers.end() ? 0 : provider->second.points;
    }
    const auto it = config_.points.find(std::string(factor));
    return it == config_.points.end() ? 0 : it->second;
}

int Service::score_for(std::string_view factors) const {
    int score = 0;
    for (const std::string& factor : split_factors(factors)) {
        score += points_for(factor);
    }
    return score;
}

mfa::Manager* Service::mfa_for(const config::Site& site) {
    store::SqlUserStore* sql = sql_store_for(site);
    if (sql == nullptr) {
        return nullptr;
    }

    std::lock_guard lock(mfa_mutex_);
    const auto existing = mfa_.find(site.ns);
    if (existing != mfa_.end()) {
        return existing->second.get();
    }
    auto manager =
        std::make_unique<mfa::Manager>(*sql, config_.server.data_dir + "/totp.key");
    mfa::Manager* raw = manager.get();
    mfa_.emplace(site.ns, std::move(manager));
    return raw;
}

store::SqlUserStore* Service::sql_store_for(const config::Site& site) {
    if (site.mode != config::SiteMode::Mixed) {
        return nullptr;
    }
    return dynamic_cast<store::SqlUserStore*>(&source_for(site.ns));
}

void Service::maybe_rehash_password(const config::Site& site,
                                   const users::User& user,
                                   std::string_view password,
                                   std::int64_t now) {
    if (!crypto::needs_rehash(user.password_hash)) {
        return;
    }
    auto* store = dynamic_cast<store::SqlUserStore*>(&source_for(site.ns));
    if (store == nullptr) {
        return;  // CSV/TXT/memory sources are read-only.
    }
    try {
        store->set_password(user.username_lower, crypto::hash_password(password), now);
    } catch (const std::exception&) {
        // Upgrading is best effort: a failed write must not turn a correct
        // password into a login failure, and the legacy hash stays usable.
    }
}

int Service::add_factor(const config::Site& /*site*/,
                        std::string_view session_id,
                        std::string_view factor,
                        const store::SessionRecord& record) {
    // Serialize and re-read the row: two concurrent step-ups (TOTP in one tab,
    // recovery in another) must not overwrite each other, which would drop a
    // factor and lower the score.
    std::lock_guard lock(factor_mutex_);
    store::SessionRecord latest = record;
    if (const auto stored = system_->find_session(session_id); stored.has_value()) {
        latest = *stored;
    }
    std::vector<std::string> factors = split_factors(latest.factors);
    if (std::find(factors.begin(), factors.end(), factor) == factors.end()) {
        factors.emplace_back(factor);
    }
    const std::string joined = join_factors(factors);
    const int score = score_for(joined);
    if (system_->update_session_factors(session_id, score, joined)) {
        sessions_->invalidate(session_id);
    }
    return score;
}

bool Service::load_session_user(const config::Site& site,
                               std::string_view session_id,
                               std::int64_t now,
                               store::SessionRecord* record,
                               users::User* user) {
    if (session_id.empty() ||
        sessions_->validate(session_id, now, record) != session::Status::Valid ||
        record->ns != site.ns) {
        return false;
    }
    const auto found = source_for(site.ns).find(record->user_id);
    if (!found.has_value() || found->disabled) {
        return false;
    }
    *user = *found;
    return true;
}

bool Service::verify_user_password(const config::Site& site,
                                   const users::User& user,
                                   std::string_view password,
                                   const RequestContext& context,
                                   std::int64_t now) {
    const std::string key = "verify|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        return false;
    }
    if (crypto::verify_password(password, user.password_hash) != crypto::PasswordCheck::Match) {
        limiter_->record_failure(key, now);
        audit(site, &user, user.username, "reverify", "failure", context, "bad password", now);
        return false;
    }
    limiter_->reset(key);
    return true;
}

StepUpResult Service::step_up_totp(const config::Site& site,
                                   std::string_view session_id,
                                   std::string_view code,
                                   const RequestContext& context,
                                   std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }

    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "totp")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "totp unavailable";
        return result;
    }

    const std::string key = "mfa|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    switch (manager->verify_totp(user.id, code, now)) {
        case mfa::TotpStatus::Ok:
            break;
        case mfa::TotpStatus::Replayed:
            limiter_->record_failure(key, now);
            audit(site, &user, user.username, "step_up", "failure", context, "totp replay", now);
            result.status = StepUpResult::Status::Replayed;
            result.detail = "code already used";
            return result;
        case mfa::TotpStatus::NotEnrolled:
            result.status = StepUpResult::Status::NotConfigured;
            result.detail = "totp not enrolled";
            return result;
        case mfa::TotpStatus::Invalid:
            limiter_->record_failure(key, now);
            audit(site, &user, user.username, "step_up", "failure", context, "bad totp", now);
            result.status = StepUpResult::Status::Invalid;
            result.detail = "wrong code";
            return result;
    }

    limiter_->reset(key);
    result.score = add_factor(site, session_id, "totp", record);
    result.user_id = user.username_lower;
    result.status = StepUpResult::Status::Ok;
    audit(site, &user, user.username, "step_up", "success", context, "totp", now);
    return result;
}

StepUpResult Service::step_up_recovery(const config::Site& site,
                                       std::string_view session_id,
                                       std::string_view code,
                                       const RequestContext& context,
                                       std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }

    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "recovery")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "recovery codes unavailable";
        return result;
    }

    const std::string key = "mfa|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    if (!manager->consume_recovery_code(user.id, code, now)) {
        limiter_->record_failure(key, now);
        audit(site, &user, user.username, "step_up", "failure", context, "bad recovery code",
              now);
        result.status = StepUpResult::Status::Invalid;
        result.detail = "wrong code";
        return result;
    }

    limiter_->reset(key);
    result.score = add_factor(site, session_id, "recovery", record);
    result.user_id = user.username_lower;
    result.status = StepUpResult::Status::Ok;
    audit(site, &user, user.username, "step_up", "success", context, "recovery", now);
    return result;
}

EmailOtpSendResult Service::send_email_otp(const config::Site& site,
                                           std::string_view session_id,
                                           const RequestContext& context,
                                           std::int64_t now) {
    EmailOtpSendResult result;
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = EmailOtpSendResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }

    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "email_otp") ||
        !config_.smtp.has_value()) {
        result.status = EmailOtpSendResult::Status::NotConfigured;
        result.detail = "email_otp unavailable";
        return result;
    }
    if (user.email.empty()) {
        result.status = EmailOtpSendResult::Status::NoEmail;
        result.detail = "the user has no mailbox";
        return result;
    }

    // Five messages per limiter window, plus the per-code cooldown below.
    const std::string key = "email_otp_send|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = EmailOtpSendResult::Status::RateLimited;
        result.detail = "too many messages";
        return result;
    }

    mfa::Manager::EmailOtpIssue issued;
    try {
        issued = manager->issue_email_otp(user.id, now);
    } catch (const std::exception& error) {
        result.status = EmailOtpSendResult::Status::Internal;
        result.detail = error.what();
        return result;
    }
    if (issued.status == mfa::Manager::EmailOtpIssueStatus::Cooldown) {
        result.status = EmailOtpSendResult::Status::Cooldown;
        result.detail = "a code was sent recently";
        return result;
    }

    smtp::Message message;
    message.to = user.email;
    message.subject = "登录验证码 - " + site.id;
    message.body = "你的验证码是 " + issued.code + "，10 分钟内有效。\n\n"
                   "Your verification code is " + issued.code +
                   "; it expires in 10 minutes.\n\n"
                   "如果不是你本人操作，请忽略此邮件。\n"
                   "If you did not try to sign in, ignore this message.\n";
    try {
        smtp::send(*config_.smtp, message);
    } catch (const std::exception& error) {
        // Do not leave a code that the user never received.
        manager->clear_email_otp(user.id);
        result.status = EmailOtpSendResult::Status::Internal;
        result.detail = error.what();
        audit(site, &user, user.username, "email_otp_send", "failure", context, "smtp", now);
        return result;
    }

    limiter_->record_failure(key, now);
    result.status = EmailOtpSendResult::Status::Ok;
    result.expires_at = issued.expires_at;
    audit(site, &user, user.username, "email_otp_send", "success", context, "", now);
    return result;
}

StepUpResult Service::step_up_email_otp(const config::Site& site,
                                        std::string_view session_id,
                                        std::string_view code,
                                        const RequestContext& context,
                                        std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }

    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "email_otp")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "email_otp unavailable";
        return result;
    }

    const std::string key = "email_otp|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    switch (manager->verify_email_otp(user.id, code, now)) {
        case mfa::Manager::EmailOtpStatus::Ok:
            break;
        case mfa::Manager::EmailOtpStatus::TooMany:
            limiter_->record_failure(key, now);
            audit(site, &user, user.username, "step_up", "failure", context,
                  "email code burned", now);
            result.status = StepUpResult::Status::RateLimited;
            result.detail = "too many attempts; request a new code";
            return result;
        case mfa::Manager::EmailOtpStatus::Expired:
            audit(site, &user, user.username, "step_up", "failure", context,
                  "email code expired", now);
            result.status = StepUpResult::Status::Invalid;
            result.detail = "code expired";
            return result;
        case mfa::Manager::EmailOtpStatus::NotIssued:
            result.status = StepUpResult::Status::Invalid;
            result.detail = "no code was requested";
            return result;
        case mfa::Manager::EmailOtpStatus::Invalid:
            limiter_->record_failure(key, now);
            audit(site, &user, user.username, "step_up", "failure", context, "bad email code",
                  now);
            result.status = StepUpResult::Status::Invalid;
            result.detail = "wrong code";
            return result;
    }

    limiter_->reset(key);
    result.score = add_factor(site, session_id, "email_otp", record);
    result.user_id = user.username_lower;
    result.status = StepUpResult::Status::Ok;
    audit(site, &user, user.username, "step_up", "success", context, "email_otp", now);
    return result;
}

EnrollResult Service::begin_totp_enrollment(const config::Site& site,
                                            std::string_view session_id,
                                            std::string_view password,
                                            const RequestContext& context,
                                            std::int64_t now) {
    EnrollResult result;
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = EnrollResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "totp")) {
        result.status = EnrollResult::Status::NotConfigured;
        result.detail = "totp unavailable";
        return result;
    }
    if (!verify_user_password(site, user, password, context, now)) {
        result.status = EnrollResult::Status::InvalidPassword;
        result.detail = "wrong password";
        return result;
    }

    // Overwriting an existing secret (or adding a new factor next to an
    // existing one) with only the password re-locks the account to whoever
    // holds that password, defeating the factor. Require a session that
    // already proved a second factor.
    if (config_.security.rebind_requires_step_up && !has_second_factor(record.factors)) {
        const bool has_factor = [&] {
            store::SqlUserStore* store = sql_store_for(site);
            return manager->totp_enrolled(user.id) ||
                   (store != nullptr && !store->list_webauthn(user.id, {}).empty());
        }();
        if (has_factor) {
            result.status = EnrollResult::Status::StepUpRequired;
            result.detail = "enrolling a factor requires a step-up";
            audit(site, &user, user.username, "mfa_enroll", "denied", context,
                  "step-up required", now);
            return result;
        }
    }

    try {
        result.enrollment = manager->begin_totp(user, site.id, now);
    } catch (const std::exception& error) {
        result.status = EnrollResult::Status::Internal;
        result.detail = error.what();
        return result;
    }
    result.status = EnrollResult::Status::Ok;
    audit(site, &user, user.username, "mfa_enroll", "pending", context, "totp", now);
    return result;
}

StepUpResult Service::confirm_totp_enrollment(const config::Site& site,
                                              std::string_view session_id,
                                              std::string_view code,
                                              const RequestContext& context,
                                              std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "totp")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "totp unavailable";
        return result;
    }

    if (!manager->confirm_totp(user.id, code, now)) {
        audit(site, &user, user.username, "mfa_enroll", "failure", context, "bad code", now);
        result.status = StepUpResult::Status::Invalid;
        result.detail = "wrong code";
        return result;
    }

    result.score = add_factor(site, session_id, "totp", record);
    result.user_id = user.username_lower;
    result.status = StepUpResult::Status::Ok;
    audit(site, &user, user.username, "mfa_enroll", "success", context, "totp", now);
    return result;
}

RecoveryResult Service::regenerate_recovery_codes(const config::Site& site,
                                                  std::string_view session_id,
                                                  std::string_view password,
                                                  const RequestContext& context,
                                                  std::int64_t now) {
    RecoveryResult result;
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = RecoveryResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "recovery")) {
        result.status = RecoveryResult::Status::NotConfigured;
        result.detail = "recovery codes unavailable";
        return result;
    }
    if (!verify_user_password(site, user, password, context, now)) {
        result.status = RecoveryResult::Status::InvalidPassword;
        result.detail = "wrong password";
        return result;
    }

    try {
        result.codes = manager->regenerate_recovery_codes(user.id, now);
    } catch (const std::exception& error) {
        result.status = RecoveryResult::Status::Internal;
        result.detail = error.what();
        return result;
    }
    result.status = RecoveryResult::Status::Ok;
    audit(site, &user, user.username, "mfa_recovery", "success", context, "codes regenerated",
          now);
    return result;
}

std::string Service::manage_path(const config::Site& site) {
    return site.manage_path.value_or("/auth/manage");
}

PasswordChangeResult Service::change_password(const config::Site& site,
                                              std::string_view session_id,
                                              std::string_view old_password,
                                              std::string_view new_password,
                                              bool logout_others,
                                              const RequestContext& context,
                                              std::int64_t now) {
    PasswordChangeResult result;
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = PasswordChangeResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    if (!verify_user_password(site, user, old_password, context, now)) {
        result.status = PasswordChangeResult::Status::InvalidOldPassword;
        result.detail = "wrong password";
        return result;
    }

    const auto ns = config_.namespaces.find(site.ns);
    const int minimum = ns == config_.namespaces.end() ? 8 : ns->second.password_min_length;
    if (static_cast<int>(new_password.size()) < minimum) {
        result.status = PasswordChangeResult::Status::TooShort;
        result.detail = "password is too short";
        return result;
    }

    auto* store = dynamic_cast<store::SqlUserStore*>(&source_for(site.ns));
    if (store == nullptr) {
        result.status = PasswordChangeResult::Status::Internal;
        result.detail = "namespace is not writable";
        return result;
    }

    std::string hash;
    try {
        hash = crypto::hash_password(new_password);
    } catch (const std::exception& error) {
        result.status = PasswordChangeResult::Status::Internal;
        result.detail = error.what();
        return result;
    }
    if (!store->set_password(user.username_lower, hash, now)) {
        result.status = PasswordChangeResult::Status::Internal;
        result.detail = "user disappeared";
        return result;
    }

    // Session rows carry the lowercased login name.
    if (logout_others) {
        result.revoked_sessions = sessions_->revoke_user(user.username_lower, session_id);
    }
    result.status = PasswordChangeResult::Status::Ok;
    audit(site, &user, user.username, "password_change", "success", context,
          logout_others ? "other sessions revoked" : "other sessions kept", now);
    return result;
}

namespace {

// Absolute base URL for links in e-mail. Mixed sites rarely set public_url, so
// fall back to the site's canonical host.
std::string mail_base_url(const config::Config& config, const config::Site& site) {
    std::string base = config.server.public_url;
    if (base.empty() && !site.hosts.empty()) {
        base = "https://" + site.hosts.front();
    }
    while (!base.empty() && base.back() == '/') {
        base.pop_back();
    }
    return base;
}

constexpr std::chrono::minutes kResetTokenTtl{10};
// A double submit must not invalidate the link that is already in flight.
constexpr std::chrono::seconds kResetResendCooldown{60};

// Percent-encodes a query value. The reset token is base64url, but the site id
// comes from a file name, so it still needs escaping.
std::string query_escape(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size());
    for (const unsigned char c : value) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

}  // namespace

PasswordResetRequestResult Service::request_password_reset(const config::Site& site,
                                                           std::string_view identifier,
                                                           const RequestContext& context,
                                                           std::int64_t now) {
    PasswordResetRequestResult result;
    if (site.mode != config::SiteMode::Mixed) {
        result.status = PasswordResetRequestResult::Status::NotConfigured;
        result.detail = "password reset is only available on mixed sites";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !config_.smtp.has_value()) {
        result.status = PasswordResetRequestResult::Status::NotConfigured;
        result.detail = "no writable namespace or SMTP is not configured";
        return result;
    }
    const std::string base = mail_base_url(config_, site);
    if (base.empty()) {
        result.status = PasswordResetRequestResult::Status::NotConfigured;
        result.detail = "no public URL for the reset link";
        return result;
    }

    // Both the account and the client address are limited, so one noisy user
    // cannot bury another's mailbox and one host cannot spray addresses.
    const std::string wanted = users::lowercase_ascii(identifier);
    const std::string identity_key = "password_reset|" + site.id + "|" + wanted;
    const std::string address_key = "password_reset_ip|" + site.id + "|" + context.ip;
    if (limiter_->blocked(identity_key, now) || limiter_->blocked(address_key, now)) {
        result.status = PasswordResetRequestResult::Status::RateLimited;
        result.detail = "too many reset requests";
        return result;
    }
    limiter_->record_failure(identity_key, now);
    limiter_->record_failure(address_key, now);

    if (wanted.empty()) {
        // Nothing to look up, but answer exactly like a known account.
        result.status = PasswordResetRequestResult::Status::Ok;
        return result;
    }

    std::optional<users::User> user = store->find(wanted);
    if (!user.has_value()) {
        user = store->find_by_email(wanted);
    }
    if (!user.has_value() || user->disabled || user->email.empty()) {
        // Unknown/ineligible accounts still look successful to the caller.
        result.status = PasswordResetRequestResult::Status::Ok;
        return result;
    }

    // A double submit inside the cooldown keeps the pending link: replacing it
    // would break the mail that is already on its way.
    try {
        const auto pending = store->find_reset_token_for_user(user->id);
        if (pending.has_value() && now - pending->created_at <
                                        std::chrono::duration_cast<std::chrono::milliseconds>(
                                            kResetResendCooldown)
                                            .count()) {
            result.status = PasswordResetRequestResult::Status::Ok;
            return result;
        }
    } catch (const std::exception&) {
        // Fall through: sending a fresh link is still correct.
    }

    // A second request inside the limiter window can still replace the link;
    // insert_reset_token drops the previous one so only the newest works.
    std::string link;
    try {
        const std::string token = crypto::random_token(32);
        store::ResetTokenRecord record;
        record.token_hash = crypto::sha256_hex(token);
        record.user_id = user->id;
        record.created_at = now;
        record.expires_at = now + std::chrono::duration_cast<std::chrono::milliseconds>(
                                      kResetTokenTtl)
                                      .count();
        store->insert_reset_token(record);

        link = base + "/auth/reset?site=" + query_escape(site.id) +
               "&token=" + query_escape(token);
    } catch (const std::exception& error) {
        result.status = PasswordResetRequestResult::Status::Internal;
        result.detail = error.what();
        return result;
    }

    // Deliver out of band. The caller always gets the same answer, and the
    // response time no longer depends on whether the account exists: a
    // synchronous SMTP round trip made unknown addresses answer instantly.
    const config::Site site_copy = site;
    const users::User user_copy = *user;
    const config::Smtp smtp_copy = *config_.smtp;
    enqueue_background([this, site_copy, user_copy, smtp_copy, link, now, context] {
        smtp::Message message;
        message.to = user_copy.email;
        message.subject = "重置密码 - " + site_copy.id;
        message.body = "请打开下面的链接重置密码，链接 10 分钟内有效且只能使用一次：\n" + link +
                       "\n\n"
                       "Open the link below to reset your password. It is valid for 10 minutes "
                       "and can be used once:\n" + link + "\n\n" +
                       "如果不是你本人操作，请忽略此邮件。\n"
                       "If you did not request a reset, ignore this message.\n";
        try {
            smtp::send(smtp_copy, message);
        } catch (const std::exception& error) {
            // Leave no usable token behind when the mail never left the process.
            if (store::SqlUserStore* store = sql_store_for(site_copy); store != nullptr) {
                store->delete_reset_tokens(user_copy.id);
            }
            audit(site_copy, &user_copy, user_copy.username, "password_reset_request", "failure",
                  context, std::string("smtp: ") + error.what(), now);
            return;
        }
        audit(site_copy, &user_copy, user_copy.username, "password_reset_request", "success",
              context, "", now);
    });

    result.status = PasswordResetRequestResult::Status::Ok;
    return result;
}

PasswordResetResult Service::reset_password(const config::Site& site,
                                            std::string_view token,
                                            std::string_view new_password,
                                            const RequestContext& context,
                                            std::int64_t now) {
    PasswordResetResult result;
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr) {
        result.status = PasswordResetResult::Status::Internal;
        result.detail = "namespace is not writable";
        return result;
    }
    if (token.empty() || new_password.empty()) {
        result.status = PasswordResetResult::Status::InvalidToken;
        result.detail = "missing token or password";
        return result;
    }

    const auto ns = config_.namespaces.find(site.ns);
    const int minimum = ns == config_.namespaces.end() ? 8 : ns->second.password_min_length;
    if (static_cast<int>(new_password.size()) < minimum) {
        result.status = PasswordResetResult::Status::TooShort;
        result.detail = "password is too short";
        return result;
    }

    std::optional<std::string> user_id;
    try {
        user_id = store->consume_reset_token(crypto::sha256_hex(token), now);
    } catch (const std::exception& error) {
        result.status = PasswordResetResult::Status::Internal;
        result.detail = error.what();
        return result;
    }
    if (!user_id.has_value()) {
        result.status = PasswordResetResult::Status::InvalidToken;
        result.detail = "the link is invalid, used or expired";
        return result;
    }
    const auto user = store->find_by_id(*user_id);
    if (!user.has_value() || user->disabled) {
        result.status = PasswordResetResult::Status::InvalidToken;
        result.detail = "the account is unavailable";
        return result;
    }

    std::string hash;
    try {
        hash = crypto::hash_password(new_password);
    } catch (const std::exception& error) {
        result.status = PasswordResetResult::Status::Internal;
        result.detail = error.what();
        return result;
    }
    if (!store->set_password(user->username_lower, hash, now)) {
        result.status = PasswordResetResult::Status::Internal;
        result.detail = "user disappeared";
        return result;
    }
    store->delete_reset_tokens(user->id);
    // Session rows carry the lowercased login name.
    result.revoked_sessions = sessions_->revoke_user(user->username_lower, "");
    result.status = PasswordResetResult::Status::Ok;
    audit(site, &*user, user->username, "password_reset", "success", context, "", now);
    return result;
}

StepUpResult Service::unbind_totp(const config::Site& site,
                                  std::string_view session_id,
                                  std::string_view password,
                                  const RequestContext& context,
                                  std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    mfa::Manager* manager = mfa_for(site);
    if (manager == nullptr || !method_enabled(site, "totp")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "totp unavailable";
        return result;
    }
    if (!verify_user_password(site, user, password, context, now)) {
        result.status = StepUpResult::Status::Invalid;
        result.detail = "wrong password";
        return result;
    }

    manager->unbind_totp(user.id);

    std::vector<std::string> factors = split_factors(record.factors);
    factors.erase(std::remove(factors.begin(), factors.end(), "totp"), factors.end());
    const std::string joined = join_factors(factors);
    result.score = score_for(joined);
    if (system_->update_session_factors(session_id, result.score, joined)) {
        sessions_->invalidate(session_id);
    }
    result.user_id = user.username_lower;
    result.status = StepUpResult::Status::Ok;
    audit(site, &user, user.username, "mfa_unbind", "success", context, "totp", now);
    return result;
}

const std::string& Service::webauthn_key_locked() {
    if (!webauthn_key_.has_value()) {
        if (config_.server.data_dir.empty()) {
            throw std::runtime_error("server.data_dir is required for WebAuthn");
        }
        webauthn_key_ = secret_box::load_or_create_key(
            (std::filesystem::path(config_.server.data_dir) / "webauthn.key").string());
    }
    return *webauthn_key_;
}

bool Service::read_webauthn_state(std::string_view cookie, const config::Site& site,
                                  std::string_view purpose, const users::User& user,
                                  std::string_view session_id, std::int64_t now,
                                  json::Value* state, std::string* detail) {
    if (cookie.empty()) {
        *detail = "no WebAuthn ceremony is in progress";
        return false;
    }
    json::Value parsed;
    try {
        std::string plaintext;
        {
            std::lock_guard lock(webauthn_mutex_);
            plaintext = secret_box::open(webauthn_key_locked(), cookie);
        }
        parsed = json::Value::parse(plaintext);
    } catch (const std::exception&) {
        *detail = "the WebAuthn state cookie is invalid";
        return false;
    }
    if (!parsed.is_object()) {
        *detail = "the WebAuthn state is not an object";
        return false;
    }
    const json::Value* expires = parsed.find("exp");
    if (expires == nullptr || !expires->is_number() ||
        expires->as_number() < static_cast<double>(now)) {
        *detail = "the WebAuthn challenge has expired";
        return false;
    }
    try {
        if (json_string(parsed, "site") != site.id ||
            json_string(parsed, "purpose") != purpose ||
            json_string(parsed, "uid") != user.id ||
            !crypto::constant_time_equal(json_string(parsed, "sid"),
                                         crypto::sha256_hex(session_id)) ||
            json_string(parsed, "challenge").empty() ||
            json_string(parsed, "rp_id").empty() ||
            json_string(parsed, "origin").empty()) {
            *detail = "the WebAuthn state does not belong to this ceremony";
            return false;
        }
    } catch (const std::exception&) {
        *detail = "the WebAuthn state is incomplete";
        return false;
    }
    *state = std::move(parsed);
    return true;
}

WebAuthnOptionsResult Service::begin_webauthn_registration(
    const config::Site& site, std::string_view session_id, std::string_view password,
    std::string_view label, std::string_view rp_id, std::string_view origin,
    const RequestContext& context, std::int64_t now) {
    WebAuthnOptionsResult result;
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = WebAuthnOptionsResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !method_enabled(site, "webauthn")) {
        result.status = WebAuthnOptionsResult::Status::NotConfigured;
        result.detail = "webauthn unavailable";
        return result;
    }
    if (rp_id.empty() || origin.empty()) {
        result.status = WebAuthnOptionsResult::Status::Internal;
        result.detail = "the relying party id or origin is missing";
        return result;
    }

    const std::string key = "webauthn|" + site.id + "|" + user.username_lower;
    const std::string verify_key = "verify|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now) || limiter_->blocked(verify_key, now)) {
        result.status = WebAuthnOptionsResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }
    if (!verify_user_password(site, user, password, context, now)) {
        limiter_->record_failure(key, now);
        result.status = WebAuthnOptionsResult::Status::InvalidPassword;
        result.detail = "wrong password";
        return result;
    }

    // A stolen password must not be enough to attach an attacker-controlled
    // passkey to an account that already relies on MFA.
    if (config_.security.rebind_requires_step_up && !has_second_factor(record.factors)) {
        const bool has_totp = [&] {
            mfa::Manager* manager = mfa_for(site);
            return manager != nullptr && manager->totp_enrolled(user.id);
        }();
        if (has_totp || !store->list_webauthn(user.id, {}).empty()) {
            result.status = WebAuthnOptionsResult::Status::StepUpRequired;
            result.detail = "adding a factor requires a step-up";
            audit(site, &user, user.username, "webauthn_register", "denied", context,
                  "step-up required", now);
            return result;
        }
    }

    try {
        const std::string challenge = crypto::random_token(32);
        webauthn::RegistrationOptions options;
        options.challenge = challenge;
        options.rp_id = std::string(rp_id);
        options.rp_name = site.id;
        options.user_handle = webauthn::user_handle(user.id);
        options.username = user.username;
        options.display_name = user.username;
        options.require_user_verification =
            config_.security.webauthn_user_verification ==
            config::WebAuthnUserVerification::Required;
        for (const store::WebAuthnCredential& credential :
             store->list_webauthn(user.id, rp_id)) {
            options.exclude.push_back({credential.credential_id, credential.transports});
        }

        json::Value state = json::Value::object();
        state.set("site", json::Value(site.id));
        state.set("purpose", json::Value("registration"));
        state.set("challenge", json::Value(challenge));
        state.set("rp_id", json::Value(std::string(rp_id)));
        state.set("origin", json::Value(std::string(origin)));
        state.set("uid", json::Value(user.id));
        state.set("sid", json::Value(crypto::sha256_hex(session_id)));
        state.set("label", json::Value(credential_label(label)));
        state.set("exp", json::Value(static_cast<double>(now + 5 * 60 * 1000)));

        {
            std::lock_guard lock(webauthn_mutex_);
            result.state_cookie = secret_box::seal(webauthn_key_locked(), state.dump());
        }
        result.options_json = webauthn::registration_options_json(options);
        result.status = WebAuthnOptionsResult::Status::Ok;
        audit(site, &user, user.username, "mfa_enroll", "pending", context, "webauthn", now);
    } catch (const std::exception& error) {
        result.status = WebAuthnOptionsResult::Status::Internal;
        result.detail = error.what();
    }
    return result;
}

WebAuthnOptionsResult Service::begin_webauthn_assertion(
    const config::Site& site, std::string_view session_id, std::string_view rp_id,
    std::string_view origin, const RequestContext& context, std::int64_t now) {
    WebAuthnOptionsResult result;
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = WebAuthnOptionsResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !method_enabled(site, "webauthn")) {
        result.status = WebAuthnOptionsResult::Status::NotConfigured;
        result.detail = "webauthn unavailable";
        return result;
    }
    if (rp_id.empty() || origin.empty()) {
        result.status = WebAuthnOptionsResult::Status::Internal;
        result.detail = "the relying party id or origin is missing";
        return result;
    }
    const std::string key = "webauthn|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = WebAuthnOptionsResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    try {
        const std::vector<store::WebAuthnCredential> credentials =
            store->list_webauthn(user.id, rp_id);
        if (credentials.empty()) {
            result.status = WebAuthnOptionsResult::Status::NoCredentials;
            result.detail = "no passkey is registered for this domain";
            return result;
        }
        const std::string challenge = crypto::random_token(32);
        webauthn::AssertionOptions options;
        options.challenge = challenge;
        options.rp_id = std::string(rp_id);
        options.require_user_verification =
            config_.security.webauthn_user_verification ==
            config::WebAuthnUserVerification::Required;
        for (const store::WebAuthnCredential& credential : credentials) {
            options.allow.push_back({credential.credential_id, credential.transports});
        }

        json::Value state = json::Value::object();
        state.set("site", json::Value(site.id));
        state.set("purpose", json::Value("authentication"));
        state.set("challenge", json::Value(challenge));
        state.set("rp_id", json::Value(std::string(rp_id)));
        state.set("origin", json::Value(std::string(origin)));
        state.set("uid", json::Value(user.id));
        state.set("sid", json::Value(crypto::sha256_hex(session_id)));
        state.set("exp", json::Value(static_cast<double>(now + 5 * 60 * 1000)));

        {
            std::lock_guard lock(webauthn_mutex_);
            result.state_cookie = secret_box::seal(webauthn_key_locked(), state.dump());
        }
        result.options_json = webauthn::assertion_options_json(options);
        result.status = WebAuthnOptionsResult::Status::Ok;
        audit(site, &user, user.username, "step_up", "pending", context, "webauthn", now);
    } catch (const std::exception& error) {
        result.status = WebAuthnOptionsResult::Status::Internal;
        result.detail = error.what();
    }
    return result;
}

StepUpResult Service::finish_webauthn_registration(
    const config::Site& site, std::string_view session_id, std::string_view state_cookie,
    std::string_view response_json, const RequestContext& context, std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !method_enabled(site, "webauthn")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "webauthn unavailable";
        return result;
    }
    const std::string key = "webauthn|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    json::Value state;
    std::string detail;
    if (!read_webauthn_state(state_cookie, site, "registration", user, session_id, now, &state,
                             &detail)) {
        result.status = StepUpResult::Status::Invalid;
        result.detail = detail;
        audit(site, &user, user.username, "mfa_enroll", "failure", context, detail, now);
        return result;
    }

    try {
        const std::string rp_id = json_string(state, "rp_id");
        const webauthn::Registration registration = webauthn::verify_registration(
            response_json, json_string(state, "challenge"),
            {json_string(state, "origin")}, rp_id,
            config_.security.webauthn_user_verification ==
                config::WebAuthnUserVerification::Required);
        for (const store::WebAuthnCredential& credential : store->list_webauthn(user.id, rp_id)) {
            if (credential.credential_id == registration.credential_id) {
                result.status = StepUpResult::Status::Invalid;
                result.detail = "this passkey is already registered for the account";
                audit(site, &user, user.username, "mfa_enroll", "failure", context,
                      "duplicate webauthn credential", now);
                return result;
            }
        }

        store::WebAuthnCredential credential;
        credential.id = crypto::random_token(16);
        credential.user_id = user.id;
        credential.rp_id = rp_id;
        credential.credential_id = registration.credential_id;
        credential.public_key = registration.public_key;
        credential.sign_count = registration.sign_count;
        credential.transports = registration.transports;
        credential.aaguid = registration.aaguid;
        credential.label = json_string(state, "label");
        credential.created_at = now;
        credential.last_used_at = 0;
        store->insert_webauthn(credential);

        limiter_->reset(key);
        result.score = add_factor(site, session_id, "webauthn", record);
        result.user_id = user.username_lower;
        result.status = StepUpResult::Status::Ok;
        audit(site, &user, user.username, "mfa_enroll", "success", context, "webauthn", now);
    } catch (const webauthn::Error& error) {
        limiter_->record_failure(key, now);
        result.status = StepUpResult::Status::Invalid;
        result.detail = error.what();
        audit(site, &user, user.username, "mfa_enroll", "failure", context, error.what(), now);
    } catch (const std::exception& error) {
        result.status = StepUpResult::Status::Internal;
        result.detail = error.what();
    }
    return result;
}

StepUpResult Service::finish_webauthn_assertion(
    const config::Site& site, std::string_view session_id, std::string_view state_cookie,
    std::string_view response_json, const RequestContext& context, std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !method_enabled(site, "webauthn")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "webauthn unavailable";
        return result;
    }
    const std::string key = "webauthn|" + site.id + "|" + user.username_lower;
    if (limiter_->blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    json::Value state;
    std::string detail;
    if (!read_webauthn_state(state_cookie, site, "authentication", user, session_id, now,
                             &state, &detail)) {
        result.status = StepUpResult::Status::Invalid;
        result.detail = detail;
        audit(site, &user, user.username, "step_up", "failure", context, detail, now);
        return result;
    }

    try {
        const std::string rp_id = json_string(state, "rp_id");
        const std::string credential_id =
            webauthn::credential_id_from_response(response_json);
        std::optional<store::WebAuthnCredential> matched;
        for (const store::WebAuthnCredential& credential : store->list_webauthn(user.id, rp_id)) {
            if (credential.credential_id == credential_id) {
                matched = credential;
                break;
            }
        }
        if (!matched.has_value()) {
            result.status = StepUpResult::Status::Invalid;
            result.detail = "the passkey is not registered for this account";
            audit(site, &user, user.username, "step_up", "failure", context,
                  "unknown webauthn credential", now);
            return result;
        }

        const webauthn::Assertion assertion = webauthn::verify_assertion(
            response_json, json_string(state, "challenge"), {json_string(state, "origin")},
            rp_id, matched->public_key, matched->sign_count, webauthn::user_handle(user.id),
            config_.security.webauthn_user_verification ==
                config::WebAuthnUserVerification::Required);
        const std::int64_t sign_count =
            assertion.sign_count > matched->sign_count ? assertion.sign_count
                                                       : matched->sign_count;
        store->update_webauthn(matched->id, sign_count, now, matched->label);

        limiter_->reset(key);
        result.score = add_factor(site, session_id, "webauthn", record);
        result.user_id = user.username_lower;
        result.status = StepUpResult::Status::Ok;
        audit(site, &user, user.username, "step_up", "success", context, "webauthn", now);
    } catch (const webauthn::Error& error) {
        limiter_->record_failure(key, now);
        result.status = StepUpResult::Status::Invalid;
        result.detail = error.what();
        audit(site, &user, user.username, "step_up", "failure", context, error.what(), now);
    } catch (const std::exception& error) {
        result.status = StepUpResult::Status::Internal;
        result.detail = error.what();
    }
    return result;
}

std::vector<WebAuthnCredentialInfo> Service::webauthn_credentials(const config::Site& site,
                                                                 const users::User& user) {
    std::vector<WebAuthnCredentialInfo> result;
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !method_enabled(site, "webauthn")) {
        return result;
    }
    try {
        for (const store::WebAuthnCredential& credential : store->list_webauthn(user.id, {})) {
            WebAuthnCredentialInfo info;
            info.id = credential.id;
            info.label = credential.label.empty() ? "Passkey" : credential.label;
            info.rp_id = credential.rp_id;
            info.transports = credential.transports;
            info.created_at = credential.created_at;
            info.last_used_at = credential.last_used_at;
            result.push_back(std::move(info));
        }
    } catch (const std::exception&) {
        result.clear();
    }
    return result;
}

StepUpResult Service::remove_webauthn_credential(
    const config::Site& site, std::string_view session_id, std::string_view password,
    std::string_view credential_row_id, const RequestContext& context, std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr || !method_enabled(site, "webauthn")) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "webauthn unavailable";
        return result;
    }
    if (!verify_user_password(site, user, password, context, now)) {
        result.status = StepUpResult::Status::Invalid;
        result.detail = "wrong password";
        return result;
    }

    try {
        bool removed = false;
        for (const store::WebAuthnCredential& credential : store->list_webauthn(user.id, {})) {
            if (credential.id == credential_row_id) {
                store->delete_webauthn(credential.id);
                removed = true;
                break;
            }
        }
        if (!removed) {
            result.status = StepUpResult::Status::Invalid;
            result.detail = "the passkey does not exist";
            return result;
        }
        result.score = record.score;
        result.user_id = user.username_lower;
        result.status = StepUpResult::Status::Ok;
        audit(site, &user, user.username, "mfa_unbind", "success", context, "webauthn", now);
    } catch (const std::exception& error) {
        result.status = StepUpResult::Status::Internal;
        result.detail = error.what();
    }
    return result;
}

std::vector<std::string> Service::oauth_factor_providers(const config::Site& site) const {
    std::vector<std::string> providers;
    for (const std::string& method : site.methods) {
        if (method.rfind("oauth:", 0) != 0) {
            continue;
        }
        const std::string name = method.substr(6);
        if (config_.providers.count(name) != 0) {
            providers.push_back(name);
        }
    }
    return providers;
}

std::vector<OAuthIdentityInfo> Service::oauth_identities(const config::Site& site,
                                                       const users::User& user) {
    std::vector<OAuthIdentityInfo> result;
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr) {
        return result;
    }
    try {
        for (const store::OAuthIdentity& identity : store->list_oauth_identities(user.id)) {
            OAuthIdentityInfo info;
            info.id = identity.id;
            info.provider = identity.provider;
            info.subject = identity.subject;
            info.email = identity.email;
            info.linked_at = identity.linked_at;
            info.auto_linked = identity.auto_linked;
            result.push_back(std::move(info));
        }
    } catch (const std::exception&) {
        result.clear();
    }
    return result;
}

StepUpResult Service::remove_oauth_identity(const config::Site& site,
                                             std::string_view session_id,
                                             std::string_view password,
                                             std::string_view identity_id,
                                             const RequestContext& context, std::int64_t now) {
    StepUpResult result;
    StepUpMetric step_up_metric{result.status};
    store::SessionRecord record;
    users::User user;
    if (!load_session_user(site, session_id, now, &record, &user)) {
        result.status = StepUpResult::Status::NoSession;
        result.detail = "no valid session";
        return result;
    }
    store::SqlUserStore* store = sql_store_for(site);
    if (store == nullptr) {
        result.status = StepUpResult::Status::NotConfigured;
        result.detail = "the namespace has no writable user store";
        return result;
    }
    if (!verify_user_password(site, user, password, context, now)) {
        result.status = StepUpResult::Status::Invalid;
        result.detail = "wrong password";
        return result;
    }

    try {
        bool removed = false;
        std::string provider;
        for (const store::OAuthIdentity& identity : store->list_oauth_identities(user.id)) {
            if (identity.id == identity_id) {
                store->delete_oauth_identity(identity.id);
                provider = identity.provider;
                removed = true;
                break;
            }
        }
        if (!removed) {
            result.status = StepUpResult::Status::Invalid;
            result.detail = "the OAuth binding does not exist";
            return result;
        }
        result.score = record.score;
        result.user_id = user.username_lower;
        result.status = StepUpResult::Status::Ok;
        audit(site, &user, user.username, "mfa_unbind", "success", context,
              "oauth:" + provider, now);
    } catch (const std::exception& error) {
        result.status = StepUpResult::Status::Internal;
        result.detail = error.what();
    }
    return result;
}

const std::string& Service::ticket_key_locked() {
    if (!ticket_key_.has_value()) {
        ticket_key_ = secret_box::load_or_create_key(ticket::key_path(config_));
    }
    return *ticket_key_;
}

std::string Service::ticket_cookie_name(const config::Site& site) const {
    return ticket::cookie_name(cookie_name(site));
}

std::optional<std::string> Service::ticket_value(const config::Site& site,
                                                 std::string_view session_id,
                                                 std::int64_t now) {
    if (site.enforcement != config::Enforcement::Ticket) {
        return std::nullopt;
    }
    store::SessionRecord record;
    if (sessions_->validate(session_id, now, &record) != session::Status::Valid) {
        return std::nullopt;
    }
    if (record.ns != site.ns || record.user_id.empty()) {
        return std::nullopt;
    }

    ticket::Payload payload;
    payload.ns = site.ns;
    payload.uid = record.user_id;

    if (site.mode == config::SiteMode::ExternalOAuth) {
        if (record.external_identity.empty()) {
            return std::nullopt;
        }
        const config::Provider& provider = provider_for(site);
        json::Value claims;
        try {
            claims = json::Value::parse(record.external_identity);
        } catch (const std::exception&) {
            return std::nullopt;
        }
        if (site.match.has_value()) {
            try {
                if (!expression::evaluate(*site.match, claims)) {
                    return std::nullopt;
                }
            } catch (const std::exception&) {
                return std::nullopt;
            }
        }
        payload.uname = oauth::claim_string(claims, provider.claim_username);
        if (payload.uname.empty()) {
            payload.uname = oauth::claim_string(claims, "name");
        }
        if (payload.uname.empty()) {
            payload.uname = record.user_id;
        }
        payload.groups = oauth::claim_string_list(claims, provider.claim_groups);
        payload.provider = provider.name;
    } else {
        const auto user = source_for(site.ns).find(record.user_id);
        if (!user.has_value()) {
            return std::nullopt;
        }
        payload.uname = user->username;
        payload.groups = user->groups;
    }
    payload.score = record.score;
    payload.iat = record.auth_time;
    payload.abs = record.absolute_exp;
    payload.exp = now + to_ms(config_.ticket.ttl);
    payload.fexp =
        std::min(record.auth_time + to_ms(config_.ticket.freshness), record.absolute_exp);
    payload.mode = std::string(config::to_string(site.mode));

    std::lock_guard lock(ticket_mutex_);
    try {
        return ticket::sign(ticket_key_locked(), payload);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool Service::export_ticket_policies(std::string* error) {
    const auto ticket_site = std::find_if(
        config_.sites.begin(), config_.sites.end(), [](const config::Site& site) {
            return site.enforcement == config::Enforcement::Ticket;
        });
    if (ticket_site == config_.sites.end()) {
        return true;
    }

    {
        std::lock_guard lock(ticket_mutex_);
        try {
            (void)ticket_key_locked();
        } catch (const std::exception& failure) {
            if (error != nullptr) {
                *error = failure.what();
            }
            return false;
        }
    }

    const std::filesystem::path directory =
        std::filesystem::path(config_.server.data_dir) / "policy";
    for (const config::Site& site : config_.sites) {
        if (site.enforcement != config::Enforcement::Ticket) {
            continue;
        }
        const std::string content = ticket::policy_json(config_, site, cookie_name(site));
        const std::string path = (directory / (site.id + ".json")).string();
        if (!ticket::write_policy_file(path, content, error)) {
            return false;
        }
    }
    return true;
}

bool Service::logout(std::string_view session_id) {
    if (session_id.empty()) {
        return false;
    }
    const bool revoked = sessions_->revoke(session_id);
    if (revoked) {
        metrics::record_session_revoked();
    }
    return revoked;
}

const config::Provider& Service::provider_for(const config::Site& site) const {
    const config::Namespace* ns = config_.find_namespace(site.ns);
    if (ns == nullptr || ns->type != config::NamespaceType::External || ns->provider.empty()) {
        throw std::runtime_error("site " + site.id + " has no external OAuth provider");
    }
    const auto it = config_.providers.find(ns->provider);
    if (it == config_.providers.end()) {
        throw std::runtime_error("provider " + ns->provider + " is not configured");
    }
    return it->second;
}

const config::Provider& Service::provider_by_name(std::string_view name) const {
    const auto it = config_.providers.find(std::string(name));
    if (it == config_.providers.end()) {
        throw std::runtime_error("provider " + std::string(name) + " is not configured");
    }
    return it->second;
}

const std::string& Service::external_key_locked() {
    if (!external_key_.has_value()) {
        if (config_.server.data_dir.empty()) {
            throw std::runtime_error("server.data_dir is required for external OAuth");
        }
        external_key_ = secret_box::load_or_create_key(
            (std::filesystem::path(config_.server.data_dir) / "oauth.key").string());
    }
    return *external_key_;
}

OAuthStartResult Service::begin_external_login(const config::Site& site,
                                              std::string_view provider_name,
                                              std::string_view session_id,
                                              std::string_view redirect,
                                              std::int64_t now) {
    OAuthStartResult result;
    OAuthStartMetric oauth_metric{result.status};
    const bool factor = site.mode == config::SiteMode::Mixed;
    if (!factor && site.mode != config::SiteMode::ExternalOAuth) {
        result.detail = "site does not support OAuth login";
        return result;
    }
    try {
        const config::Provider* provider = nullptr;
        store::SessionRecord record;
        users::User user;
        if (factor) {
            if (provider_name.empty()) {
                result.detail = "no OAuth provider was selected";
                return result;
            }
            if (std::find(site.methods.begin(), site.methods.end(),
                          "oauth:" + std::string(provider_name)) == site.methods.end()) {
                result.detail = "the site does not enable this OAuth factor";
                return result;
            }
            if (!load_session_user(site, session_id, now, &record, &user)) {
                result.detail = "no valid session";
                return result;
            }
            provider = &provider_by_name(provider_name);
            if (provider->mode != config::ProviderMode::Factor) {
                result.detail = "the OAuth provider is not configured as a factor";
                return result;
            }
        } else {
            provider = &provider_for(site);
        }
        if (config_.server.public_url.empty()) {
            result.detail = "server.public_url is not set";
            return result;
        }
        const std::string state = crypto::random_token(24);
        const std::string verifier = oauth::pkce_verifier();

        json::Value pending = json::Value::object();
        pending.set("mode", json::Value(factor ? "factor" : "external"));
        pending.set("site", json::Value(site.id));
        pending.set("state", json::Value(state));
        pending.set("verifier", json::Value(verifier));
        pending.set("redirect", json::Value(std::string(redirect)));
        pending.set("exp", json::Value(static_cast<double>(now + 10 * 60 * 1000)));
        if (factor) {
            pending.set("provider", json::Value(provider->name));
            pending.set("uid", json::Value(user.id));
            pending.set("sid", json::Value(crypto::sha256_hex(session_id)));
        }

        std::string sealed;
        {
            std::lock_guard lock(external_mutex_);
            sealed = secret_box::seal(external_key_locked(), pending.dump());
        }

        result.url = oauth::authorization_url(*provider, oauth::redirect_uri(config_), state,
                                              oauth::pkce_challenge(verifier));
        result.state_cookie = std::move(sealed);
        result.status = OAuthStartResult::Status::Ok;
    } catch (const std::exception& error) {
        result.detail = error.what();
        result.status = OAuthStartResult::Status::Internal;
    }
    return result;
}

std::string Service::external_state_site(std::string_view state_cookie) {
    if (state_cookie.empty()) {
        return {};
    }
    try {
        std::string plaintext;
        {
            std::lock_guard lock(external_mutex_);
            plaintext = secret_box::open(external_key_locked(), state_cookie);
        }
        const json::Value pending = json::Value::parse(plaintext);
        return oauth::claim_string(pending, "site");
    } catch (const std::exception&) {
        return {};
    }
}

ExternalLoginResult Service::complete_external_login(
    std::string_view code, std::string_view state, std::string_view state_cookie,
    std::string_view session_id, const RequestContext& context, std::int64_t now) {
    ExternalLoginResult result;
    OAuthCallbackMetric oauth_metric{result.status};
    if (code.empty() || state.empty() || state_cookie.empty()) {
        result.status = ExternalLoginResult::Status::InvalidRequest;
        result.detail = "missing code, state or state cookie";
        return result;
    }

    json::Value pending;
    try {
        std::string plaintext;
        {
            std::lock_guard lock(external_mutex_);
            plaintext = secret_box::open(external_key_locked(), state_cookie);
        }
        pending = json::Value::parse(plaintext);
    } catch (const std::exception&) {
        result.status = ExternalLoginResult::Status::InvalidRequest;
        result.detail = "the OAuth state cookie is invalid";
        return result;
    }

    const std::string expected_state = oauth::claim_string(pending, "state");
    if (!crypto::constant_time_equal(expected_state, state)) {
        result.status = ExternalLoginResult::Status::InvalidRequest;
        result.detail = "the OAuth state does not match";
        return result;
    }
    const double expires = pending.find("exp") != nullptr ? pending.find("exp")->as_number() : 0;
    if (expires < static_cast<double>(now)) {
        result.status = ExternalLoginResult::Status::InvalidRequest;
        result.detail = "the OAuth state has expired";
        return result;
    }
    const std::string site_id = oauth::claim_string(pending, "site");
    const std::string verifier = oauth::claim_string(pending, "verifier");
    const std::string redirect = oauth::claim_string(pending, "redirect");
    const bool factor = oauth::claim_string(pending, "mode") == "factor";

    const config::Site* site = nullptr;
    for (const config::Site& candidate : config_.sites) {
        if (candidate.id == site_id) {
            site = &candidate;
            break;
        }
    }
    if (site == nullptr || (factor ? site->mode != config::SiteMode::Mixed
                                   : site->mode != config::SiteMode::ExternalOAuth)) {
        result.status = ExternalLoginResult::Status::InvalidRequest;
        result.detail = "the OAuth state names an unknown site";
        return result;
    }

    // Never let a tampered/forged cookie turn the callback into an open
    // redirect.
    result.redirect = redirect;
    if (result.redirect.empty() || result.redirect.front() != '/' ||
        (result.redirect.size() > 1 && result.redirect[1] == '/') ||
        result.redirect.find('\\') != std::string::npos ||
        result.redirect.find('\r') != std::string::npos ||
        result.redirect.find('\n') != std::string::npos) {
        result.redirect = "/";
    }
    result.site_id = site->id;
    result.cookie_name = cookie_name(*site);

    try {
        const config::Provider& provider =
            factor ? provider_by_name(oauth::claim_string(pending, "provider"))
                   : provider_for(*site);
        const std::string method = "oauth:" + provider.name;

        // Load the mixed-site session before redeeming the code so an expired
        // or revoked session cannot bind an external account.
        store::SessionRecord record;
        users::User user;
        if (factor) {
            if (!load_session_user(*site, session_id, now, &record, &user) ||
                !crypto::constant_time_equal(oauth::claim_string(pending, "sid"),
                                             crypto::sha256_hex(session_id)) ||
                oauth::claim_string(pending, "uid") != user.id) {
                result.status = ExternalLoginResult::Status::NoSession;
                result.detail = "the session that started the OAuth link is gone";
                return result;
            }
            if (!method_enabled(*site, method)) {
                result.status = ExternalLoginResult::Status::Rejected;
                result.detail = "the site no longer enables this OAuth factor";
                return result;
            }
        }

        const oauth::Tokens tokens =
            oauth::exchange_code(provider, code, oauth::redirect_uri(config_), verifier);
        oauth::Identity identity =
            oauth::identity_from_claims(provider, oauth::fetch_claims(provider, tokens.access_token));
        if (identity.subject.empty()) {
            throw oauth::Error("the provider returned no subject");
        }

        if (factor) {
            store::SqlUserStore* store = sql_store_for(*site);
            if (store == nullptr) {
                result.status = ExternalLoginResult::Status::Internal;
                result.detail = "the namespace has no writable user store";
                return result;
            }
            const std::optional<store::OAuthIdentity> existing =
                store->find_oauth_identity(provider.name, identity.subject);
            if (existing.has_value() && existing->user_id != user.id) {
                audit(*site, &user, user.username, "mfa_enroll", "failure", context,
                      "oauth account already bound to another user", now);
                result.status = ExternalLoginResult::Status::Rejected;
                result.detail = "this OAuth account is already bound to another user";
                return result;
            }
            if (!existing.has_value()) {
                store::OAuthIdentity binding;
                binding.id = crypto::random_token(16);
                binding.user_id = user.id;
                binding.provider = provider.name;
                binding.subject = identity.subject;
                binding.email = identity.email;
                binding.linked_at = now;
                binding.auto_linked = false;
                store->insert_oauth_identity(binding);
            }

            const int score = add_factor(*site, session_id, method, record);
            result.session_id = std::string(session_id);
            result.username = user.username;
            result.added_factor = true;
            result.status = ExternalLoginResult::Status::Ok;
            audit(*site, &user, user.username, "step_up", "success", context,
                  method + " (score " + std::to_string(score) + ")", now);
            return result;
        }

        if (site->match.has_value() && !expression::evaluate(*site->match, identity.claims)) {
            audit(*site, nullptr, identity.username, "login", "denied", context,
                  "external identity does not match the site expression", now);
            result.status = ExternalLoginResult::Status::Rejected;
            result.detail = "external identity does not match the site expression";
            return result;
        }

        session::NewSession new_session;
        new_session.user_id = identity.subject;
        new_session.ns = site->ns;
        new_session.site = site->id;
        new_session.mode = std::string(config::to_string(site->mode));
        new_session.score = 0;  // external_oauth ignores points/thresholds
        new_session.factors = method;
        new_session.external_identity = identity.claims.dump();
        new_session.ip = context.ip;
        new_session.user_agent = context.user_agent;
        new_session.remember = false;

        result.session_id = sessions_->issue(new_session, now);
        result.username = identity.username;
        result.status = ExternalLoginResult::Status::Ok;
        metrics::record_session_created();
        audit(*site, nullptr, identity.username, "login", "success", context, method, now);
    } catch (const std::exception& error) {
        result.status = ExternalLoginResult::Status::Internal;
        result.detail = error.what();
        audit(*site, nullptr, "", factor ? "step_up" : "login", "failure", context, error.what(),
              now);
    }
    return result;
}

std::vector<std::pair<std::string, std::string>> Service::identity_headers(
    const config::Site& site, const users::User& user, int score) const {
    std::vector<std::pair<std::string, std::string>> headers;
    const std::string groups = join_groups(user.groups);
    const std::string namespace_name = site.ns;
    const std::string mode(config::to_string(site.mode));

    for (const config::IdentityHeader& header : site.identity_headers) {
        std::string value = header.value;
        value = replace_all(std::move(value), "{user}", user.username);
        value = replace_all(std::move(value), "{groups}", groups);
        value = replace_all(std::move(value), "{score}", std::to_string(score));
        value = replace_all(std::move(value), "{namespace}", namespace_name);
        value = replace_all(std::move(value), "{mode}", mode);
        headers.emplace_back(header.name, strip_control_chars(std::move(value)));
    }
    return headers;
}

}  // namespace sha::auth
