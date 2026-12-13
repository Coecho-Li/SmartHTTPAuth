// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth.hpp"

#include "crypto.hpp"
#include "secret_box.hpp"
#include "store_users.hpp"
#include "ticket.hpp"
#include "time_util.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>

namespace sha::auth {

namespace {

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
      sessions_(
          std::make_unique<session::Manager>(system_, session::settings_from(config_.session))),
      limiter_(config_.security.rate_limit_attempts, config_.security.rate_limit_window) {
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
}

users::UserSource& Service::source_for(std::string_view ns) {
    const auto it = sources_.find(std::string(ns));
    if (it == sources_.end()) {
        throw std::runtime_error("namespace " + std::string(ns) + " has no user source");
    }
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
    const std::string stem = site.sso_group.has_value() ? *site.sso_group : site.ns;
    std::string name = "sha_";
    for (const char c : stem) {
        const bool valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '_';
        name.push_back(valid ? c : '_');
    }
    return name;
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
}

LoginResult Service::login_password(const config::Site& site,
                                    std::string_view username,
                                    std::string_view password,
                                    const RequestContext& context,
                                    std::int64_t now) {
    LoginResult result;
    const std::string key = "login|" + site.id + "|" + context.ip;
    if (limiter_.blocked(key, now)) {
        result.status = LoginStatus::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    users::UserSource& source = source_for(site.ns);
    const auto found = source.find(username);
    if (!found.has_value()) {
        limiter_.record_failure(key, now);
        audit(site, nullptr, username, "login", "failure", context, "unknown user", now);
        result.status = LoginStatus::InvalidCredentials;
        return result;
    }

    const crypto::PasswordCheck check = crypto::verify_password(password, found->password_hash);
    if (check != crypto::PasswordCheck::Match) {
        limiter_.record_failure(key, now);
        audit(site, &*found, username, "login", "failure", context,
              check == crypto::PasswordCheck::Unsupported ? "unsupported hash" : "bad password",
              now);
        result.status = LoginStatus::InvalidCredentials;
        return result;
    }

    if (found->disabled) {
        audit(site, &*found, username, "login", "denied", context, "user disabled", now);
        result.status = LoginStatus::Disabled;
        return result;
    }

    limiter_.reset(key);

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
    audit(site, &*found, username, "login", "success", context, "password", now);
    return result;
}

AuthzResult Service::authorize(const config::Site& site,
                               std::string_view session_id,
                               std::string_view raw_path,
                               const RequestContext& /*context*/,
                               std::int64_t now) {
    AuthzResult result;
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
    if (record.ns != site.ns) {
        result.detail = "session namespace mismatch";
        return result;
    }

    if (site.mode == config::SiteMode::ExternalOAuth) {
        result.status = AuthzStatus::Forbidden;
        result.detail = "external oauth is not implemented yet";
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
    const std::string key = "basic|" + site.id + "|" + context.ip;
    if (limiter_.blocked(key, now)) {
        result.status = AuthzStatus::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    users::UserSource& source = source_for(site.ns);
    const auto found = source.find(username);
    if (!found.has_value()) {
        limiter_.record_failure(key, now);
        audit(site, nullptr, username, "login", "failure", context, "unknown user", now);
        result.detail = "unknown user";
        return result;
    }

    const crypto::PasswordCheck check = crypto::verify_password(password, found->password_hash);
    if (check != crypto::PasswordCheck::Match) {
        limiter_.record_failure(key, now);
        audit(site, &*found, username, "login", "failure", context,
              check == crypto::PasswordCheck::Unsupported ? "unsupported hash" : "bad password",
              now);
        result.detail = "bad password";
        return result;
    }

    if (found->disabled) {
        audit(site, &*found, username, "login", "denied", context, "user disabled", now);
        result.status = AuthzStatus::Forbidden;
        result.detail = "user disabled";
        return result;
    }

    limiter_.reset(key);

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
    if (site.mode != config::SiteMode::Mixed) {
        return nullptr;
    }
    auto* sql = dynamic_cast<store::SqlUserStore*>(&source_for(site.ns));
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

int Service::add_factor(const config::Site& /*site*/,
                        std::string_view session_id,
                        std::string_view factor,
                        const store::SessionRecord& record) {
    std::vector<std::string> factors = split_factors(record.factors);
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
    if (limiter_.blocked(key, now)) {
        return false;
    }
    if (crypto::verify_password(password, user.password_hash) != crypto::PasswordCheck::Match) {
        limiter_.record_failure(key, now);
        audit(site, &user, user.username, "reverify", "failure", context, "bad password", now);
        return false;
    }
    limiter_.reset(key);
    return true;
}

StepUpResult Service::step_up_totp(const config::Site& site,
                                   std::string_view session_id,
                                   std::string_view code,
                                   const RequestContext& context,
                                   std::int64_t now) {
    StepUpResult result;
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
    if (limiter_.blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    switch (manager->verify_totp(user.id, code, now)) {
        case mfa::TotpStatus::Ok:
            break;
        case mfa::TotpStatus::Replayed:
            limiter_.record_failure(key, now);
            audit(site, &user, user.username, "step_up", "failure", context, "totp replay", now);
            result.status = StepUpResult::Status::Replayed;
            result.detail = "code already used";
            return result;
        case mfa::TotpStatus::NotEnrolled:
            result.status = StepUpResult::Status::NotConfigured;
            result.detail = "totp not enrolled";
            return result;
        case mfa::TotpStatus::Invalid:
            limiter_.record_failure(key, now);
            audit(site, &user, user.username, "step_up", "failure", context, "bad totp", now);
            result.status = StepUpResult::Status::Invalid;
            result.detail = "wrong code";
            return result;
    }

    limiter_.reset(key);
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
    if (limiter_.blocked(key, now)) {
        result.status = StepUpResult::Status::RateLimited;
        result.detail = "too many failed attempts";
        return result;
    }

    if (!manager->consume_recovery_code(user.id, code, now)) {
        limiter_.record_failure(key, now);
        audit(site, &user, user.username, "step_up", "failure", context, "bad recovery code",
              now);
        result.status = StepUpResult::Status::Invalid;
        result.detail = "wrong code";
        return result;
    }

    limiter_.reset(key);
    result.score = add_factor(site, session_id, "recovery", record);
    result.user_id = user.username_lower;
    result.status = StepUpResult::Status::Ok;
    audit(site, &user, user.username, "step_up", "success", context, "recovery", now);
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

StepUpResult Service::unbind_totp(const config::Site& site,
                                  std::string_view session_id,
                                  std::string_view password,
                                  const RequestContext& context,
                                  std::int64_t now) {
    StepUpResult result;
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
    const auto user = source_for(site.ns).find(record.user_id);
    if (!user.has_value()) {
        return std::nullopt;
    }

    ticket::Payload payload;
    payload.ns = site.ns;
    payload.uid = record.user_id;
    payload.uname = user->username;
    payload.groups = user->groups;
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
    return sessions_->revoke(session_id);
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
        headers.emplace_back(header.name, std::move(value));
    }
    return headers;
}

}  // namespace sha::auth
