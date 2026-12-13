// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth.hpp"

#include "crypto.hpp"
#include "time_util.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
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

std::string factors_json(const config::Site& site, std::int64_t now) {
    if (site.mode != config::SiteMode::Mixed) {
        return {};
    }
    return std::string(R"({"password":)") + std::to_string(now) + "}";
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
    new_session.score = site.mode == config::SiteMode::Basic ? 0 : password_points();
    new_session.factors = factors_json(site, now);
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
