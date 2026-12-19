// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth.hpp"

#include <unistd.h>

#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "crypto.hpp"
#include "fake_smtp.hpp"
#include "otp.hpp"
#include "store_users.hpp"

namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

int failures = 0;

void check(bool condition, const char* message, const std::string& detail = {}) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s", message);
        if (!detail.empty()) {
            std::fprintf(stderr, " (%s)", detail.c_str());
        }
        std::fputc('\n', stderr);
        ++failures;
    }
}

struct Fixture {
    fs::path root;
    std::shared_ptr<sha::store::SystemStore> system;
    sha::config::Config config;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-auth-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);

        const std::string user_db = (root / "users.db").string();
        const std::string system_db = (root / "system.db").string();
        const std::string alice_hash = sha::crypto::hash_password("alice-secret");
        const std::string bob_hash = sha::crypto::hash_password("bob-secret");

        {
            const auto store = sha::store::open_sqlite_user_store(user_db, "corp");
            auto insert = store->database().prepare(
                "INSERT INTO users (id, username, username_lower, password_hash, email, "
                "email_verified, disabled, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, 0, "
                "?, 1, 1)");
            insert->bind(1, "u-alice").bind(2, "Alice").bind(3, "alice").bind(4, alice_hash);
            insert->bind(5, static_cast<std::int64_t>(0));
            insert->step();
            insert->reset();
            insert->bind(1, "u-bob").bind(2, "bob").bind(3, "bob").bind(4, bob_hash);
            insert->bind(5, static_cast<std::int64_t>(1));
            insert->step();
            insert->reset();

            auto group =
                store->database().prepare("INSERT INTO user_groups (user_id, group_name) VALUES (?, ?)");
            group->bind(1, "u-alice").bind(2, "staff");
            group->step();
            group->reset();
            group->bind(1, "u-alice").bind(2, "ops");
            group->step();
        }

        system = sha::store::open_sqlite_system_store(system_db);

        sha::config::Namespace ns;
        ns.name = "corp";
        ns.type = sha::config::NamespaceType::Mixed;
        ns.store = sha::config::Store::Sqlite;
        ns.dsn = user_db;
        config.namespaces.emplace("corp", ns);

        sha::policy::Rule admin;
        admin.path = "/admin";
        admin.threshold = 2;
        sha::policy::Rule ops;
        ops.path = "/ops";
        ops.allow_groups = std::vector<std::string>{"ops"};
        sha::policy::Rule staff_only;
        staff_only.path = "/staff";
        staff_only.allow_groups = std::vector<std::string>{"staff"};

        sha::config::Site site;
        site.id = "blog";
        site.hosts = {"blog.example"};
        site.mode = sha::config::SiteMode::Mixed;
        site.ns = "corp";
        site.sso_group = "corp-sso";
        site.policy = sha::policy::build(0, {admin, ops, staff_only});
        site.identity_headers = {
            {"X-Auth-User", "{user}"},
            {"X-Auth-Groups", "{groups}"},
            {"X-Auth-Score", "{score}"},
            {"X-Auth-Ns", "{namespace}/{mode}"},
        };
        config.sites.push_back(site);
        config.sso_groups.emplace("corp-sso",
                                  sha::config::SsoGroup{"corp-sso", ".example.com"});

        config.points = {{"password", 2}};
        config.security.rate_limit_attempts = 3;
        config.security.rate_limit_window = 15min;
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }

    sha::config::Config make_config() const { return config; }

    const sha::config::Site& site() const { return config.sites.front(); }
};

sha::auth::RequestContext context(const std::string& ip) {
    sha::auth::RequestContext value;
    value.ip = ip;
    value.user_agent = "test-agent";
    return value;
}

void test_login_and_authorize() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    const std::int64_t now = 1'700'000'000'000;

    check(service.cookie_domain(fixture.site()) == ".example.com",
          "the SSO group domain is applied to the cookie");
    sha::config::Site host_only = fixture.site();
    host_only.sso_group.reset();
    check(service.cookie_domain(host_only).empty(),
          "sites without an SSO group keep host-only cookies");
    const auto ctx = context("10.0.0.1");

    const auto login = service.login_password(fixture.site(), "ALICE", "alice-secret", ctx, now);
    check(login.status == sha::auth::LoginStatus::Ok, "valid login succeeds");
    check(!login.session_id.empty(), "login returns a session id");
    check(login.username == "Alice", "login returns the display name");

    const auto authorized =
        service.authorize(fixture.site(), login.session_id, "/index.html", ctx, now + 1000);
    check(authorized.status == sha::auth::AuthzStatus::Allow, "session allows a normal path");
    check(authorized.required_threshold == 0, "default threshold is zero");
    check(authorized.session.score == 2, "password points are scored in mixed mode");

    const auto admin = service.authorize(fixture.site(), login.session_id, "/admin", ctx,
                                         now + 1000);
    check(admin.status == sha::auth::AuthzStatus::Allow, "score reaches the admin threshold");

    const auto staff =
        service.authorize(fixture.site(), login.session_id, "/staff/x", ctx, now + 1000);
    check(staff.status == sha::auth::AuthzStatus::Allow, "group acl allows the staff group");

    const auto ops = service.authorize(fixture.site(), login.session_id, "/ops", ctx,
                                       now + 1000);
    check(ops.status == sha::auth::AuthzStatus::Allow, "user is in both groups");

    const auto headers = service.identity_headers(fixture.site(), authorized.user, 2);
    check(headers.size() == 4, "four identity headers configured");
    check(headers[0].first == "X-Auth-User" && headers[0].second == "Alice", "user header");
    check(headers[1].second == "ops,staff" || headers[1].second == "staff,ops", "groups header");
    check(headers[2].second == "2", "score header");
    check(headers[3].second == "corp/mixed", "namespace and mode header");
}

void test_bad_credentials_and_disabled() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.security.enumeration_protection = false;
    sha::auth::Service service(std::move(config), fixture.system);
    const std::int64_t now = 1'700'000'000'000;

    const auto wrong = service.login_password(fixture.site(), "alice", "nope",
                                              context("10.0.0.2"), now);
    check(wrong.status == sha::auth::LoginStatus::InvalidCredentials, "wrong password rejected");

    const auto unknown = service.login_password(fixture.site(), "nobody", "x",
                                                context("10.0.0.3"), now);
    check(unknown.status == sha::auth::LoginStatus::InvalidCredentials,
          "unknown user rejected without disclosure");

    const auto disabled = service.login_password(fixture.site(), "bob", "bob-secret",
                                                 context("10.0.0.4"), now);
    check(disabled.status == sha::auth::LoginStatus::Disabled, "disabled user is refused");

    const auto missing = service.authorize(fixture.site(), "no-such-session", "/", context("10.0.0.5"),
                                           now);
    check(missing.status == sha::auth::AuthzStatus::LoginRequired, "missing session needs login");

    const std::string id = service.login_password(fixture.site(), "alice", "alice-secret",
                                                  context("10.0.0.6"), now)
                               .session_id;
    check(service.logout(id), "logout revokes the session");
    const auto after = service.authorize(fixture.site(), id, "/", context("10.0.0.7"), now + 1000);
    check(after.status == sha::auth::AuthzStatus::LoginRequired, "logged out session needs login");
}

void test_enumeration_protection() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    const std::int64_t now = 1'700'000'000'000;

    const auto unknown = service.login_password(fixture.site(), "nobody", "x",
                                                context("10.0.0.21"), now);
    check(unknown.status == sha::auth::LoginStatus::InvalidCredentials,
          "unknown user is rejected generically");

    const auto disabled = service.login_password(fixture.site(), "bob", "bob-secret",
                                                 context("10.0.0.22"), now);
    check(disabled.status == sha::auth::LoginStatus::InvalidCredentials,
          "a disabled user looks like a bad password");
    check(disabled.detail == "bad password", "the detail does not leak the account state",
          disabled.detail);

    const auto basic = service.authorize_basic(fixture.site(), "bob", "bob-secret", "/",
                                               context("10.0.0.23"), now);
    check(basic.status == sha::auth::AuthzStatus::LoginRequired,
          "basic auth does not disclose a disabled account");
    check(basic.detail == "bad password", "basic detail is generic", basic.detail);
}

void test_identity_header_injection() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    sha::users::User user;
    user.username = "ali\r\nX-Evil: 1";
    user.groups = {"ops\ninjected"};
    const auto headers = service.identity_headers(fixture.site(), user, 2);
    for (const auto& [name, value] : headers) {
        check(value.find('\r') == std::string::npos && value.find('\n') == std::string::npos,
              "identity header values cannot inject lines", name + ": " + value);
    }
}

void test_sso_shares_sessions() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    const std::int64_t now = 1'700'000'000'000;

    const auto login = service.login_password(fixture.site(), "Alice", "alice-secret",
                                              context("10.0.0.30"), now);
    check(login.status == sha::auth::LoginStatus::Ok, "SSO login succeeds");

    sha::config::Site sibling = fixture.site();
    sibling.id = "www";
    sibling.hosts = {"www.example"};
    check(service.cookie_name(sibling) == service.cookie_name(fixture.site()),
          "sites in one SSO group share the cookie name");
    check(service.cookie_domain(sibling) == ".example.com",
          "the sibling gets the same cookie domain");

    const auto authz = service.authorize(sibling, login.session_id, "/staff",
                                         context("10.0.0.31"), now + 1000);
    check(authz.status == sha::auth::AuthzStatus::Allow,
          "a session created on one site is honoured by its sibling", authz.detail);
}

void test_acls() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    sha::config::Site site = config.sites.front();
    sha::policy::Rule ops_only;
    ops_only.path = "/ops";
    ops_only.allow_groups = std::vector<std::string>{"admins"};
    site.policy = sha::policy::build(0, {ops_only});
    config.sites.front() = site;

    sha::auth::Service service(std::move(config), fixture.system);
    const std::int64_t now = 1'700'000'000'000;
    const auto ctx = context("10.0.0.8");
    const std::string id =
        service.login_password(service.config().sites.front(), "alice", "alice-secret", ctx, now)
            .session_id;

    const auto denied =
        service.authorize(service.config().sites.front(), id, "/ops/x", ctx, now + 1000);
    check(denied.status == sha::auth::AuthzStatus::Forbidden, "missing group is forbidden");

    const auto bad_path =
        service.authorize(service.config().sites.front(), id, "/x%00y", ctx, now + 1000);
    check(bad_path.status == sha::auth::AuthzStatus::BadRequest, "invalid path is rejected");
}

void test_rate_limit() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    const std::int64_t now = 1'700'000'000'000;
    const auto ctx = context("10.0.0.9");

    for (int i = 0; i < 3; ++i) {
        const auto attempt =
            service.login_password(fixture.site(), "alice", "wrong", ctx, now + i);
        check(attempt.status == sha::auth::LoginStatus::InvalidCredentials,
              "failed attempt is rejected");
    }
    const auto blocked = service.login_password(fixture.site(), "alice", "alice-secret",
                                                ctx, now + 10);
    check(blocked.status == sha::auth::LoginStatus::RateLimited, "fourth attempt is rate limited");

    // The default also counts per account, so spraying from another address is
    // stopped as well.
    const auto other = service.login_password(fixture.site(), "alice", "alice-secret",
                                              context("10.0.0.10"), now + 10);
    check(other.status == sha::auth::LoginStatus::RateLimited,
          "other IP is also blocked for the targeted account");

    const auto later = service.login_password(fixture.site(), "alice", "alice-secret", ctx,
                                              now + 16 * 60'000);
    check(later.status == sha::auth::LoginStatus::Ok, "window expiry unlocks the IP");

    // Address-only limiting remains available for deployments where account
    // lockout by an attacker is worse than spraying.
    sha::config::Config per_address = fixture.make_config();
    per_address.security.login_rate_limit_by_user = false;
    sha::auth::Service address_service(std::move(per_address), fixture.system);
    for (int i = 0; i < 3; ++i) {
        (void)address_service.login_password(fixture.site(), "alice", "wrong", ctx, now + i);
    }
    const auto blocked_ip = address_service.login_password(
        fixture.site(), "alice", "alice-secret", ctx, now + 10);
    check(blocked_ip.status == sha::auth::LoginStatus::RateLimited,
          "the address is still rate limited");
    const auto other_ip = address_service.login_password(
        fixture.site(), "alice", "alice-secret", context("10.0.0.10"), now + 10);
    check(other_ip.status == sha::auth::LoginStatus::Ok,
          "another address can still log in when per-user counting is off");
}

void test_step_up() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.points = {{"password", 2}, {"totp", 5}, {"recovery", 3}};
    config.sites.front().methods = {"password", "totp", "recovery"};
    config.server.data_dir = fixture.root.string();

    sha::auth::Service service(std::move(config), fixture.system);
    const sha::config::Site& site = service.config().sites.front();
    const std::int64_t now = 1'700'000'000'000;
    const auto ctx = context("10.0.0.11");

    const auto login = service.login_password(site, "alice", "alice-secret", ctx, now);
    check(login.status == sha::auth::LoginStatus::Ok, "password login");
    const auto password_only =
        service.authorize(site, login.session_id, "/admin", ctx, now + 1);
    check(password_only.status == sha::auth::AuthzStatus::Allow,
          "password score meets the admin threshold");
    check(password_only.session.score == 2, "password adds its points");

    // Enrollment needs the password again.
    const auto wrong_password =
        service.begin_totp_enrollment(site, login.session_id, "nope", ctx, now);
    check(wrong_password.status == sha::auth::EnrollResult::Status::InvalidPassword,
          "enrollment re-verifies the password");

    const auto begin =
        service.begin_totp_enrollment(site, login.session_id, "alice-secret", ctx, now);
    check(begin.status == sha::auth::EnrollResult::Status::Ok, "enrollment starts");
    check(begin.enrollment.uri.rfind("otpauth://totp/blog:Alice?", 0) == 0,
          "enrollment URI", begin.enrollment.uri);

    const std::string secret = sha::otp::base32_decode(begin.enrollment.secret_base32);
    const std::int64_t step = sha::otp::step_at(now);
    const auto confirm = service.confirm_totp_enrollment(
        site, login.session_id, sha::otp::code_at(secret, step, 6), ctx, now);
    check(confirm.status == sha::auth::StepUpResult::Status::Ok, "enrollment confirms");
    check(confirm.score == 7, "totp points are added", std::to_string(confirm.score));

    const auto after_totp =
        service.authorize(site, login.session_id, "/admin", ctx, now + 2);
    check(after_totp.status == sha::auth::AuthzStatus::Allow, "stepped-up session is allowed");
    check(after_totp.session.score == 7, "session score is persisted");

    // A TOTP code can only be used once.
    const std::string next_code = sha::otp::code_at(secret, step + 1, 6);
    const auto totp = service.step_up_totp(site, login.session_id, next_code, ctx, now + 3);
    check(totp.status == sha::auth::StepUpResult::Status::Ok, "totp step-up succeeds");
    check(totp.score == 7, "repeating a factor does not change the score");
    const auto replay = service.step_up_totp(site, login.session_id, next_code, ctx, now + 4);
    check(replay.status == sha::auth::StepUpResult::Status::Replayed,
          "replayed totp code is refused");

    // Recovery codes.
    const auto wrong_codes =
        service.regenerate_recovery_codes(site, login.session_id, "nope", ctx, now);
    check(wrong_codes.status == sha::auth::RecoveryResult::Status::InvalidPassword,
          "recovery generation re-verifies the password");
    const auto codes =
        service.regenerate_recovery_codes(site, login.session_id, "alice-secret", ctx, now);
    check(codes.status == sha::auth::RecoveryResult::Status::Ok, "recovery codes generated");
    check(codes.codes.size() == 10, "ten recovery codes");

    const auto recovery =
        service.step_up_recovery(site, login.session_id, codes.codes.front(), ctx, now + 5);
    check(recovery.status == sha::auth::StepUpResult::Status::Ok, "recovery code accepted");
    check(recovery.score == 10, "recovery points are added", std::to_string(recovery.score));
    const auto reuse = service.step_up_recovery(site, login.session_id, codes.codes.front(),
                                                ctx, now + 6);
    check(reuse.status == sha::auth::StepUpResult::Status::Invalid,
          "a recovery code cannot be reused");

    const auto disabled = service.step_up_totp(site, "no-such-session", "123456", ctx, now);
    check(disabled.status == sha::auth::StepUpResult::Status::NoSession,
          "step-up requires a session");
}

void test_email_otp() {
    Fixture fixture;
    sha::test::FakeSmtpServer server;
    sha::config::Config config = fixture.make_config();
    config.points = {{"password", 2}, {"email_otp", 5}};
    config.sites.front().methods = {"password", "email_otp"};
    config.server.data_dir = fixture.root.string();
    config.smtp = sha::config::Smtp{};
    config.smtp->host = "127.0.0.1";
    config.smtp->port = server.port();
    config.smtp->from = "noreply@example.com";
    config.smtp->starttls = false;

    {
        const auto store = sha::store::open_sqlite_user_store(
            (fixture.root / "users.db").string(), "corp");
        check(store->set_email("alice", "alice@example.com", true, 1), "mailbox is set");
    }

    sha::auth::Service service(std::move(config), fixture.system);
    const sha::config::Site& site = service.config().sites.front();
    const std::int64_t now = 1'700'000'000'000;
    const auto ctx = context("10.0.0.12");

    const auto login = service.login_password(site, "alice", "alice-secret", ctx, now);
    check(login.status == sha::auth::LoginStatus::Ok, "password login for email OTP");

    const auto no_session = service.send_email_otp(site, "no-such-session", ctx, now);
    check(no_session.status == sha::auth::EmailOtpSendResult::Status::NoSession,
          "send requires a session");

    const auto sent = service.send_email_otp(site, login.session_id, ctx, now + 1);
    check(sent.status == sha::auth::EmailOtpSendResult::Status::Ok, "code is sent",
          sent.detail);

    const std::string raw = server.finish();
    check(raw.find("To: <alice@example.com>\n") != std::string::npos,
          "message goes to the user mailbox");
    const std::string body = sha::test::decoded_body(raw);
    std::string code;
    for (std::size_t i = 0; i + 6 <= body.size(); ++i) {
        const bool left_ok = i == 0 || !std::isdigit(static_cast<unsigned char>(body[i - 1]));
        const bool right_ok = i + 6 == body.size() ||
                              !std::isdigit(static_cast<unsigned char>(body[i + 6]));
        if (left_ok && right_ok) {
            bool digits = true;
            for (std::size_t j = i; j < i + 6; ++j) {
                digits = digits && std::isdigit(static_cast<unsigned char>(body[j]));
            }
            if (digits) {
                code = body.substr(i, 6);
                break;
            }
        }
    }
    check(code.size() == 6, "message contains a six digit code", body);

    const auto cooldown = service.send_email_otp(site, login.session_id, ctx, now + 2);
    check(cooldown.status == sha::auth::EmailOtpSendResult::Status::Cooldown,
          "a second message inside the cooldown is refused");

    const std::string wrong = code == "000000" ? "111111" : "000000";
    const auto rejected =
        service.step_up_email_otp(site, login.session_id, wrong, ctx, now + 3);
    check(rejected.status == sha::auth::StepUpResult::Status::Invalid, "wrong code rejected");

    const auto accepted = service.step_up_email_otp(site, login.session_id, code, ctx, now + 4);
    check(accepted.status == sha::auth::StepUpResult::Status::Ok, "correct code accepted");
    check(accepted.score == 7, "email OTP points are added", std::to_string(accepted.score));

    const auto reused = service.step_up_email_otp(site, login.session_id, code, ctx, now + 5);
    check(reused.status == sha::auth::StepUpResult::Status::Invalid,
          "a used code cannot be replayed");
}

void test_password_change_and_unbind() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.points = {{"password", 2}, {"totp", 5}, {"recovery", 3}};
    config.sites.front().methods = {"password", "totp", "recovery"};
    config.server.data_dir = fixture.root.string();

    sha::auth::Service service(std::move(config), fixture.system);
    const sha::config::Site& site = service.config().sites.front();
    const std::int64_t now = 1'700'000'000'000;
    const auto first = service.login_password(site, "alice", "alice-secret",
                                              context("10.0.0.20"), now);
    const auto second = service.login_password(site, "alice", "alice-secret",
                                               context("10.0.0.21"), now);
    check(first.status == sha::auth::LoginStatus::Ok, "first session");
    check(second.status == sha::auth::LoginStatus::Ok, "second session");

    const auto wrong_old = service.change_password(site, first.session_id, "nope", "new-secret",
                                                   false, context("10.0.0.20"), now + 1);
    check(wrong_old.status == sha::auth::PasswordChangeResult::Status::InvalidOldPassword,
          "wrong old password is refused");

    const auto too_short = service.change_password(site, first.session_id, "alice-secret", "short",
                                                   false, context("10.0.0.20"), now + 2);
    check(too_short.status == sha::auth::PasswordChangeResult::Status::TooShort,
          "short new password is refused");

    const auto changed = service.change_password(site, first.session_id, "alice-secret",
                                                 "new-secret", false, context("10.0.0.20"),
                                                 now + 3);
    check(changed.status == sha::auth::PasswordChangeResult::Status::Ok, "password change works");
    check(changed.revoked_sessions == 0, "other sessions are kept by default");

    const auto old_password = service.login_password(site, "alice", "alice-secret",
                                                     context("10.0.0.22"), now + 4);
    check(old_password.status == sha::auth::LoginStatus::InvalidCredentials,
          "old password no longer works");
    const auto new_password = service.login_password(site, "alice", "new-secret",
                                                     context("10.0.0.23"), now + 5);
    check(new_password.status == sha::auth::LoginStatus::Ok, "new password works");
    check(service.authorize(site, second.session_id, "/", context("10.0.0.21"), now + 6).status ==
              sha::auth::AuthzStatus::Allow,
          "second session survives a password change without logout_others");

    // Bind TOTP, then unbind it after verifying the password again.
    const auto begin =
        service.begin_totp_enrollment(site, first.session_id, "new-secret", context("10.0.0.20"),
                                      now + 7);
    check(begin.status == sha::auth::EnrollResult::Status::Ok, "totp enrollment starts");
    const std::string secret = sha::otp::base32_decode(begin.enrollment.secret_base32);
    const std::int64_t step = sha::otp::step_at(now + 7);
    const auto confirm = service.confirm_totp_enrollment(
        site, first.session_id, sha::otp::code_at(secret, step, 6), context("10.0.0.20"),
        now + 7);
    check(confirm.status == sha::auth::StepUpResult::Status::Ok, "totp enrollment confirms");
    check(confirm.score == 7, "totp adds points");

    // A password-only session must not be able to replace the enrolled secret.
    const auto password_only = service.login_password(site, "alice", "new-secret",
                                                      context("10.0.0.24"), now + 7);
    check(password_only.status == sha::auth::LoginStatus::Ok, "password-only login works");
    const auto rebind =
        service.begin_totp_enrollment(site, password_only.session_id, "new-secret",
                                      context("10.0.0.24"), now + 7);
    check(rebind.status == sha::auth::EnrollResult::Status::StepUpRequired,
          "rebinding an enrolled factor needs a step-up", rebind.detail);

    const auto wrong_unbind = service.unbind_totp(site, first.session_id, "nope",
                                                  context("10.0.0.20"), now + 8);
    check(wrong_unbind.status == sha::auth::StepUpResult::Status::Invalid,
          "unbind verifies the password");
    const auto unbind = service.unbind_totp(site, first.session_id, "new-secret",
                                            context("10.0.0.20"), now + 9);
    check(unbind.status == sha::auth::StepUpResult::Status::Ok, "totp unbinds");
    check(unbind.score == 2, "unbinding removes the totp points", std::to_string(unbind.score));

    // Logging out other devices revokes the sibling session.
    const auto revoked = service.change_password(site, first.session_id, "new-secret",
                                                 "third-secret", true, context("10.0.0.20"),
                                                 now + 10);
    check(revoked.status == sha::auth::PasswordChangeResult::Status::Ok, "second change works");
    check(revoked.revoked_sessions >= 1, "logout_others revokes the other session",
          std::to_string(revoked.revoked_sessions));
    check(service.authorize(site, second.session_id, "/", context("10.0.0.21"), now + 11).status ==
              sha::auth::AuthzStatus::LoginRequired,
          "revoked session needs a new login");
    check(service.authorize(site, first.session_id, "/", context("10.0.0.20"), now + 11).status ==
              sha::auth::AuthzStatus::Allow,
          "the current session is kept");
}

void test_password_reset_email() {
    Fixture fixture;
    sha::test::FakeSmtpServer server;
    sha::config::Config config = fixture.make_config();
    config.server.data_dir = fixture.root.string();
    config.smtp = sha::config::Smtp{};
    config.smtp->host = "127.0.0.1";
    config.smtp->port = server.port();
    config.smtp->from = "noreply@example.com";
    config.smtp->starttls = false;

    {
        const auto store = sha::store::open_sqlite_user_store(
            (fixture.root / "users.db").string(), "corp");
        check(store->set_email("alice", "alice@example.com", true, 1), "mailbox is set");
    }

    sha::auth::Service service(std::move(config), fixture.system);
    const sha::config::Site& site = service.config().sites.front();
    const std::int64_t now = 1'700'000'000'000;

    const auto unknown =
        service.request_password_reset(site, "nobody@example.com", context("10.0.0.70"), now);
    check(unknown.status == sha::auth::PasswordResetRequestResult::Status::Ok,
          "an unknown account answers like a known one");

    const auto requested = service.request_password_reset(
        site, "Alice@Example.com", context("10.0.0.71"), now + 1);
    check(requested.status == sha::auth::PasswordResetRequestResult::Status::Ok,
          "the reset request is accepted", requested.detail);

    service.drain_background();
    const std::string raw = server.finish();
    check(raw.find("To: <alice@example.com>\n") != std::string::npos,
          "the reset message goes to the verified mailbox");
    const std::string body = sha::test::decoded_body(raw);
    const std::string marker = "/auth/reset?site=blog&token=";
    const std::size_t at = body.find(marker);
    check(at != std::string::npos, "the message carries the reset link", body);
    std::string token;
    if (at != std::string::npos) {
        std::size_t i = at + marker.size();
        while (i < body.size()) {
            const unsigned char c = static_cast<unsigned char>(body[i]);
            if (!std::isalnum(c) && c != '-' && c != '_') {
                break;
            }
            token.push_back(body[i]);
            ++i;
        }
    }
    check(!token.empty(), "the link carries a token");

    // The second request inside the cooldown must not replace the link.
    const auto again =
        service.request_password_reset(site, "alice", context("10.0.0.72"), now + 2);
    check(again.status == sha::auth::PasswordResetRequestResult::Status::Ok,
          "a double submit is accepted");

    const auto reset = service.reset_password(site, token, "brand-new-secret",
                                              context("10.0.0.73"), now + 3);
    check(reset.status == sha::auth::PasswordResetResult::Status::Ok,
          "the first link still works after a double submit", reset.detail);
}

void test_password_reset() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    const std::int64_t now = 1'700'000'000'000;

    const auto login = service.login_password(fixture.site(), "alice", "alice-secret",
                                              context("10.0.0.60"), now);
    check(login.status == sha::auth::LoginStatus::Ok, "login before a reset");

    const std::string token = "reset-token-one";
    {
        const auto store = sha::store::open_sqlite_user_store(
            (fixture.root / "users.db").string(), "corp");
        sha::store::ResetTokenRecord record;
        record.token_hash = sha::crypto::sha256_hex(token);
        record.user_id = "u-alice";
        record.created_at = now;
        record.expires_at = now + 600'000;
        store->insert_reset_token(record);
    }

    using Status = sha::auth::PasswordResetResult::Status;
    check(service.reset_password(fixture.site(), "wrong-token", "brand-new-secret",
                                 context("10.0.0.61"), now)
                  .status == Status::InvalidToken,
          "an unknown token is refused");
    check(service.reset_password(fixture.site(), token, "short", context("10.0.0.62"), now)
                  .status == Status::TooShort,
          "a short password is refused before the token is consumed");

    const auto reset = service.reset_password(fixture.site(), token, "brand-new-secret",
                                              context("10.0.0.63"), now + 1000);
    check(reset.status == Status::Ok, "the reset link is redeemed", reset.detail);
    check(reset.revoked_sessions >= 1, "existing sessions are revoked");
    check(service.reset_password(fixture.site(), token, "another-secret",
                                 context("10.0.0.64"), now + 2000)
                  .status == Status::InvalidToken,
          "a reset link works once");

    const auto stale = service.login_password(fixture.site(), "alice", "alice-secret",
                                              context("10.0.0.65"), now + 3000);
    check(stale.status == sha::auth::LoginStatus::InvalidCredentials,
          "the old password no longer works");
    const auto fresh = service.login_password(fixture.site(), "alice", "brand-new-secret",
                                              context("10.0.0.66"), now + 4000);
    check(fresh.status == sha::auth::LoginStatus::Ok, "the new password works");
    check(service.authorize(fixture.site(), login.session_id, "/", context("10.0.0.67"),
                            now + 5000)
                  .status == sha::auth::AuthzStatus::LoginRequired,
          "the pre-reset session is invalidated");
}

void test_host_and_cookie() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);

    check(sha::auth::normalize_host("Blog.Example:8443") == "blog.example", "host is lowercased");
    const auto* site = service.site_for_host("BLOG.EXAMPLE:443");
    check(site != nullptr && site->id == "blog", "site lookup ignores case and port");
    check(service.site_for_host("other.example") == nullptr, "unknown host has no site");

    check(service.cookie_name(fixture.site()) == "sha_corp_sso", "cookie name is sanitized");

    sha::config::Site no_group = fixture.site();
    no_group.sso_group.reset();
    check(service.cookie_name(no_group) == "sha_blog",
          "cookie name falls back to the site id by default");

    sha::config::Config shared = fixture.make_config();
    shared.session.cookie_scope = sha::config::SessionCookieScope::Namespace;
    sha::auth::Service namespace_service(std::move(shared), fixture.system);
    sha::config::Site plain = namespace_service.config().sites.front();
    plain.sso_group.reset();
    check(namespace_service.cookie_name(plain) == "sha_corp",
          "cookie_scope = namespace restores shared cookies");
}

void test_sessions_are_site_bound() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.sites.front().sso_group.reset();
    config.sso_groups.clear();
    sha::config::Site sibling = config.sites.front();
    sibling.id = "www";
    sibling.hosts = {"www.example"};
    config.sites.push_back(sibling);

    sha::auth::Service service(std::move(config), fixture.system);
    const sha::config::Site& blog = service.config().sites.at(0);
    const sha::config::Site& www = service.config().sites.at(1);
    const std::int64_t now = 1'700'000'000'000;

    const auto login = service.login_password(blog, "alice", "alice-secret",
                                              context("10.0.0.80"), now);
    check(login.status == sha::auth::LoginStatus::Ok, "login on the first site works");
    check(service.authorize(blog, login.session_id, "/staff", context("10.0.0.80"), now + 1)
                  .status == sha::auth::AuthzStatus::Allow,
          "the session is valid on its own site");

    // Same namespace, no sso_group: the session must not leak across sites.
    const auto leak = service.authorize(www, login.session_id, "/", context("10.0.0.80"),
                                        now + 2);
    check(leak.status == sha::auth::AuthzStatus::LoginRequired,
          "a session is not valid on a sibling site", leak.detail);

    // The historical namespace-wide behaviour stays available as an option.
    sha::config::Config shared = fixture.make_config();
    shared.sites.front().sso_group.reset();
    shared.sso_groups.clear();
    sha::config::Site shared_sibling = shared.sites.front();
    shared_sibling.id = "www";
    shared_sibling.hosts = {"www.example"};
    shared.sites.push_back(shared_sibling);
    shared.session.cookie_scope = sha::config::SessionCookieScope::Namespace;

    sha::auth::Service shared_service(std::move(shared), fixture.system);
    const sha::config::Site& shared_blog = shared_service.config().sites.at(0);
    const sha::config::Site& shared_www = shared_service.config().sites.at(1);
    const auto shared_login = shared_service.login_password(
        shared_blog, "alice", "alice-secret", context("10.0.0.81"), now);
    check(shared_login.status == sha::auth::LoginStatus::Ok, "login with namespace scope works");
    check(shared_service.authorize(shared_www, shared_login.session_id, "/",
                                   context("10.0.0.81"), now + 1)
                  .status == sha::auth::AuthzStatus::Allow,
          "cookie_scope = namespace allows the sibling site");
}

void test_legacy_hash_rehashed_on_login() {
    const fs::path root = fs::temp_directory_path() /
                          ("sha-auth-legacy-" + std::to_string(::getpid()));
    std::error_code stale;
    fs::remove_all(root, stale);
    fs::create_directories(root);
    const std::string user_db = (root / "users.db").string();
    const std::string system_db = (root / "system.db").string();
    const std::string bcrypt =
        "$2b$10$abcdefghijklmnopqrstuu5Lo0g67CiD3M4RpN1BmBb4Crp5w7dbK";

    {
        const auto store = sha::store::open_sqlite_user_store(user_db, "legacy");
        auto insert = store->database().prepare(
            "INSERT INTO users (id, username, username_lower, password_hash, email, "
            "email_verified, disabled, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, 0, "
            "0, 1, 1)");
        insert->bind(1, "u-legacy").bind(2, "Legacy").bind(3, "legacy").bind(4, bcrypt);
        insert->step();
    }

    sha::config::Config config;
    sha::config::Namespace ns;
    ns.name = "legacy";
    ns.type = sha::config::NamespaceType::Mixed;
    ns.store = sha::config::Store::Sqlite;
    ns.dsn = user_db;
    config.namespaces.emplace("legacy", ns);

    sha::config::Site site;
    site.id = "legacy";
    site.hosts = {"legacy.example"};
    site.mode = sha::config::SiteMode::Mixed;
    site.ns = "legacy";
    site.policy = sha::policy::build(0, {});
    config.sites.push_back(site);
    config.points = {{"password", 2}};

    sha::auth::Service service(config, sha::store::open_sqlite_system_store(system_db));
    const auto login = service.login_password(site, "legacy", "password",
                                              context("10.0.0.11"), 1'700'000'000'000);
    check(login.status == sha::auth::LoginStatus::Ok, "a legacy bcrypt login succeeds");

    const auto store = sha::store::open_sqlite_user_store(user_db, "legacy");
    const auto user = store->find("legacy");
    check(user.has_value(), "the upgraded user is still present");
    if (user.has_value()) {
        check(user->password_hash.rfind("$argon2id$", 0) == 0,
              "the legacy hash is replaced with Argon2id", user->password_hash);
        check(sha::crypto::verify_password("password", user->password_hash) ==
                  sha::crypto::PasswordCheck::Match,
              "the upgraded hash still verifies the password");
    }

    std::error_code error;
    fs::remove_all(root, error);
}

}  // namespace

void test_audit_file() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    const std::string path = (fixture.root / "audit.jsonl").string();
    config.audit.file = path;
    sha::auth::Service service(std::move(config), fixture.system);

    const auto login = service.login_password(fixture.site(), "alice", "wrong-secret",
                                              context("10.0.0.9"), 1'700'000'000'000);
    check(login.status == sha::auth::LoginStatus::InvalidCredentials,
          "a wrong password fails before auditing");

    std::ifstream file(path);
    check(file.is_open(), "the audit file is created", path);
    std::string line;
    std::getline(file, line);
    check(!line.empty(), "the audit file has a JSON line");
    check(line.find("\"event\":\"login\"") != std::string::npos,
          "the audit line names the event", line);
    check(line.find("\"outcome\":\"failure\"") != std::string::npos,
          "the audit line records the outcome", line);
    check(line.find("\"username\":\"Alice\"") != std::string::npos,
          "the audit line records the user", line);
    check(line.find("\"site\":\"blog\"") != std::string::npos,
          "the audit line records the site", line);
}

void test_txt_source_reloads_without_restart() {
    Fixture fixture;
    const fs::path file = fixture.root / "legacy.txt";
    const std::string alice_hash = sha::crypto::hash_password("alice-secret");
    const std::string bob_hash = sha::crypto::hash_password("bob-secret");
    {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << "alice:" << alice_hash << "\n";
    }
    const auto stamp = fs::last_write_time(file);

    sha::config::Config config;
    config.server.data_dir = fixture.root.string();
    config.points = {{"password", 1}};

    sha::config::Namespace ns;
    ns.name = "legacy";
    ns.type = sha::config::NamespaceType::Basic;
    ns.store = sha::config::Store::Txt;
    ns.path = file.string();
    config.namespaces.emplace("legacy", ns);

    sha::config::Site site;
    site.id = "legacy";
    site.hosts = {"legacy.example"};
    site.mode = sha::config::SiteMode::Basic;
    site.ns = "legacy";
    site.policy = sha::policy::build(0, {});
    config.sites.push_back(site);

    sha::auth::Service service(config, fixture.system);
    const auto ctx = context("10.0.0.8");
    const std::int64_t now = 1'700'000'000'000;
    check(service.login_password(site, "alice", "alice-secret", ctx, now).status ==
              sha::auth::LoginStatus::Ok,
          "txt user logs in");
    check(service.login_password(site, "bob", "bob-secret", ctx, now).status ==
              sha::auth::LoginStatus::InvalidCredentials,
          "bob is unknown before the edit");

    {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << "alice:" << alice_hash << "\n" << "bob:" << bob_hash << "\n";
    }
    // Same mtime, different size: the service must still notice the edit.
    fs::last_write_time(file, stamp);
    check(service.login_password(site, "bob", "bob-secret", ctx, now).status ==
              sha::auth::LoginStatus::Ok,
          "txt edit with the same mtime reloads by size");
}

int main() {
    test_login_and_authorize();
    test_bad_credentials_and_disabled();
    test_enumeration_protection();
    test_identity_header_injection();
    test_sso_shares_sessions();
    test_acls();
    test_rate_limit();
    test_host_and_cookie();
    test_sessions_are_site_bound();
    test_step_up();
    test_email_otp();
    test_password_reset_email();
    test_password_reset();
    test_password_change_and_unbind();
    test_legacy_hash_rehashed_on_login();
    test_txt_source_reloads_without_restart();
    test_audit_file();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("auth tests passed");
    return 0;
}
