// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth.hpp"
#include "runtime.hpp"
#include "server.hpp"
#include "store_system.hpp"

#include "crypto.hpp"
#include "otp.hpp"
#include "store_users.hpp"
#include "ticket.hpp"
#include "time_util.hpp"

#include <unistd.h>

#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <utility>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;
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

struct Target {
    std::string host;
    std::string port;
};

Target parse_target(const std::string& address) {
    Target target;
    // tcp:host:port
    const std::string rest = address.substr(4);
    const std::size_t colon = rest.rfind(':');
    target.host = rest.substr(0, colon);
    target.port = rest.substr(colon + 1);
    return target;
}

using Headers = std::vector<std::pair<std::string, std::string>>;

http::response<http::string_body> send(const Target& target, http::verb method,
                                       const std::string& path, const std::string& body,
                                       Headers headers = {}) {
    net::io_context ioc;
    tcp::resolver resolver(ioc);
    beast::tcp_stream stream(ioc);

    const auto results = resolver.resolve(target.host, target.port);
    stream.connect(results);

    http::request<http::string_body> request{method, path, 11};
    request.set(http::field::host, target.host);
    request.set(http::field::connection, "close");
    request.set(http::field::user_agent, "sha-test");
    for (const auto& [name, value] : headers) {
        request.set(name, value);
    }
    if (!body.empty()) {
        request.set(http::field::content_type, "application/x-www-form-urlencoded");
        request.body() = body;
    }
    request.prepare_payload();

    http::write(stream, request);

    beast::flat_buffer buffer;
    http::response<http::string_body> response;
    http::read(stream, buffer, response);

    beast::error_code error;
    stream.socket().shutdown(tcp::socket::shutdown_both, error);
    return response;
}

std::string header(const http::response<http::string_body>& response,
                   std::string_view name) {
    const auto it = response.base().find(name);
    if (it == response.base().end()) {
        return {};
    }
    return std::string(it->value());
}

std::string header(const http::response<http::string_body>& response, http::field field) {
    const auto it = response.base().find(field);
    if (it == response.base().end()) {
        return {};
    }
    return std::string(it->value());
}

// First `name=value` pair of the first Set-Cookie header, without attributes.
std::string set_cookie_value(const http::response<http::string_body>& response,
                             const std::string& name) {
    const auto it = response.base().find(http::field::set_cookie);
    if (it == response.base().end()) {
        return {};
    }
    const std::string cookie(it->value());
    const std::size_t equals = cookie.find('=');
    const std::size_t semicolon = cookie.find(';');
    if (equals == std::string::npos || cookie.substr(0, equals) != name) {
        return {};
    }
    return cookie.substr(equals + 1, semicolon == std::string::npos
                                         ? std::string::npos
                                         : semicolon - (equals + 1));
}

// Finds a named Set-Cookie among all Set-Cookie headers; returns its value.
std::string cookie_named(const http::response<http::string_body>& response,
                         std::string_view name) {
    const auto range = response.base().equal_range(http::field::set_cookie);
    for (auto it = range.first; it != range.second; ++it) {
        const std::string value(it->value());
        const std::size_t equals = value.find('=');
        if (equals == std::string::npos || value.substr(0, equals) != name) {
            continue;
        }
        const std::size_t semicolon = value.find(';', equals);
        return value.substr(equals + 1, semicolon == std::string::npos
                                            ? std::string::npos
                                            : semicolon - equals - 1);
    }
    return {};
}

bool has_cookie(const http::response<http::string_body>& response, std::string_view name) {
    const auto range = response.base().equal_range(http::field::set_cookie);
    for (auto it = range.first; it != range.second; ++it) {
        const std::string value(it->value());
        const std::size_t equals = value.find('=');
        if (equals != std::string::npos && value.substr(0, equals) == name) {
            return true;
        }
    }
    return false;
}

struct Fixture {
    fs::path root;
    std::shared_ptr<sha::store::SystemStore> system;
    sha::config::Config config;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-server-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);

        system =
            sha::store::open_sqlite_system_store((root / "system.db").string());

        const std::string user_db = (root / "users.db").string();
        {
            const auto store = sha::store::open_sqlite_user_store(user_db, "corp");
            store->create_user("u-alice", "Alice",
                               sha::crypto::hash_password("alice-secret"), {"ops", "staff"},
                               1000);
        }

        sha::config::Namespace ns;
        ns.name = "corp";
        ns.type = sha::config::NamespaceType::Mixed;
        ns.store = sha::config::Store::Sqlite;
        ns.dsn = user_db;
        config.namespaces.emplace("corp", ns);

        sha::policy::Rule private_rule;
        private_rule.path = "/private";
        private_rule.threshold = 2;
        sha::policy::Rule admin_rule;
        admin_rule.path = "/admin";
        admin_rule.threshold = 3;
        sha::policy::Rule ops_rule;
        ops_rule.path = "/ops";
        ops_rule.allow_groups = std::vector<std::string>{"ops"};
        sha::policy::Rule staff_rule;
        staff_rule.path = "/staff";
        staff_rule.allow_groups = std::vector<std::string>{"admins"};

        sha::config::Site site;
        site.id = "blog";
        site.hosts = {"blog.example"};
        site.mode = sha::config::SiteMode::Mixed;
        site.ns = "corp";
        site.sso_group = "corp";
        site.policy = sha::policy::build(0, {private_rule, admin_rule, ops_rule, staff_rule});
        site.identity_headers = {
            {"X-Auth-User", "{user}"},
            {"X-Auth-Groups", "{groups}"},
            {"X-Auth-Score", "{score}"},
        };
        config.sites.push_back(site);
        config.sso_groups.emplace("corp", sha::config::SsoGroup{"corp", ".example.com"});

        config.points = {{"password", 2}};
        config.server.listen = "tcp:127.0.0.1:0";
        config.server.data_dir = root.string();
        config.security.rate_limit_attempts = 100;
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }

    sha::config::Config make_config() const { return config; }
};

void test_login_flow() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);

    check(server.bound().size() == 1, "one listener bound");
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    // Health.
    const auto health = send(target, http::verb::get, "/auth/health", "");
    check(health.result() == http::status::ok, "health endpoint answers");

    // Unknown host.
    const auto unknown =
        send(target, http::verb::get, "/auth/login", "", {{"Host", "nowhere.example"}});
    check(unknown.result() == http::status::not_found, "unknown host is rejected");

    // Login page.
    const auto page = send(target, http::verb::get, "/auth/login?rd=%2Fprivate", "",
                           {{"Host", "blog.example"}});
    check(page.result() == http::status::ok, "login page is served");
    const std::string csrf = set_cookie_value(page, "sha_csrf");
    check(!csrf.empty(), "login page sets a csrf cookie");
    check(page.body().find("name=\"csrf\"") != std::string::npos, "form carries the csrf token");
    check(page.body().find("记住我") != std::string::npos, "mixed sites offer remember me");
    check(header(page, http::field::cache_control) == "no-store",
          "the login page must not be cached");

    const auto english_page =
        send(target, http::verb::get, "/auth/login?rd=%2Fprivate", "",
             {{"Host", "blog.example"}, {"Accept-Language", "en-US,en;q=0.9"}});
    check(english_page.result() == http::status::ok, "English login page is served");
    check(english_page.body().find("Remember me (30 days)") != std::string::npos &&
              english_page.body().find("记住我") == std::string::npos,
          "Accept-Language selects the English catalog");

    // Wrong password.
    const auto wrong = send(
        target, http::verb::post, "/auth/login",
        "username=alice&password=nope&rd=%2Fprivate&csrf=" + csrf,
        {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    check(wrong.result() == http::status::unauthorized, "wrong password is refused");

    // Correct password.
    const auto login = send(target, http::verb::post, "/auth/login",
                            "username=Alice&password=alice-secret&rd=%2Fprivate&csrf=" + csrf +
                                "&remember=1",
                            {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    check(login.result() == http::status::found, "login redirects");
    check(header(login, http::field::location) == "/private", "login returns to rd");
    const std::string session = set_cookie_value(login, "sha_corp");
    check(!session.empty(), "login sets the session cookie");
    check(header(login, http::field::set_cookie).find("Max-Age=") != std::string::npos,
          "remember me sets a max age");
    check(header(login, http::field::set_cookie).find("Domain=.example.com") !=
              std::string::npos,
          "the SSO domain is set on the session cookie");

    // Authorized request, score reaches /private (2 >= 2).
    const auto ok = send(target, http::verb::get, "/_auth", "",
                         {{"Host", "blog.example"},
                          {"X-Original-URI", "/private/index.html"},
                          {"Cookie", "sha_corp=" + session}});
    check(ok.result() == http::status::ok, "session passes the threshold");
    check(header(ok, "X-Auth-User") == "Alice", "identity user header");
    check(header(ok, "X-Auth-Score") == "2", "identity score header");
    check(header(ok, "X-Auth-Groups") == "ops,staff", "identity groups header");

    // Score below /admin threshold (2 < 3).
    const auto step_up = send(target, http::verb::get, "/_auth", "",
                              {{"Host", "blog.example"},
                               {"X-Original-URI", "/admin"},
                               {"Cookie", "sha_corp=" + session}});
    check(step_up.result() == http::status::unauthorized, "higher threshold needs step-up");

    // ACL allows the ops group.
    const auto acl_ok = send(target, http::verb::get, "/_auth", "",
                             {{"Host", "blog.example"},
                              {"X-Original-URI", "/ops"},
                              {"Cookie", "sha_corp=" + session}});
    check(acl_ok.result() == http::status::ok, "group acl allows the ops group");

    // ACL denies because Alice is not in admins.
    const auto acl_denied = send(target, http::verb::get, "/_auth", "",
                                 {{"Host", "blog.example"},
                                  {"X-Original-URI", "/staff"},
                                  {"Cookie", "sha_corp=" + session}});
    check(acl_denied.result() == http::status::forbidden, "group acl denies other groups");

    // No session cookie.
    const auto anonymous = send(target, http::verb::get, "/_auth", "",
                                {{"Host", "blog.example"}, {"X-Original-URI", "/private"}});
    check(anonymous.result() == http::status::unauthorized, "anonymous request needs login");

    // Logout is a POST with a CSRF token; a bare GET only shows a confirmation
    // page so a link or image cannot sign the user out.
    const auto logout_page =
        send(target, http::verb::get, "/auth/logout?rd=%2F", "",
             {{"Host", "blog.example"}, {"Cookie", "sha_corp=" + session}});
    check(logout_page.result() == http::status::ok, "logout GET shows a confirmation");
    check(logout_page.body().find("name=\"csrf\"") != std::string::npos,
          "the logout form carries a token");
    const auto logout = send(target, http::verb::post, "/auth/logout",
                             "csrf=" + csrf + "&rd=%2F",
                             {{"Host", "blog.example"},
                              {"Cookie", "sha_corp=" + session + "; sha_csrf=" + csrf}});
    check(logout.result() == http::status::see_other, "logout redirects");
    check(set_cookie_value(logout, "sha_corp").empty(), "logout clears the cookie");
    check(header(logout, http::field::set_cookie).find("Domain=.example.com") !=
              std::string::npos,
          "logout clears the domain cookie too");
    const auto after_logout = send(target, http::verb::get, "/_auth", "",
                                   {{"Host", "blog.example"},
                                    {"X-Original-URI", "/private"},
                                    {"Cookie", "sha_corp=" + session}});
    check(after_logout.result() == http::status::unauthorized, "logout revokes the session");

    server.stop();
    worker.join();
}

void test_mfa_flow() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.points = {{"password", 2}, {"totp", 5}, {"recovery", 3}};
    config.sites.front().methods = {"password", "totp", "recovery"};

    sha::auth::Service service(std::move(config), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    // Password alone is below /admin (2 < 3): login goes to the MFA page.
    const auto page = send(target, http::verb::get, "/auth/login?rd=%2Fadmin", "",
                           {{"Host", "blog.example"}});
    const std::string csrf = set_cookie_value(page, "sha_csrf");
    const auto login = send(target, http::verb::post, "/auth/login",
                            "username=Alice&password=alice-secret&rd=%2Fadmin&csrf=" + csrf,
                            {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    check(login.result() == http::status::found, "login redirects");
    check(header(login, http::field::location) == "/auth/mfa?rd=/admin",
          "login asks for a second factor");
    const std::string session = set_cookie_value(login, "sha_corp");

    // The MFA page offers enrollment when no factor is bound.
    const auto mfa = send(target, http::verb::get, "/auth/mfa?rd=%2Fadmin", "",
                          {{"Host", "blog.example"}, {"Cookie", "sha_corp=" + session}});
    check(mfa.result() == http::status::ok, "mfa page is served");
    check(header(mfa, http::field::cache_control) == "no-store",
          "the mfa page must not be cached");
    check(mfa.body().find("绑定验证器") != std::string::npos, "mfa page offers totp enrollment");
    const std::string mfa_csrf = set_cookie_value(mfa, "sha_csrf");
    check(!mfa_csrf.empty(), "mfa page sets a csrf cookie");

    // Start enrollment: the secret is rendered for the user.
    const auto begin = send(
        target, http::verb::post, "/auth/mfa",
        "action=enroll_totp&password=alice-secret&rd=%2Fadmin&csrf=" + mfa_csrf,
        {{"Host", "blog.example"},
         {"Cookie", "sha_corp=" + session + "; sha_csrf=" + mfa_csrf}});
    check(begin.result() == http::status::ok, "enrollment page is served");
    const std::string marker = "<div class=\"secret\">";
    const std::size_t start = begin.body().find(marker);
    check(start != std::string::npos, "enrollment shows the secret");
    std::string secret_base32;
    if (start != std::string::npos) {
        const std::size_t value_start = start + marker.size();
        const std::size_t end = begin.body().find("</div>", value_start);
        secret_base32 = begin.body().substr(value_start, end - value_start);
    }
    check(secret_base32.size() == 32, "secret is base32", secret_base32);

    const std::string secret = sha::otp::base32_decode(secret_base32);
    const std::string code = sha::otp::code_at(secret, sha::otp::step_at(sha::now_ms()), 6);
    const auto confirm = send(target, http::verb::post, "/auth/mfa",
                              "action=confirm_totp&code=" + code + "&rd=%2Fadmin&csrf=" + mfa_csrf,
                              {{"Host", "blog.example"},
                               {"Cookie", "sha_corp=" + session + "; sha_csrf=" + mfa_csrf}});
    check(confirm.result() == http::status::found, "confirmed enrollment redirects");
    check(header(confirm, http::field::location) == "/admin", "confirmed enrollment reaches rd");

    const auto allowed = send(target, http::verb::get, "/_auth", "",
                              {{"Host", "blog.example"},
                               {"X-Original-URI", "/admin"},
                               {"Cookie", "sha_corp=" + session}});
    check(allowed.result() == http::status::ok, "stepped-up session passes /admin");
    check(header(allowed, "X-Auth-Score") == "7", "score reflects password and totp");

    server.stop();
    worker.join();
}

void test_ticket_mode() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.sites.front().enforcement = sha::config::Enforcement::Ticket;

    sha::auth::Service service(std::move(config), fixture.system);
    std::string error;
    check(service.export_ticket_policies(&error), "ticket policies exported", error);
    check(fs::exists(fixture.root / "policy" / "blog.json"), "policy snapshot written");

    std::ifstream key_file(fixture.root / "ticket.key", std::ios::binary);
    const std::string key((std::istreambuf_iterator<char>(key_file)),
                          std::istreambuf_iterator<char>());
    check(key.size() == 32, "ticket key is created");

    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    const auto page = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                           {{"Host", "blog.example"}});
    const std::string csrf = set_cookie_value(page, "sha_csrf");
    const auto login = send(target, http::verb::post, "/auth/login",
                            "username=Alice&password=alice-secret&rd=%2F&csrf=" + csrf,
                            {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    check(login.result() == http::status::found, "ticket site login redirects");

    const std::string session = set_cookie_value(login, "sha_corp");
    const std::string ticket = cookie_named(login, "sha_corp_t");
    check(!session.empty(), "login still sets the session cookie");
    check(!ticket.empty(), "login sets the ticket cookie");
    check(ticket.rfind("v1.", 0) == 0, "ticket is versioned", ticket);
    check(sha::ticket::verify_signature(key, ticket), "ticket signature verifies");

    // The auth pages keep working with the server-side session.
    const auto auth = send(target, http::verb::get, "/_auth", "",
                           {{"Host", "blog.example"},
                            {"X-Original-URI", "/private"},
                            {"Cookie", "sha_corp=" + session}});
    check(auth.result() == http::status::ok, "session still authorizes /_auth");

    const auto logout = send(target, http::verb::post, "/auth/logout",
                             "csrf=" + csrf + "&rd=%2F",
                             {{"Host", "blog.example"},
                              {"Cookie", "sha_corp=" + session + "; sha_csrf=" + csrf}});
    check(has_cookie(logout, "sha_corp_t"), "logout clears the ticket cookie");
    check(cookie_named(logout, "sha_corp_t").empty(), "the ticket cookie value is empty");

    server.stop();
    worker.join();
}

void test_csrf_and_open_redirect() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    // Missing csrf cookie.
    const auto no_csrf = send(target, http::verb::post, "/auth/login",
                              "username=Alice&password=alice-secret&rd=%2Fprivate&csrf=x",
                              {{"Host", "blog.example"}});
    check(no_csrf.result() == http::status::forbidden, "csrf is enforced");

    const auto page = send(target, http::verb::get, "/auth/login?rd=%2F%2Fevil.example", "",
                           {{"Host", "blog.example"}});
    const std::string csrf = set_cookie_value(page, "sha_csrf");
    check(!csrf.empty(), "login page still serves a csrf cookie");

    const auto login = send(target, http::verb::post, "/auth/login",
                            "username=Alice&password=alice-secret&rd=%2F%2Fevil.example&csrf=" +
                                csrf,
                            {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    check(login.result() == http::status::found, "login succeeds");
    check(header(login, http::field::location) == "/", "absolute redirects fall back to /");

    server.stop();
    worker.join();
}

void test_manage_page() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    config.points = {{"password", 2}, {"totp", 5}, {"recovery", 3}};
    config.sites.front().methods = {"password", "totp", "recovery"};

    sha::auth::Service service(std::move(config), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    const auto login_page = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                                 {{"Host", "blog.example"}});
    const std::string csrf = set_cookie_value(login_page, "sha_csrf");
    const auto login = send(target, http::verb::post, "/auth/login",
                            "username=Alice&password=alice-secret&rd=%2F&csrf=" + csrf,
                            {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    const std::string session = set_cookie_value(login, "sha_corp");
    check(login.result() == http::status::found && !session.empty(), "login for the manage page");

    const auto page = send(target, http::verb::get, "/auth/manage?rd=%2F", "",
                           {{"Host", "blog.example"}, {"Cookie", "sha_corp=" + session}});
    check(page.result() == http::status::ok, "manage page is served");
    check(page.body().find("修改密码") != std::string::npos, "manage page offers password change");
    check(page.body().find("name=\"logout_others\" value=\"1\">") != std::string::npos,
          "logout other devices is unchecked by default");
    check(page.body().find("logout_others\" value=\"1\" checked") == std::string::npos,
          "logout other devices has no checked attribute");
    const std::string manage_csrf = set_cookie_value(page, "sha_csrf");
    check(!manage_csrf.empty(), "manage page sets a csrf cookie");

    const std::string cookies =
        "sha_corp=" + session + "; sha_csrf=" + manage_csrf;

    const auto wrong_old = send(
        target, http::verb::post, "/auth/manage",
        "action=change_password&old_password=nope&new_password=brand-new&confirm_password="
        "brand-new&rd=%2F&csrf=" + manage_csrf,
        {{"Host", "blog.example"}, {"Cookie", cookies}});
    check(wrong_old.result() == http::status::ok, "wrong old password re-renders");
    check(wrong_old.body().find("原密码错误") != std::string::npos, "wrong old password is reported");

    const auto mismatch = send(
        target, http::verb::post, "/auth/manage",
        "action=change_password&old_password=alice-secret&new_password=brand-new&"
        "confirm_password=other&rd=%2F&csrf=" + manage_csrf,
        {{"Host", "blog.example"}, {"Cookie", cookies}});
    check(mismatch.body().find("两次输入的新密码不一致") != std::string::npos,
          "mismatched confirmation is reported");

    const auto changed = send(
        target, http::verb::post, "/auth/manage",
        "action=change_password&old_password=alice-secret&new_password=brand-new&"
        "confirm_password=brand-new&logout_others=1&rd=%2F&csrf=" + manage_csrf,
        {{"Host", "blog.example"}, {"Cookie", cookies}});
    check(changed.result() == http::status::ok, "password change re-renders");
    check(changed.body().find("密码已更新") != std::string::npos, "password change is confirmed");

    const auto relogin_page = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                                   {{"Host", "blog.example"}});
    const std::string new_csrf = set_cookie_value(relogin_page, "sha_csrf");
    const auto relogin = send(target, http::verb::post, "/auth/login",
                              "username=Alice&password=brand-new&rd=%2F&csrf=" + new_csrf,
                              {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + new_csrf}});
    check(relogin.result() == http::status::found, "the new password logs in");

    server.stop();
    worker.join();
}

void test_basic_mode() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    sha::config::Site basic = config.sites.front();
    basic.mode = sha::config::SiteMode::Basic;
    basic.hosts = {"basic.example"};
    basic.policy = sha::policy::build(0, {});
    config.sites.push_back(basic);

    sha::auth::Service service(std::move(config), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    const std::string token = sha::crypto::base64url_encode("Alice:alice-secret");
    const auto ok = send(target, http::verb::get, "/_auth", "",
                         {{"Host", "basic.example"},
                          {"X-Original-URI", "/"},
                          {"Authorization", "Basic " + token}});
    check(ok.result() == http::status::ok, "valid basic credentials are accepted");
    check(header(ok, "X-Auth-User") == "Alice", "basic mode fills identity headers");

    const std::string bad = sha::crypto::base64url_encode("Alice:nope");
    const auto denied = send(target, http::verb::get, "/_auth", "",
                             {{"Host", "basic.example"},
                              {"X-Original-URI", "/"},
                              {"Authorization", "Basic " + bad}});
    check(denied.result() == http::status::unauthorized, "invalid basic credentials are refused");
    check(header(denied, http::field::www_authenticate).rfind("Basic realm=", 0) == 0,
          "basic failure sends a challenge");

    const auto missing = send(target, http::verb::get, "/_auth", "",
                              {{"Host", "basic.example"}, {"X-Original-URI", "/"}});
    check(missing.result() == http::status::unauthorized, "missing basic credentials are refused");

    server.stop();
    worker.join();
}

void test_forwarded_and_site_headers() {
    Fixture fixture;
    sha::config::Config config = fixture.make_config();
    sha::config::Site sibling = config.sites.front();
    sibling.id = "www";
    sibling.hosts = {"www.example"};
    sibling.sso_group.reset();
    config.sites.push_back(sibling);
    config.server.require_forwarded_for = true;

    sha::auth::Service service(std::move(config), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    const Target target = parse_target(server.bound().front());

    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    // A health probe must keep working without proxy headers.
    const auto health = send(target, http::verb::get, "/auth/health", "");
    check(health.result() == http::status::ok, "health needs no forwarded header");

    // Without X-Forwarded-For the peer is the socket address ("unix" in
    // production), so one bucket would serve every client; sites can require it.
    const auto missing = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                              {{"Host", "blog.example"}});
    check(missing.result() == http::status::bad_request,
          "require_forwarded_for rejects requests without the header");

    const auto page = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                           {{"Host", "blog.example"}, {"X-Forwarded-For", "10.0.0.1"}});
    check(page.result() == http::status::ok, "the header satisfies require_forwarded_for");

    // X-Auth-Site may only select a site consistent with Host.
    const auto mismatch = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                               {{"Host", "blog.example"},
                                {"X-Forwarded-For", "10.0.0.1"},
                                {"X-Auth-Site", "www"}});
    check(mismatch.result() == http::status::not_found,
          "X-Auth-Site disagreeing with Host is rejected");

    const auto matched = send(target, http::verb::get, "/auth/login?rd=%2F", "",
                              {{"Host", "blog.example"},
                               {"X-Forwarded-For", "10.0.0.1"},
                               {"X-Auth-Site", "blog"}});
    check(matched.result() == http::status::ok, "matching X-Auth-Site is accepted");

    server.stop();
    worker.join();
}

}  // namespace

void test_password_reset_pages() {
    Fixture fixture;
    sha::auth::Service service(fixture.make_config(), fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);

    const Target target = parse_target(server.bound().front());
    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(100ms);

    // The login form links to the reset request when SMTP is configured. This
    // fixture has no SMTP, so the page itself must still be served but the
    // request reports that reset is unavailable.
    const auto page =
        send(target, http::verb::get, "/auth/forgot", "", {{"Host", "blog.example"}});
    check(page.result() == http::status::ok, "the reset request page is served");
    check(page.body().find("name=\"csrf\"") != std::string::npos,
          "the reset request form carries the csrf token");
    const std::string csrf = set_cookie_value(page, "sha_csrf");
    check(!csrf.empty(), "the reset request page sets a csrf cookie");

    const auto no_csrf = send(target, http::verb::post, "/auth/forgot", "identifier=alice",
                              {{"Host", "blog.example"}});
    check(no_csrf.result() == http::status::forbidden,
          "a reset request without csrf is refused");

    const auto unavailable = send(target, http::verb::post, "/auth/forgot",
                                  "identifier=alice&csrf=" + csrf,
                                  {{"Host", "blog.example"}, {"Cookie", "sha_csrf=" + csrf}});
    check(unavailable.result() == http::status::ok, "the reset request answers");
    check(unavailable.body().find("未启用邮件重置") != std::string::npos,
          "without SMTP the page says reset is unavailable", unavailable.body());

    const auto missing = send(target, http::verb::get, "/auth/reset?site=blog", "",
                              {{"Host", "blog.example"}});
    check(missing.result() == http::status::ok, "the reset page is served");
    check(missing.body().find("无效") != std::string::npos,
          "a reset page without a token reports an invalid link");

    const auto other_site = send(target, http::verb::get, "/auth/reset?site=nope&token=x", "",
                                 {{"Host", "blog.example"}});
    check(other_site.result() == http::status::not_found,
          "an unknown site id is refused by the reset page");

    server.stop();
    worker.join();
}

int main() {
    test_login_flow();
    test_csrf_and_open_redirect();
    test_basic_mode();
    test_mfa_flow();
    test_manage_page();
    test_ticket_mode();
    test_password_reset_pages();
    test_forwarded_and_site_headers();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("server tests passed");
    return 0;
}
