// SPDX-License-Identifier: GPL-3.0-or-later
#include "auth.hpp"
#include "crypto.hpp"
#include "expression.hpp"
#include "json.hpp"
#include "oauth.hpp"
#include "runtime.hpp"
#include "server.hpp"
#include "store_system.hpp"
#include "store_users.hpp"
#include "ticket.hpp"
#include "time_util.hpp"

#include <unistd.h>

#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <atomic>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <filesystem>
#include <string>
#include <string_view>
#include <chrono>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;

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

std::string percent_decode(std::string_view text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '+') {
            out.push_back(' ');
            continue;
        }
        if (text[i] != '%' || i + 2 >= text.size()) {
            out.push_back(text[i]);
            continue;
        }
        const auto hex = [](char c) -> int {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
            }
            if (c >= 'A' && c <= 'F') {
                return c - 'A' + 10;
            }
            return -1;
        };
        const int high = hex(text[i + 1]);
        const int low = hex(text[i + 2]);
        if (high >= 0 && low >= 0) {
            out.push_back(static_cast<char>((high << 4) | low));
            i += 2;
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

std::string query_value(std::string_view query, std::string_view name) {
    std::size_t start = 0;
    while (start <= query.size()) {
        const std::size_t end = query.find('&', start);
        const std::string_view pair =
            query.substr(start, end == std::string_view::npos ? std::string_view::npos
                                                              : end - start);
        const std::size_t equals = pair.find('=');
        if (equals != std::string_view::npos && pair.substr(0, equals) == name) {
            return percent_decode(pair.substr(equals + 1));
        }
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    return {};
}

std::map<std::string, std::string> parse_form(std::string_view body) {
    std::map<std::string, std::string> fields;
    std::size_t start = 0;
    while (start <= body.size()) {
        const std::size_t end = body.find('&', start);
        const std::string_view pair =
            body.substr(start, end == std::string_view::npos ? std::string_view::npos
                                                             : end - start);
        const std::size_t equals = pair.find('=');
        if (equals != std::string_view::npos) {
            fields.emplace(percent_decode(pair.substr(0, equals)),
                           percent_decode(pair.substr(equals + 1)));
        }
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    return fields;
}

std::string header_value(const http::response<http::string_body>& response,
                          http::field field) {
    const auto it = response.base().find(field);
    return it == response.base().end() ? std::string{} : std::string(it->value());
}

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

http::response<http::string_body> http_get(const std::string& address, const std::string& target,
                                           const std::string& host,
                                           const std::string& cookie = {}) {
    const std::string rest = address.substr(4);  // tcp:
    const std::size_t colon = rest.rfind(':');
    net::io_context ioc;
    tcp::resolver resolver(ioc);
    beast::tcp_stream stream(ioc);
    stream.connect(resolver.resolve(rest.substr(0, colon), rest.substr(colon + 1)));

    http::request<http::string_body> request{http::verb::get, target, 11};
    request.set(http::field::host, host);
    request.set(http::field::connection, "close");
    if (!cookie.empty()) {
        request.set(http::field::cookie, cookie);
    }
    request.prepare_payload();
    http::write(stream, request);

    beast::flat_buffer buffer;
    http::response<http::string_body> response;
    http::read(stream, buffer, response);
    beast::error_code ignored;
    stream.socket().shutdown(tcp::socket::shutdown_both, ignored);
    return response;
}

// A tiny OAuth provider: it only implements the endpoints the service calls.
struct FakeProvider {
    net::io_context ioc;
    tcp::acceptor acceptor;
    std::thread worker;
    std::atomic<bool> running{true};

    std::string expected_code = "good-code";
    std::string expected_redirect;
    std::string challenge;
    std::string access_token = "access-1";
    std::string claims_json =
        R"({"sub":"42","username":"alice","name":"Alice","email":"alice@example.com",)"
        R"("email_verified":true,"groups":["staff","ops"],"role":"admin"})";

    std::atomic<int> token_requests{0};
    std::atomic<int> userinfo_requests{0};

    FakeProvider() : acceptor(ioc, tcp::endpoint(tcp::v4(), 0)) {
        port = acceptor.local_endpoint().port();
        worker = std::thread([this] { run(); });
    }

    ~FakeProvider() {
        running = false;
        // A synchronous accept() is not reliably interrupted by close() on
        // every platform. Wake the worker with one last connection, then let
        // it observe the EOF and exit its loop.
        beast::error_code ignored;
        {
            tcp::socket wake(ioc);
            wake.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port), ignored);
        }
        acceptor.close(ignored);
        ioc.stop();
        if (worker.joinable()) {
            worker.join();
        }
    }

    std::string base_url() const {
        return "http://127.0.0.1:" + std::to_string(port);
    }

    unsigned short port = 0;

   private:
    void run() {
        while (running) {
            tcp::socket socket(ioc);
            beast::error_code error;
            acceptor.accept(socket, error);
            if (error) {
                break;
            }
            beast::flat_buffer buffer;
            http::request<http::string_body> request;
            http::read(socket, buffer, request, error);
            if (error) {
                continue;
            }

            http::response<http::string_body> response{http::status::not_found, request.version()};
            response.set(http::field::connection, "close");

            if (request.target() == "/token" && request.method() == http::verb::post) {
                ++token_requests;
                const auto fields = parse_form(request.body());
                const auto get = [&](std::string_view name) {
                    const auto it = fields.find(std::string(name));
                    return it == fields.end() ? std::string{} : it->second;
                };
                if (get("grant_type") == "authorization_code" && get("code") == expected_code &&
                    get("redirect_uri") == expected_redirect &&
                    get("client_id") == "test-client" &&
                    !challenge.empty() &&
                    sha::oauth::pkce_challenge(get("code_verifier")) == challenge) {
                    response.result(http::status::ok);
                    response.set(http::field::content_type, "application/json");
                    response.body() =
                        "{\"access_token\":\"" + access_token +
                        "\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
                } else {
                    response.result(http::status::bad_request);
                    response.set(http::field::content_type, "application/json");
                    response.body() = "{\"error\":\"invalid_grant\"}";
                }
            } else if (request.target() == "/userinfo" &&
                       request.method() == http::verb::get) {
                ++userinfo_requests;
                if (std::string(request[http::field::authorization]) ==
                    "Bearer " + access_token) {
                    response.result(http::status::ok);
                    response.set(http::field::content_type, "application/json");
                    response.body() = claims_json;
                } else {
                    response.result(http::status::unauthorized);
                }
            }

            response.prepare_payload();
            http::write(socket, response, error);
            socket.shutdown(tcp::socket::shutdown_both, error);
        }
    }
};

struct Fixture {
    fs::path root;
    sha::config::Config config;
    std::shared_ptr<sha::store::SystemStore> system;

    explicit Fixture(unsigned short port, std::string match =
                                             "email_verified && groups.contains(\"staff\")") {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-oauth-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);
        system = std::shared_ptr<sha::store::SystemStore>(
            sha::store::open_sqlite_system_store((root / "system.db").string()));

        config.server.listen = "tcp:127.0.0.1:0";
        config.server.data_dir = root.string();
        config.server.public_url = "http://127.0.0.1:9999";

        sha::config::Namespace ns;
        ns.name = "sso";
        ns.type = sha::config::NamespaceType::External;
        ns.provider = "corp";
        config.namespaces.emplace("sso", ns);

        sha::config::Provider provider;
        provider.name = "corp";
        provider.authorize_url = "https://idp.example.com/authorize";
        provider.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
        provider.userinfo_url = "http://127.0.0.1:" + std::to_string(port) + "/userinfo";
        provider.client_id = "test-client";
        provider.scopes = {"basic", "profile", "email"};
        provider.mode = sha::config::ProviderMode::Identity;
        config.providers.emplace("corp", provider);

        sha::config::Site site;
        site.id = "portal";
        site.ns = "sso";
        site.mode = sha::config::SiteMode::ExternalOAuth;
        site.hosts = {"portal.example.com"};
        site.match = std::move(match);
        config.sites.push_back(site);
    }

    ~Fixture() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }

    const sha::config::Site& site() const { return config.sites.front(); }
};

void test_pkce() {
    // RFC 7636 appendix B.
    const std::string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    check(sha::oauth::pkce_challenge(verifier) ==
              "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          "the PKCE S256 vector matches");
    check(sha::oauth::pkce_verifier().size() >= 43, "a verifier is long enough");
}

void test_json() {
    const auto value = sha::json::Value::parse(
        R"({"a":"x\ny","b":[1,true,null],"c":{"d":"\u4f60\u597d"}})");
    check(value.find("a") != nullptr && value.find("a")->as_string() == "x\ny",
          "escapes are decoded");
    check(value.find("b") != nullptr && value.find("b")->size() == 3, "arrays are parsed");
    check(value.find("c") != nullptr && value.find("c")->find("d") != nullptr &&
              value.find("c")->find("d")->as_string() == "你好",
          "unicode escapes are decoded");
    const std::string dumped = value.dump();
    const auto round_trip = sha::json::Value::parse(dumped);
    check(round_trip.dump() == dumped, "dump/parse round trips", dumped);

    bool threw = false;
    try {
        (void)sha::json::Value::parse("{\"a\":}");
    } catch (const sha::json::Error&) {
        threw = true;
    }
    check(threw, "malformed JSON is rejected");

    threw = false;
    try {
        (void)sha::json::Value::parse("[1] trailing");
    } catch (const sha::json::Error&) {
        threw = true;
    }
    check(threw, "trailing JSON is rejected");
}

void test_expressions() {
    const auto claims = sha::json::Value::parse(
        R"({"email":"alice@example.com","email_verified":true,"role":"admin",)"
        R"("groups":["staff","ops"],"nickname":"alice"})");

    check(sha::expression::evaluate("groups.contains(\"staff\")", claims),
          "array contains");
    check(sha::expression::evaluate("\"ops\" in groups", claims), "in operator");
    check(sha::expression::evaluate("email.endsWith(\"@example.com\")", claims),
          "endsWith");
    check(sha::expression::evaluate("email.startsWith(\"alice\")", claims), "startsWith");
    check(sha::expression::evaluate(
              "email_verified && (role == \"admin\" || role == \"owner\")", claims),
          "boolean composition");
    check(sha::expression::evaluate("!(role == \"guest\")", claims), "negation");
    check(!sha::expression::evaluate("groups.contains(\"banned\")", claims),
          "missing groups do not match");
    check(!sha::expression::evaluate("unknown_claim == \"x\"", claims),
          "missing claims compare false");
    check(!sha::expression::evaluate("email_verified == false", claims),
          "false comparison");

    for (const std::string& invalid :
         {"groups.contains(", "role =", "role === \"x\"", "groups.contains(1)",
          "unknown.method(\"x\")", "a &&"}) {
        bool threw = false;
        try {
            sha::expression::validate(invalid);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        check(threw, "invalid expression is rejected", invalid);
    }
}

void test_login_flow() {
    FakeProvider provider;
    Fixture fixture(provider.port);
    provider.expected_redirect = "http://127.0.0.1:9999/auth/oauth/callback";

    sha::auth::Service service(fixture.config, fixture.system);
    const auto& site = service.config().sites.front();

    const auto start = service.begin_external_login(site, "", "", "/deep/page?x=1", sha::now_ms());
    check(start.status == sha::auth::OAuthStartResult::Status::Ok, "login starts",
          start.detail);
    check(!start.state_cookie.empty(), "the state cookie is sealed");
    check(start.url.rfind("https://idp.example.com/authorize?", 0) == 0,
          "the authorization URL is used", start.url);
    const std::size_t question = start.url.find('?');
    const std::string query = question == std::string::npos ? "" : start.url.substr(question + 1);
    const std::string state = query_value(query, "state");
    provider.challenge = query_value(query, "code_challenge");
    check(!state.empty(), "a state is sent");
    check(query_value(query, "code_challenge_method") == "S256", "PKCE S256 is requested");
    check(query_value(query, "redirect_uri") == provider.expected_redirect,
          "the configured public URL builds the redirect URI");
    check(query_value(query, "scope") == "basic profile email", "scopes are joined");

    sha::auth::RequestContext context;
    context.ip = "127.0.0.1";
    context.user_agent = "test";

    const auto login = service.complete_external_login(
        "good-code", state, start.state_cookie, "", context, sha::now_ms());
    check(login.status == sha::auth::ExternalLoginResult::Status::Ok, "login completes",
          login.detail);
    check(login.site_id == "portal", "the site comes from the sealed state");
    check(login.cookie_name == "sha_sso", "the session cookie uses the namespace");
    check(login.redirect == "/deep/page?x=1", "the return path survives");
    check(provider.token_requests == 1, "the token endpoint is called once");
    check(provider.userinfo_requests == 1, "the userinfo endpoint is called once");

    const auto authz =
        service.authorize(site, login.session_id, "/deep/page", context, sha::now_ms());
    check(authz.status == sha::auth::AuthzStatus::Allow, "the external session authorizes",
          authz.detail);
    check(authz.user.username == "alice", "the username claim is used");
    check(authz.user.groups.size() == 2, "the groups claim is used");
    check(authz.user.email_verified, "email_verified is kept");
    check(authz.session.user_id == "42", "the subject is the session key");

    // A second callback with the same state must not be accepted: the cookie
    // is still valid, but users can only replay what they already have and
    // the provider code is single use. We assert the state check itself.
    const auto wrong_state = service.complete_external_login(
        "good-code", "other-state", start.state_cookie, "", context, sha::now_ms());
    check(wrong_state.status == sha::auth::ExternalLoginResult::Status::InvalidRequest,
          "a mismatched state is rejected");

    const auto forged = service.complete_external_login("good-code", state, "not-a-cookie",
                                                        "", context, sha::now_ms());
    check(forged.status == sha::auth::ExternalLoginResult::Status::InvalidRequest,
          "a forged state cookie is rejected");
}

void test_match_denial() {
    FakeProvider provider;
    Fixture fixture(provider.port);
    provider.expected_redirect = "http://127.0.0.1:9999/auth/oauth/callback";
    provider.claims_json =
        R"({"sub":"7","username":"guest","groups":["guests"],"email_verified":false})";

    sha::auth::Service service(fixture.config, fixture.system);
    const auto& site = service.config().sites.front();
    auto start = service.begin_external_login(site, "", "", "/", sha::now_ms());
    const std::string query = start.url.substr(start.url.find('?') + 1);
    const std::string state = query_value(query, "state");
    provider.challenge = query_value(query, "code_challenge");

    sha::auth::RequestContext context;
    const auto login = service.complete_external_login(
        "good-code", state, start.state_cookie, "", context, sha::now_ms());
    check(login.status == sha::auth::ExternalLoginResult::Status::Rejected,
          "a non-matching identity is rejected", login.detail);
    check(login.session_id.empty(), "no session is issued");
}

void test_bad_provider_response() {
    FakeProvider provider;
    Fixture fixture(provider.port);
    provider.expected_redirect = "http://127.0.0.1:9999/auth/oauth/callback";
    provider.claims_json = R"({"username":"no-subject"})";

    sha::auth::Service service(fixture.config, fixture.system);
    const auto& site = service.config().sites.front();
    auto start = service.begin_external_login(site, "", "", "/", sha::now_ms());
    const std::string query = start.url.substr(start.url.find('?') + 1);
    const std::string state = query_value(query, "state");
    provider.challenge = query_value(query, "code_challenge");

    sha::auth::RequestContext context;
    const auto login = service.complete_external_login(
        "good-code", state, start.state_cookie, "", context, sha::now_ms());
    check(login.status == sha::auth::ExternalLoginResult::Status::Internal,
          "a userinfo document without sub fails", login.detail);
}

void test_external_ticket() {
    FakeProvider provider;
    Fixture fixture(provider.port);
    fixture.config.sites.front().enforcement = sha::config::Enforcement::Ticket;
    provider.expected_redirect = "http://127.0.0.1:9999/auth/oauth/callback";

    sha::auth::Service service(fixture.config, fixture.system);
    const auto& site = service.config().sites.front();
    const auto start = service.begin_external_login(site, "", "", "/", sha::now_ms());
    const std::string query = start.url.substr(start.url.find('?') + 1);
    const std::string state = query_value(query, "state");
    provider.challenge = query_value(query, "code_challenge");

    sha::auth::RequestContext context;
    const auto login = service.complete_external_login(
        "good-code", state, start.state_cookie, "", context, sha::now_ms());
    check(login.status == sha::auth::ExternalLoginResult::Status::Ok,
          "ticket login completes", login.detail);

    const auto ticket = service.ticket_value(site, login.session_id, sha::now_ms());
    check(ticket.has_value(), "an external session gets a ticket");
    if (!ticket.has_value()) {
        return;
    }

    // v1.<payload>.<mac>: decode the payload and check the external claims.
    const std::size_t first = ticket->find('.');
    const std::size_t second = ticket->find('.', first + 1);
    check(first == 2 && second != std::string::npos, "the ticket has three parts");
    const auto payload =
        sha::json::Value::parse(sha::crypto::base64url_decode(
            std::string_view(*ticket).substr(first + 1, second - first - 1)));
    check(sha::oauth::claim_string(payload, "ns") == "sso", "ticket namespace");
    check(sha::oauth::claim_string(payload, "uid") == "42", "ticket subject");
    check(sha::oauth::claim_string(payload, "uname") == "alice", "ticket username claim");
    check(sha::oauth::claim_string(payload, "mode") == "external_oauth", "ticket mode");
    check(sha::oauth::claim_string(payload, "provider") == "corp", "ticket provider");
    check(sha::oauth::claim_string_list(payload, "groups").size() == 2, "ticket groups");
    check(payload.find("score") != nullptr && payload.find("score")->as_number() == 0,
          "external tickets carry score 0");

    std::ifstream key_file(sha::ticket::key_path(fixture.config), std::ios::binary);
    const std::string key((std::istreambuf_iterator<char>(key_file)),
                          std::istreambuf_iterator<char>());
    check(!key.empty(), "the ticket key exists");
    check(sha::ticket::verify_signature(key, *ticket), "the ticket signature verifies");

    std::string error;
    check(service.export_ticket_policies(&error), "the policy snapshot is exported", error);
    std::ifstream policy_file(
        (fixture.root / "policy" / "portal.json").string(), std::ios::binary);
    const std::string policy_text((std::istreambuf_iterator<char>(policy_file)),
                                  std::istreambuf_iterator<char>());
    const auto policy = sha::json::Value::parse(policy_text);
    check(policy.find("default") != nullptr && policy.find("default")->as_number() == 0,
          "the exported policy does not enforce thresholds", policy_text);
}

void test_http_routes() {
    FakeProvider provider;
    Fixture fixture(provider.port);
    provider.expected_redirect = "http://127.0.0.1:9999/auth/oauth/callback";

    sha::auth::Service service(fixture.config, fixture.system);
    sha::runtime::Manager manager(service);
    sha::server::Server server(manager);
    std::thread worker([&] { server.run(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    const std::string address = server.bound().empty() ? "" : server.bound().front();
    check(address.rfind("tcp:", 0) == 0, "the test listener is a TCP socket", address);

    const auto login = http_get(address, "/auth/login?rd=/deep", "portal.example.com");
    check(login.result() == http::status::found, "the login page redirects to the provider");
    const std::string start_path = header_value(login, http::field::location);
    check(start_path.rfind("/auth/oauth/start", 0) == 0, "the start route is used",
          start_path);

    const auto start = http_get(address, start_path, "portal.example.com");
    check(start.result() == http::status::found, "the start route redirects");
    const std::string authorize = header_value(start, http::field::location);
    check(authorize.rfind("https://idp.example.com/authorize?", 0) == 0,
          "the provider URL is used", authorize);
    const std::string state_cookie = cookie_named(start, "sha_oauth");
    check(!state_cookie.empty(), "the state cookie is set");
    const std::string query = authorize.substr(authorize.find('?') + 1);
    const std::string state = query_value(query, "state");
    provider.challenge = query_value(query, "code_challenge");

    const auto callback = http_get(address,
                                   "/auth/oauth/callback?code=good-code&state=" +
                                       state,
                                   "portal.example.com",
                                   "sha_oauth=" + state_cookie);
    check(callback.result() == http::status::found, "the callback redirects to the return path",
          std::to_string(callback.result_int()));
    check(header_value(callback, http::field::location) == "/deep",
          "the return path is preserved");
    const std::string session_cookie = cookie_named(callback, "sha_sso");
    check(!session_cookie.empty(), "the callback sets the session cookie");

    const auto check_response = http_get(
        address, "/_auth", "portal.example.com", "sha_sso=" + session_cookie);
    check(check_response.result() == http::status::ok, "the issued session authorizes",
          std::to_string(check_response.result_int()));
    check(header_value(check_response, http::field::content_type).empty() ||
              header_value(check_response, http::field::content_type).rfind("text/plain", 0) == 0,
          "the auth response is plain text");

    server.stop();
    worker.join();
}

}  // namespace

void test_mixed_oauth_factor() {
    FakeProvider provider;
    static int counter = 0;
    const fs::path root = fs::temp_directory_path() /
                          ("sha-oauth-factor-" + std::to_string(::getpid()) + "-" +
                           std::to_string(counter++));
    fs::create_directories(root);

    const std::string user_db = (root / "users.db").string();
    {
        const auto store = sha::store::open_sqlite_user_store(user_db, "corp");
        store->create_user("u-alice", "alice", sha::crypto::hash_password("alice-secret"),
                           {"staff"}, 1);
        store->create_user("u-bob", "bob", sha::crypto::hash_password("bob-secret"), {}, 1);
    }
    const auto system = std::shared_ptr<sha::store::SystemStore>(
        sha::store::open_sqlite_system_store((root / "system.db").string()));

    sha::config::Config config;
    config.server.listen = "tcp:127.0.0.1:0";
    config.server.data_dir = root.string();
    config.server.public_url = "http://127.0.0.1:9999";

    sha::config::Namespace ns;
    ns.name = "corp";
    ns.type = sha::config::NamespaceType::Mixed;
    ns.store = sha::config::Store::Sqlite;
    ns.dsn = user_db;
    config.namespaces.emplace("corp", ns);

    sha::config::Provider factor;
    factor.name = "corp";
    factor.authorize_url = "https://idp.example.com/authorize";
    factor.token_url = provider.base_url() + "/token";
    factor.userinfo_url = provider.base_url() + "/userinfo";
    factor.client_id = "test-client";
    factor.mode = sha::config::ProviderMode::Factor;
    factor.points = 5;
    config.providers.emplace("corp", factor);

    sha::config::Site site;
    site.id = "blog";
    site.ns = "corp";
    site.mode = sha::config::SiteMode::Mixed;
    site.hosts = {"blog.example.com"};
    site.methods = {"password", "oauth:corp"};
    config.sites.push_back(site);
    config.points = {{"password", 2}};
    provider.expected_redirect = "http://127.0.0.1:9999/auth/oauth/callback";

    sha::auth::Service service(std::move(config), system);
    const sha::config::Site& active = service.config().sites.front();
    const std::int64_t now = 1'700'000'000'000;
    sha::auth::RequestContext context;
    context.ip = "127.0.0.1";
    context.user_agent = "test";

    const auto login = service.login_password(active, "alice", "alice-secret", context, now);
    check(login.status == sha::auth::LoginStatus::Ok, "password login for the OAuth factor",
          login.detail);

    const auto start =
        service.begin_external_login(active, "corp", login.session_id, "/", now + 1);
    check(start.status == sha::auth::OAuthStartResult::Status::Ok, "factor login starts",
          start.detail);
    const std::string query = start.url.substr(start.url.find('?') + 1);
    const std::string state = query_value(query, "state");
    provider.challenge = query_value(query, "code_challenge");

    const auto linked = service.complete_external_login(
        "good-code", state, start.state_cookie, login.session_id, context, now + 2);
    check(linked.status == sha::auth::ExternalLoginResult::Status::Ok, "factor links",
          linked.detail);
    check(linked.added_factor, "the callback adds a factor instead of a new session");
    check(linked.session_id == login.session_id, "the existing session is kept");

    const auto authz = service.authorize(active, login.session_id, "/", context, now + 3);
    check(authz.status == sha::auth::AuthzStatus::Allow, "the session still authorizes");
    check(authz.session.score == 7, "password and OAuth points add up",
          std::to_string(authz.session.score));
    check(authz.session.factors.find("oauth:corp") != std::string::npos,
          "the OAuth factor is recorded");

    const auto user = sha::store::open_sqlite_user_store(user_db, "corp");
    const auto identities = service.oauth_identities(active, *user->find("alice"));
    check(identities.size() == 1 && identities.front().provider == "corp",
          "the OAuth account is listed");

    // The same external account cannot be rebound to a second local user.
    const auto bob_login =
        service.login_password(active, "bob", "bob-secret", context, now + 4);
    check(bob_login.status == sha::auth::LoginStatus::Ok, "bob can log in");
    const auto bob_start =
        service.begin_external_login(active, "corp", bob_login.session_id, "/", now + 5);
    const std::string bob_query = bob_start.url.substr(bob_start.url.find('?') + 1);
    const std::string bob_state = query_value(bob_query, "state");
    provider.challenge = query_value(bob_query, "code_challenge");
    const auto collision = service.complete_external_login(
        "good-code", bob_state, bob_start.state_cookie, bob_login.session_id, context, now + 6);
    check(collision.status == sha::auth::ExternalLoginResult::Status::Rejected,
          "an account already bound to another user is rejected", collision.detail);

    const auto wrong_password = service.remove_oauth_identity(
        active, login.session_id, "nope", identities.front().id, context, now + 7);
    check(wrong_password.status == sha::auth::StepUpResult::Status::Invalid,
          "unbinding requires the password");
    const auto removed = service.remove_oauth_identity(
        active, login.session_id, "alice-secret", identities.front().id, context, now + 8);
    check(removed.status == sha::auth::StepUpResult::Status::Ok, "the binding is removed",
          removed.detail);
    check(service.oauth_identities(active, *user->find("alice")).empty(),
          "no binding remains");

    std::error_code ignored;
    fs::remove_all(root, ignored);
}

int main() {
    test_pkce();
    test_json();
    test_expressions();
    test_login_flow();
    test_match_denial();
    test_bad_provider_response();
    test_external_ticket();
    test_mixed_oauth_factor();
    test_http_routes();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("oauth tests passed");
    return 0;
}
