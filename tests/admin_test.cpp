// SPDX-License-Identifier: GPL-3.0-or-later
#include "admin.hpp"

#include "crypto.hpp"
#include "runtime.hpp"
#include "store_system.hpp"
#include "store_users.hpp"
#include "time_util.hpp"

#include <unistd.h>

#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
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

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

void write_file(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

std::string url_encode(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    for (const char raw : value) {
        const auto c = static_cast<unsigned char>(raw);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

struct Target {
    std::string host;
    std::string port;
};

Target parse_target(const std::string& address) {
    Target target;
    const std::string rest = address.substr(4);  // tcp:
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

const char* kSite = R"toml(
id = "blog"
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 0
)toml";

struct Fixture {
    fs::path root;
    fs::path main;
    fs::path site;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-admin-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root / "sites.d");
        main = root / "config.toml";
        site = root / "sites.d" / "blog.toml";

        write_file(main, "[server]\n"
                         "listen = \"tcp:127.0.0.1:0\"\n"
                         "data_dir = \"" +
                             root.string() +
                             "\"\n"
                             "\n[points]\npassword = 5\n"
                             "\n[namespaces.corp]\ntype = \"mixed\"\ndriver = \"sqlite\"\n"
                             "dsn = \"" +
                             root.string() + "/corp.db\"\n");
        write_file(site, kSite);
    }

    ~Fixture() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }
};

void test_pages_and_sessions() {
    Fixture fixture;
    sha::runtime::Manager manager(fixture.main.string());

    auto* store =
        dynamic_cast<sha::store::SqlUserStore*>(&manager.service()->source_for("corp"));
    check(store != nullptr, "the namespace is a SQL store");
    if (store != nullptr) {
        store->create_user("u-alice", "Alice", sha::crypto::hash_password("alice-secret"),
                           {"ops"}, 1000);
    }

    sha::admin::Server admin(manager, "tcp:127.0.0.1:0");
    const Target target = parse_target(admin.bound());
    std::thread worker([&] { admin.run(); });
    std::this_thread::sleep_for(100ms);

    const auto home = send(target, http::verb::get, "/", "");
    check(home.result() == http::status::ok, "dashboard answers");
    check(home.body().find("blog") != std::string::npos, "dashboard lists the site");
    check(home.body().find("总览") != std::string::npos, "dashboard is the overview");

    const auto english_home =
        send(target, http::verb::get, "/", "", {{"Accept-Language", "en-US,en;q=0.9"}});
    check(english_home.result() == http::status::ok, "English dashboard answers");
    check(english_home.body().find("Overview") != std::string::npos &&
              english_home.body().find("总览") == std::string::npos,
          "Accept-Language selects English in the admin console");

    const auto metrics = send(target, http::verb::get, "/metrics", "");
    check(metrics.result() == http::status::ok, "metrics answers");
    check(metrics.body().find("smart_http_auth_up 1") != std::string::npos,
          "metrics expose the up gauge");
    check(metrics.body().find("smart_http_auth_sessions_active") != std::string::npos,
          "metrics expose active sessions");

    const auto foreign =
        send(target, http::verb::get, "/", "", {{"Host", "evil.example"}});
    check(foreign.result() == http::status::forbidden, "non-loopback Host is rejected");
    check(home["X-Content-Type-Options"] == "nosniff", "responses disable MIME sniffing");

    // A cross-site form post must not reach the admin API; the same-origin
    // Origin (as a browser sends it) is fine.
    const auto cross_site = send(target, http::verb::post, "/reload", "",
                                 {{"Origin", "http://evil.example"}});
    check(cross_site.result() == http::status::forbidden,
          "cross-site POST is rejected");
    const std::string host = target.host + ":" + target.port;
    const auto same_site = send(target, http::verb::post, "/reload", "",
                                {{"Host", host}, {"Origin", "http://" + host}});
    check(same_site.result() == http::status::see_other, "same-origin POST is accepted");

    // A live session row: the console must list and revoke it.
    sha::store::SessionRecord record;
    record.id = "sess-test-1";
    record.user_id = "alice";
    record.ns = "corp";
    record.site = "blog";
    record.mode = "mixed";
    record.score = 5;
    record.factors = "password";
    record.auth_time = sha::now_ms();
    record.created_at = record.auth_time;
    record.last_seen = record.auth_time;
    record.absolute_exp = record.auth_time + 3'600'000;
    record.ip = "127.0.0.1";
    manager.service()->system().insert_session(record);

    const auto sessions = send(target, http::verb::get, "/sessions", "");
    check(sessions.result() == http::status::ok, "sessions page answers");
    check(sessions.body().find("sess-test-1") != std::string::npos,
          "sessions page lists the session");

    const auto confirm =
        send(target, http::verb::post, "/sessions/revoke", "id=sess-test-1");
    check(confirm.result() == http::status::ok &&
              confirm.body().find("请确认") != std::string::npos,
          "revoking a session asks for confirmation");
    const auto pending = manager.service()->system().find_session("sess-test-1");
    check(pending.has_value() && !pending->revoked, "the first click does not revoke");
    const auto revoked = send(target, http::verb::post, "/sessions/revoke",
                              "id=sess-test-1&confirm=yes");
    check(revoked.result() == http::status::see_other, "revoke answers with a redirect");
    const auto after = manager.service()->system().find_session("sess-test-1");
    check(after.has_value() && after->revoked, "the session is revoked");

    const auto audit = send(target, http::verb::get, "/audit", "");
    check(audit.result() == http::status::ok, "audit page answers");
    check(audit.body().find("admin.session.revoke") != std::string::npos,
          "the revoke is audited");

    admin.stop();
    worker.join();
}

void test_user_management() {
    Fixture fixture;
    sha::runtime::Manager manager(fixture.main.string());
    auto* store =
        dynamic_cast<sha::store::SqlUserStore*>(&manager.service()->source_for("corp"));

    sha::admin::Server admin(manager, "tcp:127.0.0.1:0");
    const Target target = parse_target(admin.bound());
    std::thread worker([&] { admin.run(); });
    std::this_thread::sleep_for(100ms);

    const auto users = send(target, http::verb::get, "/users", "");
    check(users.result() == http::status::ok, "users page answers");

    const auto created = send(target, http::verb::post, "/users/add",
                              "ns=corp&username=bob&password=bob-secret&groups=ops%2Cstaff");
    check(created.result() == http::status::see_other, "create answers with a redirect");
    check(store != nullptr && store->find("bob").has_value(), "bob exists");

    const auto disabled =
        send(target, http::verb::post, "/users/disable", "ns=corp&username=bob");
    check(disabled.result() == http::status::ok &&
              disabled.body().find("请确认") != std::string::npos,
          "disable asks for confirmation");
    check(!store->find("bob")->disabled, "the first disable click does nothing");
    const auto disabled_confirmed = send(target, http::verb::post, "/users/disable",
                                         "ns=corp&username=bob&confirm=yes");
    check(disabled_confirmed.result() == http::status::see_other,
          "disable answers with a redirect");
    const auto bob = store->find("bob");
    check(bob.has_value() && bob->disabled, "bob is disabled");

    const auto enabled =
        send(target, http::verb::post, "/users/enable", "ns=corp&username=bob");
    check(enabled.result() == http::status::see_other, "enable answers with a redirect");
    check(!store->find("bob")->disabled, "bob is enabled again");

    const auto reset = send(target, http::verb::post, "/users/reset-totp",
                            "ns=corp&username=bob&confirm=yes");
    check(reset.result() == http::status::see_other, "reset-totp answers with a redirect");

    const auto missing =
        send(target, http::verb::post, "/users/passwd", "ns=corp&username=nobody&password=x");
    check(missing.result() == http::status::see_other, "the missing user is a redirect");
    const auto location_header = missing[http::field::location];
    const std::string missing_path(location_header.data(), location_header.size());
    const auto missing_page = send(target, http::verb::get, missing_path, "");
    check(missing_page.body().find("找不到用户") != std::string::npos,
          "a missing user is reported", missing_page.body());

    admin.stop();
    worker.join();
}

void test_config_editor() {
    Fixture fixture;
    sha::runtime::Manager manager(fixture.main.string());

    sha::admin::Server admin(manager, "tcp:127.0.0.1:0");
    const Target target = parse_target(admin.bound());
    std::thread worker([&] { admin.run(); });
    std::this_thread::sleep_for(100ms);

    const auto listing = send(target, http::verb::get, "/config", "");
    check(listing.result() == http::status::ok, "config page answers");
    check(listing.body().find("config.toml") != std::string::npos, "main config is listed");
    check(listing.body().find("blog.toml") != std::string::npos, "site config is listed");

    const auto edit = send(target, http::verb::get,
                           "/config/edit?file=" + url_encode(fixture.site.string()), "");
    check(edit.result() == http::status::ok, "edit page answers");
    check(edit.body().find("<textarea") != std::string::npos, "edit page has a textarea");

    // An invalid site config must be rejected without touching the file.
    const std::string invalid =
        "mode = \"basic\"\nnamespace = \"corp\"\n\n[policy]\ndefault = 0\n";
    const auto rejected = send(target, http::verb::post, "/config/validate",
                               "file=" + url_encode(fixture.site.string()) +
                                   "&content=" + url_encode(invalid));
    check(rejected.result() == http::status::ok, "validate answers");
    check(rejected.body().find("uses mode basic") != std::string::npos,
          "validate reports the mismatch", rejected.body());
    check(read_file(fixture.site) == kSite, "validation does not write the file");

    // Sensitive keys that move files/listeners are refused unless the operator
    // opted in, even if the resulting TOML is valid.
    const std::string sensitive = read_file(fixture.main) +
                                  "\n[audit]\nfile = \"/tmp/evil-audit.log\"\n";
    const auto blocked = send(target, http::verb::post, "/config/save",
                              "file=" + url_encode(fixture.main.string()) +
                                  "&content=" + url_encode(sensitive));
    check(blocked.body().find("敏感键") != std::string::npos,
          "sensitive keys are refused", blocked.body());
    check(read_file(fixture.main).find("evil-audit") == std::string::npos,
          "a refused sensitive edit does not write");

    // A valid edit is written and reloaded.
    const std::string updated =
        "id = \"blog2\"\nmode = \"mixed\"\nnamespace = \"corp\"\n"
        "methods = [\"password\"]\n\n[policy]\ndefault = 0\n";
    const auto saved = send(target, http::verb::post, "/config/save",
                            "file=" + url_encode(fixture.site.string()) +
                                "&content=" + url_encode(updated));
    check(saved.result() == http::status::see_other, "save answers with a redirect");
    const auto saved_location = saved[http::field::location];
    const std::string saved_page_path(saved_location.data(), saved_location.size());
    const auto saved_page = send(target, http::verb::get, saved_page_path, "");
    check(saved_page.body().find("已保存并重新加载") != std::string::npos,
          "save reports the reload", saved_page.body());
    check(read_file(fixture.site) == updated, "the file is replaced");
    check(manager.service()->config().sites.front().id == "blog2",
          "the running service was reloaded");

    // Editing outside the config tree is refused.
    const auto outside = send(target, http::verb::post, "/config/save",
                              "file=" + url_encode("/etc/passwd") + "&content=x");
    check(outside.body().find("只允许编辑") != std::string::npos, "outside paths are refused");

    admin.stop();
    worker.join();
}

void test_bearer_token() {
    Fixture fixture;
    sha::runtime::Manager manager(fixture.main.string());

    const std::string token = "0123456789abcdef";
    sha::admin::Server admin(manager, "tcp:127.0.0.1:0", token);
    const Target target = parse_target(admin.bound());
    std::thread worker([&] { admin.run(); });
    std::this_thread::sleep_for(100ms);

    const auto anonymous = send(target, http::verb::get, "/", "");
    check(anonymous.result() == http::status::unauthorized,
          "a token-protected console rejects anonymous requests");

    const auto wrong = send(target, http::verb::get, "/", "",
                            {{"Authorization", "Bearer nope"}});
    check(wrong.result() == http::status::unauthorized, "a wrong bearer token is rejected");

    const auto ok = send(target, http::verb::get, "/", "",
                         {{"Authorization", "Bearer " + token}});
    check(ok.result() == http::status::ok, "the bearer token is accepted");

    admin.stop();
    worker.join();
}

}  // namespace

int main() {
    test_pages_and_sessions();
    test_user_management();
    test_config_editor();
    test_bearer_token();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("admin tests passed");
    return 0;
}
