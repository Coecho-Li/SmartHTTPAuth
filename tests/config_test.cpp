// SPDX-License-Identifier: GPL-3.0-or-later
#include "config.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

int failures = 0;

void fail(const char* message, const std::string& detail = {}) {
    std::fprintf(stderr, "FAIL: %s", message);
    if (!detail.empty()) {
        std::fprintf(stderr, " (%s)", detail.c_str());
    }
    std::fputc('\n', stderr);
    ++failures;
}

void check(bool condition, const char* message, const std::string& detail = {}) {
    if (!condition) {
        fail(message, detail);
    }
}

void write_file(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    out.close();
    if (!out) {
        throw std::runtime_error("cannot write " + path.string());
    }
}

struct Fixture {
    fs::path root;
    fs::path main;
    fs::path sites;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-config-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        main = root / "config.toml";
        sites = root / "sites.d";
        fs::create_directories(sites);
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }

    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;

    void write_main(const std::string& text) { write_file(main, text); }

    void write_site(const std::string& name, const std::string& text) {
        write_file(sites / (name + ".toml"), text);
    }

    sha::config::Config load() const { return sha::config::load_config(main.string()); }
};

std::string joined(const std::vector<std::string>& messages) {
    std::string out;
    for (const auto& message : messages) {
        out += "\n  - ";
        out += message;
    }
    return out;
}

void expect_error(const Fixture& fixture, const std::string& needle, const char* what) {
    try {
        const auto config = fixture.load();
        (void)config;
    } catch (const sha::config::ConfigError& error) {
        for (const auto& message : error.messages()) {
            if (message.find(needle) != std::string::npos) {
                return;
            }
        }
        fail(what, "no message containing '" + needle + "' in:" + joined(error.messages()));
        return;
    } catch (const std::exception& error) {
        fail(what, std::string("wrong exception: ") + error.what());
        return;
    }
    fail(what, "configuration unexpectedly accepted");
}

const char* kBaseMain = R"toml(
[points]
password = 5
totp = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"

[namespaces.legacy]
type = "basic"
driver = "csv"
path = "/tmp/legacy.csv"
columns = { username = "login", password = "hash", groups = "roles" }
)toml";

const char* kMixedSite = R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10
)toml";

void test_valid_config() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "127.0.0.1:9091"
data_dir = "/tmp/sha"
log_format = "json"

[session]
idle = "90m"
absolute = "7d"
remember = "30d"

[security]
password_min_length = 10
enumeration_protection = false
rate_limit_backend = "database"
rate_limit_attempts = 7
rate_limit_window = "10m"

[audit]
retention = "30d"

[points]
password = 5
totp = 5

[sso.corp]
domain = ".example.com"

[oauth.providers.corp]
issuer = "https://idp.example.com"
authorize_url = "https://idp.example.com/authorize"
token_url = "https://idp.example.com/token"
userinfo_url = "https://idp.example.com/userinfo"
client_id = "abc"
client_secret_env = "CORP_SECRET"
scopes = ["openid", "email"]
points = 8
mode = "factor"

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"

[namespaces.legacy]
type = "basic"
driver = "csv"
password_min_length = 6
path = "/tmp/legacy.csv"
columns = { username = "login", password = "hash", groups = "roles" }

[namespaces.solo]
type = "basic"
driver = "inline"

[namespaces.solo.user]
username = "solo"
password_hash = "$argon2id$example"
groups = ["operators"]
)toml");

    fixture.write_site("blog", R"toml(
id = "blog"
hosts = ["blog.example.com"]
mode = "mixed"
namespace = "corp"
sso_group = "corp"
enforcement = "ticket"
methods = ["password", "totp", "oauth:corp"]

[policy]
default = 10

[[policy.paths]]
path = "/admin"
threshold = 15
allow_groups = ["admins"]

[["policy.paths::allow_relax"]]
path = "/public"
threshold = 0
)toml");

    fixture.write_site("api", R"toml(
id = "api"
hosts = ["api.example.com"]
listen = "unix:/run/sha/api.sock"
mode = "basic"
namespace = "legacy"

[policy]
default = 0
)toml");

    const auto config = fixture.load();

    check(config.sites.size() == 2, "two sites loaded");
    check(config.server.listen == "unix:/tmp/sha.sock", "server listen");
    check(config.server.admin_listen == "127.0.0.1:9091", "admin listen");
    check(config.server.log_format == sha::config::LogFormat::Json, "json log format");
    check(config.session.idle == std::chrono::seconds(5400), "session idle 90m");
    check(config.session.remember == std::chrono::hours(24 * 30), "remember 30d");
    check(config.security.password_min_length == 10, "password min length");
    check(!config.security.enumeration_protection, "enumeration protection off");
    check(config.security.rate_limit_backend == sha::config::RateLimitBackend::Database,
          "rate limit backend database");
    check(config.security.rate_limit_attempts == 7, "rate limit attempts");
    check(config.audit.retention == std::chrono::hours(24 * 30), "audit retention 30d");
    check(config.points.at("password") == 5, "points password");
    check(config.sso_groups.at("corp").domain == ".example.com", "sso domain");
    check(config.providers.at("corp").points == 8, "provider points");
    check(config.providers.at("corp").scopes.size() == 2, "provider scopes");

    const auto* legacy = config.find_namespace("legacy");
    check(legacy != nullptr, "legacy namespace exists");
    check(legacy->password_min_length == 6, "a namespace may override the minimum");
    check(config.find_namespace("corp")->password_min_length == 10,
          "namespaces inherit the global minimum");
    check(legacy->columns.at("username") == "login", "csv column mapping");

    const auto* solo = config.find_namespace("solo");
    check(solo != nullptr, "inline namespace exists");
    check(solo->inline_user.has_value(), "inline user parsed");
    check(solo->inline_user->groups.size() == 1, "inline user groups");

    const auto* blog = config.find_site("blog");
    check(blog != nullptr, "blog site exists");
    check(blog->mode == sha::config::SiteMode::Mixed, "blog mode");
    check(blog->enforcement == sha::config::Enforcement::Ticket, "blog enforcement ticket");
    check(blog->sso_group == "corp", "blog sso group");

    const auto allowed = sha::policy::evaluate(blog->policy, "/admin/tools", 15, {"admins"}, "x");
    check(allowed.outcome == sha::policy::Outcome::Allow, "blog policy /admin");
    check(allowed.required_threshold == 15, "blog /admin threshold");
    const auto relaxed = sha::policy::evaluate(blog->policy, "/public/x", 0, {}, "x");
    check(relaxed.outcome == sha::policy::Outcome::Allow, "blog relaxed path");

    const auto* api = config.find_site("api");
    check(api != nullptr, "api site exists");
    check(api->mode == sha::config::SiteMode::Basic, "api mode");
    check(api->enforcement == sha::config::Enforcement::AuthRequest, "api enforcement default");
}

void test_system_store_settings() {
    Fixture fixture;
    fixture.write_main(R"toml(
[system]
driver = "postgres"
dsn = "postgres://sha:secret@srv-d4-sql:5432/sha?schema=auth"

[points]
password = 5

[namespaces.corp]
type = "basic"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("api", R"toml(
mode = "basic"
namespace = "corp"
[policy]
default = 0
)toml");
    const auto config = fixture.load();
    check(config.system.driver == sha::config::SystemStoreDriver::Postgres,
          "system driver is parsed");
    check(config.system.dsn ==
              "postgres://sha:secret@srv-d4-sql:5432/sha?schema=auth",
          "system dsn is kept verbatim");
}

void test_system_store_needs_dsn() {
    Fixture fixture;
    fixture.write_main(R"toml(
[system]
driver = "mysql"

[namespaces.corp]
type = "basic"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("api", R"toml(
mode = "basic"
namespace = "corp"
[policy]
default = 0
)toml");
    expect_error(fixture, "system.dsn is required", "network system store needs a dsn");
}

void test_bad_system_driver() {
    Fixture fixture;
    fixture.write_main(R"toml(
[system]
driver = "memory"

[namespaces.corp]
type = "basic"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("api", R"toml(
mode = "basic"
namespace = "corp"
[policy]
default = 0
)toml");
    expect_error(fixture, "system.driver must be one of", "unknown system driver rejected");
}

void test_site_session_overrides() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[session]
idle = "5m"
remember = "2d"
)toml");
    const auto config = fixture.load();
    const auto& site = config.sites.front();
    check(site.session.has_value(), "the site session table is parsed");
    const auto merged = sha::config::effective_session(config, site);
    check(merged.idle == std::chrono::minutes(5), "a site overrides idle");
    check(merged.absolute == config.session.absolute, "an unset field inherits the global value");
    check(merged.remember == std::chrono::hours(48), "a site overrides remember");
    check(merged.slide_interval == config.session.slide_interval,
          "slide interval inherits unless overridden");
}

void test_site_session_backend_is_global() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[session]
backend = "server"
)toml");
    expect_error(fixture, "session.backend is global", "a site cannot pick its own backend");
}

void test_id_defaults_to_file_name() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("untitled", kMixedSite);
    const auto config = fixture.load();
    check(config.sites.size() == 1, "one site");
    check(config.sites.front().id == "untitled", "id defaults to file stem");
}

void test_mode_namespace_mismatch() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "legacy"
methods = ["password"]

[policy]
default = 10
)toml");
    expect_error(fixture, "uses mode mixed but namespace legacy is basic", "mode mismatch");
}

void test_missing_points() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password", "totp", "webauthn"]

[policy]
default = 10
)toml");
    expect_error(fixture, "points.webauthn is not configured", "missing points");
}

void test_basic_rejects_ticket() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("api", R"toml(
mode = "basic"
namespace = "legacy"
enforcement = "ticket"

[policy]
default = 0
)toml");
    expect_error(fixture, "basic mode cannot support", "basic ticket rejected");
}

void test_relax_attribute_required() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[[policy.paths]]
path = "/public"
threshold = 0
)toml");
    expect_error(fixture, "allow_relax", "relax without attribute rejected");
}

void test_relax_field_rejected() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[[policy.paths]]
path = "/public"
threshold = 0
allow_relax = true
)toml");
    expect_error(fixture, "allow_relax is not a field", "relax field rejected");
}

void test_unknown_sso_group() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
sso_group = "nope"
methods = ["password"]

[policy]
default = 10
)toml");
    expect_error(fixture, "unknown sso group nope", "unknown sso group");
}

void test_external_needs_provider() {
    Fixture fixture;
    fixture.write_main(R"toml(
[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"

[namespaces.sso]
type = "external"
provider = "corp"
)toml");
    fixture.write_site("portal", R"toml(
mode = "external_oauth"
namespace = "sso"
)toml");
    expect_error(fixture, "unknown oauth provider corp", "external namespace provider missing");
}

void test_external_site_does_not_need_policy() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
public_url = "https://auth.example.com"

[oauth.providers.corp]
issuer = "https://idp.example.com"
authorize_url = "https://idp.example.com/authorize"
token_url = "https://idp.example.com/token"
userinfo_url = "https://idp.example.com/userinfo"
client_id = "abc"
client_secret_env = "CORP_SECRET"
points = 8

[namespaces.sso]
type = "external"
provider = "corp"
)toml");
    fixture.write_site("portal", R"toml(
mode = "external_oauth"
namespace = "sso"
match = "email_verified && groups.contains(\"staff\")"
)toml");
    const auto config = fixture.load();
    check(config.sites.size() == 1, "external site loaded");
    check(config.sites.front().policy.default_threshold == 0, "external policy defaults to 0");
}

void test_external_requires_match_and_public_url() {
    Fixture fixture;
    fixture.write_main(R"toml(
[oauth.providers.corp]
authorize_url = "https://idp.example.com/authorize"
token_url = "https://idp.example.com/token"
userinfo_url = "https://idp.example.com/userinfo"
client_id = "abc"

[namespaces.sso]
type = "external"
provider = "corp"
)toml");
    fixture.write_site("portal", R"toml(
mode = "external_oauth"
namespace = "sso"
)toml");
    expect_error(fixture, "needs a match expression", "external site without match");
    expect_error(fixture, "server.public_url is not set", "external site without public_url");
}

void test_external_match_syntax() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
public_url = "https://auth.example.com"

[oauth.providers.corp]
authorize_url = "https://idp.example.com/authorize"
token_url = "https://idp.example.com/token"
userinfo_url = "https://idp.example.com/userinfo"
client_id = "abc"

[namespaces.sso]
type = "external"
provider = "corp"
)toml");
    fixture.write_site("portal", R"toml(
mode = "external_oauth"
namespace = "sso"
match = "groups.contains("
)toml");
    expect_error(fixture, "invalid match expression", "invalid external match");
}

void test_duplicate_site_id() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("a", R"toml(
id = "same"
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10
)toml");
    fixture.write_site("b", R"toml(
id = "same"
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10
)toml");
    expect_error(fixture, "duplicate site id: same", "duplicate site id");
}

void test_duplicate_host() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("a", R"toml(
id = "a"
hosts = ["same.example.com"]
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10
)toml");
    fixture.write_site("b", R"toml(
id = "b"
hosts = ["same.example.com"]
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10
)toml");
    expect_error(fixture, "is claimed by more than one site", "duplicate host");
}

void test_mixed_csv_namespace_rejected() {
    Fixture fixture;
    fixture.write_main(R"toml(
[points]
password = 5

[namespaces.files]
type = "mixed"
driver = "csv"
path = "/tmp/users.csv"
)toml");
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "files"
methods = ["password"]

[policy]
default = 10
)toml");
    expect_error(fixture, "mixed namespaces require an sql driver", "mixed csv rejected");
}

void test_bad_duration() {
    Fixture fixture;
    fixture.write_main(R"toml(
[session]
idle = "12 lightyears"

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", kMixedSite);
    expect_error(fixture, "must be a duration", "bad duration");
}

void test_unsupported_settings() {
    {
        Fixture fixture;
        fixture.write_main(R"toml(
[session]
backend = "stateless"

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
        fixture.write_site("blog", kMixedSite);
        expect_error(fixture, "not implemented", "stateless sessions are refused");
    }
    {
        Fixture fixture;
        fixture.write_main(R"toml(
[server]
public_url = "https://auth.example.com"

[oauth.providers.corp]
authorize_url = "https://idp.example.com/authorize"
token_url = "https://idp.example.com/token"
userinfo_url = "https://idp.example.com/userinfo"
client_id = "abc"
allow_auto_link = true

[namespaces.sso]
type = "external"
provider = "corp"
)toml");
        fixture.write_site("portal", R"toml(
mode = "external_oauth"
namespace = "sso"
match = "email_verified"
)toml");
        expect_error(fixture, "not implemented", "automatic account linking is refused");
    }
}

void test_bad_identity_headers() {
    {
        Fixture fixture;
        fixture.write_main(kBaseMain);
        fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[identity_headers]
"Bad Header" = "{user}"
)toml");
        expect_error(fixture, "not a valid HTTP header name", "space in header name");
    }
    {
        Fixture fixture;
        fixture.write_main(kBaseMain);
        fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[identity_headers]
"X-User" = "a\tb"
)toml");
        expect_error(fixture, "must not contain control characters", "control in header value");
    }
}

void test_bad_log_format() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
log_format = "xml"

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", kMixedSite);
    expect_error(fixture, "log_format", "bad log format");
}

void test_missing_policy() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]
)toml");
    expect_error(fixture, "policy is required", "missing policy");
}

void test_missing_sites_dir() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    std::error_code error;
    fs::remove_all(fixture.sites, error);
    expect_error(fixture, "sites directory not found", "missing sites dir");
}

void test_ticket_settings() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
data_dir = "/tmp/sha"

[ticket]
key = "/run/sha/ticket.key"
ttl = "5m"
freshness = "2h"

[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
enforcement = "ticket"
methods = ["password"]

[policy]
default = 5
)toml");
    const auto config = fixture.load();
    check(config.ticket.key_path.has_value() &&
              *config.ticket.key_path == "/run/sha/ticket.key",
          "ticket key path");
    check(config.ticket.ttl == std::chrono::minutes(5), "ticket ttl");
    check(config.ticket.freshness == std::chrono::hours(2), "ticket freshness");
    check(config.sites.front().enforcement == sha::config::Enforcement::Ticket,
          "ticket enforcement");
}

void test_bad_ticket_ttl() {
    Fixture fixture;
    fixture.write_main(R"toml(
[ticket]
ttl = "0s"

[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 5
)toml");
    // parse_duration already rejects zero, so the shared duration message wins.
    expect_error(fixture, "ticket.ttl must be a duration", "ticket ttl must be positive");
}

void test_manage_path_must_be_absolute() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]
manage_path = "manage"

[policy]
default = 5
)toml");
    expect_error(fixture, "manage_path must be an absolute path", "relative manage_path rejected");
}

void test_empty_sites_dir() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    expect_error(fixture, "no site files", "empty sites dir");
}

void test_parse_error_location() {
    Fixture fixture;
    fixture.write_main(kBaseMain);
    fixture.write_site("blog", "mode = \n");
    expect_error(fixture, "blog.toml", "site parse error mentions file");
}

}  // namespace

void test_smtp_settings() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
data_dir = "/tmp/sha"

[smtp]
host = "smtp.example.com"
port = 465
from = "auth@example.com"
starttls = false
username_env = "SHA_SMTP_USER"
password_env = "SHA_SMTP_PASSWORD"

[points]
password = 5
email_otp = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password", "email_otp"]

[policy]
default = 10
)toml");
    const auto config = fixture.load();
    check(config.smtp.has_value(), "smtp section parsed");
    check(config.smtp->host == "smtp.example.com", "smtp host");
    check(config.smtp->port == 465, "smtp port");
    check(config.smtp->from == "auth@example.com", "smtp from");
    check(!config.smtp->starttls, "smtp starttls override");
    check(config.smtp->username_env == "SHA_SMTP_USER" &&
              config.smtp->password_env == "SHA_SMTP_PASSWORD",
          "smtp credential variable names");
}

void test_smtp_requires_credentials_together() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
data_dir = "/tmp/sha"

[smtp]
host = "smtp.example.com"
from = "auth@example.com"
username_env = "SHA_SMTP_USER"

[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", kMixedSite);
    expect_error(fixture, "must be set together", "half a credential pair is rejected");
}

void test_smtp_from_must_be_bare() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
data_dir = "/tmp/sha"

[smtp]
host = "smtp.example.com"
from = "Auth <auth@example.com>"

[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", kMixedSite);
    expect_error(fixture, "bare e-mail address", "a display name in smtp.from is rejected");
}

void test_email_otp_requires_smtp() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
data_dir = "/tmp/sha"

[points]
password = 5
email_otp = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password", "email_otp"]

[policy]
default = 10
)toml");
    expect_error(fixture, "email_otp but [smtp] is not configured",
                 "email_otp without smtp fails at startup");
}

void test_admin_listener_boundary() {
    Fixture fixture;
    const char* kSite = R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10
)toml";
    const char* kBody = R"toml(
[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml";

    fixture.write_main(std::string(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "0.0.0.0:9091"
)toml") + kBody);
    fixture.write_site("blog", kSite);
    expect_error(fixture, "admin_allow_remote",
                 "a non-loopback admin listener is refused by default");

    fixture.write_main(std::string(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "0.0.0.0:9091"
admin_allow_remote = true
)toml") + kBody);
    expect_error(fixture, "admin_token", "a remote admin listener requires a token");

    fixture.write_main(std::string(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "0.0.0.0:9091"
admin_allow_remote = true
admin_token = "too-short"
)toml") + kBody);
    expect_error(fixture, "at least 16 characters", "a short admin token is refused");

    fixture.write_main(std::string(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "0.0.0.0:9091"
admin_allow_remote = true
admin_token = "0123456789abcdef"
)toml") + kBody);
    const auto config = fixture.load();
    check(config.server.admin_token == "0123456789abcdef", "a valid remote admin setup loads");
    check(!config.server.admin_allow_sensitive_changes,
          "sensitive console edits stay disabled by default");
}

void test_forwarding_and_cookie_scope() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "127.0.0.1:9091"
trust_forwarded_headers = false
forwarded_for = "first"
require_forwarded_for = true

[session]
cookie_scope = "namespace"

[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    fixture.write_site("blog", kMixedSite);
    const auto config = fixture.load();
    check(!config.server.trust_forwarded_headers, "forwarded headers can be distrusted");
    check(config.server.forwarded_for == sha::config::ForwardedForMode::First,
          "forwarded_for = first parses");
    check(config.server.require_forwarded_for, "require_forwarded_for parses");
    check(config.session.cookie_scope == sha::config::SessionCookieScope::Namespace,
          "cookie_scope = namespace parses");

    Fixture bad;
    bad.write_main(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
forwarded_for = "middle"

[session]
cookie_scope = "global"

[security]
webauthn_user_verification = "always"

[points]
password = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/tmp/corp.db"
)toml");
    bad.write_site("blog", kMixedSite);
    expect_error(bad, "server.forwarded_for must be one of", "bad forwarded_for is refused");
    expect_error(bad, "session.cookie_scope must be one of", "bad cookie_scope is refused");
    expect_error(bad, "webauthn_user_verification must be one of",
                 "bad user verification mode is refused");
}

void test_oauth_urls_require_https() {
    Fixture fixture;
    fixture.write_main(R"toml(
[server]
listen = "unix:/tmp/sha.sock"
admin_listen = "127.0.0.1:9091"
public_url = "https://auth.example.com"

[oauth.providers.corp]
issuer = "https://idp.example.com"
authorize_url = "http://idp.example.com/authorize"
token_url = "http://idp.example.com/token"
userinfo_url = "http://idp.example.com/userinfo"
client_id = "abc"
client_secret_env = "CORP_SECRET"
points = 8

[namespaces.sso]
type = "external"
provider = "corp"
)toml");
    fixture.write_site("portal", R"toml(
mode = "external_oauth"
namespace = "sso"
match = "email_verified"
)toml");
    expect_error(fixture, "must use https", "plain-http OAuth endpoints are refused");
}

int main() {
    test_valid_config();
    test_system_store_settings();
    test_system_store_needs_dsn();
    test_bad_system_driver();
    test_site_session_overrides();
    test_site_session_backend_is_global();
    test_id_defaults_to_file_name();
    test_mode_namespace_mismatch();
    test_missing_points();
    test_basic_rejects_ticket();
    test_relax_attribute_required();
    test_relax_field_rejected();
    test_unknown_sso_group();
    test_external_needs_provider();
    test_external_site_does_not_need_policy();
    test_external_requires_match_and_public_url();
    test_external_match_syntax();
    test_duplicate_site_id();
    test_duplicate_host();
    test_mixed_csv_namespace_rejected();
    test_bad_duration();
    test_bad_log_format();
    test_bad_identity_headers();
    test_unsupported_settings();
    test_missing_policy();
    test_missing_sites_dir();
    test_ticket_settings();
    test_bad_ticket_ttl();
    test_smtp_settings();
    test_smtp_requires_credentials_together();
    test_smtp_from_must_be_bare();
    test_email_otp_requires_smtp();
    test_manage_path_must_be_absolute();
    test_admin_listener_boundary();
    test_forwarding_and_cookie_scope();
    test_oauth_urls_require_https();
    test_empty_sites_dir();
    test_parse_error_location();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("config tests passed");
    return 0;
}
