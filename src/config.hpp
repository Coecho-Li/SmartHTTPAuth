// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "policy.hpp"

namespace sha::config {

enum class SiteMode { Basic, Mixed, ExternalOAuth };
enum class NamespaceType { Basic, Mixed, External };
enum class Enforcement { AuthRequest, Ticket };
enum class Store { Sqlite, Mysql, Postgres, Csv, Txt, Inline };
enum class ProviderMode { Factor, Identity };
enum class RateLimitBackend { Memory, Database };
enum class SessionBackend { Server, Stateless, Hybrid };
enum class LogFormat { Text, Json };
// How the client address is taken from X-Forwarded-For when several entries
// are present. Proxies that append (`$proxy_add_x_forwarded_for`) put the real
// client last; proxies that pass `$remote_addr` send a single entry, where both
// settings agree.
enum class ForwardedForMode { First, Last };
// Cookie sharing between sites of one namespace. `Site` keeps each site's
// login separate (the secure default); `Namespace` restores the historical
// behaviour where every site in a namespace shares one cookie.
enum class SessionCookieScope { Namespace, Site };
enum class WebAuthnUserVerification { Preferred, Required };

struct Config;

std::string_view to_string(SiteMode mode);
std::string_view to_string(NamespaceType type);
std::string_view to_string(Enforcement enforcement);
std::string_view to_string(Store store);

// Configuration problems are collected and reported together so that a
// single `check-config` run lists everything the operator has to fix.
class ConfigError : public std::runtime_error {
   public:
    explicit ConfigError(std::vector<std::string> messages);

    const std::vector<std::string>& messages() const noexcept { return messages_; }

   private:
    std::vector<std::string> messages_;
};

struct InlineUser {
    std::string username;
    std::string password_hash;
    std::vector<std::string> groups;
};

struct Namespace {
    std::string name;
    NamespaceType type = NamespaceType::Basic;
    Store store = Store::Sqlite;
    std::string dsn;                       // sqlite path, mysql/postgres DSN
    std::string path;                      // csv/txt file
    std::map<std::string, std::string> columns;  // csv column mapping
    std::optional<InlineUser> inline_user;
    int password_min_length = 8;
    std::string provider;                  // external namespaces only
};

struct IdentityHeader {
    std::string name;
    std::string value;  // template: {user} {groups} {score} {namespace} {mode}
};

struct SessionSettings {
    SessionBackend backend = SessionBackend::Server;
    std::chrono::seconds idle{std::chrono::hours(12)};
    std::chrono::seconds absolute{std::chrono::hours(24 * 7)};
    std::chrono::seconds remember{std::chrono::hours(24 * 30)};
    std::chrono::seconds slide_interval{std::chrono::seconds(60)};
    SessionCookieScope cookie_scope = SessionCookieScope::Site;
};

// Per-site lifetime overrides. Unset fields inherit the global [session]
// values; the site that creates a session decides its stored expiry.
struct SessionOverrides {
    std::optional<std::chrono::seconds> idle;
    std::optional<std::chrono::seconds> absolute;
    std::optional<std::chrono::seconds> remember;
    std::optional<std::chrono::seconds> slide_interval;
};

struct Site {
    std::string id;
    std::string source;  // file the site was loaded from
    std::vector<std::string> hosts;
    std::optional<std::string> listen;  // "unix:/path" or "tcp:host:port"
    SiteMode mode = SiteMode::Basic;
    std::string ns;
    std::optional<std::string> sso_group;
    Enforcement enforcement = Enforcement::AuthRequest;
    std::optional<std::string> manage_path;
    std::vector<std::string> methods;
    policy::Policy policy;
    std::vector<IdentityHeader> identity_headers;
    std::optional<std::string> match;  // CEL expression, external mode only
    std::optional<SessionOverrides> session;  // site-local lifetime overrides
};

// Merges the global [session] table with a site's [session] overrides.
SessionSettings effective_session(const Config& config, const Site& site);

struct Provider {
    std::string name;
    std::string issuer;  // informational / future OIDC discovery
    // Explicit endpoints: the service speaks plain OAuth 2.0 and does not
    // implement OpenID Connect discovery yet.
    std::string authorize_url;
    std::string token_url;
    std::string userinfo_url;
    std::string client_id;
    std::string client_secret_env;  // empty for public clients (PKCE only)
    std::vector<std::string> scopes;
    // Claim names. `sub` and `email`/`email_verified` are fixed because they
    // are part of the OAuth identity conventions the service relies on.
    std::string claim_username = "username";
    std::string claim_groups = "groups";
    // Testing only: accept self-signed TLS certificates from this provider.
    bool allow_insecure_tls = false;
    int points = -1;  // -1 means "not configured"
    ProviderMode mode = ProviderMode::Factor;
    bool auto_link = false;
};

struct SsoGroup {
    std::string name;
    std::string domain;
};

struct Smtp {
    std::string host;
    int port = 587;
    std::string from;
    bool starttls = true;
    std::string username_env;
    std::string password_env;
};

struct ServerSettings {
    std::string listen = "unix:/run/smart-http-auth/auth.sock";
    std::optional<std::string> admin_listen = std::string("127.0.0.1:9091");
    // The console has no login page. Binding it to anything but a loopback
    // address requires `admin_allow_remote` plus `admin_token`; the startup
    // check refuses the combination otherwise.
    bool admin_allow_remote = false;
    std::string admin_token;
    // The console may rewrite any key, including ones that change where files
    // are written (`audit.file`, `data_dir`, ...). That turns the console into
    // "write as the service user", so it is off unless an operator opts in.
    bool admin_allow_sensitive_changes = false;
    std::string data_dir = "/var/lib/smart-http-auth";
    // Absolute base URL users reach this service at. Needed for external OAuth
    // because the provider compares the redirect_uri byte for byte.
    std::string public_url;
    // stderr log encoding. Text is the readable default; json suits shippers.
    LogFormat log_format = LogFormat::Text;
    // Trust X-Forwarded-For/Proto/Host, X-Original-* and X-Auth-Site. Required
    // for the documented reverse-proxy deployment; set false only when the
    // service is reachable without a proxy in front of it.
    bool trust_forwarded_headers = true;
    ForwardedForMode forwarded_for = ForwardedForMode::Last;
    // Refuse authentication requests that arrive without X-Forwarded-For. A
    // unix socket otherwise reports every client as "unix", so one attacker
    // would share a rate-limit bucket with everyone else.
    bool require_forwarded_for = false;
};

// Where sessions, audit rows and database rate-limit counters live. The
// default keeps everything next to data_dir; a shared MySQL/PostgreSQL makes
// several instances agree on login state.
enum class SystemStoreDriver { Sqlite, Mysql, Postgres };

struct SystemSettings {
    SystemStoreDriver driver = SystemStoreDriver::Sqlite;
    // sqlite path or mysql/postgres DSN. Empty means data_dir/system.db.
    std::optional<std::string> dsn;
};

struct TicketSettings {
    // Signing key for ticket cookies. Defaults to <data_dir>/ticket.key.
    std::optional<std::string> key_path;
    // Lifetime of a freshly issued ticket; njs re-signs it while the user is
    // active. 票据有效期，nginx njs 会在临近到期时重签。
    std::chrono::seconds ttl{std::chrono::minutes(15)};
    // How long a factor (password, TOTP, ...) counts as fresh.
    std::chrono::seconds freshness{std::chrono::hours(24)};
};

struct SecuritySettings {
    int password_min_length = 8;
    bool enumeration_protection = true;
    RateLimitBackend rate_limit_backend = RateLimitBackend::Memory;
    int rate_limit_attempts = 5;
    std::chrono::seconds rate_limit_window{std::chrono::minutes(15)};
    // Also count failures per account, not only per client address. Stops
    // password spraying from many addresses, at the cost of letting an attacker
    // lock a known account out for one window.
    bool login_rate_limit_by_user = true;
    // Replacing an already enrolled second factor (TOTP, passkey, recovery
    // codes) requires a session that already satisfies the manage threshold.
    // Password-only re-enrolment is the classic MFA bypass; operators whose
    // users cannot reach the manage page can turn this off.
    bool rebind_requires_step_up = true;
    WebAuthnUserVerification webauthn_user_verification = WebAuthnUserVerification::Preferred;
};

struct AuditSettings {
    std::chrono::seconds retention{std::chrono::hours(24 * 90)};
    // Optional JSON-lines copy of the audit trail, written alongside the
    // system store. Empty means "database only".
    std::optional<std::string> file;
};

struct Config {
    std::string main_path;
    std::string sites_dir;  // resolved directory the site files came from
    ServerSettings server;
    SystemSettings system;
    SessionSettings session;
    SecuritySettings security;
    AuditSettings audit;
    TicketSettings ticket;
    std::optional<Smtp> smtp;
    std::map<std::string, Namespace> namespaces;
    std::map<std::string, Provider> providers;
    std::map<std::string, SsoGroup> sso_groups;
    std::map<std::string, int> points;
    std::vector<Site> sites;

    const Site* find_site(std::string_view id) const;
    const Namespace* find_namespace(std::string_view name) const;
};

// Loads the main config plus every site file in `<dir>/sites.d/`.
// Throws ConfigError listing all problems found.
Config load_config(const std::string& main_path);

// Same, but also accepts an explicit site directory (used by tests).
Config load_config(const std::string& main_path, const std::string& sites_dir);

}  // namespace sha::config
