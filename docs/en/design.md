# SmartHTTPAuth Design Document

- Version: 0.1 (draft)
- Date: 2026-12-13
- Status: design is aligned, implementation has not started
- License: GPL-3.0-or-later

---

## 0. English summary

SmartHTTPAuth is a forward-auth sidecar for nginx (`auth_request`) and
Traefik-style `forwardAuth`. It never proxies application traffic and never
acts as a tunnel. It supports three per-site authentication modes (`basic`,
`mixed`, `external_oauth`), typed user namespaces (`basic`, `mixed`,
`external`), path-based score thresholds, TOTP / WebAuthn / email MFA,
cookie-group SSO, and an optional zero-subrequest "ticket" enforcement mode
verified by nginx `njs`. The service only handles login, step-up, logout and
management pages; business requests are either checked with a lightweight
subrequest or verified by nginx itself.

---

## 1. Positioning

SmartHTTPAuth is a long-running authentication sidecar service:

- Listens on a Unix socket (dedicated per site or shared), optionally also on TCP.
- Called by nginx `auth_request` or Traefik `forwardAuth`, returning "allow / deny / redirect to login".
- Only proxied at locations such as `/_auth`, `/auth/*` and the site management pages.
- **Never proxies business pages, never acts as a tunnel, never reverse-proxies traffic.**
- Does not provide user registration, does not act as a general-purpose IdP, and does not provide a centralized multi-instance console.

## 2. Terminology

| Term | Meaning |
|---|---|
| site | A protected service, corresponding to one `sites.d/*.toml` |
| namespace | A set of user data and its storage; the type must match the site mode |
| mode | `basic` / `mixed` / `external_oauth`, exactly one per site |
| enforcement | `auth_request` (default) or `ticket` (zero subrequest) |
| factor | Password, TOTP, WebAuthn, email code, recovery code, bound OAuth |
| score | Numeric value accumulated after factors pass; used only by `mixed` mode |
| threshold | Minimum score required to access a path, configured per site |
| ticket | Signed cookie, verified by nginx itself in `ticket` mode |
| SSO group | A group of sites sharing cookies and login state |

## 3. Deployment

### 3.1 Listening

- Global socket: `unix:/run/smart-http-auth/auth.sock` (configurable).
- A site may declare a dedicated socket: `listen = "unix:/run/smart-http-auth/blog.sock"`.
  - When a dedicated socket is configured, the site identity is determined by the connection; no extra header is needed.
  - When it is not configured, the global socket is used, matching in the order `X-Auth-Site` → `Host` → default site.
- Optional TCP listening (containers / non-nginx scenarios).

### 3.2 nginx (auth_request mode)

```nginx
location = /_auth {
    internal;
    proxy_pass http://unix:/run/smart-http-auth/blog.sock:/_auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI     $request_uri;
    proxy_set_header X-Original-Method  $request_method;
    proxy_set_header Cookie             $http_cookie;
    proxy_set_header X-Auth-Site        blog;   # required on a shared socket
}

# login, OAuth callback, step-up, logout, management pages
location /auth/ {
    proxy_pass http://unix:/run/smart-http-auth/blog.sock;
    proxy_set_header X-Auth-Site blog;
}

location / {
    auth_request /_auth;
    # auth_request_set forwards identity headers (only when enabled per site)
    error_page 401 = @login;
}
```

### 3.3 nginx (ticket mode)

```nginx
js_import /etc/nginx/njs/smart-http-auth.js;

location / {
    set $sha_site blog;
    js_access smart_auth.access;
    # optional: copy ticket identity back into an upstream header
}
```

In ticket mode nginx verifies the signature and checks against `policy.json`; it does not call this service.

### 3.4 Admin side

- Separate TCP: `127.0.0.1:9091` by default.
- **No authentication** (per requirements); only local access is permitted. If exposed to the public internet through nginx, the risk is borne by the deployer.
- Provides configuration editing, user management, session management, binding management and audit viewing.
- An in-application "superuser" privilege, not system root.

### 3.5 High availability

- Multiple instances share a primary **MySQL/PostgreSQL** database; SQLite is single-node only.
- Sessions are stored in the primary database; the in-process LRU only accelerates access.
- Ticket mode requires every instance/nginx to share the same signing key file.

## 4. Sites and modes

### 4.1 Site configuration

`/etc/smart-http-auth/sites.d/blog.toml`:

```toml
id = "blog"
hosts = ["blog.example.com"]
listen = "unix:/run/smart-http-auth/blog.sock"   # optional
mode = "mixed"                                   # basic | mixed | external_oauth
namespace = "corp"
sso_group = "corp"                               # optional
enforcement = "auth_request"                     # auth_request | ticket
manage_path = "/_manage"                         # optional, site management page
methods = ["password", "totp", "webauthn", "email_otp", "recovery"]

[policy]
default = 10                                     # required

[[policy.paths]]
path = "/admin"
threshold = 15
allow_groups = ["admins"]

[["policy.paths::allow_relax"]]
path = "/public"
threshold = 0

[session]                                        # optional lifetime overrides
idle = "5m"
absolute = "1d"
remember = "7d"
slide_interval = "30s"
```

### 4.2 The three modes

| Mode | Identity source | Score | MFA | Typical use |
|---|---|---|---|---|
| `basic` | HTTP Basic | No | No | APIs, small intranet tools |
| `mixed` | Web form (password / bound OAuth) | Yes | Yes | Human-facing sites |
| `external_oauth` | The single external IdP | No | Handled by the IdP | Enterprise SSO |

The three modes are mutually exclusive; a site can choose only one.

## 5. Authentication flows

### 5.1 basic

1. The request carries `Authorization: Basic ...`; validate against the namespace users.
2. On success, create (or refresh) a session and return 200; an existing valid cookie is also accepted, so the browser is not prompted every time.
3. On failure, return 401 + `WWW-Authenticate: Basic realm="<site>"`.
4. Does not participate in scoring and does no MFA; path ACLs still apply.

### 5.2 mixed

1. `GET /auth/login?rd=<original address>` → username form.
2. Submit the username → method selection page (password / TOTP / WebAuthn / email code / recovery code / OAuth).
   - By default the page does not reveal whether the account exists (configurable).
3. Once any method succeeds, the session accumulates that method's score:
   - Password or a bound OAuth account can be used to **identify** the user;
   - TOTP / WebAuthn / email code / recovery code require an existing identity context.
4. After every success, check the threshold of the target path:
   - Reached → redirect back to `rd`;
   - Not reached → step-up page, keep adding factors;
   - The user has no available factors and the threshold is not reached → deny (403), but the session keeps the partial score so the user can visit low-threshold management pages to bind factors.
5. The login page may be same-origin with the site or on a unified auth domain; cookies and WebAuthn are handled per domain.

**Score**: the `points` for every method/provider must be configured explicitly; if missing, startup fails. There are no defaults.

**Threshold**: comes only from path rules (see section 6); the user table and groups store no thresholds.

### 5.3 external_oauth

1. An instance allows only one external provider.
2. Login → `/auth/oauth/start` → redirect to the provider → `/auth/oauth/callback` exchanges for a token and extracts
   claims such as `sub`, `email`, `email_verified`, `groups`.
3. Match against the site's `match` expression:
   - Pass → create a session and redirect back;
   - Fail → 403, write an audit entry.
4. There is no local user table; the session stores the external identity (the raw claim JSON). Path score thresholds do not apply; if an ACL is configured, it is evaluated against groups in the claims.

```toml
[server]
public_url = "https://auth.example.com"   # required, prefix of redirect_uri

[oauth.providers.corp]
issuer = "https://idp.example.com"                # informational only, no OIDC discovery
authorize_url = "https://idp.example.com/oauth/authorize"
token_url = "https://idp.example.com/oauth/token"
userinfo_url = "https://idp.example.com/oauth/userinfo"
client_id = "smart-http-auth"
client_secret_env = "SHA_OAUTH_CORP_SECRET"       # optional for public clients
scopes = ["basic", "profile", "email"]
claim_username = "username"                       # default: username
claim_groups = "groups"                           # default: groups

[namespaces.sso]
type = "external"
provider = "corp"
```

Site:

```toml
mode = "external_oauth"
namespace = "sso"
match = "email_verified && (groups.contains(\"staff\") || role == \"admin\")"
```

- The redirect URI is fixed to `<public_url>/auth/oauth/callback` and must be registered byte-for-byte on the provider side.
- PKCE S256 is mandatory; public clients store no secret, and confidential client secrets are read only from environment variables.
- Pending login state (site, state, verifier, return path, expiry time) lives in the AES-256-GCM sealed
  `sha_oauth` cookie, whose key is `data_dir/oauth.key` (0600), valid for 10 minutes; the callback also validates
  `state`, preventing CSRF and open redirects.
- `match` is a CEL subset: literals (`true`/`false`/`null`/numbers/strings/lists),
  `&&`, `||`, `!`, parentheses, `==`/`!=`, `<`/`<=`/`>`/`>=`, `in`, arithmetic
  `+`/`-`/`*`/`/`/`%`, the `?:` conditional, field access `claim.field`, indexing
  `list[i]`/`map["k"]`; the functions `size(x)` and `has(claim.path)`; the methods
  `contains`, `startsWith`, `endsWith`, `matches` (C++ `std::regex`, ECMAScript
  syntax) and `size()`; and the list macros `exists`, `all`,
  `exists_one`, `map` and `filter`. For example:
  `email_verified && groups.exists(g, g.startsWith("team-"))`.
  An absent claim is treated as null (comparisons are false except `== null`,
  and it is false in boolean position). Timestamps, durations, bytes, protobuf
  messages and custom functions from the full CEL language are not implemented.
  Syntax is validated at configuration load time.
- The service stores only claims, never access/refresh tokens; the provider-side session does not end because of a local logout.
- External sessions are likewise written to the server-side session table: logout and disabling (deleting the session from the admin console) take effect immediately; ticket mode is still bounded by ticket expiry.

### 5.4 Logout and recovery

- Logout: delete the session and clear the cookie; in ticket mode only the cookie is cleared, and the ticket remains valid in other browsers until it expires (see 8.4).
- Recovery channels: admin console, CLI, recovery codes, email one-time reset link.
- E-mail reset: `/auth/forgot` accepts a username or a verified address and answers the
  same way whether or not the account exists. The link looks like
  `/auth/reset?site=<site>&token=<random>`, is valid for ten minutes and works once.
  Only the SHA-256 hash of the token is stored; a successful reset deletes every
  session of the account and all other pending tokens, and a repeat submission
  inside 60 seconds keeps the link that is already in flight.
  It is available on `mixed` sites with `[smtp]` configured. The link base comes
  only from operator configuration: `server.public_url` when set, otherwise
  `https://<the site's first hosts entry>`. Request headers are never used, so a
  forged `X-Forwarded-Host` cannot point a token-bearing link at an attacker.
  An HTTP-only site must set `public_url` explicitly.
- Self-service account page `/auth/manage`: change password (with an optional "sign out other devices", unchecked by default), unbind TOTP,
  regenerate recovery codes. The page threshold follows the rule for that path (`manage_path`) in the site policy.
- Disabling a user immediately deletes all of that user's sessions.

### 5.5 Authentication methods enabled per site

```toml
methods = ["password", "totp", "webauthn", "email_otp", "recovery", "oauth:corp"]
```

- Only the listed methods appear on the login page; unlisted ones do not participate.
- `[points]` must configure a score for every method/provider that appears; if missing, startup fails.
- `basic` mode always uses HTTP Basic only and ignores `methods`.
- `external_oauth` mode ignores `methods` and `points`.
- Email codes require SMTP configuration; WebAuthn requires HTTPS and a matching site domain.

## 6. Paths and thresholds

### 6.1 Normalization

Before matching, the request path is processed as follows:

1. Take `X-Original-URI` / the request URI;
2. Discard `?query` and `#fragment` (the query is used only for site selection and the like);
3. Percent-decode; the result must be valid UTF-8, otherwise reject (reject `%00`, overlong encodings, surrogate pairs, out-of-range code points);
4. Collapse consecutive `/`;
5. Resolve `.` and `..`; reject escapes above the root;
6. Ensure the path starts with `/`;
7. Preserve a meaningful trailing `/` (`/a/` and `/a` are two distinct rules); the root path is always `/`.

`path` in policy files uses the same normalization rules, so `/admin` and `//admin` are treated as duplicates and cause startup to fail.

### 6.2 Matching and inheritance

- Longest prefix match; `/admin` matches `/admin`, `/admin/` and `/admin/x`, whereas `/admin/` matches only itself and deeper subpaths, not `/admin`.
- Both thresholds and ACLs use **field-level inheritance**: when a rule omits a field, look it up on the parent path; if the parent lacks it too, use `[policy] default`.
- ACL: `allow_groups` / `allow_users`; anyone not in the list gets an immediate 403, independent of the score. Usernames are compared case-insensitively, group names case-sensitively.
- An empty list means "explicitly unrestricted", which is distinct from "not configured".

### 6.3 Allowing relaxation

A rule whose threshold is below the parent's effective threshold must carry the attribute marker:

```toml
[["policy.paths::allow_relax"]]
path = "/public"
threshold = 0
```

- A TOML bare key cannot contain `:`, so quoting is required; in YAML write `"policy.paths::allow_relax":`.
- The attribute applies only to this rule and is not inherited downward.
- Below the parent value without the attribute → startup fails.

## 7. Namespaces and user sources

### 7.1 Types

| Type | Allowed storage | Contents |
|---|---|---|
| `basic` | SQLite / MySQL / PostgreSQL / CSV / TXT / single user in config | Password hash, email, groups, disabled flag |
| `mixed` | SQLite / MySQL / PostgreSQL | The above + TOTP/WebAuthn/recovery codes + OAuth bindings + sessions |
| `external` | Session storage | No local users, references the single provider |

- Site `mode` inconsistent with `namespace.type` → startup fails.
- Different types are mutually exclusive and cannot be shared; multiple sites may share the same type.
- CSV/TXT/single-user are for `basic` only; `mixed` must use SQL, so that MFA secrets never land in plaintext files.

### 7.2 Configuration

```toml
[namespaces.corp]
type = "mixed"
driver = "sqlite"          # sqlite | mysql | postgres
dsn = "/var/lib/smart-http-auth/corp.db"

[namespaces.legacy]
type = "basic"
driver = "csv"
path = "/etc/smart-http-auth/legacy.csv"
columns = { username = "login", password = "hash", groups = "roles", disabled = "off" }
```

- CSV column names are mappable; `groups` is separated by semicolons.
- TXT uses htpasswd style: `username:hash[:group1,group2]`.
- Single-user mode is `basic` only, with credentials written in the configuration.
- SQL namespaces support hot reloading of user data; CSV/TXT reload on mtime plus file size, so edits within the same timestamp tick are not missed.
- MySQL DSN: `mysql://user:password@host:3306/database`.
- PostgreSQL DSN: `postgres://user:password@host:5432/database?schema=auth&sslmode=require`.
  `schema` is first validated against `[A-Za-z_][A-Za-z0-9_]{0,62}` and then quoted, and is used as the connection's `search_path`;
  with `create_schema=1`, startup executes `CREATE SCHEMA IF NOT EXISTS`. All values are parameter-bound;
  the service never concatenates user input into SQL.

### 7.3 SMTP and email

```toml
[smtp]
host = "smtp.example.com"
port = 587
from = "auth@example.com"
starttls = true                     # STARTTLS is the default on port 587
username_env = "SHA_SMTP_USER"
password_env = "SHA_SMTP_PASSWORD"
```

- Only delivers `email_otp` verification codes; does not receive mail and does not handle bounces.
- With `starttls = true`, the TLS upgrade is enforced and the server certificate is validated; if the server does not offer STARTTLS, sending fails.
- Credentials are read only from environment variables; the configuration contains only the variable names.
- The email address is set by the administrator: `smart-http-auth user email -n corp -u alice --email alice@example.com`
  (marked verified by default; `--unverified` keeps it unverified).
- Verification codes are 6 digits, valid for 10 minutes, with at most 5 attempts; the resend interval is 60 seconds and at most 5 emails are sent per rate-limit window.
  Successful verification, expiry, or exhausting the attempts all delete the code.
- Delivery is synchronous (10-second timeouts for connecting and for reads/writes); when SMTP is unavailable the user immediately sees a failure notice,
  and no undelivered code is left behind.

### 7.4 Passwords

- Argon2id is the hash produced by default; Argon2i/Argon2d legacy hashes are also verified, as are bcrypt (`$2a$`/`$2b$`/`$2y$`) and PBKDF2 (passlib `$pbkdf2-sha256$`/`$pbkdf2-sha512$`, Django `pbkdf2_sha256$`/`pbkdf2_sha512$`). After a successful verification a SQL user store rehashes the legacy value to Argon2id with the current parameters; read-only CSV/TXT sources cannot be written back and keep using the legacy hash.
- Global default is 8 characters (`[security] password_min_length`), overridable per namespace; no complexity enforcement.
- Usernames are case-insensitive; display preserves the original form.

## 8. Sessions and SSO

### 8.1 Model

- Server-side sessions are the only implemented model: the cookie holds only a random ID, the session lives in the primary database, with an in-process LRU cache.
- The designed `stateless` / `hybrid` backends are not implemented; configuring them fails at startup instead of silently falling back to server-side sessions.
- Cookie: `sha_<site id>` by default (one cookie per site); `sha_<sso_group>`
  when an SSO group is declared, and `[session] cookie_scope = "namespace"`
  restores namespace-wide sharing. Attributes `HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`.
- A session is valid only for the site that issued it unless an explicit
  `sso_group` or `cookie_scope = "namespace"` enables sharing; the target site
  still re-evaluates its own thresholds.
- Upgrade note: sessions issued before the upgrade carry no site id; under the
  new default (`site` scope) they are treated as a mismatch and users sign in
  once more. Set `cookie_scope = "namespace"` temporarily to keep them.

### 8.2 Durations

- Defaults: 12 hours idle, 7 days absolute; "remember me" is 30 days idle/absolute.
- A site may override `idle`, `absolute`, `remember` and `slide_interval` in its
  own `[session]` table; unset fields inherit the global values, and `backend`
  is global only.
- Overrides apply to sessions created on that site: the absolute expiry is
  stored when the session is issued. Other sites in the same SSO group keep the
  lifetime chosen by the site that created the session.
- Sliding: `last_seen` is updated on each request, with database writes throttled to at most once per minute.
- The absolute cap prevents unbounded sliding.

### 8.3 SSO

- Sites share a cookie only when they declare the same `sso_group`; undeclared/empty means independent.
- Sites in the same group must belong to the same namespace, otherwise startup fails.
- The group domain is declared in the global configuration; the cookie carries the matching `Domain` attribute so it is shared across subdomains, and renewed ticket cookies preserve it:

```toml
[sso.corp]
domain = ".example.com"
```

- Cross-registrable-domain is not supported; cross-root-domain SSO is possible only through OAuth.

### 8.4 Revocation

- `auth_request`: deleting the session takes effect immediately.
- `ticket`: the ticket stays valid until it expires; logout only clears the cookie; password changes/disabling do not affect tickets already issued.
- Disabling or deleting a user still blocks new logins.

## 9. MFA

| Factor | Notes |
|---|---|
| TOTP | 6 digits / 30 seconds / ±1 window allowed; QR code + manual key |
| Recovery codes | 10 one-time codes, stored hashed, invalidated on use, regenerable |
| WebAuthn | Multiple credentials per user, each bound to its own `rp_id`; login matches against the current domain |
| Email code | 6 digits / 10 minutes; SMTP configuration; resend rate limiting |
| Password | Argon2id |

- Initial binding happens during login step-up, or is pre-provisioned by the admin console/CLI.
- WebAuthn registration asks for the password again; the RP ID comes from the request Host and the origin from `X-Forwarded-Proto` plus Host. The challenge state is sealed in the `sha_webauthn` cookie (`Path=/auth`, 10 minutes), so hot reload and multiple instances need no shared state. Only ES256 / RS256 / EdDSA are accepted, and a sign-counter regression is rejected.
- A mixed site's `oauth:<provider>` factor is bound from the management page; the callback adds the provider to the current session's score and never creates a new session. One external account can be bound to only one local user.
- The threshold of the self-service management page is the threshold of its own path, configured by the operator (it may be set low to allow binding factors).
- E-mail reset: one-time link, 10 minutes, single use; see 5.4 for the flow.

## 10. ticket mode (zero subrequest)

- Site `enforcement = "ticket"`; supports only `mixed` / `external_oauth`.
- After a successful login/step-up, issues an HMAC-SHA256 ticket cookie:

```
v1.<base64url(payload)>.<base64url(hmac)>
payload: { ns, uid, uname, groups, score, fexp, iat, exp, abs, mode, provider }
```

- Cookie: `<session cookie name>_t` (e.g. `sha_corp_t`), coexisting with the session cookie; `/_auth` pages still use the session.
- Generated by the program (at startup and after hot reload):
  - `/var/lib/smart-http-auth/ticket.key` (32 random bytes, 0600, must be shared for HA; the path can be overridden with `[ticket] key`);
  - `/var/lib/smart-http-auth/policy/<site>.json` (path thresholds, ACLs, identity header templates, `ttl` and `freshness`, in milliseconds).
- Main configuration:

```toml
[ticket]
key = "/var/lib/smart-http-auth/ticket.key"  # optional, defaults to data_dir/ticket.key
ttl = "15m"          # ticket lifetime; njs re-signs when less than half remains
freshness = "24h"    # factor freshness cap; step up again after it expires
```

- nginx `njs` (`contrib/njs/smart-http-auth.js`) on every request: verify the signature, check `exp`/`abs`/`fexp`,
  normalize the path, compare thresholds and ACLs; on success it writes variables such as `$sha_user` and allows the request.
- Sliding: njs re-signs a new ticket when less than half of the remaining time is left, sent as `Set-Cookie` by a header filter; renewal does not extend `abs`/`fexp`.
- Keys/policies are picked up automatically via file mtime, with no restart needed; changes to the mounted njs script still require `nginx -s reload`.
- Compatibility: njs >= 0.7.9 (Debian bookworm/trixie), with no engine-specific extensions; the script under `contrib/njs/test/` exercises verification, policy, renewal and path normalization with the `njs` CLI.
- **Known cost**: password changes/disabling/logout cannot immediately revoke tickets already issued; sites that need immediate revocation should use `auth_request`.

## 11. Admin console and CLI

### 11.1 Admin console

- Defaults to `127.0.0.1:9091`; a non-loopback listener requires
  `admin_allow_remote = true` and an `admin_token` (Bearer authentication).
- Features: user CRUD, password/TOTP reset, session viewing/kicking, OAuth bindings, audit viewing, raw configuration editing.
- Pages: overview (sites/active session count/reload), sessions (list/kick), users (add/delete/change password/disable/enable/reset TOTP),
  audit (last 200 entries), configuration (list the main configuration and `sites.d/*.toml`, raw editing).
- Mutating actions answer with 303 (PRG), so refreshing the result cannot
  repeat them; kicking a session, disabling a user and resetting TOTP ask for
  confirmation.
- Configuration editing: raw TOML → load and validate the whole set in a sandbox directory (including duplicate checks across sibling site files) → back up → atomic write (preserving permissions) →
  hot reload; a failed validation writes nothing, and if the reload fails the
  previous file is restored and reloaded so disk and runtime stay in sync. Only
  the main configuration and `sites.d/*.toml` may be edited; keys that move
  data/log files or change listeners/DSNs are refused unless
  `admin_allow_sensitive_changes = true`.
- Hot reload: replaces the running service (configuration, namespace connections; in-memory rate-limit counters are dropped with the old instance, database counters survive); sessions/audit in the system database are unaffected;
  changes to `listen` / `admin_listen` require a process restart.
- Security measures: without a token, only loopback peers and loopback `Host`
  names are accepted; a POST carrying an `Origin` header must match `Host`
  (blocking cross-site forms from a local browser), and responses set
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer` and a strict CSP.

### 11.2 CLI

```
smart-http-auth --config <file>          # start the service
smart-http-auth check-config             # validate only
smart-http-auth hash-password            # read a password from stdin, print an Argon2id hash
smart-http-auth init-db --namespace corp
smart-http-auth user add|passwd|email|disable|enable|list|reset-totp
smart-http-auth user import --namespace corp --from-namespace legacy [--force]
smart-http-auth session list [--limit N]
smart-http-auth session revoke --session <id>
smart-http-auth key rotate-ticket [--force]
smart-http-auth version
```

`user import` copies the users of `--from-namespace` into the target SQL namespace
(CSV/TXT/inline sources work too). Usernames that already exist are skipped by
default; `--force` overwrites the password, groups, mailbox and disabled flag.
Hashes are copied verbatim. Legacy bcrypt/PBKDF2 hashes can sign in and are
upgraded to Argon2id after the first successful login; any other hash that
cannot be verified is reported with a warning and those accounts must have
their password set again before they can sign in. The import never copies
TOTP/WebAuthn credentials, sessions or audit rows, and it never re-enables a
disabled account.

## 12. Security

- Open redirect prevention: `rd` must be a same-origin path or within the allowlist.
- CSRF: login, step-up, account and reset forms carry a random token compared with a same-site cookie (double submit); the login token is rotated after a successful sign-in.
- CSP, `X-Frame-Options`, `Referrer-Policy`; login, step-up, account and reset pages set `Cache-Control: no-store`.
- Constant-time comparison of signatures and hashes.
- Rate limiting: by default 5 failures per IP / 15-minute lockout; in-memory counting by default, switchable to the primary database.
- Audit: login success/failure, factor changes, bindings, sessions, configuration, administrative operations; retained 90 days by default.
- Secrets: OAuth/SMTP secrets are read from environment variables or files and never written to logs.
- Username enumeration: hidden by default; the per-user display method list is configurable.

## 13. Observability

- Logs: one line per event on stderr, text by default; `server.log_format = "json"` switches to JSON. Access lines carry `request_id`, `method`, `path` (without the query string, so OAuth codes/states never leak), `status`, `duration_ms`, `ip`, and `site`/`ns`/`user` when known; responses also carry `X-Request-Id`. 5xx responses log at `error`, 4xx at `warn`, everything else at `info`. Startup, shutdown and config reloads use the same logger.
- Metrics: the admin console serves `GET /metrics` on loopback as Prometheus text. It currently exposes `smart_http_auth_http_{2xx,3xx,4xx,5xx}_total`, `authorize_{allow,login_required,forbidden,rate_limited,bad_request}_total`, `login_total` / `login_failed_total`, `step_up_total` / `step_up_failed_total`, `oauth_{start,ok,failed}_total`, `sessions_{created,revoked}_total`, `sessions_active` and `uptime_seconds`.
- Audit is written to the system store; with `[audit] file` set, every entry is also appended as one JSON line (ts, event, outcome, user, site, IP, detail) for external collection.
- HA: point `[system]` at a shared MySQL/PostgreSQL server (sessions and audit live there) so several instances share login state; with `rate_limit_backend = "database"` the login counters live in the system store as well and are shared; the default in-memory mode is single-instance only. Ticket mode, WebAuthn challenges and OAuth state use symmetric keys under `data_dir`; every instance must receive the same `ticket.key` / `webauthn.key` / `oauth.key`, or tickets and callbacks issued by one instance will fail on another. SQLite, in-memory rate limiting and local keys are single-instance only. `/auth/health` is suitable as a readiness probe; the metric counters are process-local and reset on restart.

## 14. Errors and responses

| Status | Scenario |
|---|---|
| 200 | Allow; attaches identity headers per configuration |
| 401 | Basic failure, with `WWW-Authenticate` |
| 302 | Redirect to login / step-up; `Location` carries `rd` |
| 403 | ACL failure, external OAuth mismatch, policy denial |
| 400 | Invalid path, malformed request |
| 429 | Rate limited |
| 5xx | Internal error; fail closed |

Identity headers are **not** sent by default; sites may configure the header names and contents. Names must be RFC 7230 tokens, and substituted user/group values have control characters stripped to prevent header injection.

## 15. Configuration reference (summary)

```toml
[server]
listen = "unix:/run/smart-http-auth/auth.sock"
admin_listen = "127.0.0.1:9091"
log_format = "text"       # text | json

[system]
driver = "sqlite"         # sqlite | mysql | postgres
# dsn = "/var/lib/smart-http-auth/system.db"   # sqlite path or network DSN
# dsn = "postgres://sha:secret@srv-d4-sql:5432/sha?schema=auth"

[session]
backend = "server"        # only server for now; stateless/hybrid are unimplemented
idle = "12h"
absolute = "7d"
remember = "30d"

[security]
password_min_length = 8
enumeration_protection = true
rate_limit_backend = "memory"   # memory | database (database shares counters via the system store)
rate_limit_attempts = 5
rate_limit_window = "15m"

[audit]
retention = "90d"
# file = "/var/log/smart-http-auth/audit.jsonl"   # optional, JSON Lines

[points]
password = 5
totp = 5
webauthn = 10
email_otp = 3
recovery = 3

[smtp]
host = "smtp.example.com"
port = 587
from = "auth@example.com"

[oauth.providers.corp]
issuer = "https://idp.example.com"
authorize_url = "https://idp.example.com/oauth/authorize"
token_url = "https://idp.example.com/oauth/token"
userinfo_url = "https://idp.example.com/oauth/userinfo"
client_id = "..."
client_secret_env = "SHA_OAUTH_CORP_SECRET"
scopes = ["openid", "email", "profile"]
points = 8
mode = "factor"           # factor | identity
allow_auto_link = false   # unimplemented; bind explicitly from /auth/manage
```

## 16. Non-goals

- Does not proxy business traffic and does not act as a tunnel.
- Does not provide user registration.
- Does not do centralized multi-instance management.
- Does not implement an OAuth authorization server.
- Does not support cookie SSO across registrable domains.

## 17. TODO / to be confirmed

- `match` supports only a CEL subset; the full CEL language is not implemented.
- `session.backend` `stateless`/`hybrid` are not implemented; configuring them fails at startup.
- `allow_auto_link = true` is not implemented; OAuth accounts must be bound from `/auth/manage`, and configuring it fails at startup.
- The admin console is server-rendered without JavaScript; interaction details can be polished further.
- `user import` copies user records only; TOTP/WebAuthn credentials and sessions are not migrated, and Argon2 hashes are copied verbatim.
