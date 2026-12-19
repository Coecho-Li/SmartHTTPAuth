# SmartHTTPAuth Architecture

- Version: 0.1 (draft)
- Date: 2026-12-13
- Corresponding design: `../../docs/design.md`
- License: GPL-3.0-or-later

---

## 1. Overview

```
                 ┌──────────────────────────────┐
  nginx / Traefik│  auth_request / forwardAuth  │
                 └──────────────┬───────────────┘
                                │ Unix socket
                 ┌──────────────▼───────────────┐
                 │        SmartHTTPAuth         │
                 │  router / site matcher       │
                 │  policy engine               │
                 │  login & MFA flows           │
                 │  session store               │
                 │  user namespaces             │
                 │  ticket issuer (optional)    │
                 └───────┬──────────────┬───────┘
                         │              │
                 ┌───────▼──────┐ ┌─────▼────────┐
                 │ user DBs     │ │ system DB    │
                 │ sqlite/mysql │ │ sessions     │
                 │ /pg          │ │ audit        │
                 │ CSV/TXT      │ │ rate limits  │
                 └──────────────┘ └──────────────┘
```

- Application pages never pass through this service.
- The admin endpoint is a separate TCP listener, local-only by default.
- In ticket mode, nginx `njs` reads the files produced by this service and verifies them on its own.

## 2. Module Breakdown

| Module | Responsibility |
|---|---|
| `app` | Startup, configuration loading, socket lifecycle, signals, graceful shutdown |
| `config` | TOML/YAML parsing, validation, environment variable substitution, hot reload |
| `http` | Beast server, routing, static assets, template rendering |
| `site` | Site registration and identification (socket / header / host) |
| `policy` | Path normalization, longest prefix matching, threshold and ACL resolution |
| `auth` | basic / mixed / external flows and the login state machine |
| `session` | Session storage, Cookie, sliding expiration, LRU, revocation |
| `users` | Namespace abstraction, SQL/CSV/TXT/single-user implementations |
| `factors` | Password, TOTP, WebAuthn, email code, recovery codes |
| `oauth` | OAuth2/OIDC client, state/PKCE, claim extraction |
| `cel` | CEL subset lexer/parser/evaluator |
| `ticket` | Ticket issuance, keys, `policy.json` export |
| `admin` | Admin HTTP service, configuration editing, user/session operations |
| `cli` | Command-line subcommands |
| `db` | SOCI wrapper, migrations, connection pool |
| `audit` / `metrics` / `logging` | Audit, metrics, structured logging |
| `i18n` | Chinese and English templates and strings |
| `crypto` | Argon2id hashing, bcrypt/PBKDF2 verification, HMAC, random numbers, constant-time comparison |

## 3. Process and Concurrency

- Main thread: configuration loading, signal handling.
- I/O: Boost.Asio `io_context`, by default `min(4, hardware_concurrency)` threads; single-threaded automatically on 1-core environments.
- Database: synchronous calls; SQLite is local and microsecond-scale; MySQL/PG use a small connection pool (default 4).
- Slow operations (SMTP delivery, OAuth token exchange) must leave the I/O threads and use a worker pool, so they never block authentication.
- Graceful shutdown: stop accepting new connections, wait for in-flight requests, exit after the timeout.

## 4. Request Flows

### 4.1 auth_request

```
nginx --(subrequest)--> /_auth
  1. Identify site (socket / X-Auth-Site / Host)
  2. Read Cookie, look up session (LRU → system DB)
  3. Validate: missing/expired/disabled → 401 or 302
  4. Normalize X-Original-URI
  5. Path policy: threshold, ACL, freshness window
  6. Pass: 200 + optional identity headers
     below threshold: 302 /auth/step-up?rd=...
     ACL denied: 403
```

### 4.2 Page Flows

```
GET  /auth/login          username form
POST /auth/login          record login context (signed short-lived Cookie)
GET  /auth/methods        method selection (optional, or merged into the login page)
POST /auth/password       verify password
POST /auth/totp           verify TOTP
POST /auth/webauthn/*     registration/verification
POST /auth/email/send     send verification code
POST /auth/email/verify   verify verification code
POST /auth/recovery       recovery code
GET  /auth/oauth/:id      redirect to provider
GET  /auth/callback/:id   callback, exchange token, create session
GET  /auth/step-up        step up factors
GET  /auth/manage         site self-service page (path threshold configured by the operator)
GET  /auth/logout         confirmation page (POST with a CSRF token signs out)
POST /auth/logout         delete session, clear Cookie
```

### 4.3 external OAuth

```
GET /auth/login → 302 provider
callback → exchange token → extract claims → CEL evaluation
  true  → create session → 302 rd
  false → 403 (write audit)
```

### 4.4 ticket

```
login/step-up success
  → program issues the HMAC ticket Cookie
  → program writes policy/<site>.json (on SIGHUP/change)

subsequent requests
  nginx njs:
    verify signature → expiry/absolute cap → path normalization → threshold/ACL/freshness
    → 200 allow (re-sign when less than half of the lifetime remains)
    → 302 login/step-up
```

## 5. Site Identification

Priority order:

1. The per-site socket the connection arrived on (most reliable);
2. The `X-Auth-Site` header;
3. `Host` matched against the site's `hosts`;
4. The global default site (if configured).

Conflict (the same Host maps to multiple sites with no additional identifier) → 400 and log the error.

## 6. Data Model

### 6.1 Database Layout

- **User database** (one per SQL namespace): users, groups, MFA, OAuth bindings, reset tokens.
- **System database** (one global, SQLite/MySQL/PG): sessions, audit, rate-limit counters.
- CSV/TXT/single-user namespaces have no user database; they only use the system database for sessions and audit.

### 6.2 User Database Tables

```sql
users(
  id                TEXT PRIMARY KEY,
  username          TEXT NOT NULL,
  username_lower    TEXT NOT NULL UNIQUE,
  password_hash     TEXT NOT NULL,
  email             TEXT,
  email_verified    INTEGER NOT NULL DEFAULT 0,
  disabled          INTEGER NOT NULL DEFAULT 0,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  password_changed_at INTEGER
)

user_groups(
  user_id           TEXT NOT NULL,
  group_name        TEXT NOT NULL,
  PRIMARY KEY (user_id, group_name)
)

totp(
  user_id           TEXT PRIMARY KEY,
  secret_enc        TEXT NOT NULL,
  digits            INTEGER NOT NULL DEFAULT 6,
  period            INTEGER NOT NULL DEFAULT 30,
  confirmed_at      INTEGER,
  last_step         INTEGER
)

webauthn_credentials(
  id                TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL,
  rp_id             TEXT NOT NULL,
  credential_id     TEXT NOT NULL,       -- base64url
  public_key        TEXT NOT NULL,       -- base64url COSE
  sign_count        INTEGER NOT NULL,
  transports        TEXT,
  aaguid            TEXT,
  label             TEXT,
  created_at        INTEGER NOT NULL,
  last_used_at      INTEGER
)

recovery_codes(
  user_id           TEXT NOT NULL,
  code_hash         TEXT NOT NULL,
  used_at           INTEGER,
  PRIMARY KEY (user_id, code_hash)
)

oauth_identities(
  id                TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL,
  provider          TEXT NOT NULL,
  subject           TEXT NOT NULL,
  email             TEXT,
  linked_at         INTEGER NOT NULL,
  auto_linked       INTEGER NOT NULL DEFAULT 0,
  UNIQUE (provider, subject)
)

reset_tokens(
  token_hash        TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL,
  expires_at        INTEGER NOT NULL,
  used_at           INTEGER,
  created_at        INTEGER NOT NULL
)

email_otp(
  user_id           TEXT PRIMARY KEY,
  code_hash         TEXT NOT NULL,
  expires_at        INTEGER NOT NULL,
  attempts          INTEGER NOT NULL DEFAULT 0,
  created_at        INTEGER NOT NULL
)

meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)   -- schema_version
```

### 6.3 System Database Tables

```sql
sessions(
  id                TEXT PRIMARY KEY,
  user_id           TEXT,                 -- may be empty in external mode
  namespace         TEXT NOT NULL,
  site              TEXT,
  mode              TEXT NOT NULL,
  score             INTEGER NOT NULL DEFAULT 0,
  factors           TEXT,                 -- JSON: {"password": ts, "totp": ts}
  external_identity TEXT,                 -- JSON (external mode)
  auth_time         INTEGER NOT NULL,
  created_at        INTEGER NOT NULL,
  last_seen         INTEGER NOT NULL,
  absolute_exp      INTEGER NOT NULL,
  ip                TEXT,
  user_agent        TEXT,
  revoked           INTEGER NOT NULL DEFAULT 0
)

audit_log(
  id                TEXT PRIMARY KEY,
  ts                INTEGER NOT NULL,
  site              TEXT,
  namespace         TEXT,
  user_id           TEXT,
  username          TEXT,
  event             TEXT NOT NULL,
  outcome           TEXT NOT NULL,
  ip                TEXT,
  detail            TEXT
)

rate_limits(
  key               TEXT PRIMARY KEY,     -- ip:... or user:...
  window_start      INTEGER NOT NULL,
  count             INTEGER NOT NULL
)
```

- All times are Unix milliseconds (INTEGER).
- JSON is stored as TEXT, so there is no dependency on database JSON types.
- Indexes: `users.username_lower`, `sessions.absolute_exp`, `sessions.user_id`, `audit_log.ts`.
- Migrations run in order according to `meta.schema_version`; each database migrates independently.

### 6.4 CSV / TXT / Single User

- CSV: column names are mappable; `username` and `password` are required; `email`, `groups` and `disabled` are optional.
- TXT: `username:hash[:group1,group2]`, lines starting with `#` are comments.
- Single user: `username` and `password_hash` in the configuration, `basic` only.
- Reload when the file mtime changes; if parsing fails, keep the old data and raise a warning.

## 7. Policy Engine

### 7.1 Normalization

```
input: X-Original-URI or request target
1. Truncate at '?' and '#'
2. Percent-decode
3. Validate UTF-8 (reject overlong encodings, surrogate pairs, out-of-range code points)
4. Collapse '//'
5. Resolve '.' and '..'
6. Ensure it starts with '/'
7. Preserve a meaningful trailing '/' (root is always '/')
8. Reject NUL and out-of-range values
```

Implementation: `src/policy.cpp`; rule paths and request paths share the same function, so `/admin` and `//admin` are detected as duplicates at startup.

### 7.2 Matching

- Rules are matched by descending path length / prefix tree.
- Field-level inheritance: `threshold`, `allow_groups` and `allow_users` are each resolved separately upward.
- `allow_relax` attribute: only permits this rule to go below the parent's effective threshold; it is not inherited.
- Validation: a rule without `allow_relax` that goes below the parent value → startup failure.

### 7.3 ACL

- `allow_groups` and `allow_users` are both optional; an empty list means explicitly unrestricted.
- Group source: `basic`/`mixed` take the user's groups; `external` takes the groups from the claims.
- Group name comparison is case-sensitive; username comparison is case-insensitive (consistent with the account rules).
- Not allowed → 403.

### 7.4 Points

- Every enabled factor/provider under `[points]` must be configured explicitly.
- Startup validation: enabled but missing points → failure.
- mixed mode: `score = sum(points of the completed factors)`.
- Freshness: a per-site configuration window; factors past their window either contribute no points or must be re-verified.

## 8. Sessions

### 8.1 Cookie

- Name: `sha_<site id>` by default (one cookie per site); `sha_<sso_group>`
  when an SSO group is declared. `[session] cookie_scope = "namespace"`
  restores namespace-wide sharing.
- Value: base64url of a 32-byte random ID; it carries no identity information (except in ticket mode).
- Attributes: `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`; `Domain` is added under SSO.
- Expiration: decided server-side; the Cookie `Max-Age` is set to the absolute cap.

### 8.2 Sliding Expiration

- On every authentication: `now - last_seen > idle` → invalid.
- Update `last_seen` at most once every 60 seconds, to reduce write amplification.
- `now > absolute_exp` → invalid.
- Remember me: use a longer idle/absolute.

### 8.3 Cache

- In-process LRU: session ID → session snapshot, TTL 30 seconds.
- Revocation/disable actively invalidates the local entry; multiple instances rely on database consistency (delay ≤ TTL).

### 8.4 ticket Mode

- Sessions are still persisted (for admin views and login-state checks), but nginx does not query the database.
- The ticket payload carries `score`, `fexp` (earliest factor expiration time) and `abs`.
- When njs re-signs, it refreshes `iat/exp` and keeps `abs`.

## 9. Ticket Details

### 9.1 Ticket Format

```
v1.<base64url(payload_json)>.<base64url(hmac_sha256)>
payload:
{
  "ns": "corp",
  "uid": "...",
  "uname": "alice",
  "groups": ["admins"],
  "score": 15,
  "fexp": 1790000000000,
  "iat": 1789990000000,
  "exp": 1789993600000,
  "abs": 1790594800000,
  "mode": "mixed",
  "provider": null
}
```

- The HMAC covers `v1.<payload>`.
- Comparison is constant-time.
- Serialization keeps field order stable (njs only verifies the signature; it need not parse the payload).

### 9.2 Files

| File | Permissions | Description |
|---|---|---|
| `/var/lib/smart-http-auth/ticket.key` | 0600 | HMAC key, shared across HA nodes |
| `/var/lib/smart-http-auth/policy/<site>.json` | 0644 | Path thresholds, ACLs, site ID |
| `/etc/nginx/njs/smart-http-auth.js` | 0644 | Installed at deployment time |

`policy.json` structure:

```json
{
  "site": "blog",
  "default": 10,
  "freshness_ms": 43200000,
  "cookie": "sha_corp",
  "paths": [
    {"path": "/admin", "threshold": 15, "groups": ["admins"], "users": []},
    {"path": "/public", "threshold": 0, "groups": [], "users": []}
  ]
}
```

### 9.3 njs Script Responsibilities

1. Select the policy file using the `sha_site` variable (loaded at startup, reloaded after changes).
2. Read the Cookie and split the ticket.
3. Verify the HMAC, `exp`, `abs`.
4. Normalize `$request_uri` (identical to the C++ side).
5. Longest-prefix match, apply ACL, threshold, `fexp`.
6. On success: optionally set identity headers; re-sign `Set-Cookie` when less than half remains.
7. On failure: no ticket → 302 to login; insufficient score → 302 step-up; ACL → 403.

### 9.4 Limitations

- Password changes/disable/logout cannot immediately revoke already issued tickets.
- Policy/key changes require `nginx -s reload`.
- `basic` mode does not support tickets.

## 10. CEL Subset

### 10.1 Grammar

```
expr    := or
or      := and ( "||" and )*
and     := unary ( "&&" unary )*
unary   := "!" unary | primary
primary := literal | ident | "(" expr ")" | list | member
member  := primary ( "." ident | "[" expr "]" )*
literal := string | integer | "true" | "false"
list    := "[" ( expr ( "," expr )* )? "]"
```

### 10.2 Operators and Functions

- Comparison: `== != < <= > >=`
- Set membership: `in`
- Strings: `matches` (regex), `startsWith`, `endsWith`, `contains`
- Logic: `&& || !`

### 10.3 Context

| Variable | Type | Description |
|---|---|---|
| `sub` | string | OIDC subject |
| `email` | string | Email |
| `email_verified` | bool | Whether the email is verified |
| `groups` | list<string> | Groups/roles |
| `provider` | string | Provider name |
| `issuer` | string | issuer |
| `claims` | map | Raw claims |

### 10.4 Failure Policy

- Syntax error: rejected when the configuration is loaded/saved.
- Evaluation error, unknown field: **deny access**, write an audit entry.
- No macros, protobuf or custom functions are introduced.

## 11. Configuration and Hot Reload

- Main configuration + `sites.d/*` + `namespaces` + `oauth.providers`.
- TOML and YAML are supported (selected by extension); TOML by default.
- Environment variables: `${VAR}` and `$VAR` (string values only).
- SIGHUP:
  1. Re-parse the whole configuration;
  2. Validate (mode/namespace, points, paths, SSO, ticket restrictions);
  3. On failure: keep the old configuration, log the error and keep serving;
  4. On success: switch atomically, add/remove sockets, rebuild policy caches, export ticket files.

## 12. Admin

- Separate `io_context`, listening on `admin_listen`.
- No authentication; local connections only; print a warning at startup if bound to a non-loopback address.
- Pages: overview, users, sessions, OAuth bindings, audit, configuration.
- Configuration editing:
  1. Read the original text;
  2. Validate the draft;
  3. Write `<file>.tmp`, `fsync`, `rename`;
  4. Back up the old file (timestamped);
  5. Trigger hot reload;
  6. On failure nothing is written to disk.
- Every operation is audited, including the operator's IP.

## 13. Error Codes and Logging

Internal results:

| Code | Meaning |
|---|---|
| `ok` | Allowed |
| `no_session` | No session |
| `expired` | Expired |
| `revoked` | Revoked |
| `score` | Insufficient score |
| `acl` | ACL denial |
| `rate_limited` | Rate limited |
| `denied` | Denied by policy |
| `bad_request` | Invalid request |
| `internal` | Internal error |

Log fields: `ts`, `level`, `site`, `namespace`, `user`, `ip`, `request_id`, `event`, `outcome`, `detail`.

Audit events: `login.success`, `login.failure`, `factor.add`, `factor.remove`, `oauth.link`, `oauth.unlink`, `session.revoke`, `user.create`, `user.disable`, `config.update`, `admin.access`.

## 14. Build and Test

See `../../dev-docs/build-and-test.md`. Key points:

- Do not build locally; push a `dev-*` branch and let GitHub Actions build.
- Tests run in a 1-core / 512 MB `debian:trixie` container.
- Containers are kept, not destroyed, so they can be inspected.

## 15. Open Items

1. Database test accounts (pending).
2. Minimum njs version and distribution compatibility.
3. Admin frontend implementation (server-side templates or a lightweight SPA).
4. English documentation.
5. CI secrets and artifact publishing strategy.
