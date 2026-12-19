# Security operations

This guide is for operators and security staff running SmartHTTPAuth in
production: key management, the proxy trust boundary, admin console hardening,
password and session policy, database least privilege, audit/alerting and
incident response. Deployment is in the [installation guide](installation.md);
routine work is in the [operations guide](operations.md).

SmartHTTPAuth is an authentication decision point. It does not proxy traffic,
terminate TLS or store business data. If it is bypassed, the consequence is
that **anyone can forge "logged in"**. This document therefore focuses on who
can make the service believe a given identity.

## 1. Trust boundary

| Component | Assumption |
|---|---|
| Reverse proxy (nginx/Traefik) | Fully trusted. It must overwrite, not append, client-supplied forwarding headers |
| Socket between proxy and service | Reachable only by the proxy and the service; mode `0660`, group controlled |
| Browser | Untrusted. Every cookie, form and callback parameter is attacker-controlled |
| OAuth provider | Trusted over TLS with explicit endpoint URLs; no OIDC discovery |
| System/user stores | Hold sessions, audit and MFA state; grant least privilege |
| Admin console (`127.0.0.1:9091`) | **Unauthenticated** by default; trusts whoever can reach loopback. A non-loopback listener requires a Bearer token |

Consequences:

- The client IP is the **last** value of `X-Forwarded-For` by default, which
  suits proxies that append (`$proxy_add_x_forwarded_for`). The examples
  overwrite the header with `proxy_set_header X-Forwarded-For $remote_addr;`.
  With a single value, `first` and `last` are identical; configure
  `[server] forwarded_for = "first" | "last"` to match the proxy. Set
  `trust_forwarded_headers = false` when the service is reachable directly.
- Site resolution uses the site's own listener, then `X-Auth-Site`, then
  `Host`. On a shared socket, `X-Auth-Site` must be written by the proxy, never
  supplied by the browser; a value that disagrees with `Host` is rejected.
- The cookie `Secure` attribute depends on `X-Forwarded-Proto: https`. Without
  that header, session cookies lose `Secure`.
- WebAuthn RP ID comes from the normalized `Host`; origin comes from
  `X-Forwarded-Proto` and `Host`. A proxy that rewrites `Host` breaks
  enrolment/login or binds credentials to the wrong domain. Never let clients
  control these headers.

## 2. Key inventory and rotation

All keys live under `<data_dir>`, are created on first use and have mode
`0600`. They are not configuration; do not put them in `/etc`, images or
repositories.

| File | Purpose | Rotation impact |
|---|---|---|
| `ticket.key` | HMAC-SHA256 ticket signatures | All issued tickets become invalid; nginx fetches new ones |
| `totp.key` | Seals TOTP secrets | Every TOTP enrolment is lost; users must re-enrol |
| `webauthn.key` | Seals 10-minute WebAuthn challenges | Invalidates in-flight registration/login challenges |
| `oauth.key` | Seals 10-minute OAuth state | Invalidates in-flight OAuth authorisations |

These are symmetric encryption/HMAC keys, not password hashes. Leaking one is
equivalent to being able to forge the corresponding flow.

### 2.1 Ticket key

```sh
# Back up the old key first, so you can roll back (old tickets become valid again)
sudo install -m 0600 -o smart-http-auth -g smart-http-auth \
    /var/lib/smart-http-auth/ticket.key /backup/ticket.key.old

# Generate a new key; without --force it refuses to overwrite
sudo -u smart-http-auth smart-http-auth key rotate-ticket --force \
    --config /etc/smart-http-auth/config.toml

sudo systemctl restart smart-http-auth   # make the process load the new key
```

Rotation invalidates all tickets but does not affect `auth_request` sessions.
Users on ticket mode are asked to re-authenticate on their next request (or
nginx fetches a fresh ticket).

### 2.2 The other three keys

There is no dedicated rotation command. Stop the service, move the file away
and start the service so it regenerates on demand:

```sh
sudo systemctl stop smart-http-auth
sudo mv /var/lib/smart-http-auth/totp.key /backup/totp.key.old
sudo systemctl start smart-http-auth
```

- Rotating `totp.key` invalidates every TOTP enrolment; users must re-enrol. If
  TOTP is the only factor that crosses the management-page threshold, users
  may be unable to reach `/auth/manage` to re-enrol; in that case an
  administrator has to relax the site's threshold policy for `manage_path`
  temporarily.
- Rotating `webauthn.key` / `oauth.key` only invalidates flows in progress
  (10 minutes), so it is safe at any time.

### 2.3 Lost keys

A lost key (disk failure, accidental deletion) cannot be recovered; rotate:

1. With a backup: restore it, and confirm the backup was not readable by
   unauthorised parties.
2. Without a backup: accept that all TOTP enrolments/tickets/in-flight
   challenges are gone and re-enrol.
3. If leakage is suspected: follow the incident procedure in section 9; do not
   just rotate the key.

## 3. Reverse proxy hardening

### 3.1 Headers to overwrite

```nginx
proxy_set_header Host              $host;
proxy_set_header X-Original-URI    $request_uri;
proxy_set_header X-Original-Method $request_method;
proxy_set_header Cookie            $http_cookie;
proxy_set_header X-Forwarded-For   $remote_addr;   # overwrite, not append
proxy_set_header X-Forwarded-Proto $scheme;
# On a shared socket, the proxy names the site:
proxy_set_header X-Auth-Site blog;
```

- Do not use `$proxy_add_x_forwarded_for`: it preserves client-supplied values.
- Do not pass through client-supplied `X-Auth-Site`, `X-Original-URI` or
  `X-Forwarded-Proto`; set them explicitly in the `location`.
- With a CDN/WAF in front, overwrite `X-Forwarded-For` only at the last hop,
  and make sure intermediate layers authenticate their source.

### 3.2 Expose only what is needed

Externally, only `/_auth` (internal subrequest) and `/auth/*` (login, MFA,
management, callbacks) should be reachable. Do not proxy business paths to this
service.

```nginx
location = /_auth { internal; ... }
location /auth/ {
    proxy_pass http://sha_backend;
}
```

`/auth/health` is a global health check with no sensitive data and may be
exposed to a load balancer. For the rest of `/auth/*` on the public internet,
at least enable TLS, rate limiting and access logs.

### 3.3 Socket permissions

- The service creates the Unix socket with mode `0660`, owned by the service
  user. Give nginx workers access through the group (join them to
  `smart-http-auth`, or enable `SupplementaryGroups=www-data` in the unit).
- The socket directory (default `/run/smart-http-auth`) must not be writable
  by other users, otherwise the socket can be replaced or squatted.
- On TCP listeners, bind only `127.0.0.1` or a firewalled internal address;
  never expose this service directly to the internet.

## 4. Admin console hardening

The console (`server.admin_listen`, default `127.0.0.1:9091`) offers sessions,
users, audit, metrics, config editing and reload. It is designed around
"whoever can reach loopback is trusted"; a non-loopback listener requires a
Bearer token (otherwise startup fails). Therefore:

1. **Prefer loopback only.** To expose it, set `admin_allow_remote = true` and a
   token of at least 16 characters (`admin_token`), and put TLS/a firewall in
   front. Without a token the service refuses to start instead of warning and
   continuing.
2. **Do not publish it to the internet or outside the container.** The Docker
   example publishes it only on host `127.0.0.1`.
3. Reach it remotely through an SSH tunnel instead of changing the bind
   address:

   ```sh
   ssh -L 9091:127.0.0.1:9091 ops@auth.example.com
   ```

4. Add a second layer with systemd `IPAddressAllow=localhost` (or a firewall).
5. In the default tokenless loopback mode, write operations require POST and
   an `Origin` matching `Host`; that only blocks cross-site forms in a local
   browser, it is not authentication.
6. Responses carry `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
   `Referrer-Policy: no-referrer` and a strict CSP. Do not strip these headers
   in the proxy.
7. Config saves validate, back up, write atomically and reload; a failed
   reload restores `.bak` and reloads it. Keys that move files or change
   listeners/DSNs are refused unless `admin_allow_sensitive_changes = true`.
   Anyone who can reach the console still has config-level power, so access
   control must happen at the network layer.
8. If you do not need the console, set `admin_listen = ""` and restart: config
   editing, metrics and the session page go away, and the CLI still works.

## 5. Password and hash policy

- New passwords use Argon2id (t=3, m=65536 KiB, p=4). `hash-password` produces
  a hash offline (password from stdin) for inline users or CSV/TXT:

  ```sh
  printf '%s\n' "$PW" | smart-http-auth hash-password
  ```

- Verification also accepts Argon2i/Argon2d, bcrypt (`$2a$`/`$2b$`/`$2y$`)
  and PBKDF2 (passlib and Django formats). SQL user stores automatically
  re-hash to current Argon2id parameters after a **successful login**;
  CSV/TXT/inline sources are read-only and keep the old hash.
- After migrating an old system, check `user list` and login logs to confirm
  active users have logged in at least once and were upgraded. Accounts that
  never log in keep legacy hashes; reset them with `user passwd` if needed.
- Minimum length comes from `[security] password_min_length` (default 8) with
  per-namespace overrides; there is no case/symbol complexity rule. Set a
  longer minimum according to your policy.
- `enumeration_protection = true` (default): unknown users still run a
  throwaway Argon2 verification, so timing and responses resemble a real
  failure; disabled accounts look like a wrong password while enabled. Turning
  it off speeds up logins but reveals whether an account exists.
- Never write plaintext passwords into config, CSV, images or logs. OAuth/SMTP
  secrets are stored as environment variable names; the values live in
  `secrets.env` (`0600`, root-only, read by systemd before privilege drop).

## 6. Sessions and cookies

- Cookie name: `sha_<sso_group>` (or the site namespace when ungrouped), with
  `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` on HTTPS requests, and
  `Domain` for shared groups.
- Sessions are server-side: the cookie holds only a random ID, and deleting the
  record invalidates it immediately (`auth_request` mode).
- Lifetimes: 12 h idle, 7 d absolute, 30 d remember-me by default; a site can
  override them in `[session]`, but the absolute deadline is fixed at issue
  time and never slides.
- Password changes do **not** revoke sessions automatically (neither the
  console nor CLI `user passwd`). Disabling a user revokes their sessions on
  the next check. To force "change password = log out":
  - have the user change it on `/auth/manage` with "log out other devices"; or
  - revoke sessions on the console / with `session revoke`;
  - disabling a user revokes all their sessions on the next check; for
    immediate effect, disable and trigger one request, or revoke each session.
- `ticket` mode is **stateless**: a ticket is valid until it expires, logout
  only clears the cookie, and password changes/disabling do not affect issued
  tickets. Paths needing immediate revocation must use `auth_request`.
- SSO is shared only within the same `sso_group`, and all sites in a group must
  belong to one namespace (checked at startup). Cross-registrable-domain SSO
  requires OAuth; never use `Domain=.com`-style settings.

## 7. Database least privilege

### 7.1 User stores (MySQL/PostgreSQL)

The service migrates the schema on startup (creates tables, adds columns), so
the account needs DDL rights inside that database/schema only; never grant
global or cross-database rights.

```sql
-- MySQL: scoped to this service's database
CREATE DATABASE smart_http_auth CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'sha'@'10.%' IDENTIFIED BY '...';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX
    ON smart_http_auth.* TO 'sha'@'10.%';
```

```sql
-- PostgreSQL: pre-create the schema and grant only on it
CREATE SCHEMA auth AUTHORIZATION sha;
GRANT USAGE, CREATE ON SCHEMA auth TO sha;
-- Tables are created by the service; revoke CREATE after migrating if desired
```

- The PostgreSQL `schema` must match `[A-Za-z_][A-Za-z0-9_]{0,62}`; schema
  names in the DSN are validated and quoted, never interpolated raw.
- Use `create_schema=1` only when the account really has `CREATE` on the
  database; pre-creating the schema and granting only on it is better.
- All queries use parameter binding; never concatenate user input into SQL.
  The same applies to operational scripts.
- Prefer `sslmode=require` for network links; keep plaintext passwords out of
  the DSN by using protected config or a credential manager.

### 7.2 System store

`[system]` holds sessions, audit and database rate-limit counters. For multiple
instances:

- point it at a shared MySQL/PostgreSQL with one database/schema per
  deployment;
- set `[security] rate_limit_backend = "database"` so limits apply across
  instances;
- use identical `ticket.key`, `totp.key`, `webauthn.key` and `oauth.key` on
  every instance;
- back up the system store as sensitive data: it contains sessions (useful for
  fixation/replay analysis) and audit.

SQLite stores are single-instance only. Restrict permissions to the service
user (`0700` directory, `0600` files) and do not place them in shared
directories or publicly readable backups.

## 8. Audit, logging and alerting

Audit goes to the system store; with `[audit] file` it is also appended as JSON
Lines. The default retention is 90 days, pruned by the 5-minute housekeeping
task.

Events to watch (audit strings):

- `login` / failures, `reverify` / failures, `step_up` / failures
- `mfa_enroll`, `mfa_unbind`, `mfa_recovery`, `password_change`,
  `password_reset_request`, `password_reset`
- `email_otp_send` (includes the recipient)
- Admin: `admin.config.save`, `admin.reload`, `admin.session.revoke`,
  `admin.user.create`, `admin.user.passwd`, `admin.user.reset_totp`,
  `admin.listen` (non-loopback bind)

Suggested alerts:

| Signal | Meaning | Suggested threshold |
|---|---|---|
| Repeated `login` failures from one IP | Brute force | 5 failures/15 min already return 429; sustained traffic means targeting |
| `rate_limited` metric climbing | Credential stuffing or misconfiguration | Alert on 10x baseline |
| Spike in `password_reset_request` | Mail bombing/enumeration attempts | Aggregate by site and IP |
| Non-loopback `admin.listen` | Console exposed | Alert immediately and revert to loopback |
| `admin.config.save` outside on-call hours | Unauthorised change | Confirm manually at once |
| `sessions_revoked` spike | Users disabled/bulk logout | Correlate with `admin.user.*` |
| Rising 5xx ratio | Database or key failure | Alert per SLO |

Access logs omit the query string to avoid leaking OAuth `code`/`state`, but
audit details can contain mailboxes, session IDs and targets; redact before
exporting. Metrics are process-local and reset on restart; aggregate across
instances at scrape time.

## 9. Incident response

### 9.1 Suspected account compromise

1. `user disable` immediately; `auth_request` sites reject and revoke sessions
   on the next request, ticket sites wait for expiry.
2. Revoke known sessions on the console or with `session revoke`.
3. Set a new password with `user passwd`.
4. `user reset-totp` clears TOTP; then have the user re-enrol TOTP, unbind and
   re-bind WebAuthn, and regenerate recovery codes on `/auth/manage`.
5. Trace the user's `login`, `step_up`, `password_change`, `mfa_*` and source
   IPs in the audit trail.
6. If ticket sites are affected, rotate `ticket.key` to invalidate all tickets.
7. Before re-enabling, confirm the attacker left no OAuth binding. The CLI only
   clears TOTP; recovery codes must be regenerated by the user on the
   self-service page.

### 9.2 Key disclosure (`ticket.key` / `totp.key` / `oauth.key` / `webauthn.key`)

1. Rotate the affected key immediately (section 2) and restart the service.
2. A leaked `ticket.key` allows forging arbitrary tickets: after rotation,
   confirm nginx njs has read the new key (the script picks it up by mtime;
   run `nginx -s reload` if needed).
3. A leaked `totp.key` allows decrypting TOTP secrets: rotate and force every
   user to re-enrol.
4. A leaked `oauth.key` only covers a 10-minute window, but rotate anyway and
   review callbacks for anomalies.
5. Find the disclosure path (backups, image layers, logs, accidental commits)
   and fix it before resuming.

### 9.3 Database breach or tampering

1. Cut network access to the database and preserve a snapshot for forensics.
2. Rotate database credentials, `ticket.key` and the other keys.
3. Check the `users` table for backdoor accounts (compare `user list` with
   audit), `sessions` for unknown rows, and whether `audit` was deleted.
4. If password hashes leaked, force a password reset for all users (current
   Argon2id parameters are strong, but evaluate against your policy).
5. Restore from a known-good backup and re-run `check-config`.

### 9.4 Host or container compromise

The service holds keys and session stores; host compromise means total
compromise:

1. Isolate the host and stop the service.
2. Rebuild from a known-good image/host; do not "clean" the original.
3. Rotate all four keys, database credentials, OAuth client secret and SMTP
   password.
4. Force all users to reset passwords and re-enrol MFA.
5. Review exported audit logs for every session and config change the attacker
   could have touched.

### 9.5 Proxy misconfiguration

If `X-Forwarded-For` is appended instead of overwritten, or clients can control
`X-Auth-Site`:

1. Fix the proxy config and reload.
2. Check whether rate limits were bypassed (many failures without 429).
3. Check for cross-site access (switching sites via `X-Auth-Site`).
4. Rotate sessions: disable and re-enable affected users, or rotate
   `ticket.key`.

## 10. Hardening checklist

Confirm before go-live:

- [ ] The service runs as a dedicated system user with `NoNewPrivileges`,
      `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` and similar unit
      hardening;
- [ ] `/etc/smart-http-auth` is `0750`, `secrets.env` is `0600`;
- [ ] `<data_dir>` is `0700`, the four keys are `0600`, and none live in the
      config directory or a repository;
- [ ] `admin_listen` is loopback or empty; remote access uses an SSH tunnel, or a non-loopback listener with `admin_token` behind TLS;
- [ ] The proxy overwrites `X-Forwarded-For`, `X-Forwarded-Proto`, `Host` and
      `X-Auth-Site`, and never passes client values through;
- [ ] Only `/_auth` and `/auth/*` are proxied; business traffic bypasses this
      service;
- [ ] TLS terminates at the proxy, HTTP redirects to HTTPS, cookies carry
      `Secure`;
- [ ] `password_min_length` matches policy and `enumeration_protection = true`;
- [ ] `rate_limit_backend = "database"` for multiple instances, or in-memory
      limiting is confirmed sufficient for a single instance;
- [ ] Database accounts have rights only on their own database/schema, and
      links use TLS;
- [ ] Audit is enabled and exported, with retention meeting compliance;
- [ ] Backups include config, system store, user stores and the four keys, and
      are encrypted;
- [ ] Drills completed: key rotation, session revocation, account disable,
      database restore;
- [ ] Ticket sites explicitly accept "revocation only at expiry"; sensitive
      paths use `auth_request`;
- [ ] Monitoring covers login failures, rate limiting, admin events and 5xx.

## 11. Related documents

- Installation and first deployment: [installation.md](installation.md)
- Routine operations, backup, upgrade, HA: [operations.md](operations.md)
- Threat model and full configuration: [design.md](design.md)
