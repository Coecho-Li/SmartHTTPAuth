# Operations guide

This guide covers daily operation, hot reload, user and session management,
logging and audit, backup/restore, upgrades and multi-instance deployment.
Installation is in the [installation guide](installation.md); security
procedures are in [security operations](security.md).

## 1. Files and directories

| Path | Purpose |
|---|---|
| `/etc/smart-http-auth/config.toml` | Main configuration |
| `/etc/smart-http-auth/sites.d/*.toml` | Site files; the directory must exist |
| `/etc/smart-http-auth/secrets.env` | systemd environment file (SMTP/OAuth secrets) |
| `<data_dir>/system.db` or `[system] dsn` | Sessions, audit, database rate limits |
| `<data_dir>/corp.db` etc. | SQLite user stores, when used |
| `<data_dir>/ticket.key` | Ticket signing key |
| `<data_dir>/totp.key` | Seals TOTP secrets |
| `<data_dir>/webauthn.key` | Seals WebAuthn challenge state |
| `<data_dir>/oauth.key` | Seals pending OAuth state |
| `<data_dir>/policy/<site>.json` | Policy snapshot exported to njs |
| `/run/smart-http-auth/auth.sock` | Socket used by the reverse proxy |

Keys are created with mode `0600`. Never let them appear in logs, config or a
repository.

## 2. Daily checks

```sh
systemctl status smart-http-auth
journalctl -u smart-http-auth -n 100 --no-pager
journalctl -u smart-http-auth -f

curl --unix-socket /run/smart-http-auth/auth.sock http://localhost/auth/health
curl -s http://127.0.0.1:9091/metrics
```

The admin console (default `127.0.0.1:9091`) offers overview, sessions, users,
audit, a config editor and `/metrics`. Without `admin_token` it only accepts
local connections, so reach it locally or through an SSH tunnel; a
non-loopback listener requires `admin_allow_remote = true` and `admin_token`
and otherwise refuses to start.

## 3. Configuration changes and hot reload

Hot reload covers sites, namespaces, `[points]`, `[session]`, `[security]`,
`[audit]`, `[smtp]`, `[oauth]` and `[system]` (the system store is opened and
swapped). It does **not** cover `server.listen`, `server.admin_listen` or a
site's `listen`; those need a process restart.

SQL user stores are live. CSV/TXT files are checked on every authentication by
mtime and size, so edits apply without a reload; if a reload fails to parse,
the previous data stays in use and the next authentication retries.

Three ways to apply changes:

1. Edit files and restart: most reliable, but interrupts in-flight requests.
2. Edit on the console's config page: it validates, writes atomically and
   reloads. If writing or reloading fails, the old config keeps running.
3. Validate manually, then call the reload endpoint:

```sh
sudo -u smart-http-auth smart-http-auth check-config \
    --config /etc/smart-http-auth/config.toml

curl -X POST http://127.0.0.1:9091/reload
```

Reload swaps the whole auth service object but keeps the listening sockets.
Sessions live in the system store and survive reloads. A failed reload leaves
the old service running and reports the reason.

## 4. Users and MFA

Every user command targets a SQL user store; CSV/TXT/inline are read-only:

```sh
# Create; the password is read from stdin
printf 'secret\n' | smart-http-auth user add -n corp -u alice -g staff -g ops

# Change the password (does not revoke sessions; see below)
printf 'new-secret\n' | smart-http-auth user passwd -n corp -u alice

# Mailbox (verified by default; --unverified keeps it unverified)
smart-http-auth user email -n corp -u alice --email alice@example.com

# Disable/enable: disabling revokes existing sessions on the next check
smart-http-auth user disable -n corp -u alice
smart-http-auth user enable  -n corp -u alice

# Remove TOTP (the user must re-enrol; recovery codes are only
# regenerated on /auth/manage)
smart-http-auth user reset-totp -n corp -u alice

# Inspect
smart-http-auth user list -n corp
```

`user import` copies users from another namespace (CSV/TXT can be a source):

```sh
smart-http-auth user import -n corp --from-namespace legacy
smart-http-auth user import -n corp --from-namespace legacy --force
```

Existing names are skipped by default; `--force` replaces password, groups,
mailbox and disabled state. bcrypt/PBKDF2 hashes can log in and are upgraded to
Argon2id after the first success; other unverifiable hashes produce a warning
per user. Import does not copy TOTP/WebAuthn credentials, sessions or audit
rows.

The self-service page `/auth/manage` supports password changes (with an
optional "log out other devices" checkbox), TOTP enrolment/unbinding, recovery
codes, WebAuthn, and OAuth factor binding on mixed sites.

## 5. Sessions

```sh
# Recent sessions (200 by default)
smart-http-auth session list --limit 50

# Force-revoke one session
smart-http-auth session revoke --session <id>
```

The console's session page does the same. Every 5 minutes the service prunes
expired session rows, rate-limit windows and audit rows older than
`[audit] retention`; a just-expired session can therefore still appear briefly.

Changing a password does **not** revoke sessions. Use the console or `session
revoke` as well. (When a user changes the password on `/auth/manage` with the
"log out other devices" box ticked, the current session is kept and the rest
are revoked.)

## 6. Logging and audit

- One log line per event on stderr; `server.log_format = "text"` (default) or
  `"json"`.
- Every response carries `X-Request-Id`; access logs include `request_id`,
  `method`, `path`, `status`, `duration_ms`, `ip`, `site`, `ns`, `user` when
  applicable.
- Audit goes to the system store; with `[audit] file` it is also appended as
  JSON Lines.
- Audit fields include time, site, namespace, user, event, outcome, IP and
  details; the default retention is 90 days (`[audit] retention`).

```toml
[audit]
retention = "90d"
file = "/var/log/smart-http-auth/audit.jsonl"
```

The service does not rotate the audit file. Use logrotate with
`copytruncate`, or rotate on restart:

```conf
/var/log/smart-http-auth/audit.jsonl {
    daily
    rotate 90
    compress
    missingok
    notifempty
    copytruncate
}
```

For long-term retention export the audit trail to an external log system; the
local file is a copy and the system store is authoritative.

## 7. Backup and restore

Back up:

1. `/etc/smart-http-auth/` (config, sites, `secrets.env`);
2. the system store (`system.db`, or the MySQL/PostgreSQL database/schema);
3. every SQL user store;
4. the four key files and `policy/` under `<data_dir>`.

Consistent snapshots:

```sh
# SQLite: online backup instead of copying a live file
sqlite3 /var/lib/smart-http-auth/system.db \
    ".backup '/backup/system.db'"
sqlite3 /var/lib/smart-http-auth/corp.db \
    ".backup '/backup/corp.db'"

# MySQL
mysqldump --single-transaction --routines \
    -u sha -p smart_http_auth > /backup/smart_http_auth.sql

# PostgreSQL: only this service's schema
pg_dump -Fc -U sha -d smart_http_auth -n auth > /backup/smart_http_auth.dump

# Config and keys
tar -C /etc -czf /backup/etc.tar.gz smart-http-auth
tar -C /var/lib -czf /backup/sha-data.tar.gz smart-http-auth
```

Restore order:

1. Stop the service.
2. Restore config, databases and keys; keep the owner `smart-http-auth` and key
   mode `0600`.
3. Run `check-config`.
4. Start and verify `/auth/health` and a login.

Restoring an old system store rolls back sessions, audit and rate-limit state;
restoring old keys makes issued tickets valid again if they have not expired.
Confirm that is intended before starting.

## 8. Upgrade and rollback

1. Back up (previous section).
2. Replace the binary.
3. Run `check-config` as the service user.
4. `systemctl restart smart-http-auth` (or `POST /reload` on the console).

Schema migrations run when a database is opened. If a newer version has
written the database, an older binary refuses to start instead of corrupting
data; rolling back therefore also requires restoring the pre-upgrade database
backup.

systemd hardening (`ProtectSystem=strict`, `ReadWritePaths`) survives upgrades;
if a new version needs another writable path, update the unit first.

## 9. Multiple instances and HA

Authentication state must be shared, otherwise sessions and rate limits differ
between instances:

```toml
[system]
driver = "postgres"
dsn = "postgres://sha:secret@db.example.com:5432/sha?schema=auth"

[security]
rate_limit_backend = "database"
```

Also required:

- point every user namespace at a shared database (local SQLite files cannot
  be shared across instances);
- give every instance the same `ticket.key`, `totp.key`, `webauthn.key` and
  `oauth.key`;
- the load balancer can be stateless; use `/auth/health` as the readiness
  probe;
- database rate limiting uses atomic counters in the system store and works
  across instances; `memory` is single-instance only.

Prometheus counters are process-local, so aggregate them at scrape time.
Common metrics:

- `smart_http_auth_authorize_allow_total` / `..._forbidden_total` /
  `..._login_required_total` / `..._rate_limited_total`
- `smart_http_auth_login_total` / `..._failed_total`
- `smart_http_auth_step_up_total` / `..._failed_total`
- `smart_http_auth_oauth_start_total` / `..._ok_total` / `..._failed_total`
- `smart_http_auth_sessions_created_total` / `..._revoked_total`
- `smart_http_auth_http_requests_total`, plus the `2xx/3xx/4xx/5xx` classes

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| Every request is 404 `unknown site` | Site `hosts` do not match the request Host; set `X-Auth-Site` on a shared socket or give the site its own `listen` |
| Login succeeds but pages still return 401 | The browser is not sending the cookie: check cookie domain, `Secure` (needs `X-Forwarded-Proto: https`) and whether the proxy forwards `Cookie` |
| 403 `acl denied` | Group mismatch or path threshold not met; inspect the `/auth/check` response and audit |
| 403 mentioning a threshold | The current factor score is too low; complete MFA or check `[points]` |
| 429 | Login rate limit hit; wait for the window or investigate brute force |
| Saved config has no effect | Read the reload error from the console; `listen`/`admin_listen` changes need a restart |
| Reload fails | The old service is still running; run `check-config` for the full error list |
| Database errors | Check the DSN, network and schema privileges; PostgreSQL schemas must exist or `create_schema=1` must be set |
| TOTP never matches | Check NTP; TOTP accepts a ±1 window of 30 seconds |
| OAuth callback `redirect_uri` mismatch | `server.public_url` must match the provider registration byte for byte |
| Ticket mode returns 401 | Check the njs version, whether `policy/<site>.json` was exported, and that nginx and the service share `ticket.key` |
| Admin console unreachable | Confirm `admin_listen` is non-empty; without a token only loopback connections are accepted, and a non-loopback listener requires `admin_token` and `admin_allow_remote` |

When debugging, start from `request_id` in `journalctl` and the audit trail,
then correlate proxy logs through `X-Request-Id`.
