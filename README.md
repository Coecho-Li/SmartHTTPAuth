# SmartHTTPAuth

Forward-auth sidecar for nginx (`auth_request`) and Traefik-style
`forwardAuth`. It authenticates users and then gets out of the way: it never
proxies application traffic.

- Three per-site modes: `basic`, `mixed` (password + MFA), `external_oauth`
- Typed user namespaces: SQLite / MySQL / PostgreSQL, CSV/TXT, single user
- Path-based score thresholds, TOTP, WebAuthn, email OTP, recovery codes
- Cookie-group SSO; optional zero-subrequest ticket mode verified by nginx njs
  ([`contrib/njs/smart-http-auth.js`](contrib/njs/smart-http-auth.js),
  [`examples/nginx/ticket.conf`](examples/nginx/ticket.conf))
- GPL-3.0-or-later

**Status: early implementation.** Working today: CLI surface (`check-config`,
`run`, `hash-password`, `init-db`, `user add|passwd|email|list|disable|enable|reset-totp|import`, `session list|revoke`, `key rotate-ticket`), path
policy engine (normalization, prefix matching, inheritance, `::allow_relax`,
ACL), TOML config loading with startup validation, example configs, Argon2id
password hashing with verification of legacy bcrypt/PBKDF2 hashes,
SQLite/MySQL user stores with CSV/TXT/inline sources,
server-side sessions with sliding expiry and remember-me, the HTTP listener
(`/_auth` validation, `/auth/login`, `/auth/logout`, `/auth/health`, Basic
credentials for `basic` sites, identity headers), TOTP step-up (enrollment with
a password re-check, replay protection, recovery codes), e-mail one-time codes
(`email_otp` over SMTP with a 60 second resend cooldown and five attempts) and a
self-service
account page (`/auth/manage`: password change with optional logout of other
devices, TOTP unbinding), password reset by one-time e-mail link
(`/auth/forgot`, `/auth/reset`), and ticket mode (HMAC-SHA256 ticket cookies with
sliding renewal, exported `policy/<site>.json` snapshots and the nginx njs
helper in `contrib/njs/smart-http-auth.js`), and `external_oauth` sites
(authorization-code flow with mandatory PKCE S256, provider claim mapping and a
CEL-subset `match` expression), WebAuthn passkeys (registration with a password
re-check, sign-counter checks and a stateless sealed challenge), OAuth accounts
as a second factor inside mixed sites, Prometheus metrics on the loopback
admin console, and structured stderr logs (text or JSON, per-request
`X-Request-Id`, optional JSON-lines audit file). PostgreSQL user and system
stores share the same
schema handling as SQLite and MySQL (`schema=` DSN option, parameter binding
only). Hot reload swaps the live service without
rebinding sockets, and the loopback admin console (`admin_listen`) covers
sessions, users, audit, metrics and a validated raw-config editor. Remaining:
the full CEL language and stateless/hybrid session backends.

## Documentation

Chinese documents are the primary source; English translations live under
`docs/en/`.

- [Installation](docs/installation.md) ([English](docs/en/installation.md))
- [Operations](docs/operations.md) ([English](docs/en/operations.md))
- [Security operations](docs/security.md) ([English](docs/en/security.md))
- [Design](docs/design.md) ([English](docs/en/design.md))
- [Architecture](dev-docs/architecture.md) ([English](docs/en/architecture.md))
- [Decisions](dev-docs/decisions.md) ([English](docs/en/decisions.md))
- [Build and test rules](dev-docs/build-and-test.md) ([English](docs/en/build-and-test.md))
- [Deployment](deploy/README.md) ([English](deploy/README.en.md))

## Building

**Never build on the local machine.** Compilation happens in GitHub Actions
only; a local build can exhaust memory and freeze the host.

Push a `dev-*` branch and watch CI:

```sh
gh run list --limit 5
gh run watch <run-id>
```

Download artifacts:

```sh
gh run download <run-id> -n smart-http-auth-debian-trixie
```

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds
`.deb`, source and raw binaries for amd64 and arm64 in `debian:trixie`,
assembles the repo-import tarball plus `sha256sums.txt`, and publishes them
as a GitHub release. `scripts/make-release.sh` and `scripts/make-repo-tar.sh`
can also be run by hand inside a trixie container. The Debian version in
`debian/changelog` must match `project(... VERSION ...)` in `CMakeLists.txt`;
the release script refuses to build otherwise.

## Testing

Tests run in a 1 CPU / 512 MB `debian:trixie` container that must not be
removed:

```sh
docker run -d --name sha-test \
  --cpus=1 --memory=512m --memory-swap=512m --pids-limit=256 \
  --add-host srv-d4-sql:100.64.0.5 \
  debian:trixie sleep infinity

docker cp smart-http-auth sha-test:/usr/local/bin/
docker exec sha-test smart-http-auth --version
```

See [dev-docs/build-and-test.md](dev-docs/build-and-test.md) for the full
rules.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
