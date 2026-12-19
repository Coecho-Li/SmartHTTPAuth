# Installation and first deployment

This guide is for operators deploying SmartHTTPAuth for the first time. For
design details see the [design document](design.md); for day-to-day work see
the [operations guide](operations.md); for hardening and incident handling see
[security operations](security.md).

SmartHTTPAuth is a forward-auth sidecar next to a reverse proxy. It only
handles `/_auth` (or `/auth/check`) and `/auth/*`; it never proxies and never
sees business traffic.

## 1. Supported platforms

- Build and run on Debian 13 (trixie) x86_64; a C++20 toolchain is required.
- Runtime libraries: `libargon2`, `libsqlite3`, `libmariadb`, `libpq`,
  `libssl`, `libtomlplusplus`, `libcrypt` (bcrypt legacy hashes only).
- Reverse proxy: nginx `auth_request` (recommended) or Traefik `ForwardAuth`.
- The zero-subrequest ticket mode requires nginx njs >= 0.7.9 and
  `contrib/njs/smart-http-auth.js`.
- The service does **not** terminate TLS. nginx/Traefik terminates TLS and
  tells the service through `X-Forwarded-Proto`.

## 2. Get the binary

Pick one:

1. Install the `.deb` from a GitHub release (amd64/arm64, Debian trixie):
   `sudo apt install ./smart-http-auth_<version>_<arch>.deb`. The package ships
   the hardened systemd unit and example configuration under
   `/usr/share/smart-http-auth/examples`; the service is not enabled
   automatically. Prepare the configuration first (see
   `debian/README.Debian` or below), then
   `systemctl enable --now smart-http-auth`;
2. Download the `smart-http-auth-debian-trixie` GitHub Actions artifact;
3. Use the image from `deploy/docker/`;
4. Build from source:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    ca-certificates cmake ninja-build g++ \
    libargon2-dev libcrypt-dev libsqlite3-dev libmariadb-dev libpq-dev \
    libssl-dev libboost-dev libtomlplusplus-dev

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo install -m 0755 build/smart-http-auth /usr/local/bin/smart-http-auth
```

The binary, systemd unit and socket are all named `smart-http-auth`.

## 3. System user and directories

```sh
sudo useradd --system --home-dir /var/lib/smart-http-auth \
    --shell /usr/sbin/nologin smart-http-auth
sudo install -d -m 0750 -o smart-http-auth -g smart-http-auth \
    /etc/smart-http-auth /var/lib/smart-http-auth
```

Layout:

| Path | Purpose |
|---|---|
| `/etc/smart-http-auth/config.toml` | Main configuration |
| `/etc/smart-http-auth/sites.d/` | Site files; the directory must exist |
| `/etc/smart-http-auth/secrets.env` | SMTP/OAuth environment variables, `0600` |
| `/var/lib/smart-http-auth/` | SQLite DBs, system store, keys, policy snapshots |
| `/run/smart-http-auth/auth.sock` | Unix socket used by the proxy |

Key files (`ticket.key`, `totp.key`, `webauthn.key`, `oauth.key`) are created
on first use with mode `0600`. Never put them in the config directory or in a
repository.

## 4. Minimal configuration

```toml
# /etc/smart-http-auth/config.toml
[server]
listen = "unix:/run/smart-http-auth/auth.sock"
admin_listen = "127.0.0.1:9091"      # "" disables it; a non-loopback listener needs admin_allow_remote + admin_token
data_dir = "/var/lib/smart-http-auth"
log_format = "text"                  # text | json

[session]
backend = "server"
idle = "12h"
absolute = "7d"
remember = "30d"

[security]
password_min_length = 8
enumeration_protection = true
rate_limit_attempts = 5
rate_limit_window = "15m"

[points]
password = 5
totp = 5

[namespaces.corp]
type = "mixed"
driver = "sqlite"
dsn = "/var/lib/smart-http-auth/corp.db"
```

```toml
# /etc/smart-http-auth/sites.d/blog.toml
mode = "mixed"
namespace = "corp"
methods = ["password", "totp"]
hosts = ["blog.example.com"]

[policy]
default = 10
```

`sites.d/` must exist even when empty. Every factor used by a site needs an
explicit score in `[points]`; a missing value is a startup error.

## 5. Validate, initialise, create the first user

Validate as the service user so permission problems show up early:

```sh
sudo -u smart-http-auth smart-http-auth check-config \
    --config /etc/smart-http-auth/config.toml
```

SQL namespaces migrate automatically on startup and in the CLI; you can also
do it explicitly:

```sh
sudo -u smart-http-auth smart-http-auth init-db \
    --config /etc/smart-http-auth/config.toml -n corp
```

```sh
read -rsp "Password: " PW; echo
printf '%s\n' "$PW" | sudo -u smart-http-auth smart-http-auth user add \
    --config /etc/smart-http-auth/config.toml -n corp -u alice -g staff
unset PW
```

For email OTP or email password reset, set a verified mailbox and configure
`[smtp]`:

```sh
sudo -u smart-http-auth smart-http-auth user email \
    --config /etc/smart-http-auth/config.toml -n corp -u alice \
    --email alice@example.com
```

TOTP and WebAuthn are enrolled by users on the self-service page
(`/auth/manage`); its threshold is governed by the site's `manage_path`
(default `/auth/manage`).

## 6. systemd

```sh
sudo install -m 0644 deploy/systemd/smart-http-auth.service \
    /etc/systemd/system/smart-http-auth.service
sudo install -m 0600 /dev/null /etc/smart-http-auth/secrets.env
sudo systemctl daemon-reload
sudo systemctl enable --now smart-http-auth
sudo systemctl status smart-http-auth
```

- `secrets.env` is read by systemd as root before dropping privileges, so only
  root needs read access. Put `SHA_SMTP_PASSWORD=...`,
  `SHA_OAUTH_CORP_SECRET=...` there.
- Config fields such as `client_secret_env` / `password_env` hold variable
  names, never plaintext.
- nginx workers need access to the socket. Join them to the
  `smart-http-auth` group, or enable `SupplementaryGroups=www-data` in the
  unit (socket mode is `0660`).
- The unit enables `ProtectSystem=strict`; writable paths are opened through
  `ReadWritePaths`. If you move `data_dir`, update that line too.

## 7. Reverse proxy

### nginx (auth_request)

Only proxy `/_auth` and `/auth/`; business pages never reach this service.
See `examples/nginx/auth-request.conf`; the essentials:

```nginx
location = /_auth {
    internal;
    proxy_pass http://sha_blog/_auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host              $host;
    proxy_set_header X-Original-URI    $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header Cookie            $http_cookie;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    # Required when several sites share one socket:
    # proxy_set_header X-Auth-Site blog;
}

location /auth/ {
    proxy_pass http://sha_blog;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location / {
    auth_request /_auth;
    error_page 401 = @sha_login;
    proxy_pass http://127.0.0.1:8080;
}

location @sha_login {
    return 302 /auth/login?rd=$request_uri;
}
```

When a site declares `[identity_headers]`, forward them with
`auth_request_set` from `$upstream_http_x_auth_user` etc. Identity headers are
off by default.

### Traefik (ForwardAuth)

Give each site its own TCP listener so there is no Host ambiguity:

```toml
# sites.d/blog.toml
listen = "tcp:127.0.0.1:8081"
hosts = ["blog.example.com"]
```

```yaml
http:
  middlewares:
    blog-auth:
      forwardAuth:
        address: "http://127.0.0.1:8081/auth/check"
        trustForwardHeader: true
        authResponseHeaders:
          - "X-Auth-User"
          - "X-Auth-Groups"
```

Traefik returns 401 for unauthenticated requests and 403 for ACL denials; a
login redirect needs an error page or the `errors` middleware on the Traefik
side. `/auth/login`, `/auth/mfa` and the management page still have to be
proxied to this service on the same site hostname.

## 8. Verify

```sh
# Global health check, independent of site resolution
curl --unix-socket /run/smart-http-auth/auth.sock http://localhost/auth/health

# Admin metrics
curl -s http://127.0.0.1:9091/metrics | head
```

Then open `https://blog.example.com/` in a browser: it should redirect to the
login page, and after login the business page should load; paths below the
threshold return 403 according to policy.

## 9. Containers

```sh
cd deploy/docker
mkdir -p config run
cp ../../examples/config.toml config/config.toml
cp -r ../../examples/sites.d config/sites.d
docker compose up --build
```

The container runs non-root with a read-only root filesystem and all
capabilities dropped. `./config` is mounted read-only, `sha-data` holds
runtime data, `./run` shares the socket with the nginx container, and the
admin console is published only on host `127.0.0.1`.

## 10. Next steps

- Day-to-day operations, reload, backup and upgrades:
  [operations guide](operations.md).
- Key rotation, hardening checklist and incident handling:
  [security operations](security.md).
- Full configuration reference and internals: [design document](design.md).
