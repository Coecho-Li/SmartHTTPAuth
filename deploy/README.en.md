# Deployment

This directory has reference systemd and container deployments. The binary,
service and socket are all named `smart-http-auth`, and the default configuration
path is `/etc/smart-http-auth/config.toml`.

## systemd

```bash
sudo install -m 0755 build/smart-http-auth /usr/local/bin/smart-http-auth
sudo useradd --system --home /var/lib/smart-http-auth \
    --shell /usr/sbin/nologin smart-http-auth
sudo install -d -o smart-http-auth -g smart-http-auth \
    /etc/smart-http-auth /var/lib/smart-http-auth
sudo install -m 0644 deploy/systemd/smart-http-auth.service \
    /etc/systemd/system/smart-http-auth.service
sudo systemctl daemon-reload
sudo systemctl enable --now smart-http-auth
```

- Put SMTP/OAuth environment variables in `/etc/smart-http-auth/secrets.env` and
  keep it `0600`.
- The authentication socket defaults to `/run/smart-http-auth/auth.sock`. nginx
  workers must be able to read and write it: add them to the `smart-http-auth`
  group, or enable `SupplementaryGroups=www-data` in the unit and adjust
  `RuntimeDirectoryMode`.
- `ProtectSystem=strict` makes the root filesystem read-only; writable paths are
  listed in `ReadWritePaths`.
- Changing a listen or admin address needs a restart. Content-only changes can be
  hot reloaded from the admin console or with `POST /reload`.

## Containers

```bash
cd deploy/docker
mkdir -p config run
cp ../../examples/config.toml config/config.toml
cp -r ../../examples/sites.d config/sites.d
docker compose up --build
```

- `./config` is mounted read-only at `/etc/smart-http-auth`.
- The `sha-data` volume holds SQLite databases, ticket/WebAuthn/OAuth keys and
  exported site policy snapshots.
- `./run` is shared with the nginx container; keep the socket path identical in
  the configuration and the proxy.
- The admin port is published only on host `127.0.0.1:9091`; never expose it
  publicly.
- The container runs as a non-root user with all capabilities dropped. If a site
  listens on a privileged port, use a high port such as 8080 and let the front
  proxy forward to it.

## High availability

For multiple instances, use a shared MySQL/PostgreSQL system store and give every
instance the same `data_dir/ticket.key`, `webauthn.key` and `oauth.key`. SQLite and
in-memory rate limiting are single-instance only. `GET /auth/health` works as a
readiness probe, and `GET /metrics` on the admin console exposes Prometheus
metrics.

```toml
[system]
driver = "postgres"
dsn = "postgres://sha:secret@srv-d4-sql:5432/sha?schema=auth"
```

Without `[system]` the service uses `data_dir/system.db`; `mysql` and `postgres`
require an explicit `dsn`.
