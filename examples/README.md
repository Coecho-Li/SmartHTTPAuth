# Examples / 示例

Start here, then copy to `/etc/smart-http-auth/`.

从这里开始，然后复制到 `/etc/smart-http-auth/`。

| File | Purpose |
|---|---|
| `config.toml` | Global settings, namespaces, points, SSO groups |
| `sites.d/blog.toml` | `mixed` site: form login, MFA, path thresholds |
| `sites.d/api.toml` | `basic` site: HTTP Basic on its own socket |
| `nginx/auth-request.conf` | Default enforcement: one subrequest per request |
| `nginx/ticket.conf` | Zero-subrequest mode verified by nginx njs |

Validate before restarting:

```sh
smart-http-auth check-config --config /etc/smart-http-auth/config.toml
```

The examples are self-consistent: every method used by a site has a score in
`[points]`, namespaces match site modes, and `/public` is lower than its parent
threshold through the `[["policy.paths::allow_relax"]]` attribute.

示例是自洽的：站点用到的方法都在 `[points]` 有分值，命名空间与站点模式匹配，
`/public` 用属性形式显式放宽。

Notes:

- `blog.toml` omits `listen`, so it uses the global socket and is identified by
  `Host` or `X-Auth-Site`. `api.toml` has its own socket.
- `email_otp` is left out of the example methods because it requires `[smtp]`.
- WebAuthn requires HTTPS and a domain that matches the RP ID you register.
