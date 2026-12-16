# nginx njs helper for ticket mode

`smart-http-auth.js` verifies the signed ticket cookie, applies the site's path
policy and re-signs the ticket while the user is active. It needs no
subrequest: nginx answers 401/403 itself.

## Install

1. Copy `smart-http-auth.js` next to the other njs modules, e.g.
   `/etc/nginx/njs/smart-http-auth.js`.
2. Load the njs module in the `http` block:

   ```nginx
   load_module modules/ngx_http_js_module.so;
   js_import smart_auth from /etc/nginx/njs/smart-http-auth.js;
   ```

3. Declare the variables the script writes (`set $sha_user "";` and friends)
   and enable the handlers in the enforced location. See
   [`examples/nginx/ticket.conf`](../../examples/nginx/ticket.conf).

## Files written by the service

Everything lives below `server.data_dir` (`/var/lib/smart-http-auth` by
default; override for the script with the `SHA_TICKET_DIR` environment
variable, declared with `env SHA_TICKET_DIR;` in the main context):

| Path | Contents |
|---|---|
| `ticket.key` | 32-byte HMAC key, mode 0600. Share it between instances. |
| `policy/<site>.json` | Policy snapshot: thresholds, ACLs, identity headers, TTL, freshness and the SSO cookie domain. |

The script reloads both files when their mtime changes, so new policies need
no nginx reload; replacing the script itself still needs `nginx -s reload`.

## Compatibility

The script uses only `fs`, `crypto`, `Buffer` and standard string/JSON APIs
that njs has provided since 0.4.4, and no engine-specific extensions. It is
tested with the njs CLI shipped by Debian bookworm (0.7.9) and trixie (0.8.9);
the 0.9/1.0 releases, including the QuickJS engine, implement the same APIs,
so the supported range is njs >= 0.7.9.

Run the behaviour tests with the `njs` CLI (no nginx required):

```sh
njs contrib/njs/test/smart-http-auth.test.js
```

The harness only uses standard ECMAScript plus the shared `fs`/`crypto`
surface, so Node runs it as well; the CMake test suite does that automatically
when a `node` binary is available:

```sh
node contrib/njs/test/smart-http-auth.test.js
```

## Behaviour

- Missing/invalid/expired ticket → 401. ACL denial → 403. Malformed path → 400.
- `exp` bounds the ticket itself; `abs` caps the session; `fexp` caps how long
  the proven factors stay fresh. The script refuses tickets past any of them.
- When less than half of `ttl` remains, the access handler stores a freshly
  signed ticket in `$sha_new_ticket`; the header filter emits it as
  `Set-Cookie`. Renewal never extends `abs` or `fexp`.
- Logout/password change/disable cannot revoke an already issued ticket before
  it expires. Use `enforcement = "auth_request"` where instant revocation
  matters.
