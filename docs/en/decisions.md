# Key Decision Records (ADR)

- Version: 0.1
- Date: 2026-12-13
- Status: Agreed with the user; updated alongside the implementation

---

## ADR-001 Forward-auth only, no tunneling

**Decision**: The service handles only `/_auth` subrequests and `/auth/*` pages and never proxies business pages; it implements neither a reverse proxy nor a WebSocket tunnel.

**Rationale**: The user explicitly required that "once validation succeeds, the program takes no further part in business access"; a reverse proxy would become a traffic bottleneck and a point of failure.

**Consequences**: nginx only `proxy_pass`es to this service's socket in a handful of locations; the deployment documentation must include ready-to-use nginx snippets.

---

## ADR-002 The three site modes are mutually exclusive, and namespaces are typed by mode

**Decision**:
- Each site may choose exactly one of `basic` / `mixed` / `external_oauth`;
- The namespace type must be `basic` / `mixed` / `external`, matching the site mode, otherwise startup fails;
- Different types are mutually exclusive and cannot be shared; namespaces of the same type may be shared by multiple sites.

**Rationale**: The three modes have different security boundaries; mixing them makes "whether it counts toward points, whether MFA is supported" impossible to reason about.

**Consequences**: CSV/TXT/single-user can only create `basic` namespaces; `mixed` requires SQL.

---

## ADR-003 Thresholds come only from paths

**Decision**: User tables and user groups **do not store thresholds**; thresholds and ACLs come only from the site's path rules. Path rule fields are inherited field by field, with longest-prefix matching.

**Rationale**: The earlier "take the max of the user table and the path table" scheme was semantically complex and prone to privilege escalation; the user explicitly chose "protect the resource, path takes priority". With account-level thresholds removed, administrators can simply rely on `/admin` path protection.

**Consequences**: The `basic` and `external` modes do not participate in points; only `mixed` decides by path threshold.

---

## ADR-004 Relaxing a threshold uses a property identifier

**Decision**: A rule that falls below the parent's effective threshold must be written as:

```toml
[["policy.paths::allow_relax"]]
path = "/public"
threshold = 0
```

A TOML bare key cannot contain `:`, so quotes are mandatory; in YAML it is written as `"policy.paths::allow_relax":`. The property applies only to this rule and is not inherited downward.

**Rationale**: The user asked for a "property identifier" rather than an ordinary field such as `relax = true`; with the property on the table name, it is obvious at a glance that this is an exemption rule.

**Consequences**: The config loader must parse the `::` segment in table names; a rule without the property marker whose value is below the parent's → startup fails.

---

## ADR-005 Points must be configured explicitly

**Decision**: In `[points]`, every enabled factor/provider must have a score; if one is missing, startup fails, and no built-in defaults are provided.

**Rationale**: The user explicitly required "no defaults, configure everything by hand", to prevent defaults from silently changing the security level.

**Consequences**: The configuration template provides commented examples; the validator must check that `methods` and `points` are consistent.

---

## ADR-006 auth_request by default, with ticket mode also provided in v1

**Decision**:
- Default `enforcement = "auth_request"`: one subrequest per request, supporting instant revocation, sliding sessions, and basic;
- A site may switch to `ticket`: the program issues an HMAC ticket, nginx njs verifies the signature and compares the policy, with zero subrequests;
- In ticket mode, password change/disable/logout **cannot** immediately revoke tickets already issued; they only become invalid on expiry.

**Rationale**: The user wants both the ability to "take no part after validation" and instant revocation; one request chain cannot satisfy both semantics at once.

**Consequences**: v1 must maintain two chains, the njs script, `policy.json` and key distribution; the documentation must clearly state the trade-offs of the two modes.

---

## ADR-007 Server-side sessions with a sliding window; SSO requires the same namespace

**Decision**:
- Sessions are stored in the system database, and the cookie carries only a random ID;
- Defaults are 12h idle, 7d absolute, 30d with remember-me; each site may override them;
- Cookies are shared only when `sso_group` has the same name; members of the same group must belong to the same namespace, otherwise startup fails.

**Rationale**: Instant revocation, device management and step-up freshness all require server-side state; SSO across namespaces would entangle sessions and permissions.

**Consequences**: For HA the system database must be a shared MySQL/PostgreSQL; SQLite is single-machine only.

---

## ADR-008 Storage scope

**Decision**:
- `basic`: SQLite / MySQL / PostgreSQL / CSV / TXT / single user in the config;
- `mixed`: SQLite / MySQL / PostgreSQL;
- `external`: no local users, the sole provider;
- The user database and the system database are separate: the user database stores users/MFA/bindings, the system database stores sessions/audit/rate limiting.

**Rationale**: MFA secrets must not land in plaintext CSV/TXT; sessions and audit records need to be shared across namespaces.

**Consequences**: basic sessions in file-based namespaces are written to the system database; SQL namespaces likewise do not stuff sessions into the user database.

---

## ADR-009 Admin UI has no login page; loopback is the boundary

**Decision**: The admin UI listens on `127.0.0.1:9091` by default and has no login page; it provides configuration editing, user management, session management and audit viewing. A non-loopback listener requires `admin_allow_remote = true` and an `admin_token` (at least 16 characters), enforced at startup; with a token every request needs `Authorization: Bearer ...`. Without a token the console rejects non-loopback peers and non-loopback `Host` values. Keys that move files or change listeners/DSNs are refused unless `admin_allow_sensitive_changes = true`.

**Rationale**: The user explicitly required "no auth on the main admin — if I can't get in, it's useless"; access control is delegated to the network layer for the local case. An accidental or careless non-loopback bind, however, would expose in-app superuser powers to the network, so that configuration is refused rather than merely warned about.

**Consequences**: Anyone able to reach the loopback port holds in-app superuser privileges; should the console ever be exposed, the bearer token and TLS in front are mandatory. Config edits are validated in a sandbox, backed up and rolled back when the hot reload fails. Every admin operation is written to the audit log.

---

## ADR-010 Recovery and revocation policy

**Decision**:
- The password change page offers a "sign out other devices" checkbox, **unchecked** by default;
- Disabling a user immediately deletes all sessions (auth_request mode);
- Recovery channels: admin UI, CLI, recovery codes (10 one-time codes), email one-time link (10 minutes);
- In ticket mode, disabling/password change does not affect tickets already issued.

**Rationale**: The user wants to choose at password change time whether to kick other devices, while an administrator fallback must still be available.

**Consequences**: The password change flow needs a second confirmation; the limitations of ticket mode are documented.

---

## ADR-011 CEL subset

**Decision**: Matching rules for external OAuth use a purpose-built CEL subset: literals, fields, comparisons, `in`, `matches`, `startsWith`, `endsWith`, `contains`, `&&`, `||`, `!`, parentheses and lists; cel-cpp is not pulled in, and macros and protobuf are unsupported.

**Rationale**: Full cel-cpp depends on Abseil/protobuf, which makes builds heavy and distributions hard to package; the subset is expressive enough for identity matching.

**Consequences**: A lexer/parser/evaluator and tests are required; any evaluation error is rejected and audited.

---

## ADR-012 Multiple WebAuthn credentials, matched by RP ID

**Decision**: Each user may store several WebAuthn credentials, each bound to its own `rp_id`; at login the RP ID of the current domain is used for matching. Related Origin Requests are not implemented.

**Rationale**: An RP ID is physically bound to a domain; in multi-site scenarios, having users register once per site is simpler and more reliable than introducing ROR.

**Consequences**: Passkeys cannot be shared between unrelated root domains; the documentation explains the limitation.

---

## ADR-013 Password and account rules

**Decision**: Argon2id by default, with bcrypt/PBKDF2 readable; minimum password length 8, configurable; usernames are case-insensitive; enumeration protection is enabled by default.

**Rationale**: A modern default hash plus compatible migration; avoids having both `Alice` and `alice` as accounts.

**Consequences**: The libargon2 dependency is required; migration logic rehashes on demand only after a successful login.

---

## ADR-014 Compile only in CI; Docker is for testing only

**Decision**: No compile/link commands are permitted on this machine; all builds are performed in the Debian trixie environment of GitHub Actions; the local `debian:trixie` container only runs CI artifacts and integration tests, with 1 core / 512 MB, and the container is kept rather than destroyed.

**Rationale**: Local memory is limited and compiling would crash the machine; Docker is a test resource, not a build resource.

**Consequences**: All validation must follow the `dev-*` branch → CI → download artifacts → container test; slower than compiling locally, but it will not take the host down.

---

## ADR-015 License and documentation language

**Decision**: GPL-3.0-or-later; documentation primarily in Chinese, with the English edition under `docs/en/`; code comments in English, config comments bilingual (Chinese and English).

**Rationale**: The user requires GPL3 and bilingual documentation.

**Consequences**: Source files need SPDX headers; the English documentation is filled in progressively as features are added.
