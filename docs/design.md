# SmartHTTPAuth 设计文档

- 版本：0.1（草案）
- 日期：2026-12-13
- 状态：设计已对齐，尚未开始实现
- 许可证：GPL-3.0-or-later
- 英文版：[docs/en/design.md](en/design.md)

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

## 1. 定位

SmartHTTPAuth 是一个常驻的认证旁路服务：

- 监听 Unix socket（可为每个站点单独一个，也可共用），可选同时监听 TCP。
- 被 nginx `auth_request` 或 Traefik `forwardAuth` 调用，返回“放行 / 拒绝 / 跳转登录”。
- 只在 `/_auth`、`/auth/*`、站点管理页这些 location 被代理。
- **从不代理业务页面，不做隧道，不反代流量。**
- 不提供用户注册、不充当通用 IdP、不做中心化多实例控制台。

## 2. 术语

| 术语 | 含义 |
|---|---|
| 站点 site | 一个受保护的服务，对应一份 `sites.d/*.toml` |
| 命名空间 namespace | 一组用户数据及其存储；类型必须与站点 mode 一致 |
| 模式 mode | `basic` / `mixed` / `external_oauth`，站点三选一 |
| 执行方式 enforcement | `auth_request`（默认）或 `ticket`（零子请求） |
| 因子 factor | 密码、TOTP、WebAuthn、邮件验证码、恢复码、绑定式 OAuth |
| 积分 score | 因子通过后累计的数值，只有 `mixed` 模式使用 |
| 阈值 threshold | 访问某路径所需的最低积分，按站点配置 |
| 票据 ticket | 签名 Cookie，`ticket` 模式下由 nginx 自行验证 |
| SSO 组 | 共享 Cookie 与登录状态的站点分组 |

## 3. 部署

### 3.1 监听

- 全局 socket：`unix:/run/smart-http-auth/auth.sock`（可配）。
- 站点可声明独立 socket：`listen = "unix:/run/smart-http-auth/blog.sock"`。
  - 配置了独立 socket 时，站点身份由连接决定，不需要额外 header。
  - 未配置时落到全局 socket，按 `X-Auth-Site` → `Host` → 默认站点依次匹配。
- 可选 TCP 监听（容器/非 nginx 场景）。

### 3.2 nginx（auth_request 模式）

```nginx
location = /_auth {
    internal;
    proxy_pass http://unix:/run/smart-http-auth/blog.sock:/_auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI     $request_uri;
    proxy_set_header X-Original-Method  $request_method;
    proxy_set_header Cookie             $http_cookie;
    proxy_set_header X-Auth-Site        blog;   # 共用 socket 时必填
}

# 登录、OAuth 回调、step-up、登出、管理页
location /auth/ {
    proxy_pass http://unix:/run/smart-http-auth/blog.sock;
    proxy_set_header X-Auth-Site blog;
}

location / {
    auth_request /_auth;
    # auth_request_set 把身份头转给后端（仅在站点配置开启时）
    error_page 401 = @login;
}
```

### 3.3 nginx（ticket 模式）

```nginx
js_import /etc/nginx/njs/smart-http-auth.js;

location / {
    set $sha_site blog;
    js_access smart_auth.access;
    # 可选：把票据里的身份写回 upstream header
}
```

ticket 模式下 nginx 验签并比对 `policy.json`，不调用本服务。

### 3.4 管理端

- 独立 TCP：默认 `127.0.0.1:9091`，可设为空关闭。
- 边界是回环地址：监听非回环地址必须同时设置 `admin_allow_remote = true`
  与至少 16 字符的 `admin_token`，否则启动失败；带 token 时所有请求需
  `Authorization: Bearer ...`。
- 无 token 时还要求连接来自回环地址、`Host` 为回环名，防止本机浏览器里
  的 DNS rebinding。
- 提供配置编辑、用户管理、会话管理、绑定管理、审计查看。
- 应用内“超级用户”权限，不是系统 root。会改变文件落点/监听地址/DSN 的
  配置键默认拒绝编辑（`admin_allow_sensitive_changes = true` 才放开），
  避免管理端变成“以服务用户身份写文件”。

### 3.5 高可用

- 多实例共享 **MySQL/PostgreSQL** 主库；SQLite 仅单机。
- 会话存主库，进程内 LRU 只做加速。
- ticket 模式要求各实例/nginx 共享同一签名密钥文件。

## 4. 站点与模式

### 4.1 站点配置

`/etc/smart-http-auth/sites.d/blog.toml`：

```toml
id = "blog"
hosts = ["blog.example.com"]
listen = "unix:/run/smart-http-auth/blog.sock"   # 可选
mode = "mixed"                                   # basic | mixed | external_oauth
namespace = "corp"
sso_group = "corp"                               # 可选
enforcement = "auth_request"                     # auth_request | ticket
manage_path = "/_manage"                         # 可选，站点管理页路径
methods = ["password", "totp", "webauthn", "email_otp", "recovery"]

[policy]
default = 10                                     # 必填

[[policy.paths]]
path = "/admin"
threshold = 15
allow_groups = ["admins"]

[["policy.paths::allow_relax"]]
path = "/public"
threshold = 0

[session]                                        # 可选：覆盖全局时长
idle = "5m"
absolute = "1d"
remember = "7d"
slide_interval = "30s"
```

### 4.2 三种模式

| 模式 | 身份来源 | 积分 | MFA | 典型场景 |
|---|---|---|---|---|
| `basic` | HTTP Basic | 否 | 否 | API、内网小工具 |
| `mixed` | 网页表单（密码 / 已绑定 OAuth） | 是 | 是 | 面向人的站点 |
| `external_oauth` | 唯一外部 IdP | 否 | 由 IdP 负责 | 企业 SSO |

三种模式互斥，站点只能选一种。

## 5. 认证流程

### 5.1 basic

1. 请求带 `Authorization: Basic ...`，校验命名空间用户。
2. 成功则创建（或刷新）会话并返回 200；也接受已有的有效 Cookie，避免每次都弹窗。
3. 失败返回 401 + `WWW-Authenticate: Basic realm="<site>"`。
4. 不参与积分，不做 MFA；路径 ACL 仍然生效。

### 5.2 mixed

1. `GET /auth/login?rd=<原始地址>` → 用户名表单。
2. 提交用户名 → 进入方式选择页（密码 / TOTP / WebAuthn / 邮件码 / 恢复码 / OAuth）。
   - 默认不暴露账号是否存在（可配置）。
3. 任一方式通过后，会话累计该方式的积分：
   - 密码或已绑定 OAuth 可用于**识别身份**；
   - TOTP / WebAuthn / 邮件码 / 恢复码需要先有身份上下文。
4. 每次成功后检查目标路径阈值：
   - 达到 → 跳回 `rd`；
   - 未达到 → step-up 页面，继续加因子；
   - 用户没有任何可用因子且未达阈值 → 拒绝（403），但会话保留部分积分，可访问低阈值的管理页去绑定因子。
5. 登录页与站点同域或统一认证域名均可；Cookie 与 WebAuthn 按域名处理。

**积分**：每种方式/provider 的 `points` 必须显式配置；缺失则启动失败。没有默认值。

**阈值**：只来自路径规则（见第 6 节）；用户表、用户组不存阈值。

### 5.3 external_oauth

1. 实例只允许一个外部 provider。
2. 登录 → `/auth/oauth/start` → 跳转 provider → `/auth/oauth/callback` 换取 token，取出
   `sub`、`email`、`email_verified`、`groups` 等 claim。
3. 按站点 `match` 表达式匹配：
   - 通过 → 建会话并跳回；
   - 不通过 → 403，写审计。
4. 本地无用户表；会话中保存外部身份（原始 claim JSON）。路径积分阈值不适用，ACL 如配置则按
   claim 中的组判断。

```toml
[server]
public_url = "https://auth.example.com"   # 必填，redirect_uri 的前缀

[oauth.providers.corp]
issuer = "https://idp.example.com"                # 仅说明用途，不做 OIDC discovery
authorize_url = "https://idp.example.com/oauth/authorize"
token_url = "https://idp.example.com/oauth/token"
userinfo_url = "https://idp.example.com/oauth/userinfo"
client_id = "smart-http-auth"
client_secret_env = "SHA_OAUTH_CORP_SECRET"       # 公共客户端可省略
scopes = ["basic", "profile", "email"]
claim_username = "username"                       # 默认 username
claim_groups = "groups"                           # 默认 groups

[namespaces.sso]
type = "external"
provider = "corp"
```

站点：

```toml
mode = "external_oauth"
namespace = "sso"
match = "email_verified && (groups.contains(\"staff\") || role == \"admin\")"
```

- Redirect URI 固定为 `<public_url>/auth/oauth/callback`，provider 端必须逐字节注册。
- 强制 PKCE S256；公共客户端不保存 secret，机密客户端的 secret 只从环境变量读取。
- 待处理登录状态（site、state、verifier、返回路径、过期时间）放在 AES-256-GCM 密封的
  `sha_oauth` Cookie 中，密钥为 `data_dir/oauth.key`（0600），10 分钟有效；回调同时校验
  `state`，防止 CSRF 和开放重定向。
- `match` 是 CEL 子集：字面量（`true`/`false`/`null`/数字/字符串/列表）、
  `&&`、`||`、`!`、括号、`==`/`!=`、`<`/`<=`/`>`/`>=`、`in`、算术
  `+`/`-`/`*`/`/`/`%`、三目 `?:`、字段访问 `claim.field`、下标
  `list[i]`/`map["k"]`；函数 `size(x)`、`has(claim.path)`；方法
  `contains`、`startsWith`、`endsWith`、`matches`（C++ `std::regex`，ECMAScript
  语法）、`size()`，以及列表宏 `exists`、`all`、`exists_one`、`map`、`filter`。
  例：`email_verified && groups.exists(g, g.startsWith("team-"))`。
  未出现的 claim 视为 null（除 `== null` 外比较为假、布尔位置为假）。完整 CEL 的
  时间戳、duration、bytes、protobuf 与自定义函数未实现。配置加载时校验语法。
- 服务只保存 claim，不保存 access/refresh token；provider 端的会话不会因本地登出而结束。
- 外部会话同样写入服务端会话表：登出、禁用（管理端删除会话）立即生效；ticket 模式仍受票据
  到期限制。

### 5.4 登出与恢复

- 登出：删除会话、清除 Cookie；ticket 模式下只清 Cookie，票据到期前在其它浏览器仍有效（见 8.4）。
- 恢复渠道：管理端、CLI、恢复码、邮件一次性重置链接。
- 邮件重置：`/auth/forgot` 接受用户名或已验证邮箱，无论账号是否存在都返回同样的提示；
  链接形如 `/auth/reset?site=<站点>&token=<随机串>`，10 分钟内有效且只能用一次。
  令牌只存 SHA-256 哈希，成功改密后删除该用户全部会话与其他未用令牌；
  60 秒内重复提交不会替换已发出的链接。
  仅对 `mixed` 站点且配置了 `[smtp]` 时可用；链接基址只取运维配置，优先
  `server.public_url`，否则回退为 `https://<站点的首个 hosts 项>`，绝不使用请求头
  （避免伪造 `X-Forwarded-Host` 把带令牌的链接指向攻击者）。站点只提供 HTTP 时
  必须显式配置 `public_url`。
- 自助账号页 `/auth/manage`：改密（可选“退出其他设备”，默认不勾）、解绑 TOTP、
  重新生成恢复码。页面阈值沿用站点策略里该路径（`manage_path`）的规则。
- 禁用用户立即删除其全部会话。

### 5.5 站点启用的认证方式

```toml
methods = ["password", "totp", "webauthn", "email_otp", "recovery", "oauth:corp"]
```

- 只有列出的方式会出现在登录页；未列出的不参与。
- `[points]` 必须为所有出现的方式/provider 配置分数；缺失则启动失败。
- `basic` 模式固定只用 HTTP Basic，忽略 `methods`。
- `external_oauth` 模式忽略 `methods` 与 `points`。
- 邮件验证码需要 SMTP 配置；WebAuthn 需要 HTTPS 与站点域名匹配。

## 6. 路径与阈值

### 6.1 规范化

匹配前对请求路径做：

1. 取 `X-Original-URI` / 请求 URI；
2. 丢弃 `?query` 与 `#fragment`（query 仅供站点选择等使用）；
3. 百分号解码，结果必须是合法 UTF-8，否则拒绝（拒绝 `%00`、过长编码、代理对、越界码点）；
4. 合并连续 `/`；
5. 解析 `.` 与 `..`，越界拒绝；
6. 保证以 `/` 开头；
7. 保留有意义的结尾 `/`（`/a/` 与 `/a` 是两条不同规则），根路径统一为 `/`。

策略文件里的 `path` 使用同一套规范化规则，因此 `/admin` 与 `//admin` 视为重复并拒绝启动。

### 6.2 匹配与继承

- 最长前缀匹配；`/admin` 匹配 `/admin`、`/admin/` 与 `/admin/x`，`/admin/` 只匹配自身与更深子路径，不匹配 `/admin`。
- 阈值与 ACL 都是**字段级继承**：规则未写该字段时，向父路径找；父路径没有则用 `[policy] default`。
- ACL：`allow_groups` / `allow_users`；不在名单内直接 403，与积分无关。用户名比较不区分大小写，组名区分大小写。
- 空列表表示“显式不限制”，与“未配置”区分。

### 6.3 允许放宽

低于父级有效阈值的规则必须带属性标识符：

```toml
[["policy.paths::allow_relax"]]
path = "/public"
threshold = 0
```

- TOML 裸键不能含 `:`，必须加引号；YAML 写作 `"policy.paths::allow_relax":`。
- 属性只作用于本条规则，不向下继承。
- 未标属性却低于父值 → 启动失败。

## 7. 命名空间与用户源

### 7.1 类型

| 类型 | 允许的存储 | 内容 |
|---|---|---|
| `basic` | SQLite / MySQL / PostgreSQL / CSV / TXT / 配置内单用户 | 密码哈希、邮箱、组、禁用标记 |
| `mixed` | SQLite / MySQL / PostgreSQL | 以上 + TOTP/WebAuthn/恢复码 + OAuth 绑定 + 会话 |
| `external` | 会话存储 | 无本地用户，引用唯一 provider |

- 站点 `mode` 与 `namespace.type` 不一致 → 启动失败。
- 不同类型互斥，不能共用；同类型可被多个站点共享。
- CSV/TXT/单用户仅用于 `basic`；`mixed` 必须用 SQL，避免 MFA 密钥落明文文件。

### 7.2 配置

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

- CSV 列名可映射；`groups` 用分号分隔。
- TXT 采用 htpasswd 风格：`username:hash[:group1,group2]`。
- 单用户模式仅 `basic`，凭据写在配置里。
- SQL 命名空间支持热加载用户数据；CSV/TXT 按 mtime + 文件大小重载，避免同一秒内的编辑被时间戳精度漏掉。
- MySQL DSN：`mysql://user:password@host:3306/database[?sslmode=require]`；
  `sslmode` 支持 `disable` / `prefer` / `require` / `verify-ca` /
  `verify-full`，`verify-*` 才校验服务器证书链。
- PostgreSQL DSN：`postgres://user:password@host:5432/database?schema=auth&sslmode=require`。
  `schema` 会先按 `[A-Za-z_][A-Za-z0-9_]{0,62}` 校验再引用，作为连接的 `search_path`；
  `create_schema=1` 时启动会执行 `CREATE SCHEMA IF NOT EXISTS`。所有值都通过参数绑定，
  服务不会把用户输入拼进 SQL。

### 7.3 SMTP 与邮箱

```toml
[smtp]
host = "smtp.example.com"
port = 587
from = "auth@example.com"
starttls = true                     # 587 端口默认 STARTTLS
username_env = "SHA_SMTP_USER"
password_env = "SHA_SMTP_PASSWORD"
```

- 只投递 `email_otp` 验证码；不接收邮件，不做退信处理。
- `starttls = true` 时强制升级 TLS 并校验服务器证书；服务器未提供 STARTTLS 即发送失败。
- 凭据只从环境变量读取，配置里只写变量名。
- 邮箱由管理员设置：`smart-http-auth user email -n corp -u alice --email alice@example.com`
  （默认标记为已验证；`--unverified` 保留未验证状态）。
- 验证码 6 位、10 分钟有效、最多尝试 5 次；重发间隔 60 秒，每个限流窗口最多 5 封。
  验证成功、过期或用尽尝试次数都会删除该验证码。
- 投递是同步的（连接与读写各有 10 秒超时）；SMTP 不可用时用户会立即看到失败提示，
  不会留下一个没送达的验证码。

### 7.4 密码

- 默认生成的密码哈希是 Argon2id；可校验 Argon2i/Argon2d 旧哈希，也可校验 bcrypt（`$2a$`/`$2b$`/`$2y$`）和 PBKDF2（passlib `$pbkdf2-sha256$`/`$pbkdf2-sha512$`、Django `pbkdf2_sha256$`/`pbkdf2_sha512$`）。校验成功后，SQL 用户库会自动把旧哈希重哈希为当前参数的 Argon2id；CSV/TXT 等只读用户源无法写回，旧哈希会继续用于校验。
- 全局默认最短 8 位（`[security] password_min_length`），命名空间可覆盖；不做复杂度强制。
- 用户名不区分大小写，显示保留原样。

## 8. 会话与 SSO

### 8.1 模型

- 当前只实现服务端会话：Cookie 只存随机 ID，会话存主库，进程内 LRU 缓存。
- 设计中的 `stateless` / `hybrid` 后端尚未实现；配置成这两个值会启动失败，而不是静默退回服务端会话。
- Cookie：默认 `sha_<site id>`（每站独立）；声明 `sso_group` 时用
  `sha_<sso_group>`，`[session] cookie_scope = "namespace"` 可恢复同命名空间
  共享的历史行为。属性 `HttpOnly`、`Secure`、`SameSite=Lax`、`Path=/`。
- 会话只对签发它的站点有效；`sso_group` 或 `cookie_scope = "namespace"`
  显式开启共享时，其他站点仍会按自己的路径阈值重新评估积分。
- 升级说明：旧版本签发的会话行没有记录站点 id，在新默认（`site` 作用域）
  下会被判为不匹配，用户需要重新登录一次；如需保留旧会话可临时使用
  `cookie_scope = "namespace"`。

### 8.2 时长

- 默认：空闲 12 小时、绝对 7 天；“记住我”空闲/绝对 30 天。
- 站点可在自己的文件里用 `[session]` 覆盖 `idle` / `absolute` / `remember` /
  `slide_interval`，未写的字段继承全局；`backend` 只能在主配置里设置。
- 覆盖只影响在该站点创建的会话：绝对过期时间在签发时写入记录，之后不变；共享
  Cookie 的同一 SSO 组里，其他站点沿用创建站点的时长。
- 滑动：每次请求更新 `last_seen`，写库节流为最多每分钟一次。
- 绝对上限防止无限滑动。

### 8.3 SSO

- 站点声明同名 `sso_group` 才共享 Cookie；未声明/留空则独立。需要保持旧版
  “同命名空间共享 Cookie”的行为时设置 `[session] cookie_scope = "namespace"`。
- 同组站点必须属于同一命名空间，否则启动失败。
- 组域名在全局配置中声明，Cookie 会带上对应的 `Domain` 属性，从而在子域间共享；`ticket` 模式的续签 Cookie 同样保留该属性：

```toml
[sso.corp]
domain = ".example.com"
```

- 不支持跨可注册域；跨根域只能靠 OAuth。

### 8.4 吊销

- `auth_request`：删会话立即生效。
- `ticket`：票据到期才失效；登出只清 Cookie；改密/禁用不影响已发出的票据。
- 禁用用户、删除用户仍会阻止新登录。

## 9. MFA

| 因子 | 说明 |
|---|---|
| TOTP | 6 位 / 30 秒 / 允许 ±1 窗口；二维码 + 手动密钥 |
| 恢复码 | 10 个一次性，哈希存储，用掉即失效，可重新生成 |
| WebAuthn | 每用户可存多条凭据，每条绑定自己的 `rp_id`；登录按当前域名匹配 |
| 邮件验证码 | 6 位 / 10 分钟；SMTP 配置；重发限速 |
| 密码 | Argon2id |

- 初始绑定在登录 step-up 中完成，或由管理端/CLI 预置。
- WebAuthn 注册需再次输入密码；RP ID 取自请求 Host，origin 取自 `X-Forwarded-Proto` 与 Host；挑战状态封存在 `sha_webauthn` Cookie（`Path=/auth`，10 分钟），因此热重载与多实例无共享状态。仅接受 ES256 / RS256 / EdDSA，签名计数器回退会拒绝。
- 混合站点的 `oauth:<provider>` 因子在管理页绑定；回调把该 provider 记入当前会话积分，不会新建会话。一个外部账号只能绑定一个本地用户。
- 自服务管理页的阈值就是它自己路径的阈值，由运维配置（可以设低以便绑定因子）。
- 邮件重置：一次链接、10 分钟、单次使用，流程见 5.4。

## 10. ticket 模式（零子请求）

- 站点 `enforcement = "ticket"`；仅支持 `mixed` / `external_oauth`。
- 登录/step-up 成功后签发 HMAC-SHA256 票据 Cookie：

```
v1.<base64url(payload)>.<base64url(hmac)>
payload: { ns, uid, uname, groups, score, fexp, iat, exp, abs, mode, provider }
```

- Cookie：`<会话 Cookie 名>_t`（如 `sha_corp_t`），与会话 Cookie 并存；`/_auth` 页面仍用会话。
- 程序生成（启动时及热加载后）：
  - `/var/lib/smart-http-auth/ticket.key`（32 字节随机，0600，HA 需共享；可用 `[ticket] key` 覆盖路径）；
  - `/var/lib/smart-http-auth/policy/<site>.json`（路径阈值、ACL、身份头模板、`ttl` 与 `freshness`，毫秒）。
- 主配置：

```toml
[ticket]
key = "/var/lib/smart-http-auth/ticket.key"  # 可选，默认 data_dir/ticket.key
ttl = "15m"          # 票据有效期；njs 在剩余不足一半时重签
freshness = "24h"    # 因子新鲜度上限；超时后需重新 step-up
```

- nginx `njs`（`contrib/njs/smart-http-auth.js`）每次请求：验签、查 `exp`/`abs`/`fexp`、
  规范化路径、比阈值与 ACL；通过则写 `$sha_user` 等变量并放行。
- 滑动：njs 在剩余时间不足一半时重签新票据，由 header filter 发 `Set-Cookie`；续签不会延长 `abs`/`fexp`。
- 密钥/策略通过文件 mtime 自动感知，无需重启；挂载 njs 脚本的改动仍需 `nginx -s reload`。
- 兼容范围：njs >= 0.7.9（Debian bookworm/trixie），不依赖引擎扩展；`contrib/njs/test/` 下的脚本用 `njs` CLI 覆盖验签、策略、续签与路径规范化，同一套脚本也以 Node 跑进 CTest（CI 无 njs 时仍有覆盖）。
- **已知代价**：改密/禁用/登出不能立即吊销已发出的票据；需要即时吊销的站点请用 `auth_request`。

## 11. 管理端与 CLI

### 11.1 管理端

- 默认 `127.0.0.1:9091`；非回环监听需要 `admin_allow_remote = true` 与
  `admin_token`（Bearer 鉴权）。
- 功能：用户增删改查、重置密码/TOTP、会话查看/踢除、OAuth 绑定、审计查看、配置原文编辑。
- 页面：总览（站点/活跃会话数/重新加载）、会话（列出/踢出）、用户（增删改密/禁用/启用/重置 TOTP）、
  审计（最近 200 条）、配置（列出主配置与 `sites.d/*.toml`，原文编辑）。
- 写操作使用 303 跳转（PRG），刷新结果页不会重复执行；踢会话、禁用用户、
  重置 TOTP 需二次确认。
- 配置编辑：原始 TOML → 沙箱目录中整份加载校验（含兄弟站点文件的重复检查）→ 原子写（保留权限）→
  热加载；校验失败不写，重新加载失败时从 `.bak` 恢复并再次加载，保证磁盘与运行配置一致。
  只允许编辑主配置和 `sites.d/*.toml`；`audit.file`、`data_dir`、`listen`、DSN
  等敏感键默认拒绝，需 `admin_allow_sensitive_changes = true`。
- 热加载：替换运行中的服务（配置、命名空间连接；内存限速计数随旧实例丢弃，数据库限速计数保留），会话/审计在系统库中不受影响；
  `listen` / `admin_listen` 的改动需要重启进程。
- 安全措施：无 token 时仅接受回环连接与回环 `Host`；POST 带 `Origin` 时必须与 `Host` 同源
  （阻断本机浏览器里的跨站表单），响应带 `X-Frame-Options: DENY`、`nosniff`、
  `Referrer-Policy: no-referrer` 与严格 CSP。

### 11.2 CLI

```
smart-http-auth --config <file>          # 启动
smart-http-auth check-config             # 仅校验
smart-http-auth hash-password            # 从 stdin 读取密码并输出 Argon2id 哈希
smart-http-auth init-db --namespace corp
smart-http-auth user add|passwd|email|disable|enable|list|reset-totp
smart-http-auth user import --namespace corp --from-namespace legacy [--force]
smart-http-auth session list [--limit N]
smart-http-auth session revoke --session <id>
smart-http-auth key rotate-ticket [--force]
smart-http-auth version
```

`user import` 把 `--from-namespace` 的用户复制进目标的 SQL 命名空间（CSV/TXT/inline 也可作
源）：默认跳过已存在的用户名，`--force` 覆盖密码、组、邮箱与禁用状态；哈希原样复制。bcrypt /
PBKDF2 旧哈希可以直接登录，并在首次成功后自动升级为 Argon2id；其它无法校验的哈希会逐个警告，
这些用户需要重新设置密码才能登录。导入不会复制 TOTP/WebAuthn 凭据、会话或审计记录，也不会把
已禁用账号重新启用。

## 12. 安全

- 防开放重定向：`rd` 必须是同源路径或允许列表内。
- CSRF：登录/二次验证/管理/重置表单带随机 token，与同站 Cookie 双提交比对，改密成功后失效。
- CSP、`X-Frame-Options`、`Referrer-Policy`；登录/二次验证/管理/重置页面带 `Cache-Control: no-store`。
- 常量时间比较签名与哈希。
- 限速：默认每 IP 5 次失败 / 15 分钟锁定；默认内存计数，`rate_limit_backend = "database"` 时计数存系统库，多实例共享。
- 审计：登录成功/失败、因子变更、绑定、会话、配置、管理操作；默认保留 90 天。
- 秘密：OAuth/SMTP 密钥从环境变量或文件读取，不写日志。
- 用户名枚举：默认隐藏，可配置按用户显示方式列表。

## 13. 可观测性

- 日志：单行写 stderr，默认文本，`server.log_format = "json"` 可切 JSON。访问日志字段：
  `request_id`、`method`、`path`（不含 query，避免泄漏 OAuth code/state）、`status`、
  `duration_ms`、`ip`、`site`、`ns`、`user`（适用时）；响应同时带 `X-Request-Id`。
  5xx 记 `error`，4xx 记 `warn`，其余 `info`。配置重载和启动/停止也走同一日志器。
- 指标：管理端 `GET /metrics`（仅 loopback，Prometheus 文本）。当前包括 `smart_http_auth_http_{2xx,3xx,4xx,5xx}_total`、`authorize_{allow,login_required,forbidden,rate_limited,bad_request}_total`、`login_total` / `login_failed_total`、`step_up_total` / `step_up_failed_total`、`oauth_{start,ok,failed}_total`、`sessions_{created,revoked}_total`、`sessions_active`、`uptime_seconds`。
- 审计写系统库；设置 `[audit] file` 后同时追加 JSON Lines 文件（一行一条，含 ts、event、
  outcome、用户、站点、IP、详情），便于外部收集。
- HA：在 `[system]` 里把系统库指向共享的 MySQL/PostgreSQL（会话与审计在那里），即可让多个实例共享登录状态；登录限速在 `rate_limit_backend = "database"` 时同样存系统库、跨实例共享，默认内存模式只适合单实例。`ticket` 模式、WebAuthn 挑战与 OAuth state 使用 `data_dir` 下的对称密钥，多实例必须安全地复制同一份 `ticket.key` / `webauthn.key` / `oauth.key`，否则跨实例的票据和回调会校验失败。SQLite、内存限速和本地密钥只适合单实例。`/auth/health` 可直接用作就绪探针；指标计数器是进程内的，重启后归零。

## 14. 错误与响应

| 状态 | 场景 |
|---|---|
| 200 | 放行；按配置附加身份头 |
| 401 | Basic 失败，带 `WWW-Authenticate` |
| 302 | 跳转登录 / step-up；`Location` 带 `rd` |
| 403 | ACL 不通过、external OAuth 不匹配、策略拒绝 |
| 400 | 路径非法、请求格式错误 |
| 429 | 限速 |
| 5xx | 内部错误；失败关闭 |

身份头默认**不发**；站点可配置头名与内容。头名按 RFC 7230 token 校验，替换后的用户名/组名会剔除控制字符，避免头注入。

## 15. 配置参考（摘要）

```toml
[server]
listen = "unix:/run/smart-http-auth/auth.sock"
admin_listen = "127.0.0.1:9091"
log_format = "text"       # text | json

[system]
driver = "sqlite"         # sqlite | mysql | postgres
# dsn = "/var/lib/smart-http-auth/system.db"   # sqlite 路径或网络 DSN
# dsn = "postgres://sha:secret@srv-d4-sql:5432/sha?schema=auth"

[session]
backend = "server"        # 目前仅 server；stateless/hybrid 未实现
idle = "12h"
absolute = "7d"
remember = "30d"

[security]
password_min_length = 8
enumeration_protection = true
rate_limit_backend = "memory"   # memory | database（database 存系统库，多实例共享）
rate_limit_attempts = 5
rate_limit_window = "15m"

[audit]
retention = "90d"
# file = "/var/log/smart-http-auth/audit.jsonl"   # 可选，JSON Lines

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
allow_auto_link = false   # 未实现；必须从 /auth/manage 显式绑定
```

## 16. 非目标

- 不代理业务流量，不做隧道。
- 不提供用户注册。
- 不做中心化多实例管理。
- 不实现 OAuth 授权服务器。
- 不支持跨可注册域的 Cookie SSO。

## 17. 待办/待确认

- `match` 表达式仅支持 CEL 子集，完整 CEL 未实现。
- `session.backend` 的 `stateless`/`hybrid` 尚未实现，配置会启动失败。
- `allow_auto_link = true` 未实现；OAuth 账号必须从 `/auth/manage` 显式绑定，配置成 true 会启动失败。
- 管理端目前是无 JavaScript 的服务端渲染，交互细节可继续打磨。
- `user import` 只复制用户记录，不迁移 TOTP/WebAuthn 凭据与会话；被复制的 Argon2 哈希原样保留。
