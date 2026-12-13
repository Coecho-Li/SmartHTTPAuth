# SmartHTTPAuth 架构文档

- 版本：0.1（草案）
- 日期：2026-12-13
- 对应设计：`docs/design.md`
- 许可证：GPL-3.0-or-later
- 英文版：[docs/en/architecture.md](../docs/en/architecture.md)

---

## 1. 总览

```
                 ┌──────────────────────────────┐
   nginx / Traefik │  auth_request / forwardAuth  │
                 └──────────────┬───────────────┘
                                │ Unix socket
                 ┌──────────────▼───────────────┐
                 │        SmartHTTPAuth         │
                 │  router / site matcher       │
                 │  policy engine              │
                 │  login & MFA flows           │
                 │  session store              │
                 │  user namespaces            │
                 │  ticket issuer (optional)   │
                 └───────┬──────────────┬───────┘
                         │              │
                 ┌───────▼──────┐ ┌─────▼────────┐
                 │ user DBs     │ │ system DB    │
                 │ sqlite/mysql │ │ sessions     │
                 │ /pg          │ │ audit        │
                 │ CSV/TXT      │ │ rate limits  │
                 └──────────────┘ └──────────────┘
```

- 业务页面永远不经过本服务。
- 管理端是独立 TCP 监听，默认仅本机。
- ticket 模式下，nginx `njs` 读取本服务生成的文件自行验证。

## 2. 模块划分

| 模块 | 职责 |
|---|---|
| `app` | 启动、配置加载、socket 生命周期、信号、优雅退出 |
| `config` | TOML/YAML 解析、校验、环境变量替换、热加载 |
| `http` | Beast 服务器、路由、静态资源、模板渲染 |
| `site` | 站点注册与识别（socket / header / host） |
| `policy` | 路径规范化、最长前缀、阈值与 ACL 解析 |
| `auth` | basic / mixed / external 流程与登录状态机 |
| `session` | 会话存储、Cookie、滑动过期、LRU、吊销 |
| `users` | 命名空间抽象、SQL/CSV/TXT/单用户实现 |
| `factors` | 密码、TOTP、WebAuthn、邮件码、恢复码 |
| `oauth` | OAuth2/OIDC 客户端、state/PKCE、claim 提取 |
| `cel` | CEL 子集词法/语法/求值 |
| `ticket` | 票据签发、密钥、`policy.json` 导出 |
| `admin` | 管理端 HTTP 服务、配置编辑、用户/会话操作 |
| `cli` | 命令行子命令 |
| `db` | SOCI 封装、迁移、连接池 |
| `audit` / `metrics` / `logging` | 审计、指标、结构化日志 |
| `i18n` | 中英模板与文案 |
| `crypto` | Argon2id、HMAC、随机数、常量时间比较 |

## 3. 进程与并发

- 主线程：配置加载、信号处理。
- I/O：Boost.Asio `io_context`，默认 `min(4, hardware_concurrency)` 线程；1 核环境自动单线程。
- 数据库：同步调用；SQLite 本地微秒级；MySQL/PG 走小型连接池（默认 4）。
- 慢操作（SMTP 发信、OAuth token 交换）必须离开 I/O 线程，使用 worker 池，避免阻塞鉴权。
- 优雅退出：停止接受新连接，等待在途请求，超时后退出。

## 4. 请求流程

### 4.1 auth_request

```
nginx --(子请求)--> /_auth
  1. 识别站点（socket / X-Auth-Site / Host）
  2. 读取 Cookie，查会话（LRU → system DB）
  3. 校验：不存在/过期/禁用 → 401 或 302
  4. 规范化 X-Original-URI
  5. 路径策略：阈值、ACL、新鲜度窗口
  6. 通过：200 + 可选身份头
     未达阈值：302 /auth/step-up?rd=...
     ACL 拒绝：403
```

### 4.2 页面流程

```
GET  /auth/login          用户名表单
POST /auth/login          记录登录上下文（签名短 Cookie）
GET  /auth/methods        方式选择（可选或合并到登录页）
POST /auth/password       验证密码
POST /auth/totp           验证 TOTP
POST /auth/webauthn/*     注册/验证
POST /auth/email/send     发送验证码
POST /auth/email/verify   验证验证码
POST /auth/recovery       恢复码
GET  /auth/oauth/:id      跳转 provider
GET  /auth/callback/:id   回调、换 token、建会话
GET  /auth/step-up        补因子
POST /auth/logout         删会话、清 Cookie
GET  /auth/manage         站点自服务页（路径阈值由运维配置）
```

### 4.3 external OAuth

```
GET /auth/login → 302 provider
callback → 换 token → 提取 claims → CEL 求值
  true  → 建会话 → 302 rd
  false → 403（记录审计）
```

### 4.4 ticket

```
登录/step-up 成功
  → 程序签发 HMAC 票据 Cookie
  → 程序写 policy/<site>.json（SIGHUP/变更时）

后续请求
  nginx njs:
    验签 → 过期/绝对上限 → 路径规范化 → 阈值/ACL/新鲜度
    → 200 放行（剩余不足一半时重签）
    → 302 登录/step-up
```

## 5. 站点识别

优先级：

1. 连接所在的 per-site socket（最可靠）；
2. `X-Auth-Site` 头；
3. `Host` 匹配站点 `hosts`；
4. 全局默认站点（若配置）。

冲突（同一 Host 多个站点且无额外标识）→ 400 并记录错误。

## 6. 数据模型

### 6.1 数据库划分

- **用户库**（每个 SQL 命名空间一个库）：用户、组、MFA、OAuth 绑定、重置 token。
- **系统库**（全局一个，SQLite/MySQL/PG）：会话、审计、限速计数。
- CSV/TXT/单用户命名空间没有用户库，只用系统库存会话与审计。

### 6.2 用户库表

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

### 6.3 系统库表

```sql
sessions(
  id                TEXT PRIMARY KEY,
  user_id           TEXT,                 -- external 模式可为空
  namespace         TEXT NOT NULL,
  site              TEXT,
  mode              TEXT NOT NULL,
  score             INTEGER NOT NULL DEFAULT 0,
  factors           TEXT,                 -- JSON: {"password": ts, "totp": ts}
  external_identity TEXT,                 -- JSON（external 模式）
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
  key               TEXT PRIMARY KEY,     -- ip:... 或 user:...
  window_start      INTEGER NOT NULL,
  count             INTEGER NOT NULL
)
```

- 时间统一为 Unix 毫秒（INTEGER）。
- JSON 存 TEXT，避免依赖数据库 JSON 类型。
- 索引：`users.username_lower`、`sessions.absolute_exp`、`sessions.user_id`、`audit_log.ts`。
- 迁移按 `meta.schema_version` 顺序执行；每个数据库独立迁移。

### 6.4 CSV / TXT / 单用户

- CSV：列名可映射；至少 `username`、`password`；可选 `email`、`groups`、`disabled`。
- TXT：`username:hash[:group1,group2]`，`#` 开头为注释。
- 单用户：配置内 `username`、`password_hash`，仅 `basic`。
- 文件 mtime 变化时重载；解析失败保留旧数据并告警。

## 7. 策略引擎

### 7.1 规范化

```
input: X-Original-URI 或 request target
1. 截断 '?' 与 '#'
2. 百分号解码
3. 校验 UTF-8（拒绝过长编码、代理对、越界码点）
4. 合并 '//'
5. 解析 '.' 与 '..'
6. 保证以 '/' 开头
7. 保留有意义结尾 '/'（根统一为 '/'）
8. 拒绝 NUL、越界
```

实现：`src/policy.cpp`，规则路径与请求路径共用同一函数；因此 `/admin` 与 `//admin` 在启动时判定为重复。

### 7.2 匹配

- 规则按路径长度降序/前缀树匹配。
- 字段级继承：`threshold`、`allow_groups`、`allow_users` 分别向上找。
- `allow_relax` 属性：仅允许本条规则低于父级有效阈值，不继承。
- 校验：未标 `allow_relax` 且低于父值 → 启动失败。

### 7.3 ACL

- `allow_groups` 与 `allow_users` 都为可选；空列表表示显式不限制。
- 组来源：`basic`/`mixed` 取用户组；`external` 取 claims 中的组。
- 组名比较区分大小写；用户名比较不区分大小写（与账号规则一致）。
- 不通过 → 403。

### 7.4 积分

- `[points]` 中每个启用的因子/provider 必须显式配置。
- 启动时校验：启用了但缺 points → 失败。
- mixed 模式：`score = sum(已完成的因子积分)`。
- 新鲜度：站点配置窗口；超时的因子不计分或要求重验。

## 8. 会话

### 8.1 Cookie

- 名称：`sha_<sso_group>`；无 SSO 组时 `sha_<site>`。
- 值：32 字节随机 ID 的 base64url；不含身份信息（ticket 模式例外）。
- 属性：`HttpOnly`、`Secure`、`SameSite=Lax`、`Path=/`；SSO 时带 `Domain`。
- 过期：服务端判定；Cookie `Max-Age` 设为绝对上限。

### 8.2 滑动

- 每次鉴权：`now - last_seen > idle` → 失效。
- 更新 `last_seen` 最多每 60 秒一次，降低写放大。
- `now > absolute_exp` → 失效。
- 记住我：使用更长的 idle/absolute。

### 8.3 缓存

- 进程内 LRU：会话 ID → 会话快照，TTL 30 秒。
- 吊销/禁用时主动失效本地条目；多实例依赖数据库一致性（延迟 ≤ TTL）。

### 8.4 ticket 模式

- 会话仍落库（供管理端查看、登录状态判断），但 nginx 不查库。
- 票据 payload 中带 `score`、`fexp`（最早因子过期时间）、`abs`。
- njs 重签时刷新 `iat/exp`，保留 `abs`。

## 9. ticket 细节

### 9.1 票据格式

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

- HMAC 覆盖 `v1.<payload>`。
- 比较使用常量时间。
- 序列化保持字段顺序稳定（njs 只验签，不解析也可）。

### 9.2 文件

| 文件 | 权限 | 说明 |
|---|---|---|
| `/var/lib/smart-http-auth/ticket.key` | 0600 | HMAC 密钥，HA 共享 |
| `/var/lib/smart-http-auth/policy/<site>.json` | 0644 | 路径阈值、ACL、站点 ID |
| `/etc/nginx/njs/smart-http-auth.js` | 0644 | 部署时安装 |

`policy.json` 结构：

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

### 9.3 njs 脚本职责

1. 读取 `sha_site` 变量选择策略文件（启动时加载，变更后 reload）。
2. 读取 Cookie，拆分票据。
3. 验 HMAC、`exp`、`abs`。
4. 规范化 `$request_uri`（与 C++ 侧完全一致）。
5. 最长前缀匹配，应用 ACL、阈值、`fexp`。
6. 通过：可选设置身份头；剩余不足一半时重签 `Set-Cookie`。
7. 失败：无票据 → 302 登录；分数不足 → 302 step-up；ACL → 403。

### 9.4 限制

- 改密/禁用/登出不能立即吊销已发出的票据。
- 策略/密钥变更需要 `nginx -s reload`。
- `basic` 模式不支持 ticket。

## 10. CEL 子集

### 10.1 语法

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

### 10.2 运算符与函数

- 比较：`== != < <= > >=`
- 集合：`in`
- 字符串：`matches`（正则）、`startsWith`、`endsWith`、`contains`
- 逻辑：`&& || !`

### 10.3 上下文

| 变量 | 类型 | 说明 |
|---|---|---|
| `sub` | string | OIDC subject |
| `email` | string | 邮箱 |
| `email_verified` | bool | 是否已验证 |
| `groups` | list<string> | 组/角色 |
| `provider` | string | provider 名 |
| `issuer` | string | issuer |
| `claims` | map | 原始 claims |

### 10.4 失败策略

- 语法错误：启动/保存配置时拒绝。
- 求值错误、未知字段：**拒绝访问**，写审计。
- 不引入宏、protobuf、自定义函数。

## 11. 配置与热加载

- 主配置 + `sites.d/*` + `namespaces` + `oauth.providers`。
- 支持 TOML 与 YAML（按扩展名）；默认 TOML。
- 环境变量：`${VAR}` 与 `$VAR`（仅字符串值）。
- SIGHUP：
  1. 重新解析全部配置；
  2. 校验（模式/命名空间、points、路径、SSO、ticket 限制）；
  3. 失败：保留旧配置，记录错误并继续服务；
  4. 成功：原子切换、增删 socket、重建策略缓存、导出 ticket 文件。

## 12. 管理端

- 独立 `io_context`，监听 `admin_listen`。
- 无鉴权；仅允许本机；非 loopback 启动时打印警告。
- 页面：概览、用户、会话、OAuth 绑定、审计、配置。
- 配置编辑：
  1. 读取原文；
  2. 校验草稿；
  3. 写入 `<file>.tmp`，`fsync`，`rename`；
  4. 备份旧文件（时间戳）；
  5. 触发热加载；
  6. 失败不落盘。
- 所有操作写审计，含操作者 IP。

## 13. 错误码与日志

内部结果：

| 代码 | 含义 |
|---|---|
| `ok` | 放行 |
| `no_session` | 无会话 |
| `expired` | 过期 |
| `revoked` | 已吊销 |
| `score` | 积分不足 |
| `acl` | ACL 拒绝 |
| `rate_limited` | 限速 |
| `denied` | 策略拒绝 |
| `bad_request` | 请求非法 |
| `internal` | 内部错误 |

日志字段：`ts`、`level`、`site`、`namespace`、`user`、`ip`、`request_id`、`event`、`outcome`、`detail`。

审计事件：`login.success`、`login.failure`、`factor.add`、`factor.remove`、`oauth.link`、`oauth.unlink`、`session.revoke`、`user.create`、`user.disable`、`config.update`、`admin.access`。

## 14. 构建与测试

见 `dev-docs/build-and-test.md`。要点：

- 不在本机编译；推 `dev-*` 分支由 GitHub Actions 编译。
- 测试在 1 核 / 512 MB 的 `debian:trixie` 容器中运行。
- 容器保留，不销毁，便于检查。

## 15. 未决事项

1. 数据库测试账号（等待提供）。
2. njs 最低版本与发行版兼容性。
3. 管理端前端实现（服务端模板 or 轻量 SPA）。
4. 英文文档。
5. CI secrets 与制品发布策略。
