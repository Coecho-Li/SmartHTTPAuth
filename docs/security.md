# 安全运维

本文件面向负责 SmartHTTPAuth 生产安全的运维与安全人员：密钥管理、代理信任
边界、管理端加固、密码与会话策略、数据库最小权限、审计告警，以及安全事件
的处置流程。部署步骤见[安装文档](installation.md)，日常操作见
[运维手册](operations.md)。

SmartHTTPAuth 是认证决策点，不代理业务流量、不终止 TLS、不保存业务数据。
它一旦被绕过，后果是**任何人可以伪造“已登录”**；因此本文的重点是“谁能让
本服务相信某个身份”。

## 1. 信任边界

| 组件 | 信任假设 |
|---|---|
| 反向代理（nginx/Traefik） | 完全可信。它必须覆盖而不是追加客户端可控的转发头 |
| 本服务与代理之间的 socket | 只有代理与本服务可访问；文件权限 `0660`，属组受控 |
| 浏览器 | 不可信。所有 Cookie、表单、回调参数都按攻击者可控处理 |
| OAuth provider | 通过 TLS 与明确的端点 URL 信任；不实现 OIDC discovery |
| 系统库 / 用户库 | 存放会话、审计、MFA 状态；按最小权限授权 |
| 管理端（`127.0.0.1:9091`） | 默认**无鉴权**，信任“能连上 loopback 的人”；非回环监听必须有 Bearer token |

关键推论：

- 客户端 IP 默认取 `X-Forwarded-For` 的**最后一个**值，适合
  `$proxy_add_x_forwarded_for`（追加）的代理；示例统一用
  `proxy_set_header X-Forwarded-For $remote_addr;` 覆盖该头。若代理只传一个
  值，`first` 与 `last` 等价。部署里始终覆盖该头，不要保留客户端提供的值。
  设置在 `[server] forwarded_for = "first" | "last"`。服务直连时把
  `trust_forwarded_headers` 设为 `false`，否则客户端可伪造地址。
- 站点识别依次使用站点自己的监听 socket、`X-Auth-Site`、`Host`。共享
  socket 时 `X-Auth-Site` 必须由代理写入，不能让浏览器直接提供；它与
  `Host` 指向不同站点时请求被拒绝。
- Cookie 的 `Secure` 属性由 `X-Forwarded-Proto: https` 决定。代理不设置
  该头，会话 Cookie 就会缺少 `Secure`。
- WebAuthn 的 RP ID 取自规范化后的 `Host`，origin 取自
  `X-Forwarded-Proto` 与 `Host`。代理改写 `Host` 会导致注册/登录失败或
  绑定到错误域；绝不能让客户端控制这两个头。

## 2. 密钥清单与轮换

所有密钥都在 `<data_dir>` 下由服务首次使用时自动创建，权限 `0600`。它们
不属于配置，不要放进 `/etc`、镜像或版本库。

| 文件 | 用途 | 轮换影响 |
|---|---|---|
| `ticket.key` | ticket 模式 HMAC-SHA256 签名 | 已签发 ticket 全部失效，nginx 需重新向本服务取票 |
| `totp.key` | 密封 TOTP secret | 所有 TOTP 绑定失效，用户必须重新绑定 |
| `webauthn.key` | 密封 10 分钟 WebAuthn 挑战 | 仅作废进行中的注册/登录挑战 |
| `oauth.key` | 密封 10 分钟 OAuth state | 仅作废进行中的 OAuth 授权 |

密钥用于对称加密/HMAC，不是密码哈希；泄露等同于可以伪造对应流程。

### 2.1 ticket 密钥

```sh
# 先备份旧密钥，便于回滚（回滚后旧票据会重新有效）
sudo install -m 0600 -o smart-http-auth -g smart-http-auth \
    /var/lib/smart-http-auth/ticket.key /backup/ticket.key.old

# 生成新密钥；不加 --force 时文件已存在会拒绝
sudo -u smart-http-auth smart-http-auth key rotate-ticket --force \
    --config /etc/smart-http-auth/config.toml

sudo systemctl restart smart-http-auth   # 让进程重新加载密钥
```

轮换后所有 ticket 失效，但 `auth_request` 会话不受影响。正在使用 ticket
的用户会在下一次请求时被要求重新认证（或由 nginx 重新取票）。

### 2.2 其它三个密钥

目前没有专门的轮换命令。做法是停止服务、移动旧文件、启动服务，让它在
需要时重新生成：

```sh
sudo systemctl stop smart-http-auth
sudo mv /var/lib/smart-http-auth/totp.key /backup/totp.key.old
sudo systemctl start smart-http-auth
```

- 轮换 `totp.key` 后，所有用户需要重新绑定 TOTP。若站点把 TOTP 设为跨越
  管理页阈值的唯一因子，用户可能无法自行进入 `/auth/manage` 重新绑定；
  这种情况下需要管理员临时调整该站点对 `manage_path` 的阈值策略。
- 轮换 `webauthn.key` / `oauth.key` 只影响 10 分钟内进行中的流程，可以随时做。

### 2.3 密钥丢失

密钥丢失（磁盘损坏、误删）无法“恢复”，只能按轮换处理：

1. 有备份：按备份恢复，并确认备份未被未授权读取；
2. 无备份：接受所有 TOTP/ticket/进行中挑战失效，重新绑定；
3. 怀疑泄露：按第 9 节的事件处置执行，不要只换密钥。

## 3. 反向代理加固

### 3.1 必须覆盖的请求头

```nginx
proxy_set_header Host              $host;
proxy_set_header X-Original-URI    $request_uri;
proxy_set_header X-Original-Method $request_method;
proxy_set_header Cookie            $http_cookie;
proxy_set_header X-Forwarded-For   $remote_addr;   # 覆盖，不是追加
proxy_set_header X-Forwarded-Proto $scheme;
# 共享 socket 时由代理指定站点：
proxy_set_header X-Auth-Site blog;
```

- 不要使用 `$proxy_add_x_forwarded_for`：它保留客户端提供的值。
- 不要透传客户端提供的 `X-Auth-Site`、`X-Original-URI`、`X-Forwarded-Proto`；
  这些都在 `location` 内显式设置。
- 如果前面还有 CDN/WAF，只在“最后一跳”覆盖 `X-Forwarded-For`，并确认
  中间层已验证来源。

### 3.2 只暴露必要路径

外部只应能看到 `/_auth`（内部子请求）与 `/auth/*`（登录、MFA、管理页、
回调）。业务路径不要反代到本服务。

```nginx
location = /_auth { internal; ... }
location /auth/ {
    proxy_pass http://sha_backend;
    # 可选：只允许公网访问需要的子路径
    # location = /auth/login { ... }
}
```

`/auth/health` 是全局健康检查，不含敏感信息，可以暴露给负载均衡；其余
`/auth/*` 若面向公网，至少保证 TLS、限速与访问日志开启。

### 3.3 socket 权限

- Unix socket 由服务以 `0660` 创建，属主是服务用户。让 nginx worker 通过
  属组获得访问权（例如把 worker 加入 `smart-http-auth` 组，或在 unit 中
  启用 `SupplementaryGroups=www-data`）。
- socket 所在目录（默认 `/run/smart-http-auth`）不要给其它用户写权限，
  否则可以被替换/抢占。
- 使用 TCP 监听时，只绑定 `127.0.0.1` 或受防火墙保护的内网地址；不要让
  公网直接访问本服务。

## 4. 管理端加固

管理端（`server.admin_listen`，默认 `127.0.0.1:9091`）提供会话、用户、审计、
指标、配置编辑与重载。默认按“能连上 loopback 的人可信”设计；一旦监听非回环
地址，就必须配置 Bearer token（否则启动失败）。因此：

1. **优先只监听 loopback。** 需要暴露时设置 `admin_allow_remote = true` 与
   至少 16 字符的 `admin_token`，并在前面加 TLS/防火墙；无 token 时服务拒绝
   启动，而不是打印警告后继续。
2. **不要发布到公网或容器外。** Docker 示例只映射到宿主机 `127.0.0.1`。
3. 远程访问用 SSH 隧道，而不是改监听地址：

   ```sh
   ssh -L 9091:127.0.0.1:9091 ops@auth.example.com
   ```

4. 用 systemd 的 `IPAddressAllow=localhost`（或防火墙）做第二层限制。
5. 默认的“无 token、仅 loopback”模式下，写操作要求 POST 且 `Origin` 与 `Host`
   同源；这只是防止本机浏览器的跨站表单，不是鉴权。
6. 响应带 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、
   `Referrer-Policy: no-referrer` 与严格 CSP；不要用反向代理去掉这些头。
7. 管理端配置保存是“校验 → 备份 → 原子写 → 热重载”，重载失败会从 `.bak`
   恢复并再次加载。会改变文件落点/监听地址/DSN 的键默认拒绝编辑，需显式
   `admin_allow_sensitive_changes = true`；任何能连上管理端的人依然拥有配置
   级权限，所以访问控制必须在网络层完成。
8. 不需要管理端时把 `admin_listen` 设为 `""` 并重启：配置编辑、指标和会话
   页面都会关闭，CLI 仍然可用。

## 5. 密码与哈希策略

- 新密码统一用 Argon2id（t=3、m=65536 KiB、p=4）。`hash-password` 可离线
  生成哈希（从 stdin 读密码），用于配置内单用户或 CSV/TXT：

  ```sh
  printf '%s\n' "$PW" | smart-http-auth hash-password
  ```

- 兼容校验 Argon2i/Argon2d 旧哈希，以及 bcrypt（`$2a$`/`$2b$`/`$2y$`）与
  PBKDF2（passlib、Django 格式）。SQL 用户库在**成功登录后**自动把弱参数
  重哈希为当前 Argon2id；CSV/TXT/inline 只读源无法写回，会一直使用旧哈希。
- 迁移旧系统后，检查 `user list` 与登录日志，确认活跃用户都已实际登录过一次，
  完成自动升级。长期不登录的账号仍是旧哈希，必要时用 `user passwd` 重置。
- 最短长度由 `[security] password_min_length`（默认 8）与命名空间覆盖值
  决定；不做大小写/符号复杂度强制。请按组织策略设置更长的下限。
- `enumeration_protection = true`（默认）：未知用户也会执行一次丢弃结果的
  Argon2 校验，登录响应与耗时接近真实失败；禁用账号在启用状态下同样表现为
  “密码错误”。关闭它会加快登录，但会泄露账号是否存在。
- 不要在配置、CSV、镜像或日志里写明文密码；OAuth/SMTP 秘密只写环境变量名，
  值放在 `secrets.env`（`0600`，仅 root 可读，systemd 读取后降权）。
- 已绑定的第二因子不能被“密码 + 新绑定”覆盖：`rebind_requires_step_up =
  true`（默认）时，替换 TOTP 或给已启用 MFA 的账号添加通行密钥，要求当前
  会话已经通过一次现有因子（登录时完成 step-up，或访问需要更高阈值的路径）。
  否则拿到密码的人可以直接把因子换成自己的。站点若无法让用户完成 step-up，
  可显式关闭，但应同时收紧密码重置与密码策略。

## 6. 会话与 Cookie

- Cookie 名：默认 `sha_<site id>`（每站独立）；声明 `sso_group` 时用
  `sha_<sso_group>`，`[session] cookie_scope = "namespace"` 可恢复同命名空间
  共享。属性 `HttpOnly`、`SameSite=Lax`、`Path=/`，在 HTTPS 请求上追加
  `Secure`，共享组还会带 `Domain`。
- 会话只对签发它的站点有效；只有显式 `sso_group` / `cookie_scope =
  "namespace"` 才允许跨站复用，且目标站点仍按其自身阈值重新评估。
- 会话是服务端状态：Cookie 里只有随机 ID，删除数据库记录立即失效
  （`auth_request` 模式）。
- 时长：默认空闲 12 小时、绝对 7 天、记住我 30 天；站点可用 `[session]`
  覆盖，但绝对上限在签发时固定，之后不会滑动。
- 修改密码**不会**自动吊销会话（管理端改密与 CLI `user passwd` 都是如此）；
  禁用用户会在下一次鉴权时批量吊销。需要“改密即下线”时：
  - 让用户在 `/auth/manage` 改密并勾选“退出其它设备”；或
  - 管理端会话页 / `session revoke` 逐个吊销；
  - 禁用用户会在下一次鉴权时吊销其全部会话；需要立即生效时，先禁用并
    触发一次请求，或直接逐条吊销。
- `ticket` 模式是**无状态**的：票据到期前一直有效，登出只清 Cookie，改密/
  禁用不影响已发出的票据。需要即时吊销的路径必须用 `auth_request`。
- SSO 只在同名 `sso_group` 内共享，且同组站点必须属于同一命名空间（启动
  时校验）。跨可注册域只能走 OAuth，不要用 `Domain=.com` 这类配置。

## 7. 数据库最小权限

### 7.1 用户库（MySQL/PostgreSQL）

服务会在启动时自动迁移 schema（建表、加列），因此账号需要该库/schema 内的
DDL 权限；不要授予全局或其它库的权限。

```sql
-- MySQL：只作用于本服务的库
CREATE DATABASE smart_http_auth CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'sha'@'10.%' IDENTIFIED BY '...';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX
    ON smart_http_auth.* TO 'sha'@'10.%';
```

```sql
-- PostgreSQL：预建 schema，只授权给它
CREATE SCHEMA auth AUTHORIZATION sha;
GRANT USAGE, CREATE ON SCHEMA auth TO sha;
-- 表由服务创建；如需收紧，可在迁移完成后收回 CREATE
```

- PostgreSQL 的 `schema` 必须是 `[A-Za-z_][A-Za-z0-9_]{0,62}`；DSN 里的
  schema 名会被校验并加引号，不接受任意标识符。
- `create_schema=1` 只应在账号确实拥有该库 `CREATE` 权限时使用；更推荐
  预先建好 schema 并只授予该 schema 的权限。
- 查询全部使用参数绑定；不要把用户输入拼进 SQL。运维脚本也一样。
- 网络连接优先 `sslmode=require`；不要在 DSN 里写明文密码，改用受保护的
  配置文件或凭据管理。

### 7.2 系统库

`[system]` 存放会话、审计与数据库限速计数。多实例部署时：

- 指向共享的 MySQL/PostgreSQL，并给每个实例同一个库/schema；
- `[security] rate_limit_backend = "database"` 让限速跨实例生效；
- 所有实例使用相同的 `ticket.key`、`totp.key`、`webauthn.key`、`oauth.key`；
- 系统库备份包含会话（可用于会话固定/重放分析）与审计，按敏感数据保护。

SQLite 的系统库与用户库只适合单实例：文件权限应限制为服务用户可读写
（`0700` 目录 + `0600` 文件），不要放在共享目录或备份工具会公开的位置。

## 8. 审计、日志与告警

审计写系统库；配置 `[audit] file` 后同时追加 JSON Lines。默认保留 90 天，
由每 5 分钟一次的清理任务裁剪。

需要关注的事件（字符串见审计表）：

- `login` / 失败、`reverify` / 失败、`step_up` / 失败
- `mfa_enroll`、`mfa_unbind`、`mfa_recovery`、`password_change`、
  `password_reset_request`、`password_reset`
- `email_otp_send`（含收件人）
- 管理端：`admin.config.save`、`admin.reload`、`admin.session.revoke`、
  `admin.user.create`、`admin.user.passwd`、`admin.user.reset_totp`、
  `admin.listen`（非 loopback 时）

建议告警：

| 信号 | 含义 | 建议阈值 |
|---|---|---|
| 同一 IP 连续 `login` 失败 | 暴力破解 | 5 次失败 / 15 分钟即触发 429，持续出现说明被针对 |
| `rate_limited` 指标持续上升 | 撞库或配置错误 | 观察基线，突增 10 倍告警 |
| 大量 `password_reset_request` | 邮件轰炸/枚举尝试 | 按站点与 IP 聚合 |
| 非 loopback 的 `admin.listen` | 管理端暴露 | 立即告警并改回 loopback |
| `admin.config.save` 非值班时间 | 未授权配置变更 | 立即人工确认 |
| `sessions_revoked` 突增 | 用户被禁用/批量下线 | 结合 `admin.user.*` 判断 |
| 5xx 比例上升 | 数据库或密钥故障 | 按 SLO 告警 |

日志中访问路径不含 query，避免泄漏 OAuth `code`/`state`；但审计详情可能含
邮箱、会话 ID 与操作对象，导出到外部系统前请脱敏。指标是进程内计数，重启
归零，多实例需在抓取端汇总。

## 9. 事件处置

### 9.1 怀疑账号被盗

1. `user disable` 立即禁用；`auth_request` 站点会在下一次请求拒绝并批量吊销
   会话，`ticket` 站点要等票据过期；
2. 管理端或 `session revoke` 吊销已知会话；
3. 用 `user passwd` 设置新密码；
4. `user reset-totp` 清除 TOTP；再让用户在 `/auth/manage` 重新绑定 TOTP、
   解绑/重绑 WebAuthn，并重新生成恢复码；
5. 在审计中回溯该用户的 `login`、`step_up`、`password_change`、
   `mfa_*` 与来源 IP；
6. 若 `ticket` 站点受影响，轮换 `ticket.key` 强制所有票据失效；
7. 恢复账号前确认攻击者没有保留 OAuth 绑定；CLI 只清 TOTP，恢复码必须由
   用户在自助页重新生成。

### 9.2 密钥泄露（`ticket.key` / `totp.key` / `oauth.key` / `webauthn.key`）

1. 立即轮换对应密钥（见第 2 节），并重启服务；
2. `ticket.key` 泄露意味着可以伪造任意 ticket：轮换后确认 nginx 的 njs
   已读到新密钥（脚本按 mtime 感知，必要时 `nginx -s reload`）；
3. `totp.key` 泄露意味着可以解密 TOTP secret：轮换并强制所有用户重新绑定；
4. `oauth.key` 泄露只影响 10 分钟窗口，但仍应轮换并检查异常回调；
5. 排查泄露途径（备份、镜像层、日志、误提交），修复后再恢复。

### 9.3 数据库泄露或篡改

1. 断开数据库网络访问，保留快照用于取证；
2. 轮换数据库凭据、`ticket.key` 与其它密钥；
3. 检查 `users` 表是否被插入后门账号（`user list` 与审计对比）、
   `sessions` 是否有未知记录、`audit` 是否被删除；
4. 若密码哈希泄露，强制所有用户重置密码（当前 Argon2id 参数较强，但仍应
   按组织策略评估）；
5. 恢复时使用已知良好的备份，并重新执行 `check-config`。

### 9.4 主机或容器失陷

本服务持有密钥与会话库，主机失陷等同于全部失陷：

1. 隔离主机，停止服务；
2. 从已知良好的镜像/主机重建，不要在原机上“清理”；
3. 轮换全部四个密钥、数据库凭据、OAuth client secret、SMTP 密码；
4. 让所有用户重置密码并重新绑定 MFA；
5. 审计外发日志中攻击者可能访问过的所有会话与配置变更。

### 9.5 代理配置错误

如果发现 `X-Forwarded-For` 被追加而非覆盖、或 `X-Auth-Site` 可由客户端控制：

1. 修正代理配置并 reload；
2. 检查限速是否被绕过（同一账号大量失败但未触发 429）；
3. 检查是否有跨站点访问（用 `X-Auth-Site` 切换站点）；
4. 轮换会话：禁用再启用受影响用户，或轮换 `ticket.key`。

## 10. 加固清单

部署前逐项确认：

- [ ] 服务以独立系统用户运行，unit 启用 `NoNewPrivileges`、
      `ProtectSystem=strict`、`ProtectHome`、`PrivateTmp` 等加固项；
- [ ] `/etc/smart-http-auth` 为 `0750`，`secrets.env` 为 `0600`；
- [ ] `<data_dir>` 为 `0700`，四个密钥为 `0600`，且不在配置目录/版本库；
- [ ] `admin_listen` 为 loopback 或空；远程访问走 SSH 隧道，或在 TLS 后配置 `admin_token`；
- [ ] 代理覆盖 `X-Forwarded-For`、`X-Forwarded-Proto`、`Host`、
      `X-Auth-Site`，不透传客户端值；
- [ ] 只反代 `/_auth` 与 `/auth/*`，业务流量不经过本服务；
- [ ] TLS 由代理终止，HTTP 强制跳转 HTTPS；Cookie 带 `Secure`；
- [ ] `password_min_length` 符合组织策略；`enumeration_protection = true`；
- [ ] `rate_limit_backend = "database"`（多实例）或确认单实例内存限速足够；
- [ ] 数据库账号只拥有本库/schema 权限，连接使用 TLS；
- [ ] 审计开启并外发，保留期满足合规要求；
- [ ] 备份包含配置、系统库、用户库与四个密钥，且备份加密；
- [ ] 已演练：密钥轮换、会话吊销、账号禁用、数据库恢复；
- [ ] `ticket` 站点明确接受“到期才失效”的吊销语义，敏感路径用
      `auth_request`；
- [ ] 监控覆盖登录失败、限速、管理端事件与 5xx。

## 11. 相关文档

- 安装与首次部署：[installation.md](installation.md)
- 日常运维、备份、升级、HA：[operations.md](operations.md)
- 威胁模型与完整配置：[design.md](design.md)
