# 运维手册

本文件覆盖日常运行、热重载、用户/会话管理、日志审计、备份恢复、升级与
多实例部署。安装步骤见[安装文档](installation.md)，安全相关操作见
[安全运维](security.md)。

## 1. 文件与目录

| 路径 | 说明 |
|---|---|
| `/etc/smart-http-auth/config.toml` | 主配置 |
| `/etc/smart-http-auth/sites.d/*.toml` | 站点配置，目录必须存在 |
| `/etc/smart-http-auth/secrets.env` | systemd 环境变量文件（SMTP/OAuth 秘密） |
| `<data_dir>/system.db` 或 `[system] dsn` | 会话、审计、数据库限速 |
| `<data_dir>/corp.db` 等 | SQLite 用户库（若使用） |
| `<data_dir>/ticket.key` | ticket 签名密钥 |
| `<data_dir>/totp.key` | TOTP secret 的加密密钥 |
| `<data_dir>/webauthn.key` | WebAuthn 挑战状态密封密钥 |
| `<data_dir>/oauth.key` | OAuth 待处理状态密封密钥 |
| `<data_dir>/policy/<site>.json` | 导出给 njs 的策略快照 |
| `/run/smart-http-auth/auth.sock` | 反向代理连接的 socket |

密钥文件由服务以 `0600` 自动创建；不要在日志、配置或版本库中出现密钥内容。

## 2. 日常检查

```sh
systemctl status smart-http-auth
journalctl -u smart-http-auth -n 100 --no-pager
journalctl -u smart-http-auth -f

curl --unix-socket /run/smart-http-auth/auth.sock http://localhost/auth/health
curl -s http://127.0.0.1:9091/metrics
```

管理端（默认 `127.0.0.1:9091`）提供总览、会话、用户、审计、配置编辑和
`/metrics`。未配置 `admin_token` 时它只接受本机连接，应通过本机或 SSH
隧道访问；监听非回环地址会拒绝启动，除非同时设置
`admin_allow_remote = true` 与 `admin_token`。

## 3. 配置变更与热重载

可以热重载的内容：站点、命名空间、`[points]`、`[session]`、`[security]`、
`[audit]`、`[smtp]`、`[oauth]` 以及 `[system]`（会打开并切换系统库）。
不能热重载的内容：`server.listen`、`server.admin_listen`、各站点的
`listen`——这些需要重启进程。

SQL 用户库的修改实时生效。CSV/TXT 用户文件在每次认证时按 mtime 与文件
大小检查，编辑后无需重载；解析失败时继续使用上一份有效数据，并在下一次
认证时重试。

三种变更方式：

1. 直接编辑文件后重启：最可靠，但会中断正在处理的请求；
2. 管理端 “配置”页编辑：先校验，成功后原子写入并自动重载；写入前保留
   `.bak`，重载失败会恢复旧文件并再次加载；
3. 手工校验后调用重载接口：

```sh
sudo -u smart-http-auth smart-http-auth check-config \
    --config /etc/smart-http-auth/config.toml

curl -X POST http://127.0.0.1:9091/reload
```

重载会换掉整个认证服务对象，但保留监听 socket；已有会话保存在系统库中，
不会因为重载而丢失。重载失败时旧服务继续运行，响应中会给出原因。

## 4. 用户与 MFA

所有用户命令都作用于 SQL 用户库（CSV/TXT/inline 只读）：

```sh
# 新建；密码从 stdin 读取
printf 'secret\n' | smart-http-auth user add -n corp -u alice -g staff -g ops

# 修改密码（不会自动吊销已有会话，见下）
printf 'new-secret\n' | smart-http-auth user passwd -n corp -u alice

# 邮箱（默认标记为已验证；--unverified 保留未验证）
smart-http-auth user email -n corp -u alice --email alice@example.com

# 禁用/启用：禁用后已有会话在下一次鉴权时被批量吊销
smart-http-auth user disable -n corp -u alice
smart-http-auth user enable  -n corp -u alice

# 清除 TOTP（用户需重新绑定；恢复码只能在 /auth/manage 重新生成）
smart-http-auth user reset-totp -n corp -u alice

# 查看
smart-http-auth user list -n corp
```

`user import` 可从另一个命名空间复制用户（CSV/TXT 也可作源）：

```sh
smart-http-auth user import -n corp --from-namespace legacy
smart-http-auth user import -n corp --from-namespace legacy --force
```

默认跳过已存在的用户名；`--force` 覆盖密码、组、邮箱与禁用状态。
bcrypt/PBKDF2 旧哈希可登录并在首次成功后自动升级为 Argon2id；其它无法
校验的哈希会逐个警告。导入不复制 TOTP/WebAuthn 凭据、会话或审计记录。

用户自助页 `/auth/manage` 支持改密码（可勾选“退出其它设备”）、绑定/解绑
TOTP、恢复码、WebAuthn 与混合站点的 OAuth 因子。

## 5. 会话

```sh
# 最近会话（默认 200 条）
smart-http-auth session list --limit 50

# 强制吊销一个会话
smart-http-auth session revoke --session <id>
```

管理端的“会话”页提供同样的吊销操作。服务每 5 分钟清理一次过期会话行、
限速窗口和超过 `[audit] retention` 的审计记录；因此刚过期但尚未清理的
会话可能短暂出现在列表里。

修改密码**不会**自动吊销会话：需要同时用管理端或 `session revoke` 处理。
（用户在 `/auth/manage` 改密码并勾选“退出其它设备”时会保留当前会话、吊销
其余会话。）

## 6. 日志与审计

- stderr 每行一条日志，`server.log_format = "text"`（默认）或 `"json"`。
- 每个响应带 `X-Request-Id`；访问日志包含
  `request_id`、`method`、`path`、`status`、`duration_ms`、`ip`、`site`、
  `ns`、`user`（适用时）。
- 审计写系统库；设置 `[audit] file` 后同时追加 JSON Lines 文件。
- 审计字段包括时间、站点、命名空间、用户、事件、结果、IP 与详情；默认
  保留 90 天（`[audit] retention`）。

```toml
[audit]
retention = "90d"
file = "/var/log/smart-http-auth/audit.jsonl"
```

服务不会切分审计文件。用 logrotate 的 `copytruncate`，或在重启时轮转：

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

需要长期留存时，把审计导出到外部日志系统；本机文件只是副本，系统库才是
权威数据。

## 7. 备份与恢复

需要备份：

1. `/etc/smart-http-auth/`（配置、站点、`secrets.env`）；
2. 系统库（`system.db` 或 MySQL/PostgreSQL 中的库/schema）；
3. 所有 SQL 用户库；
4. `<data_dir>` 下的四个密钥文件与 `policy/`。

一致性快照示例：

```sh
# SQLite：在线备份，避免直接 cp 正在写入的库
sqlite3 /var/lib/smart-http-auth/system.db \
    ".backup '/backup/system.db'"
sqlite3 /var/lib/smart-http-auth/corp.db \
    ".backup '/backup/corp.db'"

# MySQL
mysqldump --single-transaction --routines \
    -u sha -p smart_http_auth > /backup/smart_http_auth.sql

# PostgreSQL：只备份本服务的 schema
pg_dump -Fc -U sha -d smart_http_auth -n auth > /backup/smart_http_auth.dump

# 配置与密钥
tar -C /etc -czf /backup/etc.tar.gz smart-http-auth
tar -C /var/lib -czf /backup/sha-data.tar.gz smart-http-auth
```

恢复顺序：

1. 停止服务；
2. 恢复配置、数据库和密钥，保持属主为 `smart-http-auth`、密钥权限 `0600`；
3. `check-config`；
4. 启动并检查 `/auth/health` 与登录。

注意：恢复旧系统库会回滚会话、审计与限速状态；恢复旧密钥会让已签发的
ticket 重新有效（如果它们尚未过期）。确认这是预期行为后再启动。

## 8. 升级与回滚

1. 备份（见上一节）；
2. 替换二进制；
3. 以服务用户执行 `check-config`；
4. `systemctl restart smart-http-auth`（或管理端 `POST /reload`）。

打开数据库时会自动执行 schema 迁移；如果数据库由更新版本写过，旧二进制
会拒绝启动而不是损坏数据。因此回滚需要同时恢复升级前的数据库备份。

systemd unit 的加固选项（`ProtectSystem=strict`、`ReadWritePaths`）在升级
后保持不变；若新版本需要新的可写路径，先更新 unit。

## 9. 多实例与高可用

认证状态必须共享，否则同一用户在两个实例上的会话/限速会不一致：

```toml
[system]
driver = "postgres"
dsn = "postgres://sha:secret@db.example.com:5432/sha?schema=auth"

[security]
rate_limit_backend = "database"
```

同时要求：

- 所有用户命名空间也指向共享数据库（本地 SQLite 文件无法跨实例共享）；
- 每个实例拿到相同的 `ticket.key`、`totp.key`、`webauthn.key`、`oauth.key`；
- 负载均衡可以是无状态的；`/auth/health` 用作就绪探针；
- 数据库限速用系统库中的原子计数，适合多实例；`memory` 只适合单实例。

Prometheus 指标是进程内计数，多实例需要在抓取端汇总。常用指标：

- `smart_http_auth_authorize_allow_total` / `..._forbidden_total` /
  `..._login_required_total` / `..._rate_limited_total`
- `smart_http_auth_login_total` / `..._failed_total`
- `smart_http_auth_step_up_total` / `..._failed_total`
- `smart_http_auth_oauth_start_total` / `..._ok_total` / `..._failed_total`
- `smart_http_auth_sessions_created_total` / `..._revoked_total`
- `smart_http_auth_http_requests_total` 及 `2xx/3xx/4xx/5xx` 分类

## 10. 常见问题

| 现象 | 排查 |
|---|---|
| 所有请求 404 `unknown site` | 站点 `hosts` 与请求 Host 不匹配；共享 socket 时补 `X-Auth-Site`；或给站点独立 `listen` |
| 登录成功但业务页仍 401 | 浏览器没有带上 Cookie：检查 Cookie 域、`Secure`（需要 `X-Forwarded-Proto: https`）和代理是否转发 `Cookie` |
| 403 `acl denied` | 组不匹配或路径阈值未达到；看 `/auth/check` 返回和审计 |
| 403 且提示阈值 | 当前因子积分不足；让用户完成 MFA，或检查 `[points]` |
| 429 | 登录限速触发；等待窗口结束或检查是否有暴力尝试 |
| 配置保存后未生效 | 看管理端返回的重载错误；`listen`/`admin_listen` 改动必须重启 |
| 重载失败 | 旧服务仍在运行；用 `check-config` 查看完整错误列表 |
| 数据库错误 | 检查 DSN、网络、schema 权限；PostgreSQL 的 schema 必须存在或允许 `create_schema=1` |
| TOTP 总是不对 | 检查服务器时间同步（NTP）；TOTP 允许 ±1 个 30 秒窗口 |
| OAuth 回调 `redirect_uri` 不匹配 | `server.public_url` 必须与 provider 注册值逐字节一致 |
| ticket 模式 401 | 检查 njs 版本、`policy/<site>.json` 是否导出、nginx 与服务的 `ticket.key` 是否一致 |
| 管理端打不开 | 确认 `admin_listen` 非空；无 token 时只接受回环连接，非回环监听必须配置 `admin_token` 与 `admin_allow_remote` |

排障时优先看 `journalctl` 中的 `request_id` 与审计记录，再用
`X-Request-Id` 关联代理日志。
