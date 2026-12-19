# 安装与首次部署

本文件面向第一次部署 SmartHTTPAuth 的运维人员。设计细节见
[设计文档](design.md)，日常维护见[运维手册](operations.md)，加固与事件处置见
[安全运维](security.md)。

SmartHTTPAuth 是反向代理旁边的 forward-auth 服务：它只处理 `/_auth`
（或 `/auth/check`）与 `/auth/*`，不代理、也不接触业务流量。

## 1. 支持范围

- 构建与运行平台：Debian 13（trixie）x86_64；需要 C++20 工具链。
- 运行依赖：`libargon2`、`libsqlite3`、`libmariadb`、`libpq`、`libssl`、
  `libtomlplusplus`、`libcrypt`（仅用于校验 bcrypt 旧哈希）。
- 反向代理：nginx `auth_request`（推荐）或 Traefik `ForwardAuth`。
- ticket 零子请求模式需要 nginx njs >= 0.7.9，并使用
  `contrib/njs/smart-http-auth.js`。
- 服务自身不终止 TLS。TLS 由 nginx/Traefik 终止，并通过
  `X-Forwarded-Proto` 告知本服务。

## 2. 获取二进制

四种方式任选其一：

1. 从 GitHub Release 安装 `.deb`（amd64/arm64，Debian trixie）：
   `sudo apt install ./smart-http-auth_<版本>_<架构>.deb`。包内自带加固过的
   systemd unit 与 `/usr/share/smart-http-auth/examples` 示例配置；服务不会
   自动启用，先按 `debian/README.Debian` 或下文准备好配置再
   `systemctl enable --now smart-http-auth`；
2. 从 GitHub Actions 下载 `smart-http-auth-debian-trixie` artifact；
3. 使用 `deploy/docker/` 中的镜像；
4. 从源码构建：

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

二进制、systemd 服务与 socket 名称统一为 `smart-http-auth`。

## 3. 系统用户与目录

服务以独立系统用户运行，只需要读配置、写数据目录：

```sh
sudo useradd --system --home-dir /var/lib/smart-http-auth \
    --shell /usr/sbin/nologin smart-http-auth
sudo install -d -m 0750 -o smart-http-auth -g smart-http-auth \
    /etc/smart-http-auth /var/lib/smart-http-auth
```

目录约定：

| 路径 | 用途 |
|---|---|
| `/etc/smart-http-auth/config.toml` | 主配置 |
| `/etc/smart-http-auth/sites.d/` | 站点配置，必须存在 |
| `/etc/smart-http-auth/secrets.env` | SMTP/OAuth 等环境变量，建议 `0600` |
| `/var/lib/smart-http-auth/` | SQLite、系统库、密钥、策略快照 |
| `/run/smart-http-auth/auth.sock` | 反向代理连接的 Unix socket |

密钥文件（`ticket.key`、`totp.key`、`webauthn.key`、`oauth.key`）由服务在
第一次需要时以 `0600` 自动创建。不要把它们放进配置目录或版本库。

## 4. 最小配置

主配置放在 `/etc/smart-http-auth/config.toml`，站点放在同目录的
`sites.d/*.toml`。完整示例见 `examples/`。

```toml
# /etc/smart-http-auth/config.toml
[server]
listen = "unix:/run/smart-http-auth/auth.sock"
admin_listen = "127.0.0.1:9091"      # 设为 "" 可关闭；非回环监听需 admin_allow_remote + admin_token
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

`sites.d/` 即使暂时没有站点也必须存在。每个站点用到的因子都必须在
`[points]` 中显式给分，缺失会导致启动失败。

## 5. 校验、初始化与第一个用户

先以服务用户身份校验配置，能同时发现权限问题：

```sh
sudo -u smart-http-auth smart-http-auth check-config \
    --config /etc/smart-http-auth/config.toml
```

SQL 命名空间首次使用前可以显式建表（服务启动和 CLI 也会自动迁移）：

```sh
sudo -u smart-http-auth smart-http-auth init-db \
    --config /etc/smart-http-auth/config.toml -n corp
```

创建用户（密码从标准输入读取）：

```sh
read -rsp "Password: " PW; echo
printf '%s\n' "$PW" | sudo -u smart-http-auth smart-http-auth user add \
    --config /etc/smart-http-auth/config.toml -n corp -u alice -g staff
unset PW
```

需要邮件验证码或邮件重置时，设置已验证邮箱并配置 `[smtp]`：

```sh
sudo -u smart-http-auth smart-http-auth user email \
    --config /etc/smart-http-auth/config.toml -n corp -u alice \
    --email alice@example.com
```

TOTP / WebAuthn 由用户在登录后通过自助管理页（`/auth/manage`）绑定；
该页面的阈值由站点配置的 `manage_path` 决定，默认 `/auth/manage`。

## 6. systemd

```sh
sudo install -m 0644 deploy/systemd/smart-http-auth.service \
    /etc/systemd/system/smart-http-auth.service
sudo install -m 0600 /dev/null /etc/smart-http-auth/secrets.env
sudo systemctl daemon-reload
sudo systemctl enable --now smart-http-auth
sudo systemctl status smart-http-auth
```

- `secrets.env` 由 systemd 以 root 读取后再降权，只需要 root 可读；
  在其中写 `SHA_SMTP_PASSWORD=...`、`SHA_OAUTH_CORP_SECRET=...` 等变量。
- 配置里的 `client_secret_env` / `password_env` 只写变量名，不写明文。
- nginx worker 需要访问 socket。可选择把 worker 加入 `smart-http-auth`
  组，或在 unit 中启用 `SupplementaryGroups=www-data`（socket 权限为 `0660`）。
- unit 默认启用 `ProtectSystem=strict`，需要写的目录已通过
  `ReadWritePaths` 放开；如果把 `data_dir` 改到别处，要同步修改该行。

## 7. 反向代理

### nginx（auth_request）

只反代 `/_auth` 与 `/auth/`，业务页面不经过本服务。完整示例见
`examples/nginx/auth-request.conf`，关键部分：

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
    # 多个站点共用一个 socket 时必填：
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

如果站点声明了 `[identity_headers]`，用 `auth_request_set` 从
`$upstream_http_x_auth_user` 等变量取值并转发；身份头默认关闭。

### Traefik（ForwardAuth）

为每个站点声明独立 TCP 监听，ForwardAuth 地址指到该监听即可避免
Host 头歧义：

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

Traefik 对未登录请求返回 401，对 ACL 拒绝返回 403；自动跳转登录页需要
在 Traefik 侧另配错误页或 `errors` 中间件。`/auth/login`、`/auth/mfa`
等页面仍需通过同一站点域名反代到本服务。

## 8. 验证

```sh
# 健康检查（全局，不依赖站点识别）
curl --unix-socket /run/smart-http-auth/auth.sock http://localhost/auth/health

# 管理端指标
curl -s http://127.0.0.1:9091/metrics | head
```

然后用浏览器访问 `https://blog.example.com/`：应跳转到登录页，登录后
能进入业务页面；未达阈值的路径按策略返回 403。

## 9. 容器

```sh
cd deploy/docker
mkdir -p config run
cp ../../examples/config.toml config/config.toml
cp -r ../../examples/sites.d config/sites.d
docker compose up --build
```

容器以非 root 运行、只读根文件系统并丢弃全部 capability；`./config`
只读挂载，`sha-data` 保存运行数据，`./run` 与 nginx 容器共享 socket。
管理端只发布到宿主机 `127.0.0.1`。

## 10. 下一步

- 日常操作、热重载、备份与升级：[运维手册](operations.md)。
- 密钥轮换、加固清单与安全事件处置：[安全运维](security.md)。
- 全部配置项与内部设计：[设计文档](design.md)。
