# 部署

本目录提供 systemd 与容器两种参考部署方式。二进制、服务与 socket 名称统一为
`smart-http-auth`，配置默认在 `/etc/smart-http-auth/config.toml`。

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

- `/etc/smart-http-auth/secrets.env` 存放 SMTP/OAuth 等环境变量，权限建议 `0600`。
- 认证 socket 默认在 `/run/smart-http-auth/auth.sock`。nginx worker 需要能读写它：
  可把 worker 加入 `smart-http-auth` 组，或在 unit 中启用 `SupplementaryGroups=www-data`
  并调整 `RuntimeDirectoryMode`。
- `ProtectSystem=strict` 已把根文件系统设为只读；需要写的目录由
  `ReadWritePaths` 显式放开。
- 修改监听地址或管理端地址需要重启；仅改配置内容可通过管理端“重新加载”或
  `POST /reload` 热重载。

## 容器

```bash
cd deploy/docker
mkdir -p config run
cp ../../examples/config.toml config/config.toml
cp -r ../../examples/sites.d config/sites.d
docker compose up --build
```

- `./config` 以只读方式挂载到 `/etc/smart-http-auth`。
- `sha-data` 保存 SQLite、票据/WebAuthn/OAuth 密钥和站点策略快照。
- `./run` 与 nginx 容器共享，socket 路径需在配置和 nginx 中一致。
- 管理端只发布到宿主机 `127.0.0.1:9091`；不要暴露到公网。
- 容器以非 root 用户运行并丢弃全部 capability。若站点监听 1024 以下端口，
  请改用 8080 等高位端口，由前置代理转发。

## 高可用

多实例部署时把系统库换成共享的 MySQL/PostgreSQL，并让每个实例拿到相同的
`data_dir/ticket.key`、`webauthn.key`、`oauth.key`。SQLite 和内存限速只适合单实例。
`GET /auth/health` 可作为就绪探针，`GET /metrics` 在管理端提供 Prometheus 指标。

```toml
[system]
driver = "postgres"
dsn = "postgres://sha:secret@srv-d4-sql:5432/sha?schema=auth"
```

`[system]` 不配置时使用 `data_dir/system.db`；`mysql`/`postgres` 必须显式给 `dsn`。
