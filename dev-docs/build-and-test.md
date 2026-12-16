# 构建与测试约束

- 版本：0.1
- 日期：2026-12-13
- 英文版：[docs/en/build-and-test.md](../docs/en/build-and-test.md)

---

## 0. 铁律

1. **禁止在本机编译。**
   包括但不限于：`cmake --build`、`make`、`ninja`、`g++`、`gcc`、`clang`、`c++`、`ld`、`ar`、`cc`、`go build`、`cargo build`。
   本机内存有限，编译可能直接导致死机。任何“先本地编一下试试”的念头都必须放弃。

2. **Docker 只用于测试，不用于编译。**
   容器里同样不运行编译器和链接器；测试只运行 CI 产出的二进制。

3. **编译只发生在 CI。**
   推 `dev-*` 分支，由 GitHub Actions 构建；用 `gh` 查看与下载产物。

4. **不要销毁容器。**
   用户可能要看现场；容器保留，不要 `docker rm`、`docker system prune`。

5. **不要污染主机。**
   不装系统包、不写系统目录、不启系统服务、不改全局配置；所有临时文件放 `/tmp/opencode`。

6. **共享数据库只碰自己的 schema。**
   PostgreSQL 测试库为 `srv-d4-sql` 上的 `test` 库（用户 `test`/`test`）。集成测试只能使用
   自己生成的 `sha_test_<pid>_<时间戳>` schema，结束时只 `DROP` 这个 schema；绝不删表、
   不写 `public`、不碰别人的对象。MySQL 本地测试库为宿主机 MariaDB 的
   `smart_http_auth_test` 库（用户 `sha_test`，权限仅限该库），测试容器通过
   `172.17.0.1:3306` 连接；DSN 形如
   `mysql://sha_test:<password>@172.17.0.1:3306/smart_http_auth_test`，密码不写入仓库。

## 1. CI

- 远端：`git@github.com:Jianyin-Li/SmartHTTPAuth.git`
- 分支：`dev-*`（例如 `dev/init`、`dev/auth-request`）
- 平台：GitHub Actions
- 运行环境：Debian trixie（与测试容器一致，避免 glibc 不匹配）
- 构建：CMake + Ninja，`RelWithDebInfo`
- 测试：`ctest`，单元测试 + 集成测试
- 产物：二进制、测试二进制、njs 脚本、示例配置
- 工作流文件：`.github/workflows/ci.yml`（随代码骨架一起提交）

常用命令：

```sh
gh run list --limit 10
gh run watch <run-id>
gh run download <run-id> -n smart-http-auth-linux-amd64
```

构建失败、CI 报错、需要用户介入时，用 ntfy 通知。

## 2. 本机测试容器

只用于运行 CI 产物与集成测试：

```sh
docker run -d --name sha-test \
  --cpus=1 \
  --memory=512m --memory-swap=512m \
  --pids-limit=256 \
  --add-host srv-d4-sql:100.64.0.5 \
  debian:trixie sleep infinity
```

- `--add-host` 把共享 PostgreSQL 主机名映射进容器（IP 以主机 `getent hosts srv-d4-sql`
  为准）；已存在的 `sha-test` 可直接在 `/etc/hosts` 里追加同样的映射。

- 容器名固定 `sha-test`。
- **不要删除**；即使测试结束也保留。
- 如容器不存在，按同样参数重建，并记录原因。
- 资源上限 1 核 / 512 MB；测试并发要压低，避免 OOM。
- 需要 nginx / njs / sqlite 客户端时，在容器内 `apt-get install`（这是运行依赖，不是编译）。
- 不要把主机目录以读写方式挂进容器；用 `docker cp` 传产物，或只读挂载仓库。
- 不要使用 `--privileged`、不要挂 docker socket。

运行示例：

```sh
docker cp artifacts/smart-http-auth sha-test:/usr/local/bin/
docker cp artifacts/tests sha-test:/opt/sha-tests/
docker exec sha-test /opt/sha-tests/sha_unit_tests
docker exec sha-test /opt/sha-tests/run_integration.sh
```

## 3. 产物与一致性

- CI 在 Debian trixie 上构建；本机容器也是 `debian:trixie`，保证动态库版本一致。
- 下载后先校验 SHA256，再 `docker cp`。
- 不在容器里重新链接或替换库。

## 4. 测试矩阵

| 层级 | 内容 | 环境 |
|---|---|---|
| 单元 | 配置解析、路径规范化、阈值继承、CEL、会话、票据、Argon2 | CI + 容器 |
| 集成 | nginx `auth_request`：basic / mixed / external | 容器（nginx + 本服务） |
| 集成 | njs `ticket`：验签、过期、步进、重签 | 容器（nginx + njs） |
| 数据库 | SQLite | 容器 |
| 数据库 | MySQL | CI service（`mariadb:11.8`） |
| 数据库 | PostgreSQL | 本机容器，`SHA_TEST_PG_DSN=postgres://test:test@srv-d4-sql:5432/test`，测试自建 schema |
| 高可用 | 两个实例共享同一数据库 | CI services |

512 MB 限制下：

- 单元测试串行执行；
- 集成测试按场景分批，避免同时起多个 nginx；
- 不在容器里跑 MySQL/PG 服务（内存不够），这两项放 CI。

## 5. 分支与提交

- 在 `dev-*` 分支开发；未经用户明确要求不推 `main`。
- 每次推送前确认没有把密钥、真实 DSN、token 写进仓库。
- 如果 SSH 推送被拒（签名密钥锁定），用 ntfy 高优先级通知，暂停等待解锁。

## 6. 通知

以下情况使用 `ntfy-notify`：

- 构建失败、测试失败、配置错误；
- 需要用户提供信息（数据库账号、OAuth 凭据、密钥解锁）；
- 阶段成果（骨架完成、模块完成、CI 全绿）；
- 计划完成；
- 任何阻塞。

优先级：问题/阻塞用 `high`，阶段成果用 `2`，测试消息用 `1`。
