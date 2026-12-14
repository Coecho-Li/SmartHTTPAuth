# Build and Test Constraints

- Version: 0.1
- Date: 2026-12-13

---

## 0. Iron Rules

1. **Do not compile on this machine.**
   This includes but is not limited to: `cmake --build`, `make`, `ninja`, `g++`, `gcc`, `clang`, `c++`, `ld`, `ar`, `cc`, `go build`, `cargo build`.
   Local memory is limited, and compiling may crash the machine outright. Any notion of "let me just build it locally to check" must be abandoned.

2. **Docker is for testing only, never for compiling.**
   No compilers or linkers run inside the container either; tests only execute binaries produced by CI.

3. **Compilation happens only in CI.**
   Push a `dev-*` branch and let GitHub Actions build it; use `gh` to inspect and download artifacts.

4. **Do not destroy the container.**
   The user may want to inspect the live state; keep the container, and do not run `docker rm` or `docker system prune`.

5. **Do not pollute the host.**
   Do not install system packages, write to system directories, start system services or modify global configuration; put all temporary files in `/tmp/opencode`.

6. **In shared databases, touch only your own schema.**
   The PostgreSQL test database is `test` (user `test`/`test`) on `srv-d4-sql`. Integration tests may only use
   their own generated `sha_test_<pid>_<epoch>` schema, and must only `DROP` that schema at the end; never drop tables,
   never write to `public`, never touch other people's objects. The local MySQL test database is
   `smart_http_auth_test` on the host MariaDB (user `sha_test`, privileges limited to that database);
   the test container reaches it at `172.17.0.1:3306`, with a DSN such as
   `mysql://sha_test:<password>@172.17.0.1:3306/smart_http_auth_test`. The password is not committed.

## 1. CI

- Remote: `git@github.com:Jianyin-Li/SmartHTTPAuth.git`
- Branches: `dev-*` (e.g. `dev/init`, `dev/auth-request`)
- Platform: GitHub Actions
- Runtime environment: Debian trixie (identical to the test container, to avoid glibc mismatches)
- Build: CMake + Ninja, `RelWithDebInfo`
- Tests: `ctest`, unit tests + integration tests
- Artifacts: binaries, test binaries, njs scripts, example configurations
- Workflow file: `.github/workflows/ci.yml` (committed together with the code skeleton)

Common commands:

```sh
gh run list --limit 10
gh run watch <run-id>
gh run download <run-id> -n smart-http-auth-linux-amd64
```

When a build fails, CI errors out, or user intervention is needed, notify via ntfy.

## 2. Local test container

Used only to run CI artifacts and integration tests:

```sh
docker run -d --name sha-test \
  --cpus=1 \
  --memory=512m --memory-swap=512m \
  --pids-limit=256 \
  --add-host srv-d4-sql:100.64.0.5 \
  debian:trixie sleep infinity
```

- `--add-host` maps the shared PostgreSQL hostname into the container (take the IP from `getent hosts srv-d4-sql` on the host
  as the source of truth); for an existing `sha-test`, simply append the same mapping to `/etc/hosts`.

- The container name is fixed as `sha-test`.
- **Do not delete it**; keep it even after testing finishes.
- If the container does not exist, recreate it with the same parameters and record why.
- Resource limits are 1 core / 512 MB; keep test concurrency low to avoid OOM.
- If nginx / njs / sqlite clients are needed, `apt-get install` them inside the container (these are runtime dependencies, not compilation).
- Do not mount host directories into the container read-write; use `docker cp` to transfer artifacts, or mount the repository read-only.
- Do not use `--privileged`, and do not mount the docker socket.

Example run:

```sh
docker cp artifacts/smart-http-auth sha-test:/usr/local/bin/
docker cp artifacts/tests sha-test:/opt/sha-tests/
docker exec sha-test /opt/sha-tests/sha_unit_tests
docker exec sha-test /opt/sha-tests/run_integration.sh
```

## 3. Artifacts and consistency

- CI builds on Debian trixie, and the local container is also `debian:trixie`, guaranteeing identical shared-library versions.
- After downloading, verify the SHA256 first, then `docker cp`.
- Do not relink or substitute libraries inside the container.

## 4. Test matrix

| Level | Content | Environment |
|---|---|---|
| Unit | Config parsing, path normalization, threshold inheritance, CEL, sessions, tickets, Argon2/bcrypt/PBKDF2 | CI + container |
| Integration | nginx `auth_request`: basic / mixed / external | container (nginx + this service) |
| Integration | njs `ticket`: signature verification, expiry, stepping, re-signing | container (nginx + njs) |
| Database | SQLite | container |
| Database | MySQL | CI service (`mariadb:11.8`) |
| Database | PostgreSQL | local container, `SHA_TEST_PG_DSN=postgres://test:test@srv-d4-sql:5432/test`, tests create their own schema |
| High availability | Two instances sharing the same database | CI services |

Under the 512 MB limit:

- unit tests run serially;
- integration tests are batched by scenario, to avoid starting several nginx instances at once;
- do not run MySQL/PG servers inside the container (not enough memory); those two belong in CI.

## 5. Branches and commits

- Develop on `dev-*` branches; do not push to `main` without an explicit request from the user.
- Before every push, confirm that no secrets, real DSNs or tokens have been committed to the repository.
- If an SSH push is rejected (signing key locked), notify with a high-priority ntfy message and pause until it is unlocked.

## 6. Notifications

Use `ntfy-notify` in the following cases:

- build failures, test failures, configuration errors;
- needing information from the user (database accounts, OAuth credentials, key unlock);
- milestone results (skeleton complete, module complete, CI fully green);
- plan completed;
- any blocker.

Priority: `high` for problems/blockers, `2` for milestone results, `1` for test messages.
