// SPDX-License-Identifier: GPL-3.0-or-later
#include "user_cli.hpp"

#include "cli.hpp"
#include "store_users.hpp"

#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {

int failures = 0;

void check(bool condition, const char* message, const std::string& detail = {}) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s", message);
        if (!detail.empty()) {
            std::fprintf(stderr, " (%s)", detail.c_str());
        }
        std::fputc('\n', stderr);
        ++failures;
    }
}

void write_file(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    out.close();
    if (!out) {
        throw std::runtime_error("cannot write " + path.string());
    }
}

struct Fixture {
    fs::path root;
    fs::path main;
    fs::path sites;
    fs::path users;
    fs::path legacy;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-user-cli-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        main = root / "config.toml";
        sites = root / "sites.d";
        users = root / "corp.db";
        legacy = root / "legacy.csv";
        fs::create_directories(sites);

        write_file(main, "[server]\ndata_dir = \"" + root.string() +
                             "\"\nlisten = \"unix:" + root.string() +
                             "/auth.sock\"\n"
                             "\n[points]\npassword = 5\n"
                             "\n[namespaces.corp]\ntype = \"mixed\"\ndriver = \"sqlite\"\n"
                             "dsn = \"" +
                             users.string() +
                             "\"\n"
                             "\n[namespaces.legacy]\ntype = \"basic\"\ndriver = \"csv\"\n"
                             "path = \"" +
                             legacy.string() +
                             "\"\n"
                             "columns = { username = \"login\", password = \"hash\", "
                             "groups = \"roles\" }\n");
        write_file(sites / "blog.toml",
                   "mode = \"mixed\"\nnamespace = \"corp\"\nmethods = [\"password\"]\n"
                   "\n[policy]\ndefault = 10\n");
    }

    ~Fixture() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }

    sha::Options import_options() const {
        sha::Options options;
        options.command = "user";
        options.subcommand = "import";
        options.config = main.string();
        options.namespace_name = "corp";
        options.from_namespace = "legacy";
        return options;
    }
};

void write_legacy(const fs::path& path) {
    write_file(path,
               "login,hash,roles\n"
               "alice,$argon2id$first,staff;ops\n"
               "bob,$argon2id$second,ops\n");
}

void test_import_copies_users() {
    Fixture fixture;
    write_legacy(fixture.legacy);

    const auto options = fixture.import_options();
    check(sha::run_user_command(options) == 0, "the import succeeds");

    const auto store = sha::store::open_sqlite_user_store(fixture.users.string(), "corp");
    const auto alice = store->find("alice");
    check(alice.has_value(), "an imported user exists");
    if (alice.has_value()) {
        check(alice->password_hash == "$argon2id$first", "the hash is copied verbatim");
        check(alice->groups.size() == 2, "groups are imported");
        check(!alice->disabled, "an enabled user stays enabled");
    }

    // Running it again skips existing users unless --force is given.
    write_file(fixture.legacy,
               "login,hash,roles\n"
               "alice,$argon2id$updated,staff;ops\n"
               "bob,$argon2id$second,ops\n");
    check(sha::run_user_command(options) == 0, "a second import succeeds");
    const auto unchanged = store->find("alice");
    check(unchanged.has_value() && unchanged->password_hash == "$argon2id$first",
          "an existing user is skipped by default");

    sha::Options forced = options;
    forced.force = true;
    check(sha::run_user_command(forced) == 0, "a forced import succeeds");
    const auto updated = store->find("alice");
    check(updated.has_value() && updated->password_hash == "$argon2id$updated",
          "--force replaces the stored hash");
}

void test_import_rejects_external_source() {
    Fixture fixture;
    write_file(fixture.main,
               "[server]\ndata_dir = \"" + fixture.root.string() +
                   "\"\nlisten = \"unix:" + fixture.root.string() +
                   "/auth.sock\"\npublic_url = \"https://auth.example.com\"\n"
                   "\n[oauth.providers.corp]\nissuer = \"https://idp.example.com\"\n"
                   "authorize_url = \"https://idp.example.com/authorize\"\n"
                   "token_url = \"https://idp.example.com/token\"\n"
                   "userinfo_url = \"https://idp.example.com/userinfo\"\n"
                   "client_id = \"abc\"\n"
                   "\n[namespaces.corp]\ntype = \"mixed\"\ndriver = \"sqlite\"\n"
                   "dsn = \"" +
                   fixture.users.string() +
                   "\"\n"
                   "\n[namespaces.sso]\ntype = \"external\"\nprovider = \"corp\"\n");
    write_file(fixture.sites / "blog.toml",
               "mode = \"mixed\"\nnamespace = \"corp\"\nmethods = [\"password\"]\n"
               "\n[policy]\ndefault = 10\n");
    write_file(fixture.sites / "portal.toml",
               "mode = \"external_oauth\"\nnamespace = \"sso\"\n"
               "match = \"true\"\n");

    sha::Options options = fixture.import_options();
    options.from_namespace = "sso";
    check(sha::run_user_command(options) != 0, "an external namespace is rejected");
}

}  // namespace

int main() {
    test_import_copies_users();
    test_import_rejects_external_source();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("user CLI tests passed");
    return 0;
}
