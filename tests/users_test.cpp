// SPDX-License-Identifier: GPL-3.0-or-later
#include "users.hpp"

#include "store_users.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <fstream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {

int failures = 0;

void fail(const char* message, const std::string& detail = {}) {
    std::fprintf(stderr, "FAIL: %s", message);
    if (!detail.empty()) {
        std::fprintf(stderr, " (%s)", detail.c_str());
    }
    std::fputc('\n', stderr);
    ++failures;
}

void check(bool condition, const char* message, const std::string& detail = {}) {
    if (!condition) {
        fail(message, detail);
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

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-users-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }

    fs::path path(const std::string& name) const { return root / name; }
};

void expect_source_error(const std::function<void()>& action, const std::string& needle,
                         const char* what) {
    try {
        action();
    } catch (const sha::users::UserSourceError& error) {
        if (std::string(error.what()).find(needle) != std::string::npos) {
            return;
        }
        fail(what, std::string("wrong message: ") + error.what());
        return;
    } catch (const std::exception& error) {
        fail(what, std::string("wrong exception: ") + error.what());
        return;
    }
    fail(what, "no error thrown");
}

void test_txt_source() {
    Fixture fixture;
    const fs::path file = fixture.path("users.txt");
    write_file(file, R"txt(# users file
alice:$argon2id$v=19$m=65536,t=3,p=4$aaa$bbb:staff,admins
bob:$argon2id$v=19$m=65536,t=3,p=4$ccc$ddd
  carol  : $argon2id$v=19$m=65536,t=3,p=4$eee$fff : ops
)txt");

    const auto source = sha::users::make_txt_source(file.string());

    check(source->list().size() == 3, "three txt users");

    const auto alice = source->find("ALICE");
    check(alice.has_value(), "alice found case-insensitively");
    check(alice->username == "alice", "alice keeps display case");
    check(alice->groups.size() == 2, "alice has two groups");
    check(alice->groups.front() == "staff", "alice first group");

    const auto carol = source->find("carol");
    check(carol.has_value(), "padded carol parsed");
    check(carol->groups.size() == 1 && carol->groups.front() == "ops", "carol group");

    check(!source->find("nobody").has_value(), "unknown user not found");
    check(!source->last_error().has_value(), "no load error");
}

void test_txt_duplicate_and_malformed() {
    Fixture fixture;
    const fs::path duplicate = fixture.path("duplicate.txt");
    write_file(duplicate, "alice:hash1\nALICE:hash2\n");
    expect_source_error(
        [&] { (void)sha::users::make_txt_source(duplicate.string()); }, "duplicate username",
        "duplicate txt username");

    const fs::path malformed = fixture.path("malformed.txt");
    write_file(malformed, "alicehash\n");
    expect_source_error(
        [&] { (void)sha::users::make_txt_source(malformed.string()); }, "expected username:hash",
        "malformed txt line");

    expect_source_error(
        [&] { (void)sha::users::make_txt_source(fixture.path("missing.txt").string()); },
        "cannot open", "missing txt file");
}

void test_csv_source() {
    Fixture fixture;
    const fs::path file = fixture.path("users.csv");
    write_file(file, R"csv(login,hash,roles,off,mail
"alice","$argon2id$aaa","staff;admins",,"alice@example.com"
"bob, jr","$argon2id$bbb","staff","1",
"eve ""e""","$argon2id$ccc",,,
)csv");

    const std::map<std::string, std::string> columns = {
        {"username", "login"}, {"password", "hash"},  {"groups", "roles"},
        {"disabled", "off"},   {"email", "mail"},
    };
    const auto source = sha::users::make_csv_source(file.string(), columns);

    check(source->list().size() == 3, "three csv users");

    const auto alice = source->find("alice");
    check(alice.has_value(), "alice parsed");
    check(alice->groups.size() == 2, "alice groups");
    check(alice->email == "alice@example.com", "alice email");
    check(!alice->disabled, "alice enabled");

    const auto bob = source->find("Bob, JR");
    check(bob.has_value(), "username with comma parsed");
    check(bob->username == "bob, jr", "quoted comma preserved");
    check(bob->disabled, "bob disabled");

    const auto eve = source->find("eve \"e\"");
    check(eve.has_value(), "escaped quotes parsed");
    check(eve->username == "eve \"e\"", "escaped quote preserved");
    check(eve->groups.empty(), "eve has no groups");
}

void test_csv_missing_columns() {
    Fixture fixture;
    const fs::path file = fixture.path("bad.csv");
    write_file(file, "login,other\nalice,hash\n");

    const std::map<std::string, std::string> columns = {{"username", "login"},
                                                        {"password", "hash"}};
    expect_source_error(
        [&] { (void)sha::users::make_csv_source(file.string(), columns); },
        "missing password column", "missing password column");
}

void test_csv_default_column_names() {
    Fixture fixture;
    const fs::path file = fixture.path("plain.csv");
    write_file(file, "username,password,groups\nalice,hash,ops;dev\n");
    const auto source = sha::users::make_csv_source(file.string(), {});
    const auto alice = source->find("alice");
    check(alice.has_value(), "default column names work");
    check(alice->password_hash == "hash", "password from default column");
}

void test_reload() {
    Fixture fixture;
    const fs::path file = fixture.path("reload.txt");
    write_file(file, "alice:hash1:staff\n");

    const auto source = sha::users::make_txt_source(file.string());
    check(source->find("alice").has_value(), "alice before reload");
    check(!source->find("bob").has_value(), "bob absent before reload");

    // Use fixed, distinct stamps so the test never depends on the filesystem
    // clock granularity or on how fast the two writes happen.
    const auto stamp = fs::last_write_time(file);
    write_file(file, "alice:hash1:staff\nbob:hash2\n");
    fs::last_write_time(file, stamp + std::chrono::seconds(5));
    source->reload_if_changed();

    check(source->find("bob").has_value(), "bob after reload");
    check(!source->last_error().has_value(), "reload without error");

    write_file(file, "alice:hash1\nALICE:hash3\n");
    fs::last_write_time(file, stamp + std::chrono::seconds(10));
    source->reload_if_changed();

    check(source->last_error().has_value(), "failed reload reports error");
    check(source->last_error()->find("duplicate username") != std::string::npos,
          "reload error mentions duplicate");
    check(source->find("bob").has_value(), "old data kept after failed reload");
}

void test_inline_source() {
    sha::config::Namespace ns;
    ns.name = "solo";
    ns.type = sha::config::NamespaceType::Basic;
    ns.store = sha::config::Store::Inline;
    sha::config::InlineUser inline_user;
    inline_user.username = "Solo";
    inline_user.password_hash = "$argon2id$hash";
    inline_user.groups = {"operators"};
    ns.inline_user = inline_user;

    const auto source = sha::users::make_source(ns);
    const auto user = source->find("SOLO");
    check(user.has_value(), "inline user found case-insensitively");
    check(user->groups.size() == 1 && user->groups.front() == "operators", "inline groups");
    check(source->list().size() == 1, "inline list size");
}

void test_sqlite_source() {
    Fixture fixture;
    sha::config::Namespace ns;
    ns.name = "corp";
    ns.type = sha::config::NamespaceType::Mixed;
    ns.store = sha::config::Store::Sqlite;
    ns.dsn = fixture.path("corp.db").string();

    const auto source = sha::users::make_source(ns);
    check(source->list().empty(), "new sqlite namespace is empty");
    check(!source->find("alice").has_value(), "sqlite lookup on empty namespace");

    auto store = sha::store::open_sqlite_user_store(ns.dsn, ns.name);
    auto statement = store->database().prepare(
        "INSERT INTO users (id, username, username_lower, password_hash, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, 1, 1)");
    statement->bind(1, "u1").bind(2, "Alice").bind(3, "alice").bind(4, "$argon2id$hash");
    statement->step();

    const auto alice = source->find("ALICE");
    check(alice.has_value(), "sqlite user found case-insensitively");
    check(alice->username == "Alice", "sqlite display case preserved");
}

}  // namespace

int main() {
    test_txt_source();
    test_txt_duplicate_and_malformed();
    test_csv_source();
    test_csv_missing_columns();
    test_csv_default_column_names();
    test_reload();
    test_inline_source();
    test_sqlite_source();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("users tests passed");
    return 0;
}
