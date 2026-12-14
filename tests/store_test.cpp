// SPDX-License-Identifier: GPL-3.0-or-later
#include "store_system.hpp"
#include "store_users.hpp"
#include "rate_limit.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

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

struct Fixture {
    fs::path root;
    fs::path database_path;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-store-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);
        database_path = root / "users.db";
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }
};

void insert_user(sha::db::Database& database, const std::string& id, const std::string& username,
                 const std::string& hash, const std::string& email, bool disabled) {
    auto statement = database.prepare(
        "INSERT INTO users (id, username, username_lower, password_hash, email, email_verified, "
        "disabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)");
    statement->bind(1, id)
        .bind(2, username)
        .bind(3, sha::users::lowercase_ascii(username))
        .bind(4, hash);
    if (email.empty()) {
        statement->bind_null(5);
    } else {
        statement->bind(5, email);
    }
    statement->bind(6, static_cast<std::int64_t>(disabled ? 1 : 0))
        .bind(7, static_cast<std::int64_t>(1700000000000LL))
        .bind(8, static_cast<std::int64_t>(1700000000000LL));
    statement->step();
}

void add_group(sha::db::Database& database, const std::string& user_id, const std::string& group) {
    auto statement = database.prepare("INSERT INTO user_groups (user_id, group_name) VALUES (?, ?)");
    statement->bind(1, user_id).bind(2, group);
    statement->step();
}

void test_empty_store() {
    Fixture fixture;
    const auto store = sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");

    check(store->count() == 0, "new store is empty");
    check(!store->find("nobody").has_value(), "unknown user not found");
    check(store->list().empty(), "empty list");
    check(store->namespace_name() == "corp", "namespace name kept");

    auto statement = store->database().prepare("SELECT value FROM meta WHERE name = ?");
    statement->bind(1, "schema_version");
    check(statement->step(), "schema version row exists");
    check(statement->column_text(0) == std::to_string(sha::store::kUserSchemaVersion),
          "schema version is current");
}

void test_users_and_groups() {
    Fixture fixture;
    const auto store = sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");

    insert_user(store->database(), "u1", "alice", "$argon2id$aaa", "alice@example.com", false);
    add_group(store->database(), "u1", "staff");
    add_group(store->database(), "u1", "admins");
    insert_user(store->database(), "u2", "bob", "$argon2id$bbb", "", true);

    check(store->count() == 2, "two users");

    const auto alice = store->find("ALICE");
    check(alice.has_value(), "alice found case-insensitively");
    check(alice->username == "alice", "display case preserved");
    check(alice->id == "u1", "user id");
    check(alice->password_hash == "$argon2id$aaa", "password hash");
    check(alice->email == "alice@example.com", "email");
    check(!alice->email_verified, "email not verified");
    check(!alice->disabled, "alice enabled");
    check(alice->groups.size() == 2, "alice group count");
    check(alice->groups[0] == "admins" && alice->groups[1] == "staff", "groups sorted");

    const auto bob = store->find("bob");
    check(bob.has_value(), "bob found");
    check(bob->disabled, "bob disabled");
    check(bob->email.empty(), "missing email is empty");
    check(bob->groups.empty(), "bob has no groups");

    const auto users = store->list();
    check(users.size() == 2, "list size");
    check(users[0].username_lower == "alice" && users[1].username_lower == "bob",
          "list ordered by username");
}

void test_duplicate_username() {
    Fixture fixture;
    const auto store = sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");
    insert_user(store->database(), "u1", "alice", "hash1", "", false);

    bool threw = false;
    try {
        insert_user(store->database(), "u2", "ALICE", "hash2", "", false);
    } catch (const sha::db::Error&) {
        threw = true;
    }
    check(threw, "duplicate lowercased username is rejected by the schema");
}

void test_persistence_and_idempotent_migration() {
    Fixture fixture;
    {
        const auto store =
            sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");
        insert_user(store->database(), "u1", "alice", "hash", "", false);
    }
    {
        const auto store =
            sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");
        check(store->count() == 1, "data survives reopen");
        check(store->find("alice").has_value(), "user found after reopen");
    }
}

void test_newer_schema_rejected() {
    Fixture fixture;
    {
        auto database = sha::db::open_sqlite(fixture.database_path.string());
        sha::store::migrate_user_schema(*database);
        database->exec("UPDATE meta SET value = '99' WHERE name = 'schema_version'");
    }

    bool threw = false;
    try {
        (void)sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");
    } catch (const sha::db::Error& error) {
        threw = true;
        check(std::string(error.what()).find("newer than this binary") != std::string::npos,
              "newer schema error message");
    }
    check(threw, "newer schema is rejected");
}

void test_database_error_reporting() {
    Fixture fixture;
    const auto store = sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");
    bool threw = false;
    try {
        store->database().exec("SELECT * FROM table_that_does_not_exist");
    } catch (const sha::db::Error&) {
        threw = true;
    }
    check(threw, "bad SQL reports db::Error");
}

void test_mutations() {
    Fixture fixture;
    const auto store = sha::store::open_sqlite_user_store(fixture.database_path.string(), "corp");

    check(store->create_user("u1", "Alice", "hash1", {"staff", "ops"}, 1000),
          "create_user inserts");
    check(!store->create_user("u2", "alice", "hash2", {}, 1000),
          "create_user rejects a duplicate username");
    check(store->count() == 1, "duplicate attempt did not add a user");

    auto alice = store->find("ALICE");
    check(alice.has_value() && alice->password_hash == "hash1", "created hash");
    check(alice->groups.size() == 2 && alice->groups[0] == "ops" && alice->groups[1] == "staff",
          "created groups");

    check(store->set_password("ALICE", "hash2", 2000), "set_password updates");
    alice = store->find("alice");
    check(alice.has_value() && alice->password_hash == "hash2", "password replaced");
    check(!store->set_password("nobody", "hash", 1), "set_password reports missing users");

    check(store->set_email("alice", "Alice@Example.com", true, 2500), "set_email updates");
    alice = store->find("alice");
    check(alice.has_value() && alice->email == "Alice@Example.com" && alice->email_verified,
          "mailbox and verification flag roundtrip");
    check(store->set_email("alice", "", false, 2600), "set_email clears");
    alice = store->find("alice");
    check(alice.has_value() && alice->email.empty() && !alice->email_verified,
          "mailbox cleared");
    check(!store->set_email("nobody", "x@example.com", true, 1),
          "set_email reports missing users");

    sha::store::EmailOtpRecord otp;
    otp.user_id = "u1";
    otp.code_hash = "hash-one";
    otp.expires_at = 9000;
    otp.attempts = 1;
    otp.created_at = 8000;
    store->upsert_email_otp(otp);
    auto pending = store->find_email_otp("u1");
    check(pending.has_value() && pending->code_hash == "hash-one" &&
              pending->expires_at == 9000 && pending->attempts == 1 &&
              pending->created_at == 8000,
          "email otp roundtrip");
    store->set_email_otp_attempts("u1", 4);
    pending = store->find_email_otp("u1");
    check(pending.has_value() && pending->attempts == 4, "email otp attempts updated");
    store->delete_email_otp("u1");
    check(!store->find_email_otp("u1").has_value(), "email otp deleted");

    check(store->set_email("alice", "Alice@Example.com", true, 2500), "set_email updates");
    const auto by_mail = store->find_by_email("alice@example.com");
    check(by_mail.has_value() && by_mail->id == "u1", "verified mailbox finds the user");
    check(!store->find_by_email("unknown@example.com").has_value(),
          "unknown mailbox finds nothing");

    sha::store::ResetTokenRecord reset;
    reset.token_hash = "reset-one";
    reset.user_id = "u1";
    reset.expires_at = 30000;
    reset.created_at = 10000;
    store->insert_reset_token(reset);
    const auto found = store->find_reset_token("reset-one");
    check(found.has_value() && found->user_id == "u1" && found->expires_at == 30000,
          "reset token roundtrip");

    sha::store::ResetTokenRecord second = reset;
    second.token_hash = "reset-two";
    second.created_at = 11000;
    store->insert_reset_token(second);
    check(!store->find_reset_token("reset-one").has_value(),
          "a newer reset link replaces the previous one");

    check(!store->consume_reset_token("reset-two", 40000).has_value(),
          "an expired reset link is refused");
    check(!store->consume_reset_token("reset-missing", 12000).has_value(),
          "an unknown reset link is refused");

    sha::store::ResetTokenRecord third = reset;
    third.token_hash = "reset-three";
    third.created_at = 12000;
    third.expires_at = 60000;
    store->insert_reset_token(third);
    const auto pending_reset = store->find_reset_token_for_user("u1");
    check(pending_reset.has_value() && pending_reset->token_hash == "reset-three",
          "the newest pending link is found by user");
    check(store->consume_reset_token("reset-three", 13000) == std::optional<std::string>("u1"),
          "a fresh reset link is redeemed");
    check(!store->consume_reset_token("reset-three", 14000).has_value(),
          "a redeemed reset link cannot be replayed");
    check(!store->find_reset_token_for_user("u1").has_value(),
          "a used link is not pending any more");

    check(store->set_disabled("alice", true, 3000), "set_disabled updates");
    alice = store->find("alice");
    check(alice.has_value() && alice->disabled, "user is disabled");
    check(store->set_disabled("alice", false, 4000), "set_disabled re-enables");
    alice = store->find("alice");
    check(alice.has_value() && !alice->disabled, "user is enabled again");
    check(!store->set_disabled("nobody", true, 1), "set_disabled reports missing users");

    check(store->set_groups("Alice", {"admins"}), "set_groups replaces groups");
    alice = store->find("alice");
    check(alice.has_value() && alice->groups.size() == 1 && alice->groups[0] == "admins",
          "groups replaced");
    check(store->set_groups("alice", {}), "set_groups clears groups");
    alice = store->find("alice");
    check(alice.has_value() && alice->groups.empty(), "groups cleared");
    check(!store->set_groups("nobody", {}), "set_groups reports missing users");
}

// --- MySQL integration test ---------------------------------------------
// Runs only when SHA_TEST_MYSQL_DSN is set, so the default test run stays
// free of external services.

std::vector<std::string> schema_tables() {
    return {"users",         "user_groups",     "totp",          "webauthn_credentials",
            "recovery_codes", "oauth_identities", "reset_tokens", "email_otp",
            "meta"};
}

void drop_all_tables(sha::db::Database& database) {
    for (const std::string& table : schema_tables()) {
        database.exec("DROP TABLE IF EXISTS " + table);
    }
}

void expect_db_error(const std::function<void()>& action, const std::string& needle,
                     const char* what) {
    try {
        action();
    } catch (const sha::db::Error& error) {
        if (std::string(error.what()).find(needle) != std::string::npos) {
            return;
        }
        check(false, what, std::string("wrong message: ") + error.what());
        return;
    }
    check(false, what, "no error thrown");
}

void test_mysql_store(const std::string& dsn) {
    sha::config::Namespace ns;
    ns.name = "corp";
    ns.type = sha::config::NamespaceType::Mixed;
    ns.store = sha::config::Store::Mysql;
    ns.dsn = dsn;
    {
        auto database = sha::db::open_mysql(dsn);
        drop_all_tables(*database);
        sha::store::migrate_user_schema(*database);
        // Second migration must be a no-op.
        sha::store::migrate_user_schema(*database);
    }

    const auto store = sha::store::open_user_store(ns);
    check(store->count() == 0, "mysql store starts empty");
    check(store->namespace_name() == "corp", "mysql namespace name");

    insert_user(store->database(), "u1", "alice", "$argon2id$aaa", "alice@example.com", false);
    add_group(store->database(), "u1", "staff");
    add_group(store->database(), "u1", "admins");
    insert_user(store->database(), "u2", "bob", "$argon2id$bbb", "", true);

    check(store->count() == 2, "mysql two users");

    const auto alice = store->find("ALICE");
    check(alice.has_value(), "mysql alice found case-insensitively");
    check(alice->username == "alice", "mysql display case preserved");
    check(alice->email == "alice@example.com", "mysql email roundtrip");
    check(alice->groups.size() == 2, "mysql group count");
    check(alice->groups[0] == "admins" && alice->groups[1] == "staff", "mysql groups sorted");

    const auto bob = store->find("bob");
    check(bob.has_value(), "mysql bob found");
    check(bob->disabled, "mysql disabled flag roundtrip");
    check(bob->email.empty(), "mysql null email is empty");
    check(bob->groups.empty(), "mysql no groups");

    expect_db_error(
        [&] { insert_user(store->database(), "u3", "ALICE", "hash", "", false); },
        "Duplicate entry", "mysql duplicate username rejected");

    // Groups are case-sensitive even though usernames are not.
    add_group(store->database(), "u1", "Staff");
    const auto lowered = store->find("alice");
    check(lowered.has_value() && lowered->groups.size() == 3, "mysql group case is preserved");

    check(store->create_user("u-carol", "Carol", "hash-carol", {"team"}, 1000),
          "mysql create_user");
    check(!store->create_user("u-carol2", "carol", "hash", {}, 1000),
          "mysql create_user rejects duplicates");
    check(store->set_password("carol", "hash-carol-2", 2000), "mysql set_password");
    const auto carol = store->find("carol");
    check(carol.has_value() && carol->password_hash == "hash-carol-2", "mysql password replaced");
    check(store->set_disabled("carol", true, 3000), "mysql set_disabled");
    check(store->set_groups("carol", {"a", "b"}), "mysql set_groups");
    const auto carol2 = store->find("carol");
    check(carol2.has_value() && carol2->disabled && carol2->groups.size() == 2,
          "mysql mutations roundtrip");

    expect_db_error(
        [&] {
            auto database = sha::db::open_mysql(dsn);
            database->exec("UPDATE meta SET value = '99' WHERE name = 'schema_version'");
            sha::store::migrate_user_schema(*database);
        },
        "newer than this binary", "mysql newer schema rejected");
}

// --- PostgreSQL integration test ----------------------------------------
// Runs only when SHA_TEST_PG_DSN is set. The test works in a throwaway
// schema so it can never touch objects owned by somebody else on a shared
// server. Only that generated schema is dropped at the end.

std::string postgres_with_schema(const std::string& base_dsn, const std::string& schema) {
    std::string dsn = base_dsn;
    dsn += base_dsn.find('?') == std::string::npos ? "?" : "&";
    dsn += "schema=" + schema + "&create_schema=1";
    return dsn;
}

void test_mysql_system_rates(const std::string& dsn) {
    {
        auto database = sha::db::open_mysql(dsn);
        // The system store shares the `meta` table with the user store, so the
        // version marker has to go too or the migration would be a no-op.
        for (const char* table : {"sessions", "audit_log", "rate_limits", "meta"}) {
            database->exec(std::string("DROP TABLE IF EXISTS ") + table);
        }
        sha::store::migrate_system_schema(*database);
        sha::store::migrate_system_schema(*database);  // idempotent
    }

    const auto system = sha::store::open_mysql_system_store(dsn);
    check(system->record_rate_failure("bucket", 1'000, 100) == 1,
          "mysql first rate failure counted");
    check(system->record_rate_failure("bucket", 1'010, 100) == 2,
          "mysql rate failures accumulate");
    check(system->record_rate_failure("bucket", 1'200, 100) == 1,
          "mysql expired rate window restarts");
    check(system->prune_rates(1'250) == 1, "mysql expired rate window pruned");
}

void test_postgres_store(const std::string& base_dsn) {
    const std::string schema =
        "sha_test_" + std::to_string(::getpid()) + "_" +
        std::to_string(std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count());
    const std::string dsn = postgres_with_schema(base_dsn, schema);
    // The system store has its own `meta` table, so it needs its own schema
    // even when both stores live on the same server.
    const std::string system_schema = schema + "_sys";
    const std::string system_dsn = postgres_with_schema(base_dsn, system_schema);

    // Drop only the schemas this run created; never `public` or anything else.
    const auto cleanup = [&] {
        for (const std::string& name : {schema, system_schema}) {
            try {
                auto database = sha::db::open_postgres(
                    base_dsn + (base_dsn.find('?') == std::string::npos ? "?" : "&") +
                    "schema=" + name);
                database->exec("DROP SCHEMA \"" + name + "\" CASCADE");
            } catch (const std::exception&) {
            }
        }
    };

    try {
        sha::config::Namespace ns;
        ns.name = "corp";
        ns.type = sha::config::NamespaceType::Mixed;
        ns.store = sha::config::Store::Postgres;
        ns.dsn = dsn;
        {
            auto database = sha::db::open_postgres(dsn);
            sha::store::migrate_user_schema(*database);
            // Second migration must be a no-op.
            sha::store::migrate_user_schema(*database);
        }

        const auto store = sha::store::open_user_store(ns);
        check(store->count() == 0, "postgres store starts empty");
        check(store->namespace_name() == "corp", "postgres namespace name");

        insert_user(store->database(), "u1", "alice", "$argon2id$aaa", "alice@example.com",
                    false);
        add_group(store->database(), "u1", "staff");
        add_group(store->database(), "u1", "admins");
        insert_user(store->database(), "u2", "bob", "$argon2id$bbb", "", true);

        check(store->count() == 2, "postgres two users");

        const auto alice = store->find("ALICE");
        check(alice.has_value(), "postgres alice found case-insensitively");
        check(alice->username == "alice", "postgres display case preserved");
        check(alice->email == "alice@example.com", "postgres email roundtrip");
        check(alice->groups.size() == 2, "postgres group count");
        check(alice->groups[0] == "admins" && alice->groups[1] == "staff",
              "postgres groups sorted");

        const auto bob = store->find("bob");
        check(bob.has_value(), "postgres bob found");
        check(bob->disabled, "postgres disabled flag roundtrip");
        check(bob->email.empty(), "postgres null email is empty");
        check(bob->groups.empty(), "postgres no groups");

        expect_db_error(
            [&] { insert_user(store->database(), "u3", "ALICE", "hash", "", false); },
            "users_username_lower_key", "postgres duplicate username rejected");

        // Groups are case-sensitive even though usernames are not.
        add_group(store->database(), "u1", "Staff");
        const auto lowered = store->find("alice");
        check(lowered.has_value() && lowered->groups.size() == 3,
              "postgres group case is preserved");

        check(store->create_user("u-carol", "Carol", "hash-carol", {"team"}, 1000),
              "postgres create_user");
        check(!store->create_user("u-carol2", "carol", "hash", {}, 1000),
              "postgres create_user rejects duplicates");
        check(store->set_password("carol", "hash-carol-2", 2000), "postgres set_password");
        const auto carol = store->find("carol");
        check(carol.has_value() && carol->password_hash == "hash-carol-2",
              "postgres password replaced");
        check(store->set_disabled("carol", true, 3000), "postgres set_disabled");
        check(store->set_groups("carol", {"a", "b"}), "postgres set_groups");
        check(store->set_email("carol", "carol@example.com", true, 4000),
              "postgres set_email");
        sha::store::EmailOtpRecord pending;
        pending.user_id = "u-carol";
        pending.code_hash = "hash";
        pending.expires_at = 9000;
        pending.created_at = 8000;
        store->upsert_email_otp(pending);
        const auto otp = store->find_email_otp("u-carol");
        check(otp.has_value() && otp->attempts == 0 && otp->expires_at == 9000,
              "postgres email otp roundtrip");
        store->set_email_otp_attempts("u-carol", 2);
        const auto after = store->find_email_otp("u-carol");
        check(after.has_value() && after->attempts == 2, "postgres email otp attempts");
        store->delete_email_otp("u-carol");
        check(!store->find_email_otp("u-carol").has_value(), "postgres email otp deleted");
        const auto carol2 = store->find("carol");
        check(carol2.has_value() && carol2->disabled && carol2->groups.size() == 2 &&
                  carol2->email == "carol@example.com" && carol2->email_verified,
              "postgres mutations roundtrip");

        expect_db_error(
            [&] {
                auto database = sha::db::open_postgres(dsn);
                database->exec("UPDATE meta SET value = '99' WHERE name = 'schema_version'");
                sha::store::migrate_user_schema(*database);
            },
            "newer than this binary", "postgres newer schema rejected");

        // The system store shares the dialect and must round-trip sessions,
        // audit entries and rate buckets as well.
        auto system = sha::store::open_postgres_system_store(system_dsn);
        check(system->count_sessions() == 0, "postgres system store starts empty");

        sha::store::SessionRecord first;
        first.id = "s1";
        first.user_id = "u1";
        first.ns = "corp";
        first.site = "portal";
        first.mode = "mixed";
        first.score = 5;
        first.factors = "password";
        first.auth_time = 1000;
        first.created_at = 1000;
        first.last_seen = 1000;
        first.absolute_exp = 90000;
        first.ip = "127.0.0.1";
        first.user_agent = "test";
        system->insert_session(first);

        sha::store::SessionRecord second = first;
        second.id = "s2";
        second.auth_time = 2000;
        second.created_at = 2000;
        second.last_seen = 2000;
        system->insert_session(second);

        const auto found = system->find_session("s1");
        check(found.has_value() && found->ns == "corp" && found->site == "portal",
              "postgres session roundtrip");
        check(found.has_value() && found->score == 5 && found->factors == "password",
              "postgres session score and factors");
        check(system->touch_session("s1", 5000), "postgres touch_session");
        check(system->update_session_factors("s1", 8, "password,totp"),
              "postgres update_session_factors");
        const auto stepped = system->find_session("s1");
        check(stepped.has_value() && stepped->score == 8 &&
                  stepped->factors == "password,totp",
              "postgres factors roundtrip");
        check(system->count_sessions() == 2, "postgres two sessions");

        sha::store::AuditEntry entry;
        entry.id = "a1";
        entry.ts = 1234;
        entry.site = "portal";
        entry.ns = "corp";
        entry.user_id = "u1";
        entry.username = "alice";
        entry.event = "login";
        entry.outcome = "success";
        entry.ip = "127.0.0.1";
        entry.detail = "password";
        system->append_audit(entry);
        const auto audit = system->recent_audit(10);
        check(audit.size() == 1 && audit[0].username == "alice" &&
                  audit[0].detail == "password",
              "postgres audit roundtrip");

        system->set_rate("bucket:1", sha::store::RateBucket{1000, 2});
        const auto bucket = system->get_rate("bucket:1");
        check(bucket.has_value() && bucket->window_start == 1000 && bucket->count == 2,
              "postgres rate bucket roundtrip");
        system->delete_rate("bucket:1");
        check(!system->get_rate("bucket:1").has_value(), "postgres rate bucket deleted");

        check(system->record_rate_failure("bucket:2", 2000, 100) == 1,
              "postgres first rate failure counted");
        check(system->record_rate_failure("bucket:2", 2010, 100) == 2,
              "postgres rate failures accumulate");
        check(system->record_rate_failure("bucket:2", 2200, 100) == 1,
              "postgres expired rate window restarts");
        check(system->prune_rates(2250) == 1, "postgres expired rate window pruned");

        check(system->revoke_user_sessions("u1", "") == 2,
              "postgres revoke_user_sessions");
        const auto revoked = system->find_session("s1");
        check(revoked.has_value() && revoked->revoked, "postgres session revoked");
        check(system->count_sessions() == 0,
              "postgres revoked sessions are not counted as active");
        check(system->delete_expired_sessions(100000) == 2,
              "postgres expired sessions deleted");
        check(system->count_sessions() == 0, "postgres system store is empty again");
    } catch (const std::exception& error) {
        check(false, "postgres integration test threw", error.what());
    }
    cleanup();
}

}  // namespace

void test_system_rate_limits() {
    Fixture fixture;
    const auto store =
        sha::store::open_sqlite_system_store((fixture.root / "system.db").string());

    check(store->record_rate_failure("bucket", 1'000, 100) == 1, "first failure counted");
    check(store->record_rate_failure("bucket", 1'010, 100) == 2, "failures accumulate");
    const auto bucket = store->get_rate("bucket");
    check(bucket.has_value() && bucket->count == 2, "stored counter is readable");
    check(store->record_rate_failure("bucket", 1'200, 100) == 1,
          "an expired window starts over");

    check(store->prune_rates(1'150) == 0, "a live window is kept");
    check(store->prune_rates(1'250) == 1, "expired windows are pruned");
    check(!store->get_rate("bucket").has_value(), "the pruned window is gone");

    sha::DatabaseRateLimiter limiter(*store, 2, std::chrono::milliseconds(100));
    check(!limiter.blocked("k", 2'000), "database limiter starts open");
    check(!limiter.record_failure("k", 2'000), "first failure does not block");
    check(!limiter.blocked("k", 2'001), "one failure keeps the key open");
    check(limiter.record_failure("k", 2'002), "the second failure blocks");
    check(limiter.blocked("k", 2'003), "database limiter reports the block");
    check(!limiter.blocked("k", 2'101), "the block lifts after the window");
    limiter.reset("k");
    check(!limiter.blocked("k", 2'004), "reset clears the window");
}

void test_system_session_count() {
    Fixture fixture;
    const auto store =
        sha::store::open_sqlite_system_store((fixture.root / "system.db").string());

    sha::store::SessionRecord record;
    record.id = "s1";
    record.user_id = "u1";
    record.ns = "corp";
    record.site = "portal";
    record.mode = "mixed";
    record.auth_time = 1000;
    record.created_at = 1000;
    record.last_seen = 1000;
    record.absolute_exp = 90000;
    store->insert_session(record);

    record.id = "s2";
    store->insert_session(record);
    check(store->count_sessions() == 2, "both sessions are counted");

    check(store->revoke_session("s1"), "one session is revoked");
    check(store->count_sessions() == 1, "revoked sessions are not counted as active");
    check(store->list_sessions(10).size() == 1, "revoked sessions are not listed");

    check(store->delete_expired_sessions(100000) == 2, "expired sessions are swept");
    check(store->count_sessions() == 0, "no active sessions remain");
}

int main() {
    test_empty_store();
    test_users_and_groups();
    test_duplicate_username();
    test_persistence_and_idempotent_migration();
    test_newer_schema_rejected();
    test_database_error_reporting();
    test_mutations();
    test_system_session_count();
    test_system_rate_limits();

    if (const char* dsn = std::getenv("SHA_TEST_MYSQL_DSN"); dsn != nullptr && *dsn != '\0') {
        test_mysql_store(dsn);
        test_mysql_system_rates(dsn);
    } else {
        std::puts("mysql tests skipped (SHA_TEST_MYSQL_DSN is not set)");
    }

    if (const char* dsn = std::getenv("SHA_TEST_PG_DSN"); dsn != nullptr && *dsn != '\0') {
        test_postgres_store(dsn);
    } else {
        std::puts("postgres tests skipped (SHA_TEST_PG_DSN is not set)");
    }

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("store tests passed");
    return 0;
}
