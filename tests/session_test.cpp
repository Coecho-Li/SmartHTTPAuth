// SPDX-License-Identifier: GPL-3.0-or-later
#include "session.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <map>
#include <string>

namespace fs = std::filesystem;
using namespace std::chrono_literals;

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
    std::shared_ptr<sha::store::SystemStore> store;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-session-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);
        store = sha::store::open_sqlite_system_store((root / "system.db").string());
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }
};

sha::session::Settings fast_settings() {
    sha::session::Settings settings;
    settings.idle = 10min;
    settings.absolute = 60min;
    settings.remember_idle = 24h;
    settings.remember_absolute = 24h;
    settings.slide_interval = 60s;
    return settings;
}

sha::session::NewSession new_session(const std::string& user) {
    sha::session::NewSession session;
    session.user_id = user;
    session.ns = "corp";
    session.site = "blog";
    session.mode = "mixed";
    session.score = 2;
    session.factors = R"({"password":1})";
    session.ip = "10.0.0.10";
    session.user_agent = "test-agent";
    return session;
}

void test_issue_and_validate() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    const std::int64_t now = 1'700'000'000'000;

    const std::string id = manager.issue(new_session("alice"), now);
    check(!id.empty(), "session id is not empty");

    sha::store::SessionRecord record;
    check(manager.validate(id, now + 1000, &record) == sha::session::Status::Valid,
          "fresh session is valid");
    check(record.user_id == "alice", "user id roundtrip");
    check(record.ns == "corp", "namespace roundtrip");
    check(record.site == "blog", "site roundtrip");
    check(record.mode == "mixed", "mode roundtrip");
    check(record.score == 2, "score roundtrip");
    check(record.factors == R"({"password":1})", "factors roundtrip");
    check(record.ip == "10.0.0.10", "ip roundtrip");
    check(record.absolute_exp == now + 3600'000, "default absolute lifetime");
}

void test_idle_and_absolute_expiry() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    const std::int64_t now = 1'700'000'000'000;

    const std::string id = manager.issue(new_session("alice"), now);
    check(manager.validate(id, now + 9 * 60'000, nullptr) == sha::session::Status::Valid,
          "session valid inside idle window");
    check(manager.validate(id, now + 20 * 60'000, nullptr) == sha::session::Status::Expired,
          "session expires after idle window");

    // Remember-me sessions keep the long lifetime stored at issue time.
    sha::session::NewSession remember_session = new_session("bob");
    remember_session.remember = true;
    const std::string remember_id = manager.issue(remember_session, now);
    check(manager.validate(remember_id, now + 23 * 3600'000, nullptr) ==
              sha::session::Status::Valid,
          "remember-me session valid for a day");
    check(manager.validate(remember_id, now + 25 * 3600'000, nullptr) ==
              sha::session::Status::Expired,
          "remember-me session expires after its absolute lifetime");
}

void test_per_site_lifetimes() {
    Fixture fixture;
    sha::session::Settings blog = fast_settings();
    sha::session::Settings wiki = fast_settings();
    wiki.idle = 4min;
    wiki.absolute = 5min;
    std::map<std::string, sha::session::Settings> by_site{{"wiki", wiki}};
    sha::session::Manager manager(fixture.store, blog, by_site);
    const std::int64_t now = 1'700'000'000'000;

    sha::session::NewSession wiki_session = new_session("alice");
    wiki_session.site = "wiki";
    const std::string wiki_id = manager.issue(wiki_session, now);
    const auto wiki_record = fixture.store->find_session(wiki_id);
    check(wiki_record.has_value() && wiki_record->absolute_exp == now + 5 * 60'000,
          "the site lifetime sets the stored absolute expiry");

    const std::string blog_id = manager.issue(new_session("alice"), now);
    check(manager.validate(wiki_id, now + 3 * 60'000, nullptr) == sha::session::Status::Valid,
          "the wiki session uses its own idle window");
    check(manager.validate(wiki_id, now + 6 * 60'000, nullptr) ==
              sha::session::Status::Expired,
          "the wiki session expires at its absolute cap");
    check(manager.validate(blog_id, now + 6 * 60'000, nullptr) == sha::session::Status::Valid,
          "a session from another site keeps the global lifetime");
}

void test_revocation() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    const std::int64_t now = 1'700'000'000'000;

    const std::string id = manager.issue(new_session("alice"), now);
    check(manager.revoke(id), "revoke reports success");
    check(!manager.revoke("unknown"), "revoking unknown session reports false");
    check(manager.validate(id, now + 1000, nullptr) == sha::session::Status::Revoked,
          "revoked session is rejected");

    const std::string keep = manager.issue(new_session("carol"), now);
    const std::string other = manager.issue(new_session("carol"), now);
    check(manager.revoke_user("carol", keep) == 1, "revoke_user only touches other sessions");
    check(manager.validate(keep, now + 1000, nullptr) == sha::session::Status::Valid,
          "kept session stays valid");
    check(manager.validate(other, now + 1000, nullptr) == sha::session::Status::Revoked,
          "other session is revoked");
}

void test_sliding() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    const std::int64_t now = 1'700'000'000'000;

    const std::string id = manager.issue(new_session("alice"), now);
    const auto before = fixture.store->find_session(id);
    check(before.has_value() && before->last_seen == now, "last_seen starts at issue time");

    check(manager.validate(id, now + 120'000, nullptr) == sha::session::Status::Valid,
          "sliding validation is valid");
    const auto after = fixture.store->find_session(id);
    check(after.has_value() && after->last_seen == now + 120'000, "last_seen slid in the database");

    // Inside the slide interval the database is not touched again.
    check(manager.validate(id, now + 150'000, nullptr) == sha::session::Status::Valid,
          "validation inside slide interval is valid");
    const auto again = fixture.store->find_session(id);
    check(again.has_value() && again->last_seen == now + 120'000, "last_seen not slid again");
}

void test_cache_and_external_revocation() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    const std::int64_t now = 1'700'000'000'000;

    const std::string id = manager.issue(new_session("alice"), now);
    check(manager.cached() == 1, "issued session is cached");
    check(manager.validate(id, now + 1000, nullptr) == sha::session::Status::Valid,
          "cached session is valid");

    // Another node revokes directly in the database.
    check(fixture.store->revoke_session(id), "external revocation succeeds");
    check(manager.validate(id, now + 2000, nullptr) == sha::session::Status::Valid,
          "cache still answers inside the freshness window");
    check(manager.validate(id, now + 120'000, nullptr) == sha::session::Status::Revoked,
          "cache notices the revocation after the freshness window");
    check(fixture.store->count_sessions() == 0, "revoked sessions are not counted as active");

    manager.set_cache_capacity(2);
    manager.issue(new_session("bob"), now);
    manager.issue(new_session("carol"), now);
    manager.issue(new_session("dave"), now);
    check(manager.cached() <= 2, "cache respects capacity");
}

void test_purge() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    const std::int64_t now = 1'700'000'000'000;

    manager.issue(new_session("alice"), now);
    manager.issue(new_session("bob"), now);
    check(fixture.store->count_sessions() == 2, "two sessions stored");

    check(manager.purge(now + 3600'000) == 2, "purge deletes expired sessions");
    check(fixture.store->count_sessions() == 0, "no sessions left");
    check(manager.cached() == 0, "cache is empty after purge");
}

void test_missing() {
    Fixture fixture;
    sha::session::Manager manager(fixture.store, fast_settings());
    check(manager.validate("does-not-exist", 1'700'000'000'000, nullptr) ==
              sha::session::Status::Missing,
          "unknown session is missing");
}

}  // namespace

int main() {
    test_issue_and_validate();
    test_idle_and_absolute_expiry();
    test_per_site_lifetimes();
    test_revocation();
    test_sliding();
    test_cache_and_external_revocation();
    test_purge();
    test_missing();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("session tests passed");
    return 0;
}
