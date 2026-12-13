// SPDX-License-Identifier: GPL-3.0-or-later
#include "policy.hpp"

#include <cstdio>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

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

template <typename Fn>
void check_throws(Fn&& fn, const char* message) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return;
    } catch (const std::exception& error) {
        fail(message, std::string("wrong exception: ") + error.what());
        return;
    }
    fail(message);
}

void check_normalize(const std::string& raw, const std::string& expected) {
    const std::string actual = sha::policy::normalize_path(raw);
    check(actual == expected, "normalize_path", raw + " -> " + actual + ", expected " + expected);
}

using Strings = std::vector<std::string>;
using OptionalStrings = std::optional<Strings>;

sha::policy::Rule make_rule(std::string path,
                            std::optional<int> threshold = std::nullopt,
                            OptionalStrings allow_groups = std::nullopt,
                            OptionalStrings allow_users = std::nullopt,
                            bool allow_relax = false) {
    sha::policy::Rule rule;
    rule.path = std::move(path);
    rule.threshold = threshold;
    rule.allow_groups = std::move(allow_groups);
    rule.allow_users = std::move(allow_users);
    rule.allow_relax = allow_relax;
    return rule;
}

void check_outcome(const sha::policy::Evaluation& evaluation,
                   sha::policy::Outcome expected,
                   int expected_threshold,
                   const char* message) {
    check(evaluation.outcome == expected, message);
    check(evaluation.required_threshold == expected_threshold, message,
          "threshold " + std::to_string(evaluation.required_threshold));
}

void test_normalize() {
    using sha::policy::normalize_path;

    check_normalize("", "/");
    check_normalize("/", "/");
    check_normalize("/a", "/a");
    check_normalize("/a/b", "/a/b");
    check_normalize("//a//b", "/a/b");
    check_normalize("/a/./b", "/a/b");
    check_normalize("/a/../b", "/b");
    check_normalize("/a/b/../..", "/");
    check_normalize("/a/", "/a/");
    check_normalize("//a//", "/a/");
    check_normalize("/a?b=c", "/a");
    check_normalize("/a#frag", "/a");
    check_normalize("/a%20b", "/a b");
    check_normalize("/%E4%B8%AD", "/\xE4\xB8\xAD");
    check_normalize("/a%2Fb", "/a/b");
    check_normalize("/a+b", "/a+b");

    check_throws([] { normalize_path("relative"); }, "relative path rejected");
    check_throws([] { normalize_path("/../a"); }, "escape above root rejected");
    check_throws([] { normalize_path("/a/../../b"); }, "deep escape rejected");
    check_throws([] { normalize_path("/%zz"); }, "bad hex rejected");
    check_throws([] { normalize_path("/%2"); }, "truncated escape rejected");
    check_throws([] { normalize_path("/%00"); }, "NUL byte rejected");
    check_throws([] { normalize_path("/%FF"); }, "invalid UTF-8 rejected");
    check_throws([] { normalize_path("/%C3"); }, "truncated UTF-8 rejected");
    check_throws([] { normalize_path("/%C0%AF"); }, "overlong UTF-8 rejected");
    check_throws([] { normalize_path("/%ED%A0%80"); }, "surrogate rejected");
}

void test_matching() {
    using sha::policy::Outcome;

    const auto policy = sha::policy::build(
        10, {
                make_rule("/admin", 15),
                make_rule("/admin/", 20),
                make_rule("/admin/public", 0, std::nullopt, std::nullopt, true),
            });

    check_outcome(sha::policy::evaluate(policy, "/", 20, {}, "alice"), Outcome::Allow, 10,
                  "root uses default");
    check_outcome(sha::policy::evaluate(policy, "/admin", 15, {}, "alice"), Outcome::Allow, 15,
                  "/admin matches /admin rule");
    check_outcome(sha::policy::evaluate(policy, "/admin", 14, {}, "alice"), Outcome::ScoreTooLow,
                  15, "/admin requires 15");
    check_outcome(sha::policy::evaluate(policy, "/administrator", 10, {}, "alice"),
                  Outcome::Allow, 10, "/administrator is not /admin");
    check_outcome(sha::policy::evaluate(policy, "/admin/x", 20, {}, "alice"), Outcome::Allow, 20,
                  "/admin/ rule wins for descendants");
    check_outcome(sha::policy::evaluate(policy, "/admin/public/notes", 0, {}, "alice"),
                  Outcome::Allow, 0, "relaxed rule applies to descendants");
    check_outcome(sha::policy::evaluate(policy, "/admin/public", 0, {}, "alice"),
                  Outcome::Allow, 0, "relaxed rule applies to itself");
}

void test_build_validation() {
    using sha::policy::build;
    using sha::policy::Rule;

    check_throws([] { build(-1, {}); }, "negative default rejected");
    check_throws([] { build(10, {make_rule("/a", -1)}); }, "negative threshold rejected");
    check_throws([] { build(10, {make_rule("/a", 5), make_rule("/a", 6)}); },
                 "duplicate path rejected");
    check_throws([] { build(10, {make_rule("/a", 5), make_rule("//a", 6)}); },
                 "duplicate after normalization rejected");
    check_throws([] { build(10, {make_rule("/a?x=1", 5)}); },
                 "query in policy path rejected");
    check_throws([] { build(10, {make_rule("relative", 5)}); },
                 "relative policy path rejected");

    check_throws([] { build(10, {make_rule("/public", 0)}); },
                 "relax without attribute rejected");
    build(10, {make_rule("/public", 0, std::nullopt, std::nullopt, true)});

    check_throws(
        [] {
            build(10, {make_rule("/a", 20), make_rule("/a/b", 15)});
        },
        "child below ancestor rejected");
    build(10, {make_rule("/a", 20), make_rule("/a/b", 15, std::nullopt, std::nullopt, true)});

    check_throws(
        [] {
            build(10, {make_rule("/a", 20), make_rule("/a/b", 12)});
        },
        "nearer ancestor is authoritative");
    build(10, {make_rule("/a", 20), make_rule("/a/b", 25)});

    // A rule that only carries ACL fields is not a threshold rule.
    build(10, {make_rule("/a", 20), make_rule("/a/b", std::nullopt, Strings{"admins"})});

    const auto policy = build(10, {make_rule("/a", 20), make_rule("/a/b", 25)});
    check(policy.rules.size() == 2, "rules kept");
    check(policy.rules.front().path == "/a/b", "rules sorted longest first");
}

void test_inheritance() {
    using sha::policy::Outcome;

    const auto policy = sha::policy::build(
        10, {
                make_rule("/admin", 15),
                make_rule("/admin/x", std::nullopt, Strings{"admins"}),
            });

    check_outcome(sha::policy::evaluate(policy, "/admin/x/y", 15, {"admins"}, "alice"),
                  Outcome::Allow, 15, "threshold inherited from ancestor, group allowed");
    check_outcome(sha::policy::evaluate(policy, "/admin/x/y", 15, {"users"}, "alice"),
                  Outcome::AclDenied, 15, "group ACL denies outsiders");
    check_outcome(sha::policy::evaluate(policy, "/admin/y", 15, {"users"}, "alice"),
                  Outcome::Allow, 15, "ACL does not leak to siblings");
}

void test_acl() {
    using sha::policy::Outcome;

    const auto policy = sha::policy::build(
        10, {
                make_rule("/staff", std::nullopt, Strings{"staff", "admins"}),
                make_rule("/ops", std::nullopt, std::nullopt, Strings{"Alice"}),
                make_rule("/open", std::nullopt, Strings{}),
            });

    check_outcome(sha::policy::evaluate(policy, "/staff", 10, {"admins"}, "bob"),
                  Outcome::Allow, 10, "any listed group passes");
    check_outcome(sha::policy::evaluate(policy, "/staff", 10, {}, "bob"), Outcome::AclDenied, 10,
                  "no group denies");
    check_outcome(sha::policy::evaluate(policy, "/ops", 10, {}, "alice"), Outcome::Allow, 10,
                  "username ACL is case-insensitive");
    check_outcome(sha::policy::evaluate(policy, "/ops", 10, {}, "bob"), Outcome::AclDenied, 10,
                  "other user denied");
    check_outcome(sha::policy::evaluate(policy, "/open", 10, {}, "bob"), Outcome::Allow, 10,
                  "empty allow list is unrestricted");
    check_outcome(sha::policy::evaluate(policy, "/open", 5, {}, "bob"), Outcome::ScoreTooLow, 10,
                  "score still enforced when ACL is open");
}

void test_invalid_request_path() {
    const auto policy = sha::policy::build(0, {});
    check_throws([&] { sha::policy::evaluate(policy, "/a/../..", 0, {}, "alice"); },
                 "invalid request path throws");
}

}  // namespace

int main() {
    test_normalize();
    test_matching();
    test_build_validation();
    test_inheritance();
    test_acl();
    test_invalid_request_path();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    std::puts("policy tests passed");
    return 0;
}
