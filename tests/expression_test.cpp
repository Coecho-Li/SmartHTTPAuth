// SPDX-License-Identifier: GPL-3.0-or-later
#include "expression.hpp"

#include <cstdio>
#include <string>

namespace {

int failures = 0;

void check(bool condition, const char* expression, const std::string& detail = {}) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s", expression);
        if (!detail.empty()) {
            std::fprintf(stderr, " (%s)", detail.c_str());
        }
        std::fputc('\n', stderr);
        ++failures;
    }
}

const sha::json::Value& claims() {
    static const sha::json::Value value = sha::json::Value::parse(
        R"({"email":"alice@example.com","email_verified":true,"role":"admin",)"
        R"("groups":["staff","ops"],"nested":{"level":2},"empty":[]})");
    return value;
}

bool accepts(const std::string& expression) {
    return sha::expression::evaluate(expression, claims());
}

void test_true_expressions() {
    for (const std::string expression : {
             "email_verified",
             "role == \"admin\"",
             "email_verified == true",
             "groups.contains(\"staff\")",
             "\"ops\" in groups",
             "email.endsWith(\"@example.com\")",
             "email.startsWith(\"alice\")",
             "email.matches(\"^[a-z]+@\")",
             "groups.size() == 2",
             "size(groups) == 2",
             "has(email_verified)",
             "!has(missing)",
             "groups.exists(g, g == \"ops\")",
             "groups.all(g, size(g) > 2)",
             "groups.exists_one(g, g == \"staff\")",
             "groups.filter(g, g == \"staff\").size() == 1",
             "groups.map(g, g + \"!\").size() == 2",
             "role == \"admin\" ? 1 : 2",
             "1 + 2 == 3",
             "\"a\" + \"b\" == \"ab\"",
             "7 % 4 == 3",
             "2 * 3 - 1 == 5",
             "1e3 == 1000",
             "groups[0] == \"staff\"",
             "nested.level == 2",
             "nested.level + 1 == 3",
             "null == null",
             "missing == null",
             "empty.all(g, false)",
             "email_verified && (role == \"admin\" || role == \"owner\")",
             "!(role == \"guest\")",
             "!\"\"",
             "2 > 1 && 1 <= 1 && 3 >= 3 && 1 < 2",
             "\"staff\" == groups[0] && groups[1] != \"staff\"",
         }) {
        check(accepts(expression), expression.c_str());
    }
}

void test_false_expressions() {
    for (const std::string expression : {
             "false",
             "0",
             "\"\"",
             "email_verified == false",
             "groups.contains(\"banned\")",
             "unknown_claim == \"x\"",
             "missing",
             "groups.exists(g, g == \"banned\")",
             "groups.all(g, g == \"staff\")",
             "groups.exists_one(g, g == \"staff\" && g == \"ops\")",
             "role > 3",
             "email.matches(\"^bob\")",
             "1 / 0 == 1",
             "1 % 0 == 1",
             "nested.missing == 1",
             "nested.level.deep == 1",
             "groups[9] == \"staff\"",
             "groups[1.5] == \"staff\"",
             "empty.exists(g, true)",
             "\"ops\" in empty",
         }) {
        check(!accepts(expression), expression.c_str());
    }
}

void test_invalid_expressions() {
    for (const std::string expression : {
             "",
             "   ",
             "groups.contains(",
             "role =",
             "role === \"x\"",
             "unknown.method(\"x\")",
             "foo(\"x\")",
             "a &&",
             "\"unterminated",
             "1 +",
             "a ? b",
             "[1,",
             "#",
             "a.",
             "email.endsWith(",
         }) {
        bool threw = false;
        try {
            sha::expression::validate(expression);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        check(threw, "invalid expression is rejected", expression);
    }
}

}  // namespace

int main() {
    test_true_expressions();
    test_false_expressions();
    test_invalid_expressions();

    if (failures != 0) {
        std::fprintf(stderr, "%d expression check(s) failed\n", failures);
        return 1;
    }
    std::puts("expression tests passed");
    return 0;
}
