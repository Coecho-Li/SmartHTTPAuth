// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"

#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        ++failures;
    }
}

template <typename Fn>
void check_throws(Fn&& fn, const char* message) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return;
    }
    std::fprintf(stderr, "FAIL: %s\n", message);
    ++failures;
}

}  // namespace

int main() {
    using sha::parse_args;

    {
        const auto options = parse_args({});
        check(options.command == "run", "default command is run");
        check(options.config == "/etc/smart-http-auth/config.toml",
              "default config path");
    }

    {
        const auto options = parse_args({"--version"});
        check(options.version, "--version sets version flag");
    }

    {
        const auto options = parse_args({"-h"});
        check(options.help, "-h sets help flag");
    }

    {
        const auto options = parse_args({"check-config", "--config", "/tmp/c.toml"});
        check(options.command == "check-config", "check-config command");
        check(options.config == "/tmp/c.toml", "--config value");
    }

    {
        const auto options = parse_args({"--config=/tmp/d.toml"});
        check(options.config == "/tmp/d.toml", "--config= value");
    }

    {
        const auto options = parse_args({"hash-password"});
        check(options.command == "hash-password", "hash-password command");
    }

    {
        const auto options = parse_args(
            {"user", "add", "-n", "corp", "-u", "alice", "-g", "staff", "-g", "ops"});
        check(options.command == "user", "user command");
        check(options.subcommand == "add", "user subcommand");
        check(options.namespace_name == "corp", "--namespace value");
        check(options.username == "alice", "--username value");
        check(options.groups.size() == 2 && options.groups[0] == "staff" &&
                  options.groups[1] == "ops",
              "repeated --group values");
    }

    {
        const auto options = parse_args({"user", "list", "--config=/tmp/e.toml"});
        check(options.subcommand == "list", "user list subcommand");
        check(options.config == "/tmp/e.toml", "config after subcommand");
    }

    {
        const auto options = parse_args(
            {"user", "email", "-n", "corp", "-u", "alice", "--email", "a@example.com"});
        check(options.subcommand == "email", "user email subcommand");
        check(options.email == "a@example.com", "--email value");
        check(!options.email_unverified, "mailbox verified by default");
    }

    {
        const auto options = parse_args(
            {"user", "email", "-u", "alice", "--email=a@example.com", "--unverified"});
        check(options.email == "a@example.com", "--email= value");
        check(options.email_unverified, "--unverified flag");
    }

    {
        const auto options = parse_args({"session", "list", "--config", "/tmp/f.toml"});
        check(options.command == "session", "session command");
        check(options.subcommand == "list", "session list subcommand");
        check(options.session_limit == 200, "default session limit");
        check(parse_args({"session", "list", "--limit", "5"}).session_limit == 5,
              "--limit value");
        check_throws([] { parse_args({"session", "list", "--limit", "0"}); },
                     "an out of range limit throws");
    }
    {
        const auto options = parse_args({"session", "revoke", "--session", "abc"});
        check(options.subcommand == "revoke", "session revoke subcommand");
        check(options.session_id == "abc", "--session value");
    }
    {
        const auto options = parse_args({"user", "import", "-n", "corp", "--from-namespace",
                                         "legacy"});
        check(options.subcommand == "import", "user import subcommand");
        check(options.from_namespace == "legacy", "--from-namespace value");
    }
    {
        const auto options = parse_args({"key", "rotate-ticket", "--force"});
        check(options.command == "key", "key command");
        check(options.subcommand == "rotate-ticket", "key rotate-ticket subcommand");
        check(options.force, "--force flag");
        check(!parse_args({"key", "rotate-ticket"}).force, "rotation is opt-in");
    }
    {
        const auto options = parse_args({"session"});
        check(options.command == "session" && options.subcommand.empty(),
              "session without subcommand parses");
    }

    check_throws([] { parse_args({"--nope"}); }, "unknown option throws");
    check_throws([] { parse_args({"--config"}); }, "missing config value throws");
    check_throws([] { parse_args({"nonsense"}); }, "unknown command throws");
    {
        const auto options = parse_args({"user"});
        check(options.command == "user" && options.subcommand.empty(),
              "user without subcommand parses");
    }
    check_throws([] { parse_args({"user", "add", "-n"}); }, "missing option value throws");
    check_throws([] { parse_args({"user", "add", "extra"}); }, "extra argument throws");

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    std::puts("cli tests passed");
    return 0;
}
