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

    check_throws([] { parse_args({"--nope"}); }, "unknown option throws");
    check_throws([] { parse_args({"--config"}); }, "missing config value throws");
    check_throws([] { parse_args({"nonsense"}); }, "unknown command throws");

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    std::puts("cli tests passed");
    return 0;
}
