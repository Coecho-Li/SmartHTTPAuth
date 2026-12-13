// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"

#include <cstddef>
#include <stdexcept>

namespace sha {

namespace {

bool is_command(const std::string& value) {
    return value == "run" || value == "check-config" || value == "hash-password" ||
           value == "init-db" || value == "user";
}

bool takes_subcommand(const std::string& command) { return command == "user"; }

}  // namespace

Options parse_args(const std::vector<std::string>& args) {
    Options options;
    bool command_set = false;

    // Returns the value of an option that requires one.
    const auto value_of = [&](std::size_t& i, const std::string& name) -> std::string {
        if (i + 1 >= args.size()) {
            throw std::invalid_argument(name + " requires a value");
        }
        return args[++i];
    };

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];

        if (arg == "-h" || arg == "--help") {
            options.help = true;
            continue;
        }
        if (arg == "-v" || arg == "--version") {
            options.version = true;
            continue;
        }
        if (arg == "--config") {
            options.config = value_of(i, "--config");
            continue;
        }
        if (arg == "--namespace" || arg == "-n") {
            options.namespace_name = value_of(i, "--namespace");
            continue;
        }
        if (arg == "--username" || arg == "-u") {
            options.username = value_of(i, "--username");
            continue;
        }
        if (arg == "--group" || arg == "-g") {
            options.groups.push_back(value_of(i, "--group"));
            continue;
        }
        if (arg == "--email") {
            options.email = value_of(i, "--email");
            continue;
        }
        if (arg == "--unverified") {
            options.email_unverified = true;
            continue;
        }
        if (arg.rfind("--email=", 0) == 0) {
            options.email = arg.substr(8);
            continue;
        }
        if (arg.rfind("--config=", 0) == 0) {
            const std::string value = arg.substr(9);
            if (value.empty()) {
                throw std::invalid_argument("--config requires a path");
            }
            options.config = value;
            continue;
        }
        if (!arg.empty() && arg.front() == '-') {
            throw std::invalid_argument("unknown option: " + arg);
        }
        if (!command_set) {
            if (!is_command(arg)) {
                throw std::invalid_argument("unknown command: " + arg);
            }
            options.command = arg;
            command_set = true;
            continue;
        }
        if (takes_subcommand(options.command) && options.subcommand.empty()) {
            options.subcommand = arg;
            continue;
        }
        throw std::invalid_argument("unexpected argument: " + arg);
    }

    return options;
}

std::string usage() {
    return
        "Usage: smart-http-auth [command] [options]\n"
        "\n"
        "Commands:\n"
        "  run              Start the service (default)\n"
        "  check-config     Validate configuration and exit\n"
        "  init-db          Create or migrate a namespace database\n"
        "  user add         Create a user (password from stdin)\n"
        "  user passwd      Change a password (password from stdin)\n"
        "  user email       Set the mailbox used by email_otp (verified by default)\n"
        "  user list        List users\n"
        "  user disable     Disable a user\n"
        "  user enable      Enable a user\n"
        "  hash-password    Hash a password read from stdin (for config/CSV)\n"
        "\n"
        "Options:\n"
        "  --config <path>     Configuration file\n"
        "                      (default: /etc/smart-http-auth/config.toml)\n"
        "  -n, --namespace <name>  SQL namespace to operate on\n"
        "  -u, --username <name>   User name\n"
        "  --email <address>       Mailbox for `user email`\n"
        "  --unverified            Keep the mailbox marked unverified\n"
        "  -g, --group <name>      Group to add (repeatable)\n"
        "  -h, --help       Show this help\n"
        "  -v, --version    Show version\n";
}

}  // namespace sha
