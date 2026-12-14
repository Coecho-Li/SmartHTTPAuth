// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"

#include <cstddef>
#include <stdexcept>

namespace sha {

namespace {

bool is_command(const std::string& value) {
    return value == "run" || value == "check-config" || value == "hash-password" ||
           value == "init-db" || value == "user" || value == "session" || value == "key";
}

bool takes_subcommand(const std::string& command) {
    return command == "user" || command == "session" || command == "key";
}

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
        if (arg == "--session") {
            options.session_id = value_of(i, "--session");
            continue;
        }
        if (arg == "--from-namespace") {
            options.from_namespace = value_of(i, "--from-namespace");
            continue;
        }
        if (arg == "--force") {
            options.force = true;
            continue;
        }
        if (arg == "--limit") {
            const std::string text = value_of(i, "--limit");
            try {
                options.session_limit = std::stoi(text);
            } catch (const std::exception&) {
                throw std::invalid_argument("--limit requires a number");
            }
            if (options.session_limit < 1 || options.session_limit > 10000) {
                throw std::invalid_argument("--limit must be between 1 and 10000");
            }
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
        "  user reset-totp  Remove a user's TOTP enrollment\n"
        "  user import      Copy users from another namespace into a SQL one\n"
        "  session list     List active sessions\n"
        "  session revoke   Revoke one session (--session <id>)\n"
        "  key rotate-ticket  Write a new ticket signing key (--force to replace)\n"
        "  hash-password    Hash a password read from stdin (for config/CSV)\n"
        "\n"
        "Options:\n"
        "  --config <path>     Configuration file\n"
        "                      (default: /etc/smart-http-auth/config.toml)\n"
        "  -n, --namespace <name>  SQL namespace to operate on\n"
        "  -u, --username <name>   User name\n"
        "  --email <address>       Mailbox for `user email`\n"
        "  --unverified            Keep the mailbox marked unverified\n"
        "  --session <id>          Session id for `session revoke`\n"
        "  --from-namespace <name> Source namespace for `user import`\n"
        "  --force                 Replace an existing ticket key\n"
        "  --limit <n>             Maximum sessions to list (default 200)\n"
        "  -g, --group <name>      Group to add (repeatable)\n"
        "  -h, --help       Show this help\n"
        "  -v, --version    Show version\n";
}

}  // namespace sha
