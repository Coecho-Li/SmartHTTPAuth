// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"

#include <cstddef>
#include <stdexcept>

namespace sha {

namespace {

bool is_command(const std::string& value) {
    return value == "run" || value == "check-config" || value == "hash-password";
}

}  // namespace

Options parse_args(const std::vector<std::string>& args) {
    Options options;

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
            if (i + 1 >= args.size()) {
                throw std::invalid_argument("--config requires a path");
            }
            options.config = args[++i];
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
        if (!is_command(arg)) {
            throw std::invalid_argument("unknown command: " + arg);
        }
        options.command = arg;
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
        "  hash-password    Hash a password read from stdin (for config/CSV)\n"
        "\n"
        "Options:\n"
        "  --config <path>  Configuration file\n"
        "                   (default: /etc/smart-http-auth/config.toml)\n"
        "  -h, --help       Show this help\n"
        "  -v, --version    Show version\n";
}

}  // namespace sha
