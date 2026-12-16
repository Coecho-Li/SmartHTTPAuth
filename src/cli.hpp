// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <vector>

namespace sha {

struct Options {
    std::string command = "run";
    std::string subcommand;  // for `user add`, `user passwd`, ...
    std::string config = "/etc/smart-http-auth/config.toml";
    std::string namespace_name;
    std::string username;
    std::string email;
    std::string session_id;
    std::string from_namespace;
    int session_limit = 200;
    std::vector<std::string> groups;
    bool email_unverified = false;
    bool force = false;
    bool help = false;
    bool version = false;
};

// Throws std::invalid_argument on unknown options or missing values.
Options parse_args(const std::vector<std::string>& args);

std::string usage();

}  // namespace sha
