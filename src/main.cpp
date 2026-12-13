// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"
#include "config.hpp"

#include <cstdio>
#include <exception>
#include <string>
#include <vector>

namespace {

void print_config_summary(const sha::config::Config& config) {
    std::printf("configuration OK\n");
    std::printf("  listen:      %s\n", config.server.listen.c_str());
    if (config.server.admin_listen.has_value()) {
        std::printf("  admin:       %s\n", config.server.admin_listen->c_str());
    } else {
        std::printf("  admin:       disabled\n");
    }
    std::printf("  sites:       %zu\n", config.sites.size());
    for (const auto& site : config.sites) {
        std::printf("    - %-16s %-15s namespace=%s enforcement=%s\n", site.id.c_str(),
                    std::string(sha::config::to_string(site.mode)).c_str(), site.ns.c_str(),
                    std::string(sha::config::to_string(site.enforcement)).c_str());
    }
    std::printf("  namespaces:  %zu\n", config.namespaces.size());
    for (const auto& [name, ns] : config.namespaces) {
        std::printf("    - %-16s %-8s %s\n", name.c_str(),
                    std::string(sha::config::to_string(ns.type)).c_str(),
                    std::string(sha::config::to_string(ns.store)).c_str());
    }
    std::printf("  providers:   %zu\n", config.providers.size());
    for (const auto& [name, provider] : config.providers) {
        std::printf("    - %-16s %s\n", name.c_str(), provider.issuer.c_str());
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
    args.reserve(static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }

    sha::Options options;
    try {
        options = sha::parse_args(args);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "error: %s\n\n%s", error.what(), sha::usage().c_str());
        return 2;
    }

    if (options.help) {
        std::fputs(sha::usage().c_str(), stdout);
        return 0;
    }

    if (options.version) {
        std::printf("smart-http-auth %s\n", SHA_VERSION);
        return 0;
    }

    if (options.command == "check-config") {
        try {
            const auto config = sha::config::load_config(options.config);
            print_config_summary(config);
            return 0;
        } catch (const sha::config::ConfigError& error) {
            std::fprintf(stderr, "configuration is invalid (%s):\n", options.config.c_str());
            for (const auto& message : error.messages()) {
                std::fprintf(stderr, "  - %s\n", message.c_str());
            }
            return 1;
        }
    }

    std::fprintf(stderr, "run: server not implemented yet (config: %s)\n",
                 options.config.c_str());
    return 2;
}

