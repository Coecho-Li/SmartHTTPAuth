// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"

#include <cstdio>
#include <exception>
#include <string>
#include <vector>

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
        std::fprintf(stderr, "check-config: not implemented yet (%s)\n",
                     options.config.c_str());
        return 2;
    }

    std::fprintf(stderr, "run: not implemented yet (config: %s)\n",
                 options.config.c_str());
    return 2;
}
