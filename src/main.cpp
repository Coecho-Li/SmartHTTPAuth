// SPDX-License-Identifier: GPL-3.0-or-later
#include "cli.hpp"
#include "config.hpp"

#include "auth.hpp"
#include "crypto.hpp"
#include "server.hpp"
#include "store_system.hpp"
#include "user_cli.hpp"
#include "time_util.hpp"

#include <pthread.h>

#include <csignal>
#include <chrono>
#include <stop_token>
#include <cstdio>
#include <exception>
#include <iostream>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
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

    if (options.command == "hash-password") {
        std::string password;
        if (!std::getline(std::cin, password) || password.empty()) {
            std::fprintf(stderr, "error: read the password from stdin\n");
            return 2;
        }
        if (!password.empty() && password.back() == '\r') {
            password.pop_back();
        }
        try {
            std::printf("%s\n", sha::crypto::hash_password(password).c_str());
            return 0;
        } catch (const std::exception& error) {
            std::fprintf(stderr, "error: %s\n", error.what());
            return 1;
        }
    }

    if (options.command == "init-db") {
        return sha::run_init_db(options);
    }

    if (options.command == "user") {
        return sha::run_user_command(options);
    }

    if (options.command == "run") {
        try {
            const auto config = sha::config::load_config(options.config);

            std::error_code error;
            std::filesystem::create_directories(config.server.data_dir, error);

            std::shared_ptr<sha::store::SystemStore> system =
                sha::store::open_sqlite_system_store(
                    (std::filesystem::path(config.server.data_dir) / "system.db").string());
            sha::auth::Service service(config, system);

            // ticket mode: create the signing key and the policy snapshots that
            // nginx's njs module reads.
            std::string ticket_error;
            if (!service.export_ticket_policies(&ticket_error)) {
                std::fprintf(stderr, "error: cannot export ticket policy: %s\n",
                             ticket_error.c_str());
                return 1;
            }

            sha::server::Server server(service);

            // Block the termination signals in every thread and wait for them
            // synchronously, so shutdown never runs in a signal handler.
            sigset_t signals;
            sigemptyset(&signals);
            sigaddset(&signals, SIGINT);
            sigaddset(&signals, SIGTERM);
            pthread_sigmask(SIG_BLOCK, &signals, nullptr);

            std::thread worker([&] { server.run(); });

            // Housekeeping: delete expired session rows and stale rate-limit
            // windows. Stops when the process shuts down.
            std::jthread janitor([&service](std::stop_token token) {
                using namespace std::chrono_literals;
                auto next = std::chrono::steady_clock::now() + 5min;
                while (!token.stop_requested()) {
                    std::this_thread::sleep_for(5s);
                    const auto now_point = std::chrono::steady_clock::now();
                    if (now_point >= next) {
                        const auto now = sha::now_ms();
                        service.sessions().purge(now);
                        service.login_limiter().purge(now);
                        next = now_point + 5min;
                    }
                }
            });

            std::fprintf(stderr, "smart-http-auth %s listening on %s (%zu site(s))\n", SHA_VERSION,
                         config.server.listen.c_str(), config.sites.size());

            int received = 0;
            sigwait(&signals, &received);

            server.stop();
            worker.join();
            janitor.request_stop();

            std::fprintf(stderr, "smart-http-auth stopped (signal %d)\n", received);
            return 0;
        } catch (const sha::config::ConfigError& error) {
            std::fprintf(stderr, "configuration is invalid (%s):\n", options.config.c_str());
            for (const auto& message : error.messages()) {
                std::fprintf(stderr, "  - %s\n", message.c_str());
            }
            return 1;
        } catch (const std::exception& error) {
            std::fprintf(stderr, "error: %s\n", error.what());
            return 1;
        }
    }

    std::fprintf(stderr, "error: unknown command\n");
    return 2;
}

