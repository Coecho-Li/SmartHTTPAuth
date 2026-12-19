// SPDX-License-Identifier: GPL-3.0-or-later
#include "admin.hpp"
#include "cli.hpp"
#include "config.hpp"

#include "auth.hpp"
#include "crypto.hpp"
#include "log.hpp"
#include "runtime.hpp"
#include "server.hpp"
#include "store_system.hpp"
#include "system_cli.hpp"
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
    const char* system_driver = "sqlite";
    if (config.system.driver == sha::config::SystemStoreDriver::Mysql) {
        system_driver = "mysql";
    } else if (config.system.driver == sha::config::SystemStoreDriver::Postgres) {
        system_driver = "postgres";
    }
    // Never print the DSN itself: it may embed credentials.
    std::printf("  system:      %s%s\n", system_driver,
                config.system.dsn.has_value() ? " (custom dsn)" : "");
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
    if (options.command == "session") {
        return sha::run_session_command(options);
    }
    if (options.command == "key") {
        return sha::run_key_command(options);
    }

    if (options.command == "run") {
        try {
            // Owns the live service so a config reload can swap it without
            // rebinding the listener sockets.
            sha::runtime::Manager manager(options.config);
            const auto config = manager.service()->config();

            sha::server::Server server(manager);

            // Block the termination signals in every thread and wait for them
            // synchronously, so shutdown never runs in a signal handler. This
            // must happen before any worker thread starts.
            sigset_t signals;
            sigemptyset(&signals);
            sigaddset(&signals, SIGINT);
            sigaddset(&signals, SIGTERM);
            pthread_sigmask(SIG_BLOCK, &signals, nullptr);

            // Management console. Loopback-only unless an operator configured a
            // token and explicitly allowed a remote listener.
            std::unique_ptr<sha::admin::Server> admin;
            std::thread admin_worker;
            if (config.server.admin_listen.has_value()) {
                admin = std::make_unique<sha::admin::Server>(
                    manager, *config.server.admin_listen, config.server.admin_token,
                    config.server.admin_allow_sensitive_changes);
                admin_worker = std::thread([&admin] { admin->run(); });
                sha::log::write(sha::log::Level::Info, "admin console listening",
                                {{"url", "http://" + admin->bound() + "/"},
                                 {"authentication",
                                  config.server.admin_token.empty() ? "loopback" : "bearer"}});
            }

            std::thread worker([&] { server.run(); });

            // Housekeeping: delete expired session rows and stale rate-limit
            // windows. Stops when the process shuts down.
            std::jthread janitor([&manager](std::stop_token token) {
                using namespace std::chrono_literals;
                auto next = std::chrono::steady_clock::now() + 5min;
                while (!token.stop_requested()) {
                    std::this_thread::sleep_for(5s);
                    const auto now_point = std::chrono::steady_clock::now();
                    if (now_point >= next) {
                        const auto now = sha::now_ms();
                        // Re-read the service every round: a reload replaces it.
                        const auto service = manager.service();
                        service->sessions().purge(now);
                        service->login_limiter().purge(now);
                        service->system().prune_audit(
                            now - sha::to_ms(service->config().audit.retention));
                        next = now_point + 5min;
                    }
                }
            });

            sha::log::write(sha::log::Level::Info, "listening",
                            {{"listen", config.server.listen},
                             {"sites", std::to_string(config.sites.size())},
                             {"version", SHA_VERSION}});

            int received = 0;
            sigwait(&signals, &received);

            if (admin) {
                admin->stop();
                admin_worker.join();
            }
            server.stop();
            worker.join();
            janitor.request_stop();

            sha::log::write(sha::log::Level::Info, "stopped",
                            {{"signal", std::to_string(received)}});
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

