// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "auth.hpp"
#include "config.hpp"
#include "store_system.hpp"

namespace sha::runtime {

// Opens the system store (sessions, audit, rate limits) for a configuration.
// CLI commands share this so they see exactly what the service sees.
std::shared_ptr<store::SystemStore> open_system_store(const config::Config& config);

// Owns the live auth::Service so the HTTP layer can swap it on a config
// reload without rebinding sockets. Requests copy the shared_ptr, so a reload
// never invalidates the service they are using.
class Manager {
   public:
    // Loads `config_path`, opens the system store and exports ticket policies.
    // Throws config::ConfigError or std::runtime_error on failure.
    explicit Manager(std::string config_path);

    // Test/simple constructor. reload() reports that the manager has no path.
    explicit Manager(std::shared_ptr<auth::Service> service);

    // Borrowed reference for callers that own the service on the stack; the
    // manager must not outlive it.
    explicit Manager(auth::Service& service);

    std::shared_ptr<auth::Service> service() const;

    const std::string& config_path() const { return path_; }

    // Re-reads the config file, builds a new service and re-exports ticket
    // policies. On failure the running service stays untouched and `error`
    // describes why. Listener addresses are not rebound: a changed listen or
    // admin_listen needs a restart.
    bool reload(std::string* error);

   private:
    std::shared_ptr<auth::Service> build(const config::Config& config);

    mutable std::mutex mutex_;
    std::string path_;
    std::shared_ptr<auth::Service> service_;
};

// Reads a config file and validates it without touching live state. Throws
// config::ConfigError with every message.
void validate(const std::string& path);

}  // namespace sha::runtime
