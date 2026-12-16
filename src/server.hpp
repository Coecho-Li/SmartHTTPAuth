// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "auth.hpp"
#include "config.hpp"
#include "runtime.hpp"
#include "store_system.hpp"

namespace sha::server {

// Runs the HTTP listener until `stop()` is called. Supports `unix:/path` and
// `tcp:host:port` listen strings.
class Server {
   public:
    explicit Server(runtime::Manager& manager);
    ~Server();

    void run();
    void stop();

    // Actual bound addresses (tcp ports may have been assigned by the kernel).
    const std::vector<std::string>& bound() const;

   private:
    class Impl;
    runtime::Manager& manager_;
    std::unique_ptr<Impl> impl_;
};

// Resolves the listen string for a site, falling back to the global one.
std::string site_listen(const config::Config& config, const config::Site& site);

}  // namespace sha::server
