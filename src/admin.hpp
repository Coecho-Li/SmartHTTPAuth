// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <memory>
#include <string>
#include <string_view>

#include "runtime.hpp"

namespace sha::admin {

// Loopback-only management console. The security boundary is the loopback
// interface; binding it elsewhere requires a bearer token, which the config
// validation enforces. Config edits are validated in a sandbox before the real
// file is replaced, and keys that redirect filesystem writes are refused unless
// `admin_allow_sensitive_changes` is enabled.
//
// `listen` accepts `host:port` (also `tcp:host:port`); port 0 asks the kernel
// for a free port, which tests use together with bound().
class Server {
   public:
    Server(runtime::Manager& manager, std::string listen, std::string token = {},
           bool allow_sensitive_changes = false);
    ~Server();

    void run();
    void stop();

    // Actual bound address, e.g. "tcp:127.0.0.1:9091".
    const std::string& bound() const;

   private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

// True for 127.0.0.1, ::1 and localhost (with an optional `tcp:` prefix).
bool is_loopback_listen(std::string_view listen);

}  // namespace sha::admin
