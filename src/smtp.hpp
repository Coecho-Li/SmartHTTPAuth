// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <string>

#include "config.hpp"

// Minimal synchronous SMTP client. It only speaks what the service needs:
// EHLO, optional STARTTLS, optional AUTH PLAIN/LOGIN, one UTF-8 text message.
// No pipelining, no retries and no DSN support.
namespace sha::smtp {

struct Message {
    std::string to;
    std::string subject;
    std::string body;  // UTF-8 plain text
};

// Sends one message. Credentials are read from the environment variables named
// in `settings`; a configured but unset variable is an error. Throws
// std::runtime_error with a message that is safe to log (it never contains the
// password).
void send(const config::Smtp& settings, const Message& message,
          std::chrono::seconds timeout = std::chrono::seconds(10));

}  // namespace sha::smtp
