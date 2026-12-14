// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Minimal structured logger. It writes one line per event to stderr, either as
// `key=value` text or as a JSON object, so journald/docker logs stay readable
// and log shippers can parse the JSON variant.
//
// The logger is process-global on purpose: main() configures the format once
// and every thread (listener, admin console, housekeeping) shares it. Writing
// is serialized with a mutex, so interleaved lines cannot happen.
namespace sha::log {

enum class Format { Text, Json };

enum class Level { Error, Warn, Info, Debug };

struct Field {
    std::string_view key;
    std::string value;
};

void configure(Format format);

Format format();

// Thread-safe; appends a newline and flushes.
void write(Level level, std::string_view message, const std::vector<Field>& fields = {});

// Pure formatting helper used by the tests. `now` is Unix milliseconds.
// JSON values that look like integers, booleans or null are emitted unquoted;
// everything else becomes a string.
std::string format_line(Format format, Level level, std::string_view message,
                        const std::vector<Field>& fields, std::int64_t now);

}  // namespace sha::log
