// SPDX-License-Identifier: GPL-3.0-or-later
#include "log.hpp"

#include <atomic>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <sstream>

#include "time_util.hpp"

namespace sha::log {
namespace {

std::atomic<Format> current_format{Format::Text};

std::mutex& output_mutex() {
    static std::mutex instance;
    return instance;
}

const char* level_name(Level level) {
    switch (level) {
        case Level::Error:
            return "error";
        case Level::Warn:
            return "warn";
        case Level::Info:
            return "info";
        case Level::Debug:
            return "debug";
    }
    return "info";
}

std::string timestamp(std::int64_t now) {
    const std::time_t seconds = static_cast<std::time_t>(now / 1000);
    const int millis = static_cast<int>(now % 1000);
    std::tm parts{};
    gmtime_r(&seconds, &parts);
    char date[32];
    std::strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S", &parts);
    char out[48];
    std::snprintf(out, sizeof(out), "%s.%03dZ", date, millis);
    return out;
}

// JSON string escaping. Control characters below 0x20 become \u00XX.
void append_escaped(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char c : text) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char escape[8];
                    std::snprintf(escape, sizeof(escape), "\\u%04x",
                                  static_cast<unsigned char>(c));
                    out += escape;
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
}

bool is_json_literal(std::string_view value) {
    if (value == "true" || value == "false" || value == "null") {
        return true;
    }
    std::size_t start = 0;
    if (!value.empty() && value.front() == '-') {
        start = 1;
    }
    if (start == value.size()) {
        return false;
    }
    for (std::size_t i = start; i < value.size(); ++i) {
        if (value[i] < '0' || value[i] > '9') {
            return false;
        }
    }
    return true;
}

bool needs_quotes(std::string_view value) {
    if (value.empty()) {
        return true;
    }
    for (const char c : value) {
        if (c <= ' ' || c == '=' || c == '"' || c == '\\') {
            return true;
        }
    }
    return false;
}

void append_text_value(std::string& out, std::string_view value) {
    if (!needs_quotes(value)) {
        out.append(value.data(), value.size());
        return;
    }
    append_escaped(out, value);
}

}  // namespace

void configure(Format format) { current_format.store(format); }

Format format() { return current_format.load(); }

std::string format_line(Format format, Level level, std::string_view message,
                        const std::vector<Field>& fields, std::int64_t now) {
    std::string out;
    if (format == Format::Json) {
        out += "{\"ts\":";
        append_escaped(out, timestamp(now));
        out += ",\"level\":";
        append_escaped(out, level_name(level));
        out += ",\"msg\":";
        append_escaped(out, message);
        for (const Field& field : fields) {
            out.push_back(',');
            append_escaped(out, field.key);
            out.push_back(':');
            if (is_json_literal(field.value)) {
                out += field.value;
            } else {
                append_escaped(out, field.value);
            }
        }
        out.push_back('}');
        return out;
    }

    out += timestamp(now);
    out.push_back(' ');
    out += "level=";
    out += level_name(level);
    out += " msg=";
    append_text_value(out, message);
    for (const Field& field : fields) {
        out.push_back(' ');
        out.append(field.key);
        out.push_back('=');
        append_text_value(out, field.value);
    }
    return out;
}

void write(Level level, std::string_view message, const std::vector<Field>& fields) {
    std::string line = format_line(format(), level, message, fields, now_ms());
    line.push_back('\n');
    const std::lock_guard lock(output_mutex());
    std::fwrite(line.data(), 1, line.size(), stderr);
    std::fflush(stderr);
}

}  // namespace sha::log
