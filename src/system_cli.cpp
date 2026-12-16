// SPDX-License-Identifier: GPL-3.0-or-later
#include "system_cli.hpp"

#include "cli.hpp"
#include "config.hpp"
#include "crypto.hpp"
#include "runtime.hpp"
#include "store_system.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <stdexcept>
#include <string>

namespace sha {

namespace {

int fail(const std::string& message) {
    std::fprintf(stderr, "error: %s\n", message.c_str());
    return 1;
}

int usage_error(const std::string& message) {
    std::fprintf(stderr, "error: %s\n", message.c_str());
    return 2;
}

// Loads the configuration, printing every problem instead of the first one.
bool load_config(const Options& options, config::Config* config) {
    try {
        *config = config::load_config(options.config);
        return true;
    } catch (const config::ConfigError& error) {
        std::fprintf(stderr, "configuration is invalid (%s):\n", options.config.c_str());
        for (const auto& message : error.messages()) {
            std::fprintf(stderr, "  - %s\n", message.c_str());
        }
    } catch (const std::exception& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
    }
    return false;
}

std::string format_time(std::int64_t ms) {
    const std::time_t seconds = static_cast<std::time_t>(ms / 1000);
    std::tm parts{};
    if (gmtime_r(&seconds, &parts) == nullptr) {
        return std::to_string(ms);
    }
    char text[32];
    std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}

int session_list(const Options& options) {
    config::Config config;
    if (!load_config(options, &config)) {
        return 1;
    }
    std::shared_ptr<store::SystemStore> system;
    try {
        system = runtime::open_system_store(config);
    } catch (const std::exception& error) {
        return fail(error.what());
    }

    const auto sessions = system->list_sessions(static_cast<std::size_t>(options.session_limit));
    if (sessions.empty()) {
        std::printf("no active sessions\n");
        return 0;
    }
    std::printf("%-43s %-20s %-12s %-12s %-22s %s\n", "SESSION", "USER", "NAMESPACE", "SITE",
                "LAST SEEN", "IP");
    for (const auto& session : sessions) {
        std::printf("%-43s %-20s %-12s %-12s %-22s %s\n", session.id.c_str(),
                    session.user_id.c_str(), session.ns.c_str(), session.site.c_str(),
                    format_time(session.last_seen).c_str(), session.ip.c_str());
    }
    return 0;
}

int session_revoke(const Options& options) {
    config::Config config;
    if (!load_config(options, &config)) {
        return 1;
    }
    if (options.session_id.empty()) {
        return usage_error("--session is required");
    }
    std::shared_ptr<store::SystemStore> system;
    try {
        system = runtime::open_system_store(config);
    } catch (const std::exception& error) {
        return fail(error.what());
    }
    if (!system->revoke_session(options.session_id)) {
        return fail("session " + options.session_id + " does not exist");
    }
    std::printf("revoked %s\n", options.session_id.c_str());
    return 0;
}

// Writes `data` to `path` atomically: a fresh file mode 0600, fsync, rename.
bool write_secret_file(const std::string& path, std::string_view data, std::string* error) {
    const std::string temporary = path + ".tmp";
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        *error = "cannot create " + temporary + ": " + std::strerror(errno);
        return false;
    }
    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t count = ::write(fd, data.data() + written, data.size() - written);
        if (count <= 0) {
            *error = "cannot write " + temporary + ": " + std::strerror(errno);
            ::close(fd);
            ::unlink(temporary.c_str());
            return false;
        }
        written += static_cast<std::size_t>(count);
    }
    if (::fsync(fd) != 0) {
        *error = "cannot sync " + temporary + ": " + std::strerror(errno);
        ::close(fd);
        ::unlink(temporary.c_str());
        return false;
    }
    ::close(fd);
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        *error = "cannot replace " + path + ": " + std::strerror(errno);
        ::unlink(temporary.c_str());
        return false;
    }
    return true;
}

}  // namespace

int run_session_command(const Options& options) {
    if (options.subcommand == "list") {
        return session_list(options);
    }
    if (options.subcommand == "revoke") {
        return session_revoke(options);
    }
    return usage_error("session takes list or revoke");
}

int run_key_command(const Options& options) {
    if (options.subcommand != "rotate-ticket") {
        return usage_error("key takes rotate-ticket");
    }
    config::Config config;
    if (!load_config(options, &config)) {
        return 1;
    }

    const std::filesystem::path path =
        config.ticket.key_path.has_value()
            ? std::filesystem::path(*config.ticket.key_path)
            : std::filesystem::path(config.server.data_dir) / "ticket.key";

    std::error_code ignored;
    if (std::filesystem::exists(path, ignored) && !options.force) {
        return fail(path.string() + " already exists; pass --force to replace it");
    }
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ignored);
    }

    std::string error;
    try {
        if (!write_secret_file(path.string(), crypto::random_bytes(32), &error)) {
            return fail(error);
        }
    } catch (const std::exception& failure) {
        return fail(failure.what());
    }
    std::printf("wrote a new ticket key to %s\n", path.string().c_str());
    std::printf(
        "reload the service (or restart it) and reload nginx so the helper reads the new "
        "key; tickets signed with the old key stop verifying.\n");
    return 0;
}

}  // namespace sha
