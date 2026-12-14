// SPDX-License-Identifier: GPL-3.0-or-later
#include "system_cli.hpp"

#include "cli.hpp"
#include "store_system.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {

int failures = 0;

void check(bool condition, const char* message, const std::string& detail = {}) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s", message);
        if (!detail.empty()) {
            std::fprintf(stderr, " (%s)", detail.c_str());
        }
        std::fputc('\n', stderr);
        ++failures;
    }
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

struct Fixture {
    fs::path root;
    fs::path main;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-system-cli-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root / "sites.d");
        main = root / "config.toml";

        std::ofstream out(main, std::ios::binary | std::ios::trunc);
        out << "[server]\ndata_dir = \"" << root.string() << "\"\nlisten = \"unix:"
            << (root / "auth.sock").string() << "\"\n"
            << "\n[namespaces.corp]\ntype = \"basic\"\ndriver = \"sqlite\"\ndsn = \""
            << (root / "corp.db").string() << "\"\n";
        out.close();
        if (!out) {
            throw std::runtime_error("cannot write " + main.string());
        }

        std::ofstream site(root / "sites.d" / "blog.toml", std::ios::binary | std::ios::trunc);
        site << "mode = \"basic\"\nnamespace = \"corp\"\nhosts = [\"example.com\"]\n"
             << "\n[policy]\ndefault = 0\n";
        site.close();
        if (!site) {
            throw std::runtime_error("cannot write " + (root / "sites.d" / "blog.toml").string());
        }
    }

    ~Fixture() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }

    std::string system_db() const { return (root / "system.db").string(); }

    sha::Options options(const std::string& command, const std::string& subcommand) const {
        sha::Options value;
        value.command = command;
        value.subcommand = subcommand;
        value.config = main.string();
        return value;
    }
};

void test_session_commands() {
    Fixture fixture;
    {
        const auto system = sha::store::open_sqlite_system_store(fixture.system_db());
        sha::store::SessionRecord record;
        record.id = "sid-1";
        record.user_id = "alice";
        record.ns = "corp";
        record.site = "blog";
        record.mode = "mixed";
        record.auth_time = 1000;
        record.created_at = 1000;
        record.last_seen = 2000;
        record.absolute_exp = 1000000;
        record.ip = "10.0.0.1";
        system->insert_session(record);
    }

    sha::Options list = fixture.options("session", "list");
    list.session_limit = 10;
    check(sha::run_session_command(list) == 0, "session list succeeds");

    sha::Options revoke = fixture.options("session", "revoke");
    revoke.session_id = "sid-1";
    check(sha::run_session_command(revoke) == 0, "session revoke succeeds");

    {
        const auto system = sha::store::open_sqlite_system_store(fixture.system_db());
        const auto row = system->find_session("sid-1");
        check(row.has_value() && row->revoked, "the session is marked revoked");
        check(system->count_sessions() == 1, "the revoked row is kept for the expiry sweep");
    }

    revoke.session_id = "missing";
    check(sha::run_session_command(revoke) == 1, "revoking an unknown session fails");
}

void test_key_rotate() {
    Fixture fixture;
    sha::Options rotate = fixture.options("key", "rotate-ticket");
    check(sha::run_key_command(rotate) == 0, "key rotate-ticket writes a new key");

    const fs::path path = fixture.root / "ticket.key";
    const bool exists = fs::exists(path);
    check(exists, "the ticket key exists");
    if (!exists) {
        return;
    }
    check(fs::file_size(path) == 32, "the ticket key is 32 bytes");

    struct stat info {};
    check(::stat(path.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600,
          "the ticket key is private");

    const std::string first = read_file(path);
    check(sha::run_key_command(rotate) == 1, "rotation refuses to overwrite without --force");

    rotate.force = true;
    check(sha::run_key_command(rotate) == 0, "rotation with --force overwrites the key");
    check(read_file(path) != first, "the replacement key differs");
}

}  // namespace

int main() {
    test_session_commands();
    test_key_rotate();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("system cli tests passed");
    return 0;
}
