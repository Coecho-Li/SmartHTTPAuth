// SPDX-License-Identifier: GPL-3.0-or-later
#include "runtime.hpp"

#include "config.hpp"
#include "store_system.hpp"

#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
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

void write_file(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    out.close();
    if (!out) {
        throw std::runtime_error("cannot write " + path.string());
    }
}

struct Fixture {
    fs::path root;
    fs::path sites;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-runtime-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        sites = root / "sites.d";
        fs::create_directories(sites);
    }

    ~Fixture() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }

    fs::path main() const { return root / "config.toml"; }

    void write_main() const {
        const std::string text =
            "[server]\n"
            "listen = \"unix:" +
            root.string() +
            "/auth.sock\"\n"
            "data_dir = \"" +
            root.string() +
            "\"\n"
            "\n[points]\npassword = 5\n"
            "\n[namespaces.corp]\ntype = \"mixed\"\ndriver = \"sqlite\"\n"
            "dsn = \"" +
            root.string() + "/corp.db\"\n";
        write_file(main(), text);
    }

    static std::string site() {
        return R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 5
 )toml";
    }
};

void test_reload_swaps_the_service() {
    Fixture fixture;
    fixture.write_main();
    write_file(fixture.sites / "blog.toml", Fixture::site());

    sha::runtime::Manager manager(fixture.main().string());
    check(manager.service()->config().sites.size() == 1, "one site after startup");

    write_file(fixture.sites / "wiki.toml", Fixture::site());
    std::string error;
    check(manager.reload(&error), "reload succeeds", error);
    check(manager.service()->config().sites.size() == 2, "a new site file is picked up");
    check(manager.service()->config().server.data_dir == fixture.root.string(),
          "data_dir survives the reload");
}

void test_custom_system_store_is_used() {
    Fixture fixture;
    const std::string text =
        "[server]\n"
        "listen = \"unix:" +
        fixture.root.string() +
        "/auth.sock\"\n"
        "data_dir = \"" +
        fixture.root.string() +
        "\"\n"
        "\n[system]\n"
        "driver = \"sqlite\"\n"
        "dsn = \"" +
        fixture.root.string() +
        "/shared-system.db\"\n"
        "\n[points]\npassword = 5\n"
        "\n[namespaces.corp]\ntype = \"mixed\"\ndriver = \"sqlite\"\n"
        "dsn = \"" +
        fixture.root.string() + "/corp.db\"\n";
    write_file(fixture.main(), text);
    write_file(fixture.sites / "blog.toml", Fixture::site());

    sha::runtime::Manager manager(fixture.main().string());
    check(fs::exists(fixture.root / "shared-system.db"),
          "the configured system store is opened");
    check(!fs::exists(fixture.root / "system.db"),
          "the default system store is not created");
}

void test_failed_reload_keeps_the_old_service() {
    Fixture fixture;
    fixture.write_main();
    write_file(fixture.sites / "blog.toml", Fixture::site());

    sha::runtime::Manager manager(fixture.main().string());
    const auto before = manager.service();
    check(before->config().sites.size() == 1, "one site after startup");

    // Relaxing a threshold below the parent requires the TOML attribute.
    write_file(fixture.sites / "blog.toml", R"toml(
mode = "mixed"
namespace = "corp"
methods = ["password"]

[policy]
default = 10

[[policy.paths]]
path = "/public"
threshold = 0
)toml");

    std::string error;
    check(!manager.reload(&error), "an invalid config is rejected");
    check(!error.empty(), "the rejection explains itself", error);
    check(manager.service() == before, "the running service keeps its identity");
    check(manager.service()->config().sites.size() == 1, "the old config stays live");
}

void test_manager_without_a_path() {
    Fixture fixture;
    fixture.write_main();
    write_file(fixture.sites / "blog.toml", Fixture::site());

    sha::config::Config config = sha::config::load_config(fixture.main().string());
    std::shared_ptr<sha::store::SystemStore> system =
        sha::store::open_sqlite_system_store((fixture.root / "system.db").string());
    auto service = std::make_shared<sha::auth::Service>(std::move(config), system);
    sha::runtime::Manager manager(service);

    std::string error;
    check(!manager.reload(&error), "a manager without a path cannot reload");
    check(manager.service() == service, "the borrowed service is unchanged");
}

}  // namespace

int main() {
    test_reload_swaps_the_service();
    test_custom_system_store_is_used();
    test_failed_reload_keeps_the_old_service();
    test_manager_without_a_path();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("runtime tests passed");
    return 0;
}
