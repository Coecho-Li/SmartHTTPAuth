// SPDX-License-Identifier: GPL-3.0-or-later
#include "ticket.hpp"

#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "policy.hpp"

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

const std::string kKey(32, 'k');

sha::ticket::Payload sample_payload() {
    sha::ticket::Payload payload;
    payload.ns = "corp";
    payload.uid = "alice";
    payload.uname = "Alice";
    payload.groups = {"ops", "staff"};
    payload.score = 10;
    payload.fexp = 1'700'000'000'000;
    payload.iat = 1'699'999'000'000;
    payload.exp = 1'700'000'900'000;
    payload.abs = 1'700'600'000'000;
    payload.mode = "mixed";
    return payload;
}

void test_sign_and_verify() {
    const auto payload = sample_payload();
    const std::string ticket = sha::ticket::sign(kKey, payload);
    check(ticket.rfind("v1.", 0) == 0, "ticket starts with the version", ticket);
    check(sha::ticket::verify_signature(kKey, ticket), "freshly signed ticket verifies");

    std::string tampered = ticket;
    const std::size_t dot = tampered.find('.', 3);
    tampered[dot + 2] = tampered[dot + 2] == 'A' ? 'B' : 'A';
    check(!sha::ticket::verify_signature(kKey, tampered), "a modified body is rejected");

    std::string bad_mac = ticket;
    bad_mac.back() = bad_mac.back() == 'A' ? 'B' : 'A';
    check(!sha::ticket::verify_signature(kKey, bad_mac), "a modified signature is rejected");

    const std::string other_key(32, 'j');
    check(!sha::ticket::verify_signature(other_key, ticket), "another key is rejected");
    check(!sha::ticket::verify_signature(kKey, "v1.abc"), "a truncated ticket is rejected");
    check(!sha::ticket::verify_signature(kKey, "v2.abc.def"), "an unknown version is rejected");
    check(!sha::ticket::verify_signature(kKey, ""), "an empty ticket is rejected");
    check(!sha::ticket::verify_signature("", ticket), "an empty key is rejected");
}

void test_payload_json() {
    const std::string json = sha::ticket::payload_json(sample_payload());
    check(json.rfind("{\"ns\":\"corp\"", 0) == 0, "payload starts with the namespace", json);
    check(json.find("\"groups\":[\"ops\",\"staff\"]") != std::string::npos,
          "groups are serialized", json);
    check(json.find("\"score\":10") != std::string::npos, "score is serialized", json);
    check(json.find("\"mode\":\"mixed\"") != std::string::npos, "mode is serialized", json);

    sha::ticket::Payload quoted = sample_payload();
    quoted.uname = "a\"b\\c\n";
    const std::string escaped = sha::ticket::payload_json(quoted);
    check(escaped.find("\"uname\":\"a\\\"b\\\\c\\n\"") != std::string::npos,
          "strings are escaped", escaped);
}

sha::config::Config sample_config() {
    sha::config::Config config;
    config.ticket.ttl = std::chrono::minutes(5);
    config.ticket.freshness = std::chrono::hours(8);

    sha::policy::Rule admin;
    admin.path = "/admin";
    admin.threshold = 15;
    admin.allow_groups = std::vector<std::string>{"admins"};
    sha::policy::Rule audit;
    audit.path = "/admin/audit";
    audit.threshold = 20;
    sha::policy::Rule relaxed;
    relaxed.path = "/public";
    relaxed.threshold = 0;
    relaxed.allow_relax = true;

    sha::config::Site site;
    site.id = "blog";
    site.ns = "corp";
    site.mode = sha::config::SiteMode::Mixed;
    site.hosts = {"blog.example", "www.example"};
    site.enforcement = sha::config::Enforcement::Ticket;
    site.sso_group = "corp";
    site.policy = sha::policy::build(10, {admin, audit, relaxed});
    site.identity_headers = {{"X-Auth-User", "{user}"}};
    config.sso_groups.emplace("corp", sha::config::SsoGroup{"corp", ".example.com"});
    config.sites.push_back(site);
    return config;
}

void test_policy_json() {
    const auto config = sample_config();
    const std::string json =
        sha::ticket::policy_json(config, config.sites.front(), "sha_corp");

    check(json.find("\"cookie\":\"sha_corp_t\"") != std::string::npos,
          "ticket cookie name is derived", json);
    check(json.find("\"domain\":\".example.com\"") != std::string::npos,
          "sso cookie domain is exported", json);
    check(json.find("\"ttl\":300000") != std::string::npos, "ttl is exported in ms", json);
    check(json.find("\"freshness\":28800000") != std::string::npos,
          "freshness is exported in ms", json);
    check(json.find("\"default\":10") != std::string::npos, "default threshold", json);
    check(json.find("\"path\":\"/admin/audit\",\"threshold\":20") != std::string::npos,
          "longest path first", json);
    check(json.find("\"allow_groups\":[\"admins\"]") != std::string::npos, "acl exported", json);
    check(json.find("\"relax\":true") != std::string::npos, "relax flag exported", json);
    check(json.find("\"headers\":[{\"name\":\"X-Auth-User\",\"value\":\"{user}\"}]") !=
              std::string::npos,
          "identity header templates exported", json);
}

void test_cookie_name_and_paths() {
    check(sha::ticket::cookie_name("sha_corp") == "sha_corp_t", "ticket cookie suffix");
    sha::config::Config config = sample_config();
    config.server.data_dir = "/var/lib/smart-http-auth";
    check(sha::ticket::key_path(config) == "/var/lib/smart-http-auth/ticket.key",
          "key path defaults to the data directory");
    config.ticket.key_path = "/run/ticket.key";
    check(sha::ticket::key_path(config) == "/run/ticket.key", "key path can be overridden");
}

void test_policy_file() {
    static int counter = 0;
    const fs::path root = fs::temp_directory_path() /
                          ("sha-ticket-" + std::to_string(::getpid()) + "-" +
                           std::to_string(counter++));
    fs::create_directories(root);

    std::string error;
    const fs::path path = root / "policy" / "blog.json";
    check(sha::ticket::write_policy_file(path.string(), "{\"site\":\"blog\"}", &error),
          "policy file is written", error);
    check(fs::exists(path), "nested directories are created");

    std::ifstream file(path);
    std::string content;
    std::getline(file, content);
    check(content == "{\"site\":\"blog\"}", "policy file content", content);

    error.clear();
    check(!sha::ticket::write_policy_file((root / "policy").string(), "x", &error),
          "writing to a directory path fails");
    check(!error.empty(), "the failure explains itself");

    std::error_code ignored;
    fs::remove_all(root, ignored);
}

}  // namespace

int main() {
    test_sign_and_verify();
    test_payload_json();
    test_policy_json();
    test_cookie_name_and_paths();
    test_policy_file();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("ticket tests passed");
    return 0;
}
