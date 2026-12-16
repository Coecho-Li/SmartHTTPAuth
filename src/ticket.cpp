// SPDX-License-Identifier: GPL-3.0-or-later
#include "ticket.hpp"

#include "crypto.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sha::ticket {

namespace {

std::string hmac_sha256(std::string_view key, std::string_view data) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    const unsigned char* result =
        HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
             reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, &length);
    if (result == nullptr) {
        throw std::runtime_error("HMAC-SHA256 failed");
    }
    return std::string(reinterpret_cast<const char*>(digest), length);
}

std::string json_string(std::string_view value) {
    std::string out;
    out.reserve(value.size() + 2);
    out.push_back('"');
    for (const char raw : value) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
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
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[c >> 4]);
                    out.push_back(kHex[c & 0x0f]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string json_string_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        out += json_string(values[i]);
    }
    out.push_back(']');
    return out;
}

void write_atomic(const std::string& path, std::string_view data) {
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(target.parent_path(), error);
        if (error) {
            throw std::runtime_error("cannot create " + target.parent_path().string() + ": " +
                                     error.message());
        }
    }

    const std::string temporary = path + ".tmp";
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        throw std::runtime_error("cannot create " + temporary + ": " + std::strerror(errno));
    }
    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t result = ::write(fd, data.data() + written, data.size() - written);
        if (result <= 0) {
            const std::string message = std::strerror(errno);
            ::close(fd);
            ::unlink(temporary.c_str());
            throw std::runtime_error("cannot write " + temporary + ": " + message);
        }
        written += static_cast<std::size_t>(result);
    }
    ::fsync(fd);
    ::close(fd);
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        const std::string message = std::strerror(errno);
        ::unlink(temporary.c_str());
        throw std::runtime_error("cannot replace " + path + ": " + message);
    }
}

}  // namespace

std::string key_path(const config::Config& config) {
    if (config.ticket.key_path.has_value()) {
        return *config.ticket.key_path;
    }
    return (std::filesystem::path(config.server.data_dir) / "ticket.key").string();
}

std::string cookie_name(std::string_view session_cookie) {
    std::string name(session_cookie);
    name += "_t";
    return name;
}

std::string payload_json(const Payload& payload) {
    std::string json = "{";
    json += "\"ns\":" + json_string(payload.ns);
    json += ",\"uid\":" + json_string(payload.uid);
    json += ",\"uname\":" + json_string(payload.uname);
    json += ",\"groups\":" + json_string_array(payload.groups);
    json += ",\"score\":" + std::to_string(payload.score);
    json += ",\"fexp\":" + std::to_string(payload.fexp);
    json += ",\"iat\":" + std::to_string(payload.iat);
    json += ",\"exp\":" + std::to_string(payload.exp);
    json += ",\"abs\":" + std::to_string(payload.abs);
    json += ",\"mode\":" + json_string(payload.mode);
    json += ",\"provider\":" + json_string(payload.provider);
    json += "}";
    return json;
}

std::string sign(std::string_view key, const Payload& payload) {
    if (key.empty()) {
        throw std::invalid_argument("ticket signing key is empty");
    }
    const std::string body = crypto::base64url_encode(payload_json(payload));
    const std::string mac = crypto::base64url_encode(hmac_sha256(key, "v1." + body));
    return "v1." + body + "." + mac;
}

bool verify_signature(std::string_view key, std::string_view ticket) {
    if (key.empty()) {
        return false;
    }
    const std::size_t first = ticket.find('.');
    if (first == std::string_view::npos || ticket.substr(0, first) != "v1") {
        return false;
    }
    const std::size_t second = ticket.find('.', first + 1);
    if (second == std::string_view::npos || second == first + 1) {
        return false;
    }
    const std::string_view body = ticket.substr(first + 1, second - first - 1);
    const std::string_view mac = ticket.substr(second + 1);
    if (mac.empty()) {
        return false;
    }
    std::string expected;
    try {
        expected = crypto::base64url_encode(hmac_sha256(key, "v1." + std::string(body)));
    } catch (const std::exception&) {
        return false;
    }
    return crypto::constant_time_equal(expected, mac);
}

std::string policy_json(const config::Config& config,
                        const config::Site& site,
                        std::string_view session_cookie) {
    std::string json = "{";
    json += "\"site\":" + json_string(site.id);
    json += ",\"namespace\":" + json_string(site.ns);
    json += ",\"mode\":" + json_string(config::to_string(site.mode));
    json += ",\"cookie\":" + json_string(cookie_name(session_cookie));
    std::string domain;
    if (site.sso_group.has_value()) {
        const auto group = config.sso_groups.find(*site.sso_group);
        if (group != config.sso_groups.end()) {
            domain = group->second.domain;
        }
    }
    json += ",\"domain\":" + json_string(domain);
    json += ",\"ttl\":" +
            std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                               config.ticket.ttl)
                               .count());
    json += ",\"freshness\":" +
            std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                               config.ticket.freshness)
                               .count());
    // external_oauth has no score model, so its exported snapshot must not
    // enforce thresholds; ACL rules are still exported below.
    const bool external = site.mode == config::SiteMode::ExternalOAuth;
    json += ",\"default\":" +
            std::to_string(external ? 0 : site.policy.default_threshold);
    json += ",\"hosts\":" + json_string_array(site.hosts);
    json += ",\"paths\":[";
    bool first_rule = true;
    for (const policy::Rule& rule : site.policy.rules) {
        if (!first_rule) {
            json.push_back(',');
        }
        first_rule = false;
        json += "{\"path\":" + json_string(rule.path);
        json += ",\"threshold\":";
        if (external) {
            json += "0";
        } else {
            json +=
                rule.threshold.has_value() ? std::to_string(*rule.threshold) : std::string("null");
        }
        json += ",\"allow_groups\":";
        json += rule.allow_groups.has_value() ? json_string_array(*rule.allow_groups)
                                              : std::string("null");
        json += ",\"allow_users\":";
        json += rule.allow_users.has_value() ? json_string_array(*rule.allow_users)
                                             : std::string("null");
        json += ",\"relax\":";
        json += rule.allow_relax ? "true" : "false";
        json += "}";
    }
    json += "]";
    json += ",\"headers\":[";
    for (std::size_t i = 0; i < site.identity_headers.size(); ++i) {
        if (i != 0) {
            json.push_back(',');
        }
        json += "{\"name\":" + json_string(site.identity_headers[i].name);
        json += ",\"value\":" + json_string(site.identity_headers[i].value) + "}";
    }
    json += "]";
    json += "}";
    return json;
}

bool write_policy_file(const std::string& path, std::string_view content, std::string* error) {
    try {
        write_atomic(path, content);
        return true;
    } catch (const std::exception& failure) {
        if (error != nullptr) {
            *error = failure.what();
        }
        return false;
    }
}

}  // namespace sha::ticket
