// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"

namespace sha::ticket {

// Claims carried by a ticket cookie. Keep the field names in sync with
// contrib/njs/smart-http-auth.js.
struct Payload {
    std::string ns;
    std::string uid;
    std::string uname;
    std::vector<std::string> groups;
    int score = 0;
    std::int64_t fexp = 0;  // freshness deadline of the proven factors
    std::int64_t iat = 0;   // authentication time
    std::int64_t exp = 0;   // ticket expiry (sliding)
    std::int64_t abs = 0;   // session absolute expiry
    std::string mode;
    std::string provider;
};

// `<data_dir>/ticket.key` unless the operator configured another path.
std::string key_path(const config::Config& config);

// Separate from the session cookie so the auth pages can keep using server
// side sessions while nginx verifies the ticket.
std::string cookie_name(std::string_view session_cookie);

std::string payload_json(const Payload& payload);

// `v1.<base64url(json)>.<base64url(hmac-sha256)>`, signed with `v1.` included
// in the MAC input so a version bump cannot be forged.
std::string sign(std::string_view key, const Payload& payload);

// Checks the MAC only; expiry is enforced by the caller (njs or tests).
bool verify_signature(std::string_view key, std::string_view ticket);

// Policy snapshot consumed by njs. `session_cookie` is the site's cookie name.
std::string policy_json(const config::Config& config,
                        const config::Site& site,
                        std::string_view session_cookie);

// Atomically writes one policy file (tmp file + rename). Returns false and
// fills `error` on failure.
bool write_policy_file(const std::string& path, std::string_view content, std::string* error);

}  // namespace sha::ticket
