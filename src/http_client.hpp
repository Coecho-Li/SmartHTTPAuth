// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/beast/http/verb.hpp>

// Minimal synchronous HTTP(S) client used for the OAuth token and userinfo
// endpoints. It intentionally does not follow redirects and only speaks HTTP
// and HTTPS: an identity provider must answer directly.
namespace sha::http_client {

struct Url {
    bool tls = false;
    std::string host;
    std::string port;
    std::string target;  // path plus query, always starts with '/'
};

// Throws std::invalid_argument for malformed or unsupported URLs.
Url parse_url(std::string_view url);

struct Response {
    unsigned int status = 0;
    std::string body;
    std::string content_type;
};

using Headers = std::vector<std::pair<std::string, std::string>>;

// Performs one request. `verify_peer` and `timeout` apply to HTTPS only for
// verification; the timeout covers connect, TLS handshake and the response.
// Throws std::runtime_error on network, TLS and protocol errors.
Response request(const Url& url, boost::beast::http::verb method, const Headers& headers,
                 std::string_view body, bool verify_peer,
                 std::chrono::seconds timeout = std::chrono::seconds(10));

}  // namespace sha::http_client
