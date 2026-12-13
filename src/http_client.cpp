// SPDX-License-Identifier: GPL-3.0-or-later
#include "http_client.hpp"

#include <stdexcept>
#include <string>

#include <openssl/ssl.h>

#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/host_name_verification.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/system/error_code.hpp>

namespace sha::http_client {
namespace {

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
namespace ssl = net::ssl;
using tcp = net::ip::tcp;

constexpr std::size_t kMaxBody = 1024 * 1024;

std::string percent_decode_safe(std::string_view text) {
    // Host names in URLs are percent-decoded only for the rare non-ASCII
    // case; a malformed escape is an error.
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            out.push_back(text[i]);
            continue;
        }
        if (i + 2 >= text.size()) {
            throw std::invalid_argument("truncated percent escape in URL");
        }
        const auto digit = [](char c) -> int {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
            }
            if (c >= 'A' && c <= 'F') {
                return c - 'A' + 10;
            }
            return -1;
        };
        const int high = digit(text[i + 1]);
        const int low = digit(text[i + 2]);
        if (high < 0 || low < 0) {
            throw std::invalid_argument("bad percent escape in URL");
        }
        out.push_back(static_cast<char>((high << 4) | low));
        i += 2;
    }
    return out;
}

}  // namespace

Url parse_url(std::string_view url) {
    Url parsed;
    std::string_view rest;
    if (url.rfind("https://", 0) == 0) {
        parsed.tls = true;
        parsed.port = "443";
        rest = url.substr(8);
    } else if (url.rfind("http://", 0) == 0) {
        parsed.tls = false;
        parsed.port = "80";
        rest = url.substr(7);
    } else {
        throw std::invalid_argument("URL must start with http:// or https://");
    }

    const std::size_t fragment = rest.find('#');
    if (fragment != std::string_view::npos) {
        rest = rest.substr(0, fragment);
    }

    const std::size_t authority_end = rest.find_first_of("/?");
    const std::string_view authority =
        rest.substr(0, authority_end == std::string_view::npos ? rest.size() : authority_end);
    const std::string_view tail =
        authority_end == std::string_view::npos ? std::string_view{} : rest.substr(authority_end);
    if (authority.empty()) {
        throw std::invalid_argument("URL has no host");
    }
    if (authority.find('@') != std::string_view::npos) {
        throw std::invalid_argument("URL must not contain user information");
    }

    if (authority.front() == '[') {
        const std::size_t closing = authority.find(']');
        if (closing == std::string_view::npos) {
            throw std::invalid_argument("unterminated IPv6 address in URL");
        }
        parsed.host = std::string(authority.substr(0, closing + 1));
        const std::string_view after = authority.substr(closing + 1);
        if (!after.empty()) {
            if (after.front() != ':') {
                throw std::invalid_argument("invalid authority in URL");
            }
            parsed.port = std::string(after.substr(1));
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon == std::string_view::npos) {
            parsed.host = std::string(authority);
        } else {
            parsed.host = std::string(authority.substr(0, colon));
            parsed.port = std::string(authority.substr(colon + 1));
        }
    }
    if (parsed.host.empty()) {
        throw std::invalid_argument("URL has an empty host");
    }
    if (parsed.port.empty() || parsed.port.size() > 5) {
        throw std::invalid_argument("URL has an invalid port");
    }
    for (const char c : parsed.port) {
        if (c < '0' || c > '9') {
            throw std::invalid_argument("URL has an invalid port");
        }
    }

    parsed.host = percent_decode_safe(parsed.host);
    if (tail.empty()) {
        parsed.target = "/";
    } else if (tail.front() == '?') {
        parsed.target = "/" + std::string(tail);
    } else {
        parsed.target = std::string(tail);
    }
    return parsed;
}

Response request(const Url& url, http::verb method, const Headers& headers, std::string_view body,
                 bool verify_peer, std::chrono::seconds timeout) {
    net::io_context ioc;
    tcp::resolver resolver(ioc);
    beast::tcp_stream stream(ioc);
    stream.expires_after(timeout);

    const auto results = resolver.resolve(url.host, url.port);
    stream.connect(results);

    http::request<http::string_body> request{method, url.target, 11};
    request.set(http::field::host, url.host);
    request.set(http::field::user_agent, "smart-http-auth");
    request.set(http::field::accept, "application/json");
    request.set(http::field::connection, "close");
    for (const auto& [name, value] : headers) {
        request.set(name, value);
    }
    if (!body.empty()) {
        request.body() = std::string(body);
        request.prepare_payload();
    }

    beast::flat_buffer buffer;
    http::response_parser<http::string_body> parser;
    parser.body_limit(kMaxBody);

    if (url.tls) {
        ssl::context context(ssl::context::tls_client);
        if (verify_peer) {
            context.set_default_verify_paths();
            context.set_verify_mode(ssl::verify_peer);
        } else {
            context.set_verify_mode(ssl::verify_none);
        }
        beast::ssl_stream<beast::tcp_stream> secure(std::move(stream), context);
        if (SSL_set_tlsext_host_name(secure.native_handle(), url.host.c_str()) != 1) {
            throw std::runtime_error("cannot set the TLS server name");
        }
        if (verify_peer) {
            secure.set_verify_callback(ssl::host_name_verification(url.host));
        }
        secure.handshake(ssl::stream_base::client);
        http::write(secure, request);
        http::read(secure, buffer, parser);

        beast::error_code ignored;
        secure.shutdown(ignored);
    } else {
        http::write(stream, request);
        http::read(stream, buffer, parser);
        beast::error_code ignored;
        stream.socket().shutdown(tcp::socket::shutdown_both, ignored);
    }

    const http::response<http::string_body>& response = parser.get();
    Response result;
    result.status = response.result_int();
    result.body = response.body();
    result.content_type = std::string(response[http::field::content_type]);
    return result;
}

}  // namespace sha::http_client
