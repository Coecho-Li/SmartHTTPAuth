// SPDX-License-Identifier: GPL-3.0-or-later
#include "oauth.hpp"

#include <algorithm>
#include <cstdlib>
#include <string>

#include "crypto.hpp"
#include "http_client.hpp"

namespace sha::oauth {
namespace {

std::string url_encode(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() * 3);
    for (const unsigned char c : value) {
        const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
                                c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

std::string form_encode(const std::vector<std::pair<std::string, std::string>>& fields) {
    std::string body;
    for (const auto& [name, value] : fields) {
        if (!body.empty()) {
            body.push_back('&');
        }
        body += url_encode(name);
        body.push_back('=');
        body += url_encode(value);
    }
    return body;
}

std::string query_encode(const std::vector<std::pair<std::string, std::string>>& fields) {
    std::string query;
    for (const auto& [name, value] : fields) {
        if (!query.empty()) {
            query.push_back('&');
        }
        query += url_encode(name);
        query.push_back('=');
        query += url_encode(value);
    }
    return query;
}

std::string join_scopes(const std::vector<std::string>& scopes) {
    std::string joined;
    for (const std::string& scope : scopes) {
        if (!joined.empty()) {
            joined.push_back(' ');
        }
        joined += scope;
    }
    return joined;
}

const char* require_env(const std::string& name) {
    const char* value = std::getenv(name.c_str());
    if (value == nullptr || *value == '\0') {
        throw Error("client secret environment variable " + name + " is not set");
    }
    return value;
}

json::Value parse_json_body(const http_client::Response& response, std::string_view what) {
    try {
        return json::Value::parse(response.body);
    } catch (const json::Error& error) {
        throw Error(std::string(what) + " returned invalid JSON: " + error.what());
    }
}

}  // namespace

std::string pkce_verifier() {
    return crypto::base64url_encode(crypto::random_bytes(48));
}

std::string pkce_challenge(std::string_view verifier) {
    return crypto::base64url_encode(crypto::sha256(verifier));
}

std::string redirect_uri(const config::Config& config) {
    std::string base = config.server.public_url;
    while (!base.empty() && base.back() == '/') {
        base.pop_back();
    }
    return base + "/auth/oauth/callback";
}

std::string authorization_url(const config::Provider& provider, std::string_view redirect_uri,
                              std::string_view state, std::string_view challenge) {
    std::vector<std::pair<std::string, std::string>> query = {
        {"response_type", "code"},
        {"client_id", provider.client_id},
        {"redirect_uri", std::string(redirect_uri)},
        {"state", std::string(state)},
        {"code_challenge", std::string(challenge)},
        {"code_challenge_method", "S256"},
    };
    const std::string scopes = join_scopes(provider.scopes);
    if (!scopes.empty()) {
        query.emplace_back("scope", scopes);
    }

    std::string url = provider.authorize_url;
    url += url.find('?') == std::string::npos ? "?" : "&";
    url += query_encode(query);
    return url;
}

Tokens exchange_code(const config::Provider& provider, std::string_view code,
                     std::string_view redirect_uri, std::string_view verifier) {
    std::vector<std::pair<std::string, std::string>> fields = {
        {"grant_type", "authorization_code"},
        {"code", std::string(code)},
        {"redirect_uri", std::string(redirect_uri)},
        {"client_id", provider.client_id},
        {"code_verifier", std::string(verifier)},
    };
    if (!provider.client_secret_env.empty()) {
        fields.emplace_back("client_secret", require_env(provider.client_secret_env));
    }

    http_client::Headers headers = {
        {"Content-Type", "application/x-www-form-urlencoded"},
        {"Accept", "application/json"},
    };
    const http_client::Response response =
        http_client::request(http_client::parse_url(provider.token_url),
                             boost::beast::http::verb::post, headers, form_encode(fields),
                             !provider.allow_insecure_tls);

    const json::Value body = parse_json_body(response, "the token endpoint");
    if (response.status < 200 || response.status >= 300) {
        const std::string error = claim_string(body, "error");
        throw Error("the token endpoint returned HTTP " + std::to_string(response.status) +
                    (error.empty() ? "" : " (" + error + ")"));
    }
    Tokens tokens;
    tokens.access_token = claim_string(body, "access_token");
    tokens.token_type = claim_string(body, "token_type");
    if (tokens.access_token.empty()) {
        throw Error("the token response has no access_token");
    }
    return tokens;
}

json::Value fetch_claims(const config::Provider& provider, std::string_view access_token) {
    http_client::Headers headers = {
        {"Authorization", "Bearer " + std::string(access_token)},
        {"Accept", "application/json"},
    };
    const http_client::Response response =
        http_client::request(http_client::parse_url(provider.userinfo_url),
                             boost::beast::http::verb::get, headers, "",
                             !provider.allow_insecure_tls);
    const json::Value body = parse_json_body(response, "the userinfo endpoint");
    if (response.status < 200 || response.status >= 300) {
        throw Error("the userinfo endpoint returned HTTP " + std::to_string(response.status));
    }
    if (!body.is_object()) {
        throw Error("the userinfo response is not a JSON object");
    }
    return body;
}

std::string claim_string(const json::Value& claims, std::string_view name) {
    const json::Value* value = claims.find(name);
    if (value == nullptr) {
        return {};
    }
    if (value->is_string()) {
        return std::string(value->as_string());
    }
    if (value->is_number()) {
        const double number = value->as_number();
        if (number == static_cast<double>(static_cast<long long>(number))) {
            return std::to_string(static_cast<long long>(number));
        }
    }
    return {};
}

std::vector<std::string> claim_string_list(const json::Value& claims, std::string_view name) {
    std::vector<std::string> values;
    const json::Value* value = claims.find(name);
    if (value == nullptr) {
        return values;
    }
    if (value->is_string()) {
        // Some providers emit a comma or space separated group list even for
        // what is nominally an array claim.
        std::string text(value->as_string());
        std::string current;
        for (const char c : text) {
            if (c == ',' || c == ' ') {
                if (!current.empty()) {
                    values.push_back(std::move(current));
                    current.clear();
                }
            } else {
                current.push_back(c);
            }
        }
        if (!current.empty()) {
            values.push_back(std::move(current));
        }
        return values;
    }
    if (value->is_array()) {
        for (const json::Value& item : value->as_array()) {
            if (item.is_string()) {
                values.emplace_back(item.as_string());
            }
        }
    }
    return values;
}

Identity identity_from_claims(const config::Provider& provider, json::Value claims) {
    Identity identity;
    identity.subject = claim_string(claims, "sub");
    if (identity.subject.empty()) {
        // The subject is the session key; a provider that omits it must not
        // be able to create a session.
        throw Error("the userinfo response has no sub claim");
    }
    identity.username = claim_string(claims, provider.claim_username);
    if (identity.username.empty()) {
        identity.username = claim_string(claims, "name");
    }
    if (identity.username.empty()) {
        identity.username = claim_string(claims, "email");
    }
    if (identity.username.empty()) {
        identity.username = identity.subject;
    }
    identity.email = claim_string(claims, "email");
    const json::Value* verified = claims.find("email_verified");
    if (verified != nullptr) {
        identity.email_verified = verified->is_bool() ? verified->as_bool()
                                 : verified->is_number() ? verified->as_number() != 0
                                                         : false;
    }
    identity.groups = claim_string_list(claims, provider.claim_groups);
    identity.claims = std::move(claims);
    return identity;
}

}  // namespace sha::oauth
