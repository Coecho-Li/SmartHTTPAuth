// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "json.hpp"

// OAuth 2.0 authorization-code client with mandatory PKCE S256. The service
// does not implement OpenID Connect discovery: every provider names its
// authorize, token and userinfo endpoints explicitly.
namespace sha::oauth {

class Error : public std::runtime_error {
   public:
    explicit Error(std::string message) : std::runtime_error(std::move(message)) {}
};

// Fresh PKCE verifier (64 characters of base64url from 48 random bytes).
std::string pkce_verifier();

// The S256 challenge for a verifier.
std::string pkce_challenge(std::string_view verifier);

std::string redirect_uri(const config::Config& config);

// Builds the authorization URL. `authorization_endpoint` is taken from the
// provider; existing query parameters are preserved.
std::string authorization_url(const config::Provider& provider,
                              std::string_view redirect_uri, std::string_view state,
                              std::string_view challenge);

struct Tokens {
    std::string access_token;
    std::string token_type;
};

// Redeems an authorization code. Throws Error with a safe message on any
// failure (network, OAuth error response, malformed JSON).
Tokens exchange_code(const config::Provider& provider, std::string_view code,
                     std::string_view redirect_uri, std::string_view verifier);

// Fetches the userinfo document. Throws Error; the returned JSON is the raw
// claim document and is what the session stores.
json::Value fetch_claims(const config::Provider& provider, std::string_view access_token);

// Claim helpers used by both the login and authorization paths.
std::string claim_string(const json::Value& claims, std::string_view name);
std::vector<std::string> claim_string_list(const json::Value& claims, std::string_view name);

// The external site's identity, derived from the provider's claim mapping.
struct Identity {
    std::string subject;
    std::string username;
    std::string email;
    bool email_verified = false;
    std::vector<std::string> groups;
    json::Value claims;
};

Identity identity_from_claims(const config::Provider& provider, json::Value claims);

}  // namespace sha::oauth
