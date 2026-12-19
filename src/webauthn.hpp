// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// WebAuthn (passkey) ceremony helpers. The module is stateless: callers create
// the challenge, seal it into a short-lived cookie and pass it back here for
// verification. That keeps the flow safe across a reload and across multiple
// service instances that share the same state key.
namespace sha::webauthn {

class Error : public std::runtime_error {
   public:
    explicit Error(std::string message) : std::runtime_error(std::move(message)) {}
};

struct CredentialDescriptor {
    std::string credential_id;  // base64url
    std::string transports;     // comma separated, may be empty
};

struct RegistrationOptions {
    std::string challenge;    // base64url
    std::string rp_id;
    std::string rp_name;
    std::string user_handle;  // base64url, at most 64 bytes of entropy
    std::string username;
    std::string display_name;
    std::vector<CredentialDescriptor> exclude;
    // "required" when the deployment wants the authenticator to verify the
    // user (PIN/biometric) rather than merely confirm presence.
    bool require_user_verification = false;
};

// PublicKeyCredentialCreationOptions JSON, ready for navigator.credentials.create().
std::string registration_options_json(const RegistrationOptions& options);

struct AssertionOptions {
    std::string challenge;  // base64url
    std::string rp_id;
    std::vector<CredentialDescriptor> allow;
    bool require_user_verification = false;
};

// PublicKeyCredentialRequestOptions JSON, ready for navigator.credentials.get().
std::string assertion_options_json(const AssertionOptions& options);

// Stable, non-identifying user handle for a service user. WebAuthn limits the
// handle to 64 bytes; a SHA-256 digest is 32 bytes.
std::string user_handle(std::string_view user_id);

// Canonical base64url credential id from a browser response, used to look up
// the stored credential before signature verification.
std::string credential_id_from_response(std::string_view response_json);

struct Registration {
    std::string credential_id;  // base64url
    std::string public_key;     // base64url encoded COSE key
    std::int64_t sign_count = 0;
    std::string transports;
    std::string aaguid;  // base64url, empty for all-zero AAGUID
};

// Verifies clientDataJSON, the attestation object, the authenticator data and
// the credential public key. Attestation statements themselves are accepted
// but not evaluated: the service requests `attestation = "none"` and only
// needs proof of possession of a fresh credential.
Registration verify_registration(std::string_view response_json,
                                 std::string_view challenge_b64,
                                 const std::vector<std::string>& origins,
                                 std::string_view rp_id,
                                 bool require_user_verification = false);

struct Assertion {
    std::string credential_id;  // base64url
    std::int64_t sign_count = 0;
};

// Verifies an authentication assertion against a stored COSE public key.
// `user_handle_b64` is checked when the authenticator returns one.
Assertion verify_assertion(std::string_view response_json,
                           std::string_view challenge_b64,
                           const std::vector<std::string>& origins,
                           std::string_view rp_id,
                           std::string_view public_key_b64,
                           std::int64_t stored_sign_count,
                           std::string_view user_handle_b64,
                           bool require_user_verification = false);

}  // namespace sha::webauthn
