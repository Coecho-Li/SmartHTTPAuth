// SPDX-License-Identifier: GPL-3.0-or-later
#include "webauthn.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "cbor.hpp"
#include "crypto.hpp"
#include "json.hpp"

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

sha::cbor::Item unsigned_item(std::uint64_t value) {
    sha::cbor::Item item;
    item.type = sha::cbor::Type::Unsigned;
    item.unsigned_value = value;
    return item;
}

sha::cbor::Item negative_item(std::int64_t value) {
    sha::cbor::Item item;
    item.type = sha::cbor::Type::Negative;
    item.negative_value = value;
    return item;
}

sha::cbor::Item bytes_item(std::string value) {
    sha::cbor::Item item;
    item.type = sha::cbor::Type::Bytes;
    item.bytes = std::move(value);
    return item;
}

sha::cbor::Item text_item(std::string value) {
    sha::cbor::Item item;
    item.type = sha::cbor::Type::Text;
    item.bytes = std::move(value);
    return item;
}

sha::cbor::Item map_item() {
    sha::cbor::Item item;
    item.type = sha::cbor::Type::Map;
    return item;
}

void map_add(sha::cbor::Item& map, sha::cbor::Item key, sha::cbor::Item value) {
    map.map.emplace_back(std::move(key), std::move(value));
}

const sha::cbor::Item* map_find_int(const sha::cbor::Item& map, std::int64_t key) {
    return sha::cbor::map_find(map, key);
}

void test_cbor() {
    sha::cbor::Item map = map_item();
    map_add(map, unsigned_item(1), unsigned_item(2));
    map_add(map, negative_item(-7), text_item("ES256"));
    map_add(map, text_item("fmt"), bytes_item(std::string("\0\1", 2)));
    const std::string encoded = sha::cbor::encode(map);

    const sha::cbor::Item parsed = sha::cbor::parse(encoded);
    check(parsed.type == sha::cbor::Type::Map, "CBOR map parses");
    const sha::cbor::Item* kty = map_find_int(parsed, 1);
    check(kty != nullptr && kty->type == sha::cbor::Type::Unsigned &&
              kty->unsigned_value == 2,
          "CBOR unsigned map key");
    const sha::cbor::Item* alg = map_find_int(parsed, -7);
    check(alg != nullptr && alg->type == sha::cbor::Type::Text && alg->bytes == "ES256",
          "CBOR negative map key");
    const sha::cbor::Item* fmt = sha::cbor::map_find(parsed, "fmt");
    check(fmt != nullptr && fmt->type == sha::cbor::Type::Bytes && fmt->bytes.size() == 2,
          "CBOR text map key");

    bool rejected = false;
    try {
        sha::cbor::parse(encoded + "x");
    } catch (const sha::cbor::Error&) {
        rejected = true;
    }
    check(rejected, "CBOR rejects trailing bytes");
}

void test_options() {
    check(sha::json::Value("literal").is_string(),
          "a C string literal becomes a JSON string, not a bool");
    sha::webauthn::RegistrationOptions registration;
    registration.challenge = sha::crypto::base64url_encode("challenge-bytes");
    registration.rp_id = "example.com";
    registration.rp_name = "Example";
    registration.user_handle = sha::webauthn::user_handle("u1");
    registration.username = "alice";
    registration.display_name = "Alice";
    registration.exclude.push_back({"credential", "internal,usb"});

    const auto document = sha::json::Value::parse(
        sha::webauthn::registration_options_json(registration));
    const sha::json::Value* public_key = document.find("publicKey");
    check(public_key != nullptr && public_key->is_object(), "registration options wrap publicKey");
    if (public_key != nullptr) {
        const sha::json::Value* rp = public_key->find("rp");
        check(rp != nullptr && rp->find("id") != nullptr &&
                  rp->find("id")->as_string() == "example.com",
              "registration options rp id");
        const sha::json::Value* params = public_key->find("pubKeyCredParams");
        check(params != nullptr && params->is_array() && params->size() == 3,
              "registration options algorithms");
        const sha::json::Value* exclude = public_key->find("excludeCredentials");
        check(exclude != nullptr && exclude->is_array() && exclude->size() == 1,
              "registration options exclude list");
    }

    sha::webauthn::AssertionOptions assertion;
    assertion.challenge = sha::crypto::base64url_encode("another-challenge");
    assertion.rp_id = "example.com";
    assertion.allow.push_back({"credential", "internal"});
    const auto assertion_document = sha::json::Value::parse(
        sha::webauthn::assertion_options_json(assertion));
    const sha::json::Value* assertion_key = assertion_document.find("publicKey");
    check(assertion_key != nullptr && assertion_key->find("allowCredentials") != nullptr &&
              assertion_key->find("allowCredentials")->size() == 1,
          "assertion options allow list");
}

struct KeyMaterial {
    EVP_PKEY* key = nullptr;
    std::string x;
    std::string y;
    std::string cose;
};

KeyMaterial make_key() {
    KeyMaterial material;
    material.key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1");
    if (material.key == nullptr) {
        return material;
    }
    unsigned char* encoded = nullptr;
    const std::size_t length = EVP_PKEY_get1_encoded_public_key(material.key, &encoded);
    if (length == 65 && encoded != nullptr && encoded[0] == 0x04) {
        material.x.assign(reinterpret_cast<char*>(encoded + 1), 32);
        material.y.assign(reinterpret_cast<char*>(encoded + 33), 32);
    }
    OPENSSL_free(encoded);

    sha::cbor::Item cose = map_item();
    map_add(cose, unsigned_item(1), unsigned_item(2));
    map_add(cose, unsigned_item(3), negative_item(-7));
    map_add(cose, negative_item(-1), unsigned_item(1));
    map_add(cose, negative_item(-2), bytes_item(material.x));
    map_add(cose, negative_item(-3), bytes_item(material.y));
    material.cose = sha::cbor::encode(cose);
    return material;
}

std::string client_data(const std::string& type, const std::string& challenge,
                        const std::string& origin) {
    sha::json::Value document = sha::json::Value::object();
    document.set("type", sha::json::Value(type));
    document.set("challenge", sha::json::Value(challenge));
    document.set("origin", sha::json::Value(origin));
    document.set("crossOrigin", sha::json::Value(false));
    return document.dump();
}

std::string sign_data(EVP_PKEY* key, const std::string& data) {
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    std::string signature;
    if (context == nullptr) {
        return signature;
    }
    if (EVP_DigestSignInit(context, nullptr, EVP_sha256(), nullptr, key) == 1) {
        std::size_t length = 0;
        if (EVP_DigestSign(context, nullptr, &length,
                           reinterpret_cast<const unsigned char*>(data.data()),
                           data.size()) == 1) {
            signature.resize(length);
            if (EVP_DigestSign(context, reinterpret_cast<unsigned char*>(signature.data()),
                               &length,
                               reinterpret_cast<const unsigned char*>(data.data()),
                               data.size()) == 1) {
                signature.resize(length);
            } else {
                signature.clear();
            }
        }
    }
    EVP_MD_CTX_free(context);
    return signature;
}

std::string auth_data(const std::string& rp_id, std::uint8_t flags, std::int64_t sign_count,
                      const std::string& credential_id, const std::string& cose) {
    std::string data;
    data += sha::crypto::sha256(rp_id);
    data.push_back(static_cast<char>(flags));
    data.push_back(static_cast<char>((sign_count >> 24) & 0xff));
    data.push_back(static_cast<char>((sign_count >> 16) & 0xff));
    data.push_back(static_cast<char>((sign_count >> 8) & 0xff));
    data.push_back(static_cast<char>(sign_count & 0xff));
    if ((flags & 0x40) != 0) {
        data.append(16, '\0');  // AAGUID
        data.push_back(static_cast<char>((credential_id.size() >> 8) & 0xff));
        data.push_back(static_cast<char>(credential_id.size() & 0xff));
        data += credential_id;
        data += cose;
    }
    return data;
}

void test_registration_and_assertion() {
    KeyMaterial material = make_key();
    check(material.key != nullptr && material.x.size() == 32 && material.y.size() == 32,
          "test P-256 key generated");
    if (material.key == nullptr || material.x.size() != 32) {
        return;
    }

    const std::string challenge = sha::crypto::base64url_encode(
        sha::crypto::random_bytes(32));
    const std::string origin = "https://example.com";
    const std::string rp_id = "example.com";
    const std::string credential_id = sha::crypto::random_bytes(32);

    const std::string create_client =
        client_data("webauthn.create", challenge, origin);
    const std::string registration_auth =
        auth_data(rp_id, 0x41, 0, credential_id, material.cose);

    sha::cbor::Item attestation = map_item();
    map_add(attestation, text_item("fmt"), text_item("none"));
    map_add(attestation, text_item("attStmt"), map_item());
    map_add(attestation, text_item("authData"), bytes_item(registration_auth));

    sha::json::Value response = sha::json::Value::object();
    response.set("id", sha::json::Value(sha::crypto::base64url_encode(credential_id)));
    response.set("rawId", sha::json::Value(sha::crypto::base64url_encode(credential_id)));
    response.set("type", sha::json::Value("public-key"));
    sha::json::Value response_data = sha::json::Value::object();
    response_data.set("clientDataJSON",
                      sha::json::Value(sha::crypto::base64url_encode(create_client)));
    response_data.set("attestationObject",
                      sha::json::Value(sha::crypto::base64url_encode(
                          sha::cbor::encode(attestation))));
    sha::json::Value transports = sha::json::Value::array();
    transports.push(sha::json::Value("internal"));
    response_data.set("transports", std::move(transports));
    response.set("response", std::move(response_data));

    const sha::webauthn::Registration registration = sha::webauthn::verify_registration(
        response.dump(), challenge, {origin}, rp_id);
    check(!registration.credential_id.empty(), "registration returns a credential id");
    check(!registration.public_key.empty(), "registration returns a public key");
    check(registration.transports == "internal", "registration preserves transports");

    bool rejected = false;
    try {
        sha::webauthn::verify_registration(response.dump(), challenge,
                                           {"https://evil.example"}, rp_id);
    } catch (const sha::webauthn::Error&) {
        rejected = true;
    }
    check(rejected, "registration rejects a different origin");

    // Assertion: sign authData || SHA-256(clientDataJSON).
    const std::string assert_client = client_data("webauthn.get", challenge, origin);
    const std::string assertion_auth = auth_data(rp_id, 0x01, 1, {}, {});
    const std::string signed_data = assertion_auth + sha::crypto::sha256(assert_client);
    const std::string signature = sign_data(material.key, signed_data);
    check(!signature.empty(), "test assertion signature generated");

    sha::json::Value assertion = sha::json::Value::object();
    assertion.set("id", sha::json::Value(registration.credential_id));
    assertion.set("rawId", sha::json::Value(registration.credential_id));
    assertion.set("type", sha::json::Value("public-key"));
    sha::json::Value assertion_data = sha::json::Value::object();
    assertion_data.set("clientDataJSON",
                       sha::json::Value(sha::crypto::base64url_encode(assert_client)));
    assertion_data.set("authenticatorData",
                       sha::json::Value(sha::crypto::base64url_encode(assertion_auth)));
    assertion_data.set("signature",
                       sha::json::Value(sha::crypto::base64url_encode(signature)));
    assertion.set("response", std::move(assertion_data));

    const sha::webauthn::Assertion verified = sha::webauthn::verify_assertion(
        assertion.dump(), challenge, {origin}, rp_id, registration.public_key, 0, "");
    check(verified.credential_id == registration.credential_id,
          "assertion returns the credential id");
    check(verified.sign_count == 1, "assertion returns the sign counter");

    rejected = false;
    try {
        sha::webauthn::verify_assertion(assertion.dump(), challenge, {origin}, rp_id,
                                        registration.public_key, 5, "");
    } catch (const sha::webauthn::Error&) {
        rejected = true;
    }
    check(rejected, "assertion rejects a non-increasing sign counter");

    rejected = false;
    try {
        sha::webauthn::verify_assertion(assertion.dump(), challenge, {origin}, rp_id,
                                        registration.public_key, 0, "wrong-handle");
    } catch (const sha::webauthn::Error&) {
        rejected = true;
    }
    check(!rejected, "missing userHandle is allowed");

    EVP_PKEY_free(material.key);
}

}  // namespace

int main() {
    test_cbor();
    test_options();
    test_registration_and_assertion();
    if (failures != 0) {
        std::fprintf(stderr, "%d WebAuthn check(s) failed\n", failures);
        return 1;
    }
    std::printf("WebAuthn checks passed\n");
    return 0;
}
