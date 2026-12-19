// SPDX-License-Identifier: GPL-3.0-or-later
#include "webauthn.hpp"

#include "cbor.hpp"
#include "crypto.hpp"
#include "json.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace sha::webauthn {

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, void (*)(EVP_PKEY*)>;

std::string normalize_base64(std::string text) {
    for (char& c : text) {
        if (c == '+') {
            c = '-';
        } else if (c == '/') {
            c = '_';
        }
    }
    while (!text.empty() && text.back() == '=') {
        text.pop_back();
    }
    return text;
}

std::string decode_base64(std::string_view text) {
    if (text.empty()) {
        throw Error("missing base64 value");
    }
    try {
        return crypto::base64url_decode(normalize_base64(std::string(text)));
    } catch (const std::exception&) {
        throw Error("invalid base64 value");
    }
}

std::string require_string(const json::Value& object, const char* name,
                           std::string_view what) {
    const json::Value* value = object.find(name);
    if (value == nullptr || !value->is_string() || value->as_string().empty()) {
        throw Error(std::string("missing ") + std::string(what));
    }
    return std::string(value->as_string());
}

json::Value parse_json(std::string_view text, std::string_view what) {
    try {
        return json::Value::parse(text);
    } catch (const std::exception&) {
        throw Error(std::string(what) + " is not valid JSON");
    }
}

struct ClientData {
    std::string type;
    std::string challenge;
    std::string origin;
};

ClientData parse_client_data(const std::string& raw) {
    const json::Value document = parse_json(raw, "clientDataJSON");
    if (!document.is_object()) {
        throw Error("clientDataJSON is not an object");
    }
    ClientData data;
    data.type = require_string(document, "type", "clientData type");
    data.challenge = require_string(document, "challenge", "clientData challenge");
    data.origin = require_string(document, "origin", "clientData origin");
    const json::Value* cross_origin = document.find("crossOrigin");
    if (cross_origin != nullptr && cross_origin->is_bool() && cross_origin->as_bool()) {
        throw Error("cross-origin WebAuthn is not allowed");
    }
    return data;
}

void check_client_data(const ClientData& data, std::string_view expected_type,
                       std::string_view expected_challenge,
                       const std::vector<std::string>& origins) {
    if (data.type != expected_type) {
        throw Error("unexpected WebAuthn ceremony type");
    }
    const std::string expected = decode_base64(expected_challenge);
    const std::string actual = decode_base64(data.challenge);
    if (!crypto::constant_time_equal(expected, actual)) {
        throw Error("WebAuthn challenge does not match");
    }
    bool origin_ok = false;
    for (const std::string& origin : origins) {
        if (!origin.empty() && data.origin == origin) {
            origin_ok = true;
            break;
        }
    }
    if (!origin_ok) {
        throw Error("WebAuthn origin does not match");
    }
}

std::uint16_t be16(std::string_view data, std::size_t offset) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(static_cast<unsigned char>(data[offset])) << 8) |
        static_cast<unsigned char>(data[offset + 1]));
}

std::int64_t be32(std::string_view data, std::size_t offset) {
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
        value = (value << 8) | static_cast<unsigned char>(data[offset + i]);
    }
    return static_cast<std::int64_t>(value);
}

struct AuthData {
    std::string rp_id_hash;
    std::uint8_t flags = 0;
    std::int64_t sign_count = 0;
    bool user_present = false;
    bool user_verified = false;
    bool attested = false;
    bool has_extensions = false;
    std::string aaguid;
    std::string credential_id;
    std::string cose_key;
};

AuthData parse_auth_data(std::string_view data) {
    if (data.size() < 37) {
        throw Error("authenticator data is truncated");
    }
    AuthData result;
    result.rp_id_hash = std::string(data.substr(0, 32));
    result.flags = static_cast<std::uint8_t>(data[32]);
    result.sign_count = be32(data, 33);
    result.user_present = (result.flags & 0x01) != 0;
    result.user_verified = (result.flags & 0x04) != 0;
    result.attested = (result.flags & 0x40) != 0;
    result.has_extensions = (result.flags & 0x80) != 0;

    std::size_t offset = 37;
    if (result.attested) {
        if (data.size() < offset + 18) {
            throw Error("attested credential data is truncated");
        }
        result.aaguid = std::string(data.substr(offset, 16));
        offset += 16;
        const std::uint16_t length = be16(data, offset);
        offset += 2;
        if (length < 16 || length > 1023 || data.size() < offset + length) {
            throw Error("credential id length is invalid");
        }
        result.credential_id = std::string(data.substr(offset, length));
        offset += length;
        if (data.size() <= offset) {
            throw Error("credential public key is missing");
        }
        std::size_t consumed = 0;
        try {
            const cbor::Item key = cbor::parse(data.substr(offset), &consumed);
            if (key.type != cbor::Type::Map) {
                throw Error("credential public key is not a COSE map");
            }
        } catch (const cbor::Error&) {
            throw Error("credential public key is not valid CBOR");
        }
        if (consumed == 0 || data.size() < offset + consumed) {
            throw Error("credential public key is truncated");
        }
        result.cose_key = std::string(data.substr(offset, consumed));
        offset += consumed;
    }
    if (result.has_extensions) {
        if (data.size() <= offset) {
            throw Error("authenticator extensions are missing");
        }
        std::size_t consumed = 0;
        try {
            const cbor::Item extensions = cbor::parse(data.substr(offset), &consumed);
            if (extensions.type != cbor::Type::Map) {
                throw Error("authenticator extensions are not a map");
            }
        } catch (const cbor::Error&) {
            throw Error("authenticator extensions are not valid CBOR");
        }
        if (consumed == 0 || data.size() < offset + consumed) {
            throw Error("authenticator extensions are truncated");
        }
        offset += consumed;
    }
    if (offset != data.size()) {
        throw Error("trailing bytes in authenticator data");
    }
    return result;
}

std::int64_t item_integer(const cbor::Item* item, const char* name) {
    if (item == nullptr ||
        (item->type != cbor::Type::Unsigned && item->type != cbor::Type::Negative)) {
        throw Error(std::string("COSE key is missing ") + name);
    }
    if (item->type == cbor::Type::Unsigned) {
        if (item->unsigned_value >
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            throw Error(std::string("COSE ") + name + " is out of range");
        }
        return static_cast<std::int64_t>(item->unsigned_value);
    }
    return item->negative_value;
}

std::string item_bytes(const cbor::Item& map, std::int64_t key, const char* name) {
    const cbor::Item* item = cbor::map_find(map, key);
    if (item == nullptr || item->type != cbor::Type::Bytes) {
        throw Error(std::string("COSE key is missing ") + name);
    }
    return item->bytes;
}

PkeyPtr pkey_from_builder(const char* type, OSSL_PARAM_BLD* builder) {
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(builder);
    EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr);
    EVP_PKEY* raw = nullptr;
    const bool ok = params != nullptr && context != nullptr &&
                    EVP_PKEY_fromdata_init(context) == 1 &&
                    EVP_PKEY_fromdata(context, &raw, EVP_PKEY_PUBLIC_KEY, params) == 1;
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(context);
    if (!ok || raw == nullptr) {
        EVP_PKEY_free(raw);
        throw Error("unsupported credential public key");
    }
    return PkeyPtr(raw, &EVP_PKEY_free);
}

struct CoseKey {
    PkeyPtr key;
    std::string algorithm;
};

CoseKey parse_cose_key(std::string_view cose) {
    cbor::Item map;
    try {
        map = cbor::parse(cose);
    } catch (const cbor::Error&) {
        throw Error("credential public key is not valid CBOR");
    }
    if (map.type != cbor::Type::Map) {
        throw Error("credential public key is not a COSE map");
    }
    const std::int64_t kty = item_integer(cbor::map_find(map, 1), "kty");
    const std::int64_t alg = item_integer(cbor::map_find(map, 3), "alg");

    if (kty == 2) {  // EC2
        if (alg != -7) {
            throw Error("only ES256 EC keys are supported");
        }
        const std::int64_t curve = item_integer(cbor::map_find(map, -1), "crv");
        if (curve != 1) {
            throw Error("only the P-256 curve is supported");
        }
        const std::string x = item_bytes(map, -2, "x");
        const std::string y = item_bytes(map, -3, "y");
        if (x.size() != 32 || y.size() != 32) {
            throw Error("P-256 coordinates must be 32 bytes");
        }
        std::string point;
        point.reserve(65);
        point.push_back(static_cast<char>(0x04));
        point += x;
        point += y;

        OSSL_PARAM_BLD* builder = OSSL_PARAM_BLD_new();
        if (builder == nullptr) {
            throw Error("cannot allocate the key builder");
        }
        const bool pushed =
            OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME,
                                            "prime256v1", 0) == 1 &&
            OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                             point.size()) == 1;
        PkeyPtr key(nullptr, &EVP_PKEY_free);
        if (pushed) {
            try {
                key = pkey_from_builder("EC", builder);
            } catch (const Error&) {
                OSSL_PARAM_BLD_free(builder);
                throw;
            }
        }
        OSSL_PARAM_BLD_free(builder);
        if (!pushed) {
            throw Error("cannot encode the EC public key");
        }
        return CoseKey{std::move(key), "ES256"};
    }

    if (kty == 3) {  // RSA
        if (alg != -257) {
            throw Error("only RS256 RSA keys are supported");
        }
        const std::string modulus = item_bytes(map, -1, "n");
        const std::string exponent = item_bytes(map, -2, "e");
        if (modulus.size() < 128 || modulus.size() > 1024 || exponent.empty() ||
            exponent.size() > 8) {
            throw Error("RSA public key parameters are invalid");
        }
        BIGNUM* n = BN_bin2bn(reinterpret_cast<const unsigned char*>(modulus.data()),
                              static_cast<int>(modulus.size()), nullptr);
        BIGNUM* e = BN_bin2bn(reinterpret_cast<const unsigned char*>(exponent.data()),
                              static_cast<int>(exponent.size()), nullptr);
        if (n == nullptr || e == nullptr) {
            BN_free(n);
            BN_free(e);
            throw Error("cannot parse the RSA public key");
        }
        OSSL_PARAM_BLD* builder = OSSL_PARAM_BLD_new();
        const bool pushed =
            builder != nullptr &&
            OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
            OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) == 1;
        BN_free(n);
        BN_free(e);
        PkeyPtr key(nullptr, &EVP_PKEY_free);
        if (pushed) {
            try {
                key = pkey_from_builder("RSA", builder);
            } catch (const Error&) {
                OSSL_PARAM_BLD_free(builder);
                throw;
            }
        }
        OSSL_PARAM_BLD_free(builder);
        if (!pushed) {
            throw Error("cannot encode the RSA public key");
        }
        return CoseKey{std::move(key), "RS256"};
    }

    if (kty == 1) {  // OKP
        if (alg != -8) {
            throw Error("only EdDSA OKP keys are supported");
        }
        const std::int64_t curve = item_integer(cbor::map_find(map, -1), "crv");
        if (curve != 6) {
            throw Error("only Ed25519 keys are supported");
        }
        const std::string x = item_bytes(map, -2, "x");
        if (x.size() != 32) {
            throw Error("Ed25519 public keys must be 32 bytes");
        }
        OSSL_PARAM_BLD* builder = OSSL_PARAM_BLD_new();
        if (builder == nullptr) {
            throw Error("cannot allocate the key builder");
        }
        const bool pushed = OSSL_PARAM_BLD_push_octet_string(
                                builder, OSSL_PKEY_PARAM_PUB_KEY, x.data(), x.size()) == 1;
        PkeyPtr key(nullptr, &EVP_PKEY_free);
        if (pushed) {
            try {
                key = pkey_from_builder("ED25519", builder);
            } catch (const Error&) {
                OSSL_PARAM_BLD_free(builder);
                throw;
            }
        }
        OSSL_PARAM_BLD_free(builder);
        if (!pushed) {
            throw Error("cannot encode the Ed25519 public key");
        }
        return CoseKey{std::move(key), "EdDSA"};
    }

    throw Error("unsupported COSE key type");
}

bool verify_signature(EVP_PKEY* key, const std::string& algorithm, std::string_view data,
                      std::string_view signature) {
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr) {
        return false;
    }
    bool ok = false;
    if (algorithm == "EdDSA") {
        ok = EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1;
    } else {
        ok = EVP_DigestVerifyInit(context, nullptr, EVP_sha256(), nullptr, key) == 1;
    }
    if (ok) {
        ok = EVP_DigestVerify(context,
                              reinterpret_cast<const unsigned char*>(signature.data()),
                              signature.size(),
                              reinterpret_cast<const unsigned char*>(data.data()),
                              data.size()) == 1;
    }
    EVP_MD_CTX_free(context);
    return ok;
}

std::string check_rp_id(const AuthData& auth, std::string_view rp_id) {
    if (rp_id.empty()) {
        throw Error("the relying party id is empty");
    }
    const std::string expected = crypto::sha256(rp_id);
    if (!crypto::constant_time_equal(expected, auth.rp_id_hash)) {
        throw Error("WebAuthn relying party id does not match");
    }
    return expected;
}

void check_user_presence(const AuthData& auth) {
    if (!auth.user_present) {
        throw Error("the authenticator did not confirm user presence");
    }
}

// With `user_verification = "required"` the browser is asked for a
// PIN/biometric check; the flag inside the signed authenticator data is the
// part an attacker cannot lie about, so enforce it here as well.
void check_user_verification(const AuthData& auth, bool required) {
    if (required && !auth.user_verified) {
        throw Error("the authenticator did not verify the user");
    }
}

json::Value credential_descriptor_json(const CredentialDescriptor& credential) {
    json::Value descriptor = json::Value::object();
    descriptor.set("type", json::Value("public-key"));
    descriptor.set("id", json::Value(credential.credential_id));
    if (!credential.transports.empty()) {
        json::Value transports = json::Value::array();
        std::size_t start = 0;
        while (start <= credential.transports.size()) {
            const std::size_t comma = credential.transports.find(',', start);
            const std::size_t end =
                comma == std::string::npos ? credential.transports.size() : comma;
            if (end > start) {
                transports.push(json::Value(credential.transports.substr(start, end - start)));
            }
            if (comma == std::string::npos) {
                break;
            }
            start = comma + 1;
        }
        descriptor.set("transports", std::move(transports));
    }
    return descriptor;
}

std::string sanitize_transports(const json::Value& document) {
    const json::Value* transports = document.find("transports");
    if (transports == nullptr || !transports->is_array()) {
        return {};
    }
    std::string result;
    for (const json::Value& entry : transports->as_array()) {
        if (!entry.is_string()) {
            continue;
        }
        const std::string_view value = entry.as_string();
        if (value.empty() || value.size() > 32) {
            continue;
        }
        bool valid = true;
        for (const char raw : value) {
            const auto c = static_cast<unsigned char>(raw);
            if (!std::isalnum(c) && c != '-' && c != '_') {
                valid = false;
                break;
            }
        }
        if (!valid) {
            continue;
        }
        if (!result.empty()) {
            result.push_back(',');
        }
        result += value;
    }
    return result;
}

}  // namespace

std::string user_handle(std::string_view user_id) {
    return crypto::base64url_encode(crypto::sha256(user_id));
}

std::string credential_id_from_response(std::string_view response_json) {
    const json::Value document = parse_json(response_json, "WebAuthn response");
    if (!document.is_object()) {
        throw Error("WebAuthn response is not an object");
    }
    const std::string text =
        document.find("rawId") != nullptr && document.find("rawId")->is_string()
            ? std::string(document.find("rawId")->as_string())
            : require_string(document, "id", "credential id");
    return crypto::base64url_encode(decode_base64(text));
}

std::string registration_options_json(const RegistrationOptions& options) {
    json::Value public_key = json::Value::object();
    public_key.set("challenge", json::Value(options.challenge));

    json::Value rp = json::Value::object();
    rp.set("id", json::Value(options.rp_id));
    rp.set("name", json::Value(options.rp_name));
    public_key.set("rp", std::move(rp));

    json::Value user = json::Value::object();
    user.set("id", json::Value(options.user_handle));
    user.set("name", json::Value(options.username));
    user.set("displayName",
             json::Value(options.display_name.empty() ? options.username
                                                      : options.display_name));
    public_key.set("user", std::move(user));

    json::Value parameters = json::Value::array();
    for (const int algorithm : {-7, -257, -8}) {
        json::Value parameter = json::Value::object();
        parameter.set("type", json::Value("public-key"));
        parameter.set("alg", json::Value(static_cast<double>(algorithm)));
        parameters.push(std::move(parameter));
    }
    public_key.set("pubKeyCredParams", std::move(parameters));
    public_key.set("timeout", json::Value(300000.0));
    public_key.set("attestation", json::Value("none"));

    json::Value selection = json::Value::object();
    selection.set("residentKey", json::Value("preferred"));
    selection.set("requireResidentKey", json::Value(false));
    selection.set("userVerification",
                  json::Value(options.require_user_verification ? "required" : "preferred"));
    public_key.set("authenticatorSelection", std::move(selection));

    if (!options.exclude.empty()) {
        json::Value exclude = json::Value::array();
        for (const CredentialDescriptor& credential : options.exclude) {
            exclude.push(credential_descriptor_json(credential));
        }
        public_key.set("excludeCredentials", std::move(exclude));
    }

    json::Value root = json::Value::object();
    root.set("publicKey", std::move(public_key));
    return root.dump();
}

std::string assertion_options_json(const AssertionOptions& options) {
    json::Value public_key = json::Value::object();
    public_key.set("challenge", json::Value(options.challenge));
    public_key.set("rpId", json::Value(options.rp_id));
    public_key.set("timeout", json::Value(300000.0));
    public_key.set("userVerification",
                   json::Value(options.require_user_verification ? "required" : "preferred"));

    json::Value allow = json::Value::array();
    for (const CredentialDescriptor& credential : options.allow) {
        allow.push(credential_descriptor_json(credential));
    }
    public_key.set("allowCredentials", std::move(allow));

    json::Value root = json::Value::object();
    root.set("publicKey", std::move(public_key));
    return root.dump();
}

Registration verify_registration(std::string_view response_json,
                                 std::string_view challenge_b64,
                                 const std::vector<std::string>& origins,
                                 std::string_view rp_id, bool require_user_verification) {
    const json::Value document = parse_json(response_json, "WebAuthn response");
    if (!document.is_object()) {
        throw Error("WebAuthn response is not an object");
    }
    const json::Value* type = document.find("type");
    if (type != nullptr && type->is_string() && type->as_string() != "public-key") {
        throw Error("WebAuthn response is not a public-key credential");
    }
    const json::Value* response = document.find("response");
    if (response == nullptr || !response->is_object()) {
        throw Error("WebAuthn response has no response object");
    }

    const std::string client_raw =
        decode_base64(require_string(*response, "clientDataJSON", "clientDataJSON"));
    check_client_data(parse_client_data(client_raw), "webauthn.create", challenge_b64,
                      origins);

    const std::string raw_id_text =
        document.find("rawId") != nullptr && document.find("rawId")->is_string()
            ? std::string(document.find("rawId")->as_string())
            : require_string(document, "id", "credential id");
    const std::string raw_id = decode_base64(raw_id_text);
    if (raw_id.size() < 16 || raw_id.size() > 1023) {
        throw Error("credential id length is invalid");
    }

    const std::string attestation_raw =
        decode_base64(require_string(*response, "attestationObject", "attestationObject"));
    cbor::Item attestation;
    try {
        attestation = cbor::parse(attestation_raw);
    } catch (const cbor::Error&) {
        throw Error("attestationObject is not valid CBOR");
    }
    if (attestation.type != cbor::Type::Map) {
        throw Error("attestationObject is not a map");
    }
    const cbor::Item* format = cbor::map_find(attestation, "fmt");
    if (format == nullptr || format->type != cbor::Type::Text) {
        throw Error("attestationObject has no format");
    }
    const cbor::Item* auth_data_item = cbor::map_find(attestation, "authData");
    if (auth_data_item == nullptr || auth_data_item->type != cbor::Type::Bytes) {
        throw Error("attestationObject has no authenticator data");
    }

    const AuthData auth = parse_auth_data(auth_data_item->bytes);
    check_rp_id(auth, rp_id);
    check_user_presence(auth);
    check_user_verification(auth, require_user_verification);
    if (!auth.attested) {
        throw Error("registration did not include a credential");
    }
    if (auth.credential_id != raw_id) {
        throw Error("credential id does not match the authenticator data");
    }
    // Validate the key immediately so an unusable credential is never stored.
    parse_cose_key(auth.cose_key);

    Registration result;
    result.credential_id = crypto::base64url_encode(raw_id);
    result.public_key = crypto::base64url_encode(auth.cose_key);
    result.sign_count = auth.sign_count;
    result.transports = sanitize_transports(*response);

    bool all_zero = true;
    for (const char raw : auth.aaguid) {
        if (raw != '\0') {
            all_zero = false;
            break;
        }
    }
    if (!all_zero) {
        result.aaguid = crypto::base64url_encode(auth.aaguid);
    }
    return result;
}

Assertion verify_assertion(std::string_view response_json,
                           std::string_view challenge_b64,
                           const std::vector<std::string>& origins,
                           std::string_view rp_id,
                           std::string_view public_key_b64,
                           std::int64_t stored_sign_count,
                           std::string_view user_handle_b64,
                           bool require_user_verification) {
    const json::Value document = parse_json(response_json, "WebAuthn response");
    if (!document.is_object()) {
        throw Error("WebAuthn response is not an object");
    }
    const json::Value* type = document.find("type");
    if (type != nullptr && type->is_string() && type->as_string() != "public-key") {
        throw Error("WebAuthn response is not a public-key credential");
    }
    const json::Value* response = document.find("response");
    if (response == nullptr || !response->is_object()) {
        throw Error("WebAuthn response has no response object");
    }

    const std::string client_raw =
        decode_base64(require_string(*response, "clientDataJSON", "clientDataJSON"));
    check_client_data(parse_client_data(client_raw), "webauthn.get", challenge_b64, origins);

    const std::string raw_id_text =
        document.find("rawId") != nullptr && document.find("rawId")->is_string()
            ? std::string(document.find("rawId")->as_string())
            : require_string(document, "id", "credential id");
    const std::string raw_id = decode_base64(raw_id_text);

    const std::string auth_raw =
        decode_base64(require_string(*response, "authenticatorData", "authenticatorData"));
    const AuthData auth = parse_auth_data(auth_raw);
    check_rp_id(auth, rp_id);
    check_user_presence(auth);
    check_user_verification(auth, require_user_verification);

    const std::string signature =
        decode_base64(require_string(*response, "signature", "signature"));
    if (signature.empty()) {
        throw Error("signature is empty");
    }

    const std::string cose = decode_base64(public_key_b64);
    CoseKey key = parse_cose_key(cose);
    std::string signed_data = auth_raw;
    signed_data += crypto::sha256(client_raw);
    if (!verify_signature(key.key.get(), key.algorithm, signed_data, signature)) {
        throw Error("WebAuthn signature verification failed");
    }

    if (!user_handle_b64.empty()) {
        const json::Value* handle = response->find("userHandle");
        if (handle != nullptr && handle->is_string() && !handle->as_string().empty()) {
            const std::string returned = decode_base64(handle->as_string());
            const std::string expected = decode_base64(user_handle_b64);
            if (!crypto::constant_time_equal(returned, expected)) {
                throw Error("WebAuthn user handle does not match");
            }
        }
    }

    if (stored_sign_count > 0 && auth.sign_count > 0 &&
        auth.sign_count <= stored_sign_count) {
        throw Error("authenticator sign counter did not increase");
    }

    Assertion result;
    result.credential_id = crypto::base64url_encode(raw_id);
    result.sign_count = auth.sign_count;
    return result;
}

}  // namespace sha::webauthn
