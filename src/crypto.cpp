// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto.hpp"

#include <argon2.h>
#ifdef SHA_HAVE_CRYPT
#include <crypt.h>
#endif
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <sys/random.h>

#include <array>
#include <cerrno>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace sha::crypto {

namespace {

constexpr std::size_t kSaltLength = 16;
constexpr std::size_t kHashLength = 32;

std::array<std::uint8_t, kSaltLength> random_salt() {
    std::array<std::uint8_t, kSaltLength> salt{};
    std::size_t filled = 0;
    while (filled < salt.size()) {
        const ssize_t result = ::getrandom(salt.data() + filled, salt.size() - filled, 0);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error("getrandom failed");
        }
        filled += static_cast<std::size_t>(result);
    }
    return salt;
}
bool starts_with(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() && value.compare(0, prefix.size(), prefix) == 0;
}

// Extracts `m=`, `t=` and `p=` from an Argon2id encoded hash.
struct ArgonParams {
    unsigned long memory = 0;
    unsigned long time = 0;
    unsigned long parallelism = 0;
    bool parsed = false;
};

ArgonParams parse_params(std::string_view encoded) {
    ArgonParams params;
    if (!starts_with(encoded, "$argon2id$v=19$")) {
        return params;
    }
    const std::size_t begin = encoded.find('$', 13);
    if (begin == std::string_view::npos) {
        return params;
    }
    const std::size_t end = encoded.find('$', begin + 1);
    if (end == std::string_view::npos) {
        return params;
    }
    const std::string_view field = encoded.substr(begin + 1, end - begin - 1);

    for (const std::string_view part : {std::string_view("m="), std::string_view("t="),
                                        std::string_view("p=")}) {
        std::size_t position = field.find(part);
        if (position == std::string_view::npos) {
            return params;
        }
        // Reject "tm=" style false matches by requiring a separator before it.
        if (position != 0 && field[position - 1] != ',') {
            return params;
        }
        position += part.size();
        std::size_t consumed = 0;
        const std::string number(field.substr(position));
        const unsigned long value = std::strtoul(number.c_str(), nullptr, 10);
        if (value == 0) {
            return params;
        }
        (void)consumed;
        if (part == "m=") {
            params.memory = value;
        } else if (part == "t=") {
            params.time = value;
        } else {
            params.parallelism = value;
        }
    }
    params.parsed = true;
    return params;
}

bool is_bcrypt(std::string_view encoded) {
    return starts_with(encoded, "$2a$") || starts_with(encoded, "$2b$") ||
           starts_with(encoded, "$2y$");
}

bool is_pbkdf2(std::string_view encoded) {
    return starts_with(encoded, "$pbkdf2-sha256$") ||
           starts_with(encoded, "$pbkdf2-sha512$") ||
           starts_with(encoded, "pbkdf2_sha256$") || starts_with(encoded, "pbkdf2_sha512$");
}

int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+' || c == '.') {
        return 62;  // passlib's adapted base64 uses '.' for '+'
    }
    if (c == '/' || c == '-' || c == '_') {
        return 63;
    }
    return -1;
}

// Decodes standard base64, URL base64 or passlib's adapted base64 ('.' for
// '+'), with or without padding. Returns false on any invalid input.
bool base64_decode_any(std::string_view text, std::string* out) {
    out->clear();
    unsigned int accumulator = 0;
    int bits = 0;
    for (const char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        if (c == '=') {
            break;
        }
        if (std::isspace(c) != 0) {
            continue;
        }
        const int value = base64_value(static_cast<char>(c));
        if (value < 0) {
            return false;
        }
        // Keep only the bits that can still contribute to a byte; without
        // this mask the accumulator would eventually overflow.
        accumulator = ((accumulator << 6) | static_cast<unsigned int>(value)) & 0xffffu;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out->push_back(static_cast<char>((accumulator >> bits) & 0xffu));
        }
    }
    // Six leftover bits mean the input length is not valid base64.
    return bits < 6;
}

PasswordCheck verify_bcrypt(std::string_view password, std::string_view encoded) {
#ifdef SHA_HAVE_CRYPT
    // A bcrypt hash is exactly 60 characters; anything else cannot be
    // verified even though the prefix looks right.
    if (encoded.size() != 60) {
        return PasswordCheck::Unsupported;
    }
    const std::string key(password);
    const std::string setting(encoded);
    struct crypt_data data {};
    const char* result = crypt_r(key.c_str(), setting.c_str(), &data);
    if (result == nullptr || result[0] == '*') {
        return PasswordCheck::Unsupported;  // malformed salt or unsupported variant
    }
    return constant_time_equal(result, encoded) ? PasswordCheck::Match
                                                : PasswordCheck::Mismatch;
#else
    (void)password;
    (void)encoded;
    return PasswordCheck::Unsupported;
#endif
}

bool parse_unsigned(std::string_view text, unsigned long* value) {
    // PBKDF2 iteration counts: reject anything above this cap so a hostile
    // hash value cannot turn one login into an unbounded CPU burn.
    constexpr unsigned long kMaxRounds = 10'000'000UL;
    if (text.empty()) {
        return false;
    }
    unsigned long parsed = 0;
    for (const char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        if (std::isdigit(c) == 0) {
            return false;
        }
        const unsigned long digit = static_cast<unsigned long>(c - '0');
        if (parsed > (kMaxRounds - digit) / 10) {
            return false;
        }
        parsed = parsed * 10 + digit;
    }
    if (parsed == 0) {
        return false;
    }
    *value = parsed;
    return true;
}

PasswordCheck verify_pbkdf2(std::string_view password, std::string_view encoded) {
    // Two encodings are accepted:
    //   passlib: $pbkdf2-<sha256|sha512>$<rounds>$<salt>$<checksum>
    //   Django:  pbkdf2_<sha256|sha512>$<rounds>$<salt>$<checksum>
    // Passlib base64-encodes the salt with its adapted alphabet ('.' instead
    // of '+'); Django stores the salt literally and base64-encodes the
    // checksum with the standard alphabet.
    bool passlib = false;
    std::string_view rest = encoded;
    if (starts_with(rest, "$pbkdf2-")) {
        passlib = true;
        rest.remove_prefix(std::strlen("$pbkdf2-"));
    } else if (starts_with(rest, "pbkdf2_")) {
        rest.remove_prefix(std::strlen("pbkdf2_"));
    } else {
        return PasswordCheck::Unsupported;
    }

    std::string_view parts[4];
    for (int index = 0; index < 3; ++index) {
        const std::size_t pos = rest.find('$');
        if (pos == std::string_view::npos) {
            return PasswordCheck::Unsupported;
        }
        parts[index] = rest.substr(0, pos);
        rest.remove_prefix(pos + 1);
    }
    parts[3] = rest;
    if (parts[2].empty() || parts[3].empty() || parts[2].size() > 512 ||
        parts[3].size() > 256) {
        return PasswordCheck::Unsupported;
    }

    const EVP_MD* digest = nullptr;
    if (parts[0] == "sha256") {
        digest = EVP_sha256();
    } else if (parts[0] == "sha512") {
        digest = EVP_sha512();
    }
    if (digest == nullptr) {
        return PasswordCheck::Unsupported;
    }

    unsigned long rounds = 0;
    if (!parse_unsigned(parts[1], &rounds)) {
        return PasswordCheck::Unsupported;
    }

    std::string salt;
    if (passlib) {
        if (!base64_decode_any(parts[2], &salt)) {
            return PasswordCheck::Unsupported;
        }
    } else {
        salt.assign(parts[2]);
    }

    std::string checksum;
    if (!base64_decode_any(parts[3], &checksum)) {
        return PasswordCheck::Unsupported;
    }
    if (salt.empty() || salt.size() > 256 || checksum.empty() || checksum.size() > 128) {
        return PasswordCheck::Unsupported;
    }

    std::string derived(checksum.size(), '\0');
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          reinterpret_cast<const unsigned char*>(salt.data()),
                          static_cast<int>(salt.size()), static_cast<int>(rounds), digest,
                          static_cast<int>(derived.size()),
                          reinterpret_cast<unsigned char*>(derived.data())) != 1) {
        return PasswordCheck::Unsupported;
    }
    return constant_time_equal(derived, checksum) ? PasswordCheck::Match
                                                  : PasswordCheck::Mismatch;
}

}  // namespace

std::string hash_password(std::string_view password) {
    const auto salt = random_salt();

    std::string encoded(argon2_encodedlen(kArgonTimeCost, kArgonMemoryKiB, kArgonParallelism,
                                          static_cast<std::uint32_t>(salt.size()),
                                          static_cast<std::uint32_t>(kHashLength),
                                          Argon2_id),
                        '\0');
    const int result = argon2id_hash_encoded(
        kArgonTimeCost, kArgonMemoryKiB, kArgonParallelism, password.data(), password.size(),
        salt.data(), salt.size(), kHashLength, encoded.data(), encoded.size());
    if (result != ARGON2_OK) {
        throw std::runtime_error(std::string("argon2id_hash_encoded failed: ") +
                                 argon2_error_message(result));
    }
    encoded.resize(std::strlen(encoded.c_str()));
    return encoded;
}

PasswordCheck verify_password(std::string_view password, std::string_view encoded) {
    if (!is_supported_hash(encoded)) {
        return PasswordCheck::Unsupported;
    }
    if (is_bcrypt(encoded)) {
        return verify_bcrypt(password, encoded);
    }
    if (is_pbkdf2(encoded)) {
        return verify_pbkdf2(password, encoded);
    }

    argon2_type type = Argon2_id;
    if (starts_with(encoded, "$argon2i$")) {
        type = Argon2_i;
    } else if (starts_with(encoded, "$argon2d$")) {
        type = Argon2_d;
    }

    const std::string hash(encoded);
    const int result = argon2_verify(hash.c_str(), password.data(), password.size(), type);
    if (result == ARGON2_OK) {
        return PasswordCheck::Match;
    }
    if (result == ARGON2_VERIFY_MISMATCH) {
        return PasswordCheck::Mismatch;
    }
    return PasswordCheck::Unsupported;
}

bool is_supported_hash(std::string_view encoded) {
    return starts_with(encoded, "$argon2id$") || starts_with(encoded, "$argon2i$") ||
           starts_with(encoded, "$argon2d$") || is_bcrypt(encoded) || is_pbkdf2(encoded);
}

bool needs_rehash(std::string_view encoded) {
    const ArgonParams params = parse_params(encoded);
    if (!params.parsed) {
        return true;
    }
    return params.memory != kArgonMemoryKiB || params.time != kArgonTimeCost ||
           params.parallelism != kArgonParallelism;
}

std::string random_bytes(std::size_t count) {
    std::string out(count, '\0');
    std::size_t filled = 0;
    while (filled < out.size()) {
        const ssize_t result = ::getrandom(out.data() + filled, out.size() - filled, 0);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error("getrandom failed");
        }
        filled += static_cast<std::size_t>(result);
    }
    return out;
}

std::string base64url_encode(std::string_view data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);

    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const auto chunk = static_cast<std::uint32_t>(
            (static_cast<unsigned char>(data[i]) << 16) |
            (static_cast<unsigned char>(data[i + 1]) << 8) |
            static_cast<unsigned char>(data[i + 2]));
        out.push_back(kAlphabet[(chunk >> 18) & 0x3F]);
        out.push_back(kAlphabet[(chunk >> 12) & 0x3F]);
        out.push_back(kAlphabet[(chunk >> 6) & 0x3F]);
        out.push_back(kAlphabet[chunk & 0x3F]);
        i += 3;
    }

    const std::size_t remaining = data.size() - i;
    if (remaining == 1) {
        const auto chunk = static_cast<std::uint32_t>(static_cast<unsigned char>(data[i]) << 16);
        out.push_back(kAlphabet[(chunk >> 18) & 0x3F]);
        out.push_back(kAlphabet[(chunk >> 12) & 0x3F]);
    } else if (remaining == 2) {
        const auto chunk = static_cast<std::uint32_t>(
            (static_cast<unsigned char>(data[i]) << 16) |
            (static_cast<unsigned char>(data[i + 1]) << 8));
        out.push_back(kAlphabet[(chunk >> 18) & 0x3F]);
        out.push_back(kAlphabet[(chunk >> 12) & 0x3F]);
        out.push_back(kAlphabet[(chunk >> 6) & 0x3F]);
    }
    return out;
}

std::string base64url_decode(std::string_view text) {
    const auto value_of = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') {
            return c - 'A';
        }
        if (c >= 'a' && c <= 'z') {
            return c - 'a' + 26;
        }
        if (c >= '0' && c <= '9') {
            return c - '0' + 52;
        }
        if (c == '-') {
            return 62;
        }
        if (c == '_') {
            return 63;
        }
        return -1;
    };

    if (text.size() % 4 == 1) {
        throw std::invalid_argument("base64url length is invalid");
    }

    std::string out;
    out.reserve(text.size() / 4 * 3);
    std::uint32_t buffer = 0;
    int bits = 0;
    for (const char c : text) {
        const int value = value_of(c);
        if (value < 0) {
            throw std::invalid_argument("base64url contains an invalid character");
        }
        buffer = (buffer << 6) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buffer >> bits) & 0xFF));
        }
    }
    return out;
}

std::string random_token(std::size_t bytes) {
    return base64url_encode(random_bytes(bytes));
}

std::string sha256(std::string_view data) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;

    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    const bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(context, data.data(), data.size()) == 1 &&
                    EVP_DigestFinal_ex(context, digest, &length) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) {
        throw std::runtime_error("sha256 failed");
    }
    return std::string(reinterpret_cast<const char*>(digest), length);
}

std::string sha256_hex(std::string_view data) {
    const std::string digest = sha256(data);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (const unsigned char byte : digest) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 0x0F]);
    }
    return out;
}

bool constant_time_equal(std::string_view left, std::string_view right) {
    if (left.size() != right.size()) {
        return false;
    }
    if (left.empty()) {
        return true;
    }
    return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

}  // namespace sha::crypto
