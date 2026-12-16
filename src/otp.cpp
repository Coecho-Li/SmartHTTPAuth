// SPDX-License-Identifier: GPL-3.0-or-later
#include "otp.hpp"

#include "crypto.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cctype>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sha::otp {

namespace {

constexpr std::string_view kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
constexpr std::int64_t kPeriodSeconds = 30;

std::string hmac_sha1(std::string_view key, std::string_view data) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    const unsigned char* result = HMAC(
        EVP_sha1(), key.data(), static_cast<int>(key.size()),
        reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, &length);
    if (result == nullptr) {
        throw std::runtime_error("HMAC-SHA1 failed");
    }
    return std::string(reinterpret_cast<const char*>(digest), length);
}

std::string percent_encode(std::string_view value) {
    std::string out;
    for (const unsigned char c : value) {
        const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
                                c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            static constexpr char kHex[] = "0123456789ABCDEF";
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

}  // namespace

std::string base32_encode(std::string_view bytes) {
    std::string out;
    out.reserve((bytes.size() * 8 + 4) / 5 + 6);
    std::uint32_t buffer = 0;
    int bits = 0;
    for (const unsigned char c : bytes) {
        buffer = (buffer << 8) | c;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kAlphabet[(buffer >> bits) & 0x1f]);
        }
    }
    if (bits > 0) {
        out.push_back(kAlphabet[(buffer << (5 - bits)) & 0x1f]);
    }
    while (out.size() % 8 != 0) {
        out.push_back('=');
    }
    return out;
}

std::string base32_decode(std::string_view text) {
    std::string out;
    out.reserve(text.size() * 5 / 8);
    std::uint32_t buffer = 0;
    int bits = 0;
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c == '=' || c == ' ' || c == '-' || c == '\t') {
            continue;
        }
        int value = -1;
        if (c >= 'a' && c <= 'z') {
            value = c - 'a';
        } else if (c >= 'A' && c <= 'Z') {
            value = c - 'A';
        } else if (c >= '2' && c <= '7') {
            value = 26 + (c - '2');
        }
        if (value < 0) {
            throw std::invalid_argument("invalid base32 character");
        }
        buffer = (buffer << 5) | static_cast<std::uint32_t>(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buffer >> bits) & 0xff));
        }
    }
    return out;
}

std::string generate_secret() { return crypto::random_bytes(20); }

std::int64_t step_at(std::int64_t now_ms) { return now_ms / (kPeriodSeconds * 1000); }

std::string code_at(std::string_view secret, std::int64_t step, int digits) {
    if (digits <= 0 || digits > 9) {
        throw std::invalid_argument("TOTP digits must be between 1 and 9");
    }
    std::array<char, 8> message{};
    for (int i = 7; i >= 0; --i) {
        message[static_cast<std::size_t>(i)] = static_cast<char>(step & 0xff);
        step >>= 8;
    }
    const std::string digest =
        hmac_sha1(secret, std::string_view(message.data(), message.size()));

    const auto offset = static_cast<std::size_t>(digest.back() & 0x0f);
    const std::uint32_t binary =
        ((static_cast<std::uint32_t>(digest[offset]) & 0x7f) << 24) |
        ((static_cast<std::uint32_t>(digest[offset + 1]) & 0xff) << 16) |
        ((static_cast<std::uint32_t>(digest[offset + 2]) & 0xff) << 8) |
        (static_cast<std::uint32_t>(digest[offset + 3]) & 0xff);

    std::uint32_t modulus = 1;
    for (int i = 0; i < digits; ++i) {
        modulus *= 10;
    }
    const std::uint32_t code = binary % modulus;

    std::string out = std::to_string(code);
    if (static_cast<int>(out.size()) < digits) {
        out.insert(0, static_cast<std::size_t>(digits) - out.size(), '0');
    }
    return out;
}

Verify verify(std::string_view secret,
              std::string_view code,
              std::int64_t now_ms,
              std::int64_t* last_step) {
    if (code.size() != 6) {
        return Verify::Invalid;
    }
    for (const char c : code) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            return Verify::Invalid;
        }
    }

    const std::int64_t current = step_at(now_ms);
    const std::int64_t previous = last_step == nullptr ? -1 : *last_step;

    bool replayed = false;
    for (std::int64_t delta = -1; delta <= 1; ++delta) {
        const std::int64_t step = current + delta;
        if (step < 0) {
            continue;
        }
        if (!crypto::constant_time_equal(code, code_at(secret, step, 6))) {
            continue;
        }
        // A code from the window is still a replay once it (or a later step)
        // was consumed: codes must move forward.
        if (step <= previous) {
            replayed = true;
            continue;
        }
        if (last_step != nullptr) {
            *last_step = step;
        }
        return Verify::Ok;
    }
    return replayed ? Verify::Replayed : Verify::Invalid;
}

std::string otpauth_uri(std::string_view issuer,
                        std::string_view account,
                        std::string_view secret_base32,
                        int digits,
                        int period) {
    std::string uri = "otpauth://totp/";
    uri += percent_encode(issuer);
    uri += ':';
    uri += percent_encode(account);
    uri += "?secret=";
    uri += percent_encode(secret_base32);
    uri += "&issuer=";
    uri += percent_encode(issuer);
    uri += "&algorithm=SHA1&digits=";
    uri += std::to_string(digits);
    uri += "&period=";
    uri += std::to_string(period);
    return uri;
}

}  // namespace sha::otp
