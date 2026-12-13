// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto.hpp"

#include <argon2.h>
#include <sys/random.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>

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
           starts_with(encoded, "$argon2d$");
}

bool needs_rehash(std::string_view encoded) {
    const ArgonParams params = parse_params(encoded);
    if (!params.parsed) {
        return true;
    }
    return params.memory != kArgonMemoryKiB || params.time != kArgonTimeCost ||
           params.parallelism != kArgonParallelism;
}

}  // namespace sha::crypto
