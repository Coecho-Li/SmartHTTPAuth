// SPDX-License-Identifier: GPL-3.0-or-later
#include "mfa.hpp"

#include "crypto.hpp"
#include "otp.hpp"
#include "secret_box.hpp"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <vector>

namespace sha::mfa {

namespace {

constexpr std::size_t kRecoveryCodeCount = 10;
constexpr std::string_view kRecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

std::string normalize_recovery_code(std::string_view code) {
    std::string normalized;
    normalized.reserve(code.size());
    for (const char raw : code) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c == '-' || c == ' ' || c == '\t') {
            continue;
        }
        if (c >= 'a' && c <= 'z') {
            normalized.push_back(static_cast<char>(c - 'a' + 'A'));
        } else if (c >= 'A' && c <= 'Z') {
            normalized.push_back(static_cast<char>(c));
        } else if (c >= '0' && c <= '9') {
            normalized.push_back(static_cast<char>(c));
        }
    }
    return normalized;
}

}  // namespace

Manager::Manager(store::SqlUserStore& store, const std::string& key_path)
    : store_(store), key_(secret_box::load_or_create_key(key_path)) {}

bool Manager::totp_enrolled(std::string_view user_id) const {
    const auto record = store_.find_totp(user_id);
    return record.has_value() && record->confirmed_at.has_value();
}

Enrollment Manager::begin_totp(const users::User& user,
                               std::string_view issuer,
                               std::int64_t /*now*/) {
    const std::string secret = otp::generate_secret();
    const std::string secret_base32 = otp::base32_encode(secret);

    store::TotpRecord record;
    record.user_id = user.id;
    record.secret_enc = secret_box::seal(key_, secret);
    record.digits = 6;
    record.period = 30;
    // A new secret is unusable until a code from it is verified. An existing
    // secret is replaced, so overwriting an enrollment requires confirmation
    // again.
    record.confirmed_at = std::nullopt;
    record.last_step = std::nullopt;
    store_.upsert_totp(record);

    Enrollment enrollment;
    enrollment.secret_base32 = secret_base32;
    enrollment.uri = otp::otpauth_uri(issuer, user.username, secret_base32);
    return enrollment;
}

bool Manager::confirm_totp(std::string_view user_id, std::string_view code,
                           std::int64_t now) {
    const auto record = store_.find_totp(user_id);
    if (!record.has_value()) {
        return false;
    }
    std::string secret;
    try {
        secret = secret_box::open(key_, record->secret_enc);
    } catch (const std::exception&) {
        return false;
    }

    std::int64_t last_step = -1;
    if (otp::verify(secret, code, now, &last_step) != otp::Verify::Ok) {
        return false;
    }
    store_.confirm_totp(user_id, now);
    store_.set_totp_last_step(user_id, last_step);
    return true;
}

TotpStatus Manager::verify_totp(std::string_view user_id, std::string_view code,
                                std::int64_t now) {
    const auto record = store_.find_totp(user_id);
    if (!record.has_value() || !record->confirmed_at.has_value()) {
        return TotpStatus::NotEnrolled;
    }
    std::string secret;
    try {
        secret = secret_box::open(key_, record->secret_enc);
    } catch (const std::exception&) {
        return TotpStatus::Invalid;
    }

    std::int64_t last_step = record->last_step.value_or(-1);
    switch (otp::verify(secret, code, now, &last_step)) {
        case otp::Verify::Ok:
            store_.set_totp_last_step(user_id, last_step);
            return TotpStatus::Ok;
        case otp::Verify::Replayed:
            return TotpStatus::Replayed;
        case otp::Verify::Invalid:
            return TotpStatus::Invalid;
    }
    return TotpStatus::Invalid;
}

std::size_t Manager::recovery_codes_left(std::string_view user_id) const {
    return store_.count_unused_recovery_codes(user_id);
}

std::vector<std::string> Manager::generate_recovery_code_plaintext() {
    std::vector<std::string> codes;
    codes.reserve(kRecoveryCodeCount);
    // Eight random characters from a 32 symbol alphabet: ~40 bits each.
    for (std::size_t i = 0; i < kRecoveryCodeCount; ++i) {
        std::string code;
        code.reserve(9);
        for (int j = 0; j < 8; ++j) {
            if (j == 4) {
                code.push_back('-');
            }
            const std::string byte = crypto::random_bytes(1);
            code.push_back(kRecoveryAlphabet[static_cast<unsigned char>(byte[0]) & 0x1f]);
        }
        codes.push_back(std::move(code));
    }
    return codes;
}

std::vector<std::string> Manager::regenerate_recovery_codes(std::string_view user_id,
                                                            std::int64_t now) {
    const std::vector<std::string> codes = generate_recovery_code_plaintext();
    std::vector<std::string> hashes;
    hashes.reserve(codes.size());
    for (const std::string& code : codes) {
        hashes.push_back(crypto::sha256_hex(normalize_recovery_code(code)));
    }
    store_.replace_recovery_codes(user_id, hashes, now);
    return codes;
}

bool Manager::consume_recovery_code(std::string_view user_id, std::string_view code,
                                    std::int64_t now) {
    const std::string normalized = normalize_recovery_code(code);
    if (normalized.size() < 8) {
        return false;
    }
    const std::string hash = crypto::sha256_hex(normalized);
    return store_.consume_recovery_code(user_id, hash, now);
}

void Manager::unbind_totp(std::string_view user_id) { store_.delete_totp(user_id); }

void Manager::reset_factors(std::string_view user_id) {
    store_.delete_totp(user_id);
    store_.delete_recovery_codes(user_id);
    for (const store::WebAuthnCredential& credential : store_.list_webauthn(user_id, {})) {
        store_.delete_webauthn(credential.id);
    }
}

}  // namespace sha::mfa
