// SPDX-License-Identifier: GPL-3.0-or-later
#include "mfa.hpp"

#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "otp.hpp"
#include "store_users.hpp"

namespace fs = std::filesystem;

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

struct Fixture {
    fs::path root;
    std::string user_db;
    std::string key_path;
    std::unique_ptr<sha::store::SqlUserStore> store;

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-mfa-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);
        user_db = (root / "users.db").string();
        key_path = (root / "totp.key").string();

        store = sha::store::open_sqlite_user_store(user_db, "corp");
        store->create_user("u1", "alice", "hash", {"staff"}, 1000);
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }

    sha::users::User user() {
        const auto found = store->find("alice");
        return found.value_or(sha::users::User{});
    }
};

constexpr std::int64_t kNow = 1'700'000'000'000;

void test_totp_enrollment() {
    Fixture fixture;
    sha::mfa::Manager manager(*fixture.store, fixture.key_path);

    check(!manager.totp_enrolled("u1"), "not enrolled initially");
    check(manager.verify_totp("u1", "000000", kNow) == sha::mfa::TotpStatus::NotEnrolled,
          "verify before enrollment is NotEnrolled");

    const auto enrollment = manager.begin_totp(fixture.user(), "SmartHTTPAuth", kNow);
    check(enrollment.secret_base32.size() == 32, "base32 secret is 32 characters");
    check(enrollment.uri.rfind("otpauth://totp/SmartHTTPAuth:alice?", 0) == 0,
          "otpauth URI", enrollment.uri);
    check(!manager.totp_enrolled("u1"), "pending enrollment is not usable yet");

    const std::string secret = sha::otp::base32_decode(enrollment.secret_base32);
    const std::int64_t step = sha::otp::step_at(kNow);

    check(!manager.confirm_totp("u1", "000000", kNow), "wrong code does not confirm");
    check(manager.confirm_totp("u1", sha::otp::code_at(secret, step, 6), kNow),
          "correct code confirms");
    check(manager.totp_enrolled("u1"), "enrolled after confirmation");

    // Replay protection across enrollments and verifications.
    check(manager.verify_totp("u1", sha::otp::code_at(secret, step, 6), kNow) ==
              sha::mfa::TotpStatus::Replayed,
          "confirmation code cannot be replayed");
    check(manager.verify_totp("u1", sha::otp::code_at(secret, step + 1, 6), kNow) ==
              sha::mfa::TotpStatus::Ok,
          "next step verifies");
    check(manager.verify_totp("u1", sha::otp::code_at(secret, step + 1, 6), kNow) ==
              sha::mfa::TotpStatus::Replayed,
          "second use is a replay");

    // Re-enrolling replaces the secret and requires confirmation again.
    const auto second = manager.begin_totp(fixture.user(), "SmartHTTPAuth", kNow);
    check(second.secret_base32 != enrollment.secret_base32, "re-enrollment rotates the secret");
    check(!manager.totp_enrolled("u1"), "re-enrollment is pending");
    const std::string secret2 = sha::otp::base32_decode(second.secret_base32);
    // step + 1 stays inside the +-1 window; the old secret must not confirm.
    check(!manager.confirm_totp("u1", sha::otp::code_at(secret, step + 1, 6), kNow),
          "old secret no longer works");
    check(manager.confirm_totp("u1", sha::otp::code_at(secret2, step + 1, 6), kNow),
          "new secret confirms");
}

void test_recovery_codes() {
    Fixture fixture;
    sha::mfa::Manager manager(*fixture.store, fixture.key_path);
    const auto user = fixture.user();

    check(manager.recovery_codes_left(user.id) == 0, "no recovery codes initially");

    const auto codes = manager.regenerate_recovery_codes(user.id, kNow);
    check(codes.size() == 10, "ten codes are generated");
    check(manager.recovery_codes_left(user.id) == 10, "ten unused codes stored");
    bool unique = true;
    for (std::size_t i = 0; i < codes.size(); ++i) {
        check(codes[i].size() == 9 && codes[i][4] == '-', "code format", codes[i]);
        for (std::size_t j = i + 1; j < codes.size(); ++j) {
            unique = unique && codes[i] != codes[j];
        }
    }
    check(unique, "codes are unique");

    check(!manager.consume_recovery_code(user.id, "WRONG-CODE", kNow), "wrong code rejected");
    check(manager.consume_recovery_code(user.id, codes[0], kNow), "first code is accepted");
    check(!manager.consume_recovery_code(user.id, codes[0], kNow), "code cannot be reused");
    check(manager.recovery_codes_left(user.id) == 9, "used code is removed from the count");
    check(manager.consume_recovery_code(user.id, " " + codes[1] + " ", kNow),
          "spaces are ignored");
    check(manager.consume_recovery_code(user.id, codes[2].substr(0, 4) + codes[2].substr(5), kNow),
          "dashes are optional");
    check(manager.recovery_codes_left(user.id) == 7, "two more codes consumed");

    const auto second = manager.regenerate_recovery_codes(user.id, kNow + 1);
    check(second != codes, "regeneration produces new codes");
    check(manager.recovery_codes_left(user.id) == 10, "regeneration resets the count");
    check(!manager.consume_recovery_code(user.id, codes[3], kNow + 2),
          "old codes are invalid after regeneration");
}

void test_reset_factors() {
    Fixture fixture;
    sha::mfa::Manager manager(*fixture.store, fixture.key_path);
    const auto user = fixture.user();

    const auto enrollment = manager.begin_totp(user, "SmartHTTPAuth", kNow);
    const std::string secret = sha::otp::base32_decode(enrollment.secret_base32);
    const std::int64_t step = sha::otp::step_at(kNow);
    check(manager.confirm_totp(user.id, sha::otp::code_at(secret, step, 6), kNow),
          "enrollment confirmed");
    manager.regenerate_recovery_codes(user.id, kNow);
    check(manager.totp_enrolled(user.id), "totp present");
    check(manager.recovery_codes_left(user.id) == 10, "recovery codes present");

    manager.reset_factors(user.id);
    check(!manager.totp_enrolled(user.id), "totp removed");
    check(manager.recovery_codes_left(user.id) == 0, "recovery codes removed");
}

void test_email_otp() {
    Fixture fixture;
    sha::mfa::Manager manager(*fixture.store, fixture.key_path);
    const std::string user_id = "u1";

    // A missing code is reported distinctly from a wrong one.
    check(manager.verify_email_otp(user_id, "123456", kNow) ==
              sha::mfa::Manager::EmailOtpStatus::NotIssued,
          "no code requested yet");

    const auto first = manager.issue_email_otp(user_id, kNow);
    check(first.status == sha::mfa::Manager::EmailOtpIssueStatus::Ok, "code issued");
    check(first.code.size() == 6, "code has six digits", first.code);
    check(first.expires_at == kNow + 600000, "code lives ten minutes");
    for (const char c : first.code) {
        check(c >= '0' && c <= '9', "code is numeric");
    }

    const auto immediate = manager.issue_email_otp(user_id, kNow + 30'000);
    check(immediate.status == sha::mfa::Manager::EmailOtpIssueStatus::Cooldown,
          "second request inside the cooldown is refused");
    const auto later = manager.issue_email_otp(user_id, kNow + 61'000);
    check(later.status == sha::mfa::Manager::EmailOtpIssueStatus::Ok,
          "request after the cooldown is allowed");

    // Spaces and dashes are ignored while typing.
    std::string typed = later.code;
    typed.insert(3, "-");
    check(manager.verify_email_otp(user_id, "000000", kNow + 62'000) ==
              sha::mfa::Manager::EmailOtpStatus::Invalid,
          "wrong code rejected");
    check(manager.verify_email_otp(user_id, typed, kNow + 63'000) ==
              sha::mfa::Manager::EmailOtpStatus::Ok,
          "code with separators accepted");

    // A used code cannot be replayed.
    check(manager.verify_email_otp(user_id, later.code, kNow + 64'000) ==
              sha::mfa::Manager::EmailOtpStatus::NotIssued,
          "used code is gone");

    // Expiry removes the row.
    const auto expiring = manager.issue_email_otp(user_id, kNow + 120'000);
    check(expiring.status == sha::mfa::Manager::EmailOtpIssueStatus::Ok, "code issued again");
    check(manager.verify_email_otp(user_id, expiring.code, kNow + 120'000 + 600'001) ==
              sha::mfa::Manager::EmailOtpStatus::Expired,
          "expired code rejected");
    check(manager.verify_email_otp(user_id, expiring.code, kNow + 121'000) ==
              sha::mfa::Manager::EmailOtpStatus::NotIssued,
          "expired row removed");

    // Five wrong attempts burn the code.
    const auto burning = manager.issue_email_otp(user_id, kNow + 200'000);
    check(burning.status == sha::mfa::Manager::EmailOtpIssueStatus::Ok, "code for attempt test");
    for (int i = 0; i < 4; ++i) {
        check(manager.verify_email_otp(user_id, "999999", kNow + 201'000 + i) ==
                  sha::mfa::Manager::EmailOtpStatus::Invalid,
              "wrong attempt below the limit");
    }
    check(manager.verify_email_otp(user_id, "999999", kNow + 205'000) ==
              sha::mfa::Manager::EmailOtpStatus::TooMany,
          "fifth wrong attempt burns the code");
    check(manager.verify_email_otp(user_id, burning.code, kNow + 206'000) ==
              sha::mfa::Manager::EmailOtpStatus::NotIssued,
          "burned code cannot be used");

    // clear_email_otp invalidates a pending code.
    const auto cleared = manager.issue_email_otp(user_id, kNow + 300'000);
    check(cleared.status == sha::mfa::Manager::EmailOtpIssueStatus::Ok, "code before clearing");
    manager.clear_email_otp(user_id);
    check(manager.verify_email_otp(user_id, cleared.code, kNow + 301'000) ==
              sha::mfa::Manager::EmailOtpStatus::NotIssued,
          "cleared code is gone");

    // A different key cannot verify a stored hash.
    const auto pending = manager.issue_email_otp(user_id, kNow + 400'000);
    check(pending.status == sha::mfa::Manager::EmailOtpIssueStatus::Ok, "code for key test");
    sha::mfa::Manager other(*fixture.store, (fixture.root / "other.key").string());
    check(other.verify_email_otp(user_id, pending.code, kNow + 401'000) ==
              sha::mfa::Manager::EmailOtpStatus::Invalid,
          "another key cannot verify the code");
}

void test_isolated_keys() {
    Fixture fixture;
    sha::mfa::Manager first(*fixture.store, fixture.key_path);
    const auto enrollment = first.begin_totp(fixture.user(), "SmartHTTPAuth", kNow);
    const std::string secret = sha::otp::base32_decode(enrollment.secret_base32);
    const std::int64_t step = sha::otp::step_at(kNow);
    check(first.confirm_totp("u1", sha::otp::code_at(secret, step, 6), kNow),
          "enrollment with first key");

    // A different key file cannot decrypt the stored secret.
    const std::string other_key = (fixture.root / "other.key").string();
    sha::mfa::Manager second(*fixture.store, other_key);
    check(second.totp_enrolled("u1"), "enrollment is visible regardless of key");
    check(second.verify_totp("u1", sha::otp::code_at(secret, step + 1, 6), kNow) ==
              sha::mfa::TotpStatus::Invalid,
          "a different key cannot verify");
}

}  // namespace

int main() {
    test_totp_enrollment();
    test_recovery_codes();
    test_reset_factors();
    test_email_otp();
    test_isolated_keys();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("mfa tests passed");
    return 0;
}
