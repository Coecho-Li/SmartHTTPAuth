// SPDX-License-Identifier: GPL-3.0-or-later
#include "otp.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>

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

const std::string kRfcSecret = "12345678901234567890";
const std::string kRfcBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

void test_base32() {
    check(sha::otp::base32_encode("") == "", "empty encoding");
    check(sha::otp::base32_encode("f") == "MY======", "one byte encoding");
    check(sha::otp::base32_encode("fo") == "MZXQ====", "two byte encoding");
    check(sha::otp::base32_encode("foo") == "MZXW6===", "three byte encoding");
    check(sha::otp::base32_encode("foobar") == "MZXW6YTBOI======", "six byte encoding");

    check(sha::otp::base32_decode("MZXW6YTBOI======") == "foobar", "padding is ignored");
    check(sha::otp::base32_decode("mzxw6ytboi") == "foobar", "case is ignored");
    check(sha::otp::base32_decode("MZXW 6YTB OI") == "foobar", "spaces are ignored");
    check(sha::otp::base32_decode(kRfcBase32) == kRfcSecret, "RFC 6238 secret decodes");

    bool threw = false;
    try {
        (void)sha::otp::base32_decode("MZXW6YTB1");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "invalid base32 character throws");
}

void test_rfc_vectors() {
    struct Vector {
        std::int64_t seconds;
        const char* code;
    };
    const Vector vectors[] = {
        {59, "94287082"},         {1111111109, "07081804"}, {1111111111, "14050471"},
        {1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
    };

    for (const Vector& vector : vectors) {
        const std::int64_t step = vector.seconds / 30;
        const std::string code = sha::otp::code_at(kRfcSecret, step, 8);
        check(code == vector.code, "RFC 6238 vector",
              std::to_string(vector.seconds) + " -> " + code + " (expected " + vector.code + ")");
    }

    check(sha::otp::code_at(kRfcSecret, 1, 6) == "287082", "six digit truncation");
    check(sha::otp::step_at(59'000) == 1, "step at 59s");
    check(sha::otp::step_at(60'000) == 2, "step at 60s");
}

void test_verify() {
    const std::int64_t now = 1'700'000'000'000;  // some fixed instant
    const std::int64_t step = sha::otp::step_at(now);

    {
        std::int64_t last = -1;
        const std::string code = sha::otp::code_at(kRfcSecret, step, 6);
        check(sha::otp::verify(kRfcSecret, code, now, &last) == sha::otp::Verify::Ok,
              "current code verifies");
        check(last == step, "last step advances");
        check(sha::otp::verify(kRfcSecret, code, now, &last) == sha::otp::Verify::Replayed,
              "the same code is rejected as a replay");
    }

    {
        std::int64_t last = -1;
        const std::string previous = sha::otp::code_at(kRfcSecret, step - 1, 6);
        check(sha::otp::verify(kRfcSecret, previous, now, &last) == sha::otp::Verify::Ok,
              "previous step is inside the window");
        check(last == step - 1, "last step moves to the previous step");
    }

    {
        std::int64_t last = -1;
        const std::string next = sha::otp::code_at(kRfcSecret, step + 1, 6);
        check(sha::otp::verify(kRfcSecret, next, now, &last) == sha::otp::Verify::Ok,
              "next step is inside the window");
    }

    {
        std::int64_t last = -1;
        const std::string old = sha::otp::code_at(kRfcSecret, step - 2, 6);
        check(sha::otp::verify(kRfcSecret, old, now, &last) == sha::otp::Verify::Invalid,
              "two steps back is outside the window");
    }

    {
        std::int64_t last = -1;
        const std::string wrong =
            sha::otp::code_at(kRfcSecret, step, 6) == "000000" ? "000001" : "000000";
        check(sha::otp::verify(kRfcSecret, wrong, now, &last) == sha::otp::Verify::Invalid,
              "wrong code is invalid");
        check(sha::otp::verify(kRfcSecret, "12345", now, &last) == sha::otp::Verify::Invalid,
              "short code is invalid");
        check(sha::otp::verify(kRfcSecret, "12345x", now, &last) == sha::otp::Verify::Invalid,
              "non-numeric code is invalid");
        check(last == -1, "failed attempts do not advance the step");
    }

    {
        std::int64_t last = step;
        const std::string code = sha::otp::code_at(kRfcSecret, step - 1, 6);
        check(sha::otp::verify(kRfcSecret, code, now, &last) == sha::otp::Verify::Replayed,
              "older step than last_step is a replay");
        check(last == step, "a replayed code does not move the counter back");
    }
}

void test_uri() {
    const std::string uri =
        sha::otp::otpauth_uri("SmartHTTPAuth", "alice@example.com", kRfcBase32);
    check(uri.rfind("otpauth://totp/SmartHTTPAuth:alice%40example.com?", 0) == 0,
          "otpauth label is percent encoded", uri);
    check(uri.find("secret=" + kRfcBase32) != std::string::npos, "otpauth carries the secret");
    check(uri.find("issuer=SmartHTTPAuth") != std::string::npos, "otpauth carries the issuer");
    check(uri.find("digits=6&period=30") != std::string::npos, "otpauth defaults");
}

void test_secret() {
    const std::string secret = sha::otp::generate_secret();
    check(secret.size() == 20, "generated secret is 20 bytes");
    check(sha::otp::generate_secret() != secret, "secrets are random");
    check(sha::otp::base32_decode(sha::otp::base32_encode(secret)) == secret,
          "secret survives base32");
}

}  // namespace

int main() {
    test_base32();
    test_rfc_vectors();
    test_verify();
    test_uri();
    test_secret();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("otp tests passed");
    return 0;
}
