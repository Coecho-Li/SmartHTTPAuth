// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto.hpp"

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

void test_roundtrip() {
    const std::string encoded = sha::crypto::hash_password("correct horse battery staple");
    check(encoded.rfind("$argon2id$v=19$m=65536,t=3,p=4$", 0) == 0,
          "hash uses argon2id with configured parameters", encoded);

    check(sha::crypto::is_supported_hash(encoded), "fresh hash is supported");
    check(!sha::crypto::needs_rehash(encoded), "fresh hash does not need rehash");
    check(sha::crypto::verify_password("correct horse battery staple", encoded) ==
              sha::crypto::PasswordCheck::Match,
          "correct password matches");
    check(sha::crypto::verify_password("wrong", encoded) == sha::crypto::PasswordCheck::Mismatch,
          "wrong password mismatches");
    check(sha::crypto::verify_password("", encoded) == sha::crypto::PasswordCheck::Mismatch,
          "empty password mismatches");
}

void test_unique_salts() {
    const std::string first = sha::crypto::hash_password("same password");
    const std::string second = sha::crypto::hash_password("same password");
    check(first != second, "two hashes of the same password differ");
    check(sha::crypto::verify_password("same password", first) ==
              sha::crypto::PasswordCheck::Match,
          "first hash verifies");
    check(sha::crypto::verify_password("same password", second) ==
              sha::crypto::PasswordCheck::Match,
          "second hash verifies");
}

void test_unicode_and_long_passwords() {
    const std::string unicode = "密码-пароль-🔐";
    const std::string encoded = sha::crypto::hash_password(unicode);
    check(sha::crypto::verify_password(unicode, encoded) == sha::crypto::PasswordCheck::Match,
          "unicode password roundtrip");

    const std::string long_password(1000, 'x');
    const std::string long_hash = sha::crypto::hash_password(long_password);
    check(sha::crypto::verify_password(long_password, long_hash) ==
              sha::crypto::PasswordCheck::Match,
          "1000 character password roundtrip");
}

void test_unsupported_hashes() {
    using sha::crypto::PasswordCheck;
    check(sha::crypto::verify_password("x", "") == PasswordCheck::Unsupported,
          "empty hash is unsupported");
    check(sha::crypto::verify_password("x", "$2b$12$abcdefghijklmnopqrstuv") ==
              PasswordCheck::Unsupported,
          "truncated bcrypt is unsupported");
    check(sha::crypto::verify_password(
              "x", "$2b$10$" + std::string(53, '!')) == PasswordCheck::Unsupported,
          "bcrypt with an invalid salt is unsupported");
    check(sha::crypto::verify_password("x", "$pbkdf2-md5$4096$c2FsdA$aGFzaA") ==
              PasswordCheck::Unsupported,
          "pbkdf2 with an unknown digest is unsupported");
    check(sha::crypto::verify_password("x", "pbkdf2_sha256$0$salt$aGFzaA") ==
              PasswordCheck::Unsupported,
          "pbkdf2 with zero rounds is unsupported");
    check(sha::crypto::verify_password("x", "$argon2id$v=19$zzz") == PasswordCheck::Unsupported,
          "malformed argon2 is unsupported");
    check(!sha::crypto::is_supported_hash("plain text"), "plain text is not a hash");
    check(sha::crypto::is_supported_hash("$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"),
          "argon2i is accepted for verification");
}

// Vectors generated with perl's crypt() (libxcrypt) and Python's
// hashlib.pbkdf2_hmac(), so they do not depend on this binary's own hasher.
void test_legacy_hashes() {
    using sha::crypto::PasswordCheck;

    const std::string bcrypt =
        "$2b$10$abcdefghijklmnopqrstuu5Lo0g67CiD3M4RpN1BmBb4Crp5w7dbK";
    check(sha::crypto::is_supported_hash(bcrypt), "bcrypt is supported");
    check(sha::crypto::needs_rehash(bcrypt), "bcrypt needs rehash");
    check(sha::crypto::verify_password("password", bcrypt) == PasswordCheck::Match,
          "bcrypt password matches");
    check(sha::crypto::verify_password("wrong", bcrypt) == PasswordCheck::Mismatch,
          "bcrypt wrong password mismatches");

    struct Pbkdf2Case {
        const char* encoded;
        const char* name;
    };
    const Pbkdf2Case cases[] = {
        {"$pbkdf2-sha256$4096$MDEyMzQ1Njc4OWFiY2RlZg$"
         "eYNULt5XDkTjCVlpdxxQOrTvQPPVEPZGsykAbSrSnSQ",
         "passlib pbkdf2-sha256"},
        {"$pbkdf2-sha512$4096$MDEyMzQ1Njc4OWFiY2RlZg$"
         "9w7F3mnhvP2bON0pY/uSUKFQM4k0t6r2EyEQZeFOT07uq6JruC3KEex4tRXXpa2E33lqiE9fhf7FgE9/"
         "5Sko/g",
         "passlib pbkdf2-sha512"},
        {"pbkdf2_sha256$4096$abcdefghijkl$QDDN7NCvWDbRQbboy81ksHwjANNsS28KUpzAnVNJsKI",
         "django pbkdf2_sha256"},
        {"pbkdf2_sha512$4096$abcdefghijkl$"
         "36GHEEIIpGJF1DDLR6hznOdWYHRt8iJwgbNcgRgweGSvJoJPX4qc6OZsTw9fs6jhcBZBxfGhwxialIKzb2uavA",
         "django pbkdf2_sha512"},
    };

    for (const Pbkdf2Case& item : cases) {
        check(sha::crypto::is_supported_hash(item.encoded), "pbkdf2 is supported", item.name);
        check(sha::crypto::needs_rehash(item.encoded), "pbkdf2 needs rehash", item.name);
        check(sha::crypto::verify_password("secret", item.encoded) == PasswordCheck::Match,
              "pbkdf2 password matches", item.name);
        check(sha::crypto::verify_password("Secret", item.encoded) == PasswordCheck::Mismatch,
              "pbkdf2 is case sensitive", item.name);
    }
}

void test_needs_rehash() {
    check(sha::crypto::needs_rehash("$argon2id$v=19$m=32768,t=3,p=4$c2FsdA$aGFzaA"),
          "weaker memory cost needs rehash");
    check(sha::crypto::needs_rehash("$argon2id$v=19$m=65536,t=2,p=4$c2FsdA$aGFzaA"),
          "weaker time cost needs rehash");
    check(sha::crypto::needs_rehash("$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"),
          "weaker parallelism needs rehash");
    check(sha::crypto::needs_rehash("$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"),
          "argon2i needs rehash");
    check(sha::crypto::needs_rehash("not a hash"), "garbage needs rehash");
}

void test_base64url() {
    using sha::crypto::base64url_decode;
    using sha::crypto::base64url_encode;

    check(base64url_encode("") == "", "base64url of empty string");
    check(base64url_encode("f") == "Zg", "base64url of one byte");
    check(base64url_encode("fo") == "Zm8", "base64url of two bytes");
    check(base64url_encode("foo") == "Zm9v", "base64url of three bytes");
    check(base64url_encode("foobar") == "Zm9vYmFy", "base64url of six bytes");
    check(base64url_encode("\xfb\xff") == "-_8", "base64url uses url alphabet");

    const std::string random = sha::crypto::random_bytes(37);
    check(base64url_decode(base64url_encode(random)) == random, "base64url roundtrip");

    bool threw = false;
    try {
        (void)base64url_decode("a!");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "base64url rejects invalid characters");

    threw = false;
    try {
        (void)base64url_decode("abcde");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "base64url rejects impossible length");
}

void test_sha256() {
    check(sha::crypto::sha256_hex("") ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 of empty string");
    check(sha::crypto::sha256_hex("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 of abc");
    check(sha::crypto::sha256_hex("密码").size() == 64, "sha256 of unicode is 64 hex chars");
}

void test_random() {
    const std::string first = sha::crypto::random_bytes(32);
    const std::string second = sha::crypto::random_bytes(32);
    check(first.size() == 32, "random_bytes size");
    check(first != second, "random_bytes differ");
    check(sha::crypto::random_token().size() == 43, "random_token is 43 base64url chars");
    check(sha::crypto::random_token(16).size() == 22, "random_token 16 bytes is 22 chars");
}

void test_constant_time_equal() {
    check(sha::crypto::constant_time_equal("abc", "abc"), "equal strings compare equal");
    check(!sha::crypto::constant_time_equal("abc", "abd"), "different strings differ");
    check(!sha::crypto::constant_time_equal("abc", "abcd"), "different lengths differ");
    check(sha::crypto::constant_time_equal("", ""), "empty strings are equal");
}

}  // namespace

int main() {
    test_roundtrip();
    test_unique_salts();
    test_unicode_and_long_passwords();
    test_unsupported_hashes();
    test_legacy_hashes();
    test_needs_rehash();
    test_base64url();
    test_sha256();
    test_random();
    test_constant_time_equal();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("crypto tests passed");
    return 0;
}
