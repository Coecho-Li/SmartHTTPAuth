// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto.hpp"

#include <cstdio>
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
          "bcrypt is not supported yet");
    check(sha::crypto::verify_password("x", "$argon2id$v=19$zzz") == PasswordCheck::Unsupported,
          "malformed argon2 is unsupported");
    check(!sha::crypto::is_supported_hash("plain text"), "plain text is not a hash");
    check(sha::crypto::is_supported_hash("$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"),
          "argon2i is accepted for verification");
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

}  // namespace

int main() {
    test_roundtrip();
    test_unique_salts();
    test_unicode_and_long_passwords();
    test_unsupported_hashes();
    test_needs_rehash();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("crypto tests passed");
    return 0;
}
