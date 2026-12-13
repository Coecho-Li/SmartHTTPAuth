// SPDX-License-Identifier: GPL-3.0-or-later
#include "secret_box.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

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

    Fixture() {
        static int counter = 0;
        root = fs::temp_directory_path() /
               ("sha-secret-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        fs::create_directories(root);
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(root, error);
    }
};

void test_key_file() {
    Fixture fixture;
    const std::string path = (fixture.root / "sub" / "totp.key").string();

    const std::string key = sha::secret_box::load_or_create_key(path);
    check(key.size() == 32, "key is 32 bytes");
    check(fs::exists(path), "parent directory and key file are created");

    struct stat info {};
    check(::stat(path.c_str(), &info) == 0, "key file is statable");
    check((info.st_mode & 0777) == 0600, "key file mode is 0600");

    const std::string again = sha::secret_box::load_or_create_key(path);
    check(again == key, "existing key is reused");
}

void test_roundtrip() {
    Fixture fixture;
    const std::string key = sha::secret_box::load_or_create_key((fixture.root / "k").string());

    const std::string plaintext = "JBSWY3DPEHPK3PXP";
    const std::string sealed = sha::secret_box::seal(key, plaintext);
    check(sealed != plaintext, "sealed value differs from the plaintext");
    check(sha::secret_box::open(key, sealed) == plaintext, "roundtrip");

    const std::string empty = sha::secret_box::seal(key, "");
    check(sha::secret_box::open(key, empty).empty(), "empty plaintext roundtrip");

    // A fresh nonce means sealing twice never produces the same bytes.
    check(sha::secret_box::seal(key, plaintext) != sealed, "nonce is random");

    const std::string unicode = "秘密の値";
    check(sha::secret_box::open(key, sha::secret_box::seal(key, unicode)) == unicode,
          "binary-safe roundtrip");
}

void test_tampering() {
    Fixture fixture;
    const std::string key = sha::secret_box::load_or_create_key((fixture.root / "k").string());
    const std::string sealed = sha::secret_box::seal(key, "secret");

    std::string tampered = sealed;
    tampered[tampered.size() / 2] = tampered[tampered.size() / 2] == 'A' ? 'B' : 'A';
    bool threw = false;
    try {
        (void)sha::secret_box::open(key, tampered);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "tampered ciphertext fails authentication");

    const std::string other_key = sha::secret_box::load_or_create_key(
        (fixture.root / "other.key").string());
    threw = false;
    try {
        (void)sha::secret_box::open(other_key, sealed);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "wrong key fails authentication");

    threw = false;
    try {
        (void)sha::secret_box::open(key, "AAAA");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "truncated value is rejected");
}

void test_bad_key() {
    bool threw = false;
    try {
        (void)sha::secret_box::seal("short", "data");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "short key is rejected");
}

}  // namespace

int main() {
    test_key_file();
    test_roundtrip();
    test_tampering();
    test_bad_key();

    if (failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::puts("secret box tests passed");
    return 0;
}
