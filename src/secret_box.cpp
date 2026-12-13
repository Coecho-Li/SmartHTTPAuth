// SPDX-License-Identifier: GPL-3.0-or-later
#include "secret_box.hpp"

#include "crypto.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sha::secret_box {

namespace {

constexpr std::size_t kKeyBytes = 32;
constexpr std::size_t kNonceBytes = 12;
constexpr std::size_t kTagBytes = 16;

std::string read_file(const std::string& path) {
    std::FILE* file = std::fopen(path.c_str(), "rb");
    if (file == nullptr) {
        throw std::runtime_error("cannot open " + path + ": " + std::strerror(errno));
    }
    std::string data;
    char buffer[256];
    while (const std::size_t read = std::fread(buffer, 1, sizeof(buffer), file)) {
        data.append(buffer, read);
    }
    const bool failed = std::ferror(file) != 0;
    std::fclose(file);
    if (failed) {
        throw std::runtime_error("cannot read " + path);
    }
    return data;
}

void write_file(const std::string& path, std::string_view data) {
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(target.parent_path(), error);
    }

    // Write to a sibling file and rename, so a crash never leaves a truncated
    // key behind.
    const std::string temporary = path + ".tmp";
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        throw std::runtime_error("cannot create " + temporary + ": " + std::strerror(errno));
    }
    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t result = ::write(fd, data.data() + written, data.size() - written);
        if (result <= 0) {
            ::close(fd);
            ::unlink(temporary.c_str());
            throw std::runtime_error("cannot write " + temporary + ": " + std::strerror(errno));
        }
        written += static_cast<std::size_t>(result);
    }
    ::fsync(fd);
    ::close(fd);
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        ::unlink(temporary.c_str());
        throw std::runtime_error("cannot replace " + path + ": " + std::strerror(errno));
    }
}

void check_key(std::string_view key) {
    if (key.size() != kKeyBytes) {
        throw std::invalid_argument("secret box key must be 32 bytes");
    }
}

}  // namespace

std::string load_or_create_key(const std::string& path) {
    std::error_code error;
    if (std::filesystem::exists(path, error)) {
        const std::string key = read_file(path);
        if (key.size() != kKeyBytes) {
            throw std::runtime_error(path + " is not a 32 byte key");
        }
        return key;
    }

    const std::string key = crypto::random_bytes(kKeyBytes);
    write_file(path, key);
    return key;
}

std::string seal(std::string_view key, std::string_view plaintext) {
    check_key(key);
    const std::string nonce = crypto::random_bytes(kNonceBytes);

    EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
    if (context == nullptr) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    std::string payload = nonce;
    payload.append(kTagBytes, '\0');  // space for the tag
    std::string ciphertext(plaintext.size() + kNonceBytes, '\0');

    int length = 0;
    int total = 0;
    bool ok = EVP_EncryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN,
                                  static_cast<int>(kNonceBytes), nullptr) == 1 &&
              EVP_EncryptInit_ex(context, nullptr, nullptr,
                                 reinterpret_cast<const unsigned char*>(key.data()),
                                 reinterpret_cast<const unsigned char*>(nonce.data())) == 1 &&
              EVP_EncryptUpdate(context, reinterpret_cast<unsigned char*>(ciphertext.data()),
                                &length,
                                reinterpret_cast<const unsigned char*>(plaintext.data()),
                                static_cast<int>(plaintext.size())) == 1;
    total = length;
    if (ok) {
        ok = EVP_EncryptFinal_ex(
                 context, reinterpret_cast<unsigned char*>(ciphertext.data()) + total, &length) ==
             1;
        total += length;
    }
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG,
                                 static_cast<int>(kTagBytes),
                                 payload.data() + kNonceBytes) == 1;
    }
    EVP_CIPHER_CTX_free(context);
    if (!ok) {
        throw std::runtime_error("AES-256-GCM encryption failed");
    }

    ciphertext.resize(static_cast<std::size_t>(total));
    payload += ciphertext;
    return crypto::base64url_encode(payload);
}

std::string open(std::string_view key, std::string_view sealed) {
    check_key(key);
    const std::string payload = crypto::base64url_decode(sealed);
    if (payload.size() < kNonceBytes + kTagBytes) {
        throw std::invalid_argument("sealed value is truncated");
    }

    const std::string_view nonce(payload.data(), kNonceBytes);
    const std::string_view tag(payload.data() + kNonceBytes, kTagBytes);
    const std::string_view ciphertext(payload.data() + kNonceBytes + kTagBytes,
                                      payload.size() - kNonceBytes - kTagBytes);

    EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
    if (context == nullptr) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    std::string plaintext(ciphertext.size() + kNonceBytes, '\0');
    int length = 0;
    int total = 0;
    bool ok = EVP_DecryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN,
                                  static_cast<int>(kNonceBytes), nullptr) == 1 &&
              EVP_DecryptInit_ex(context, nullptr, nullptr,
                                 reinterpret_cast<const unsigned char*>(key.data()),
                                 reinterpret_cast<const unsigned char*>(nonce.data())) == 1 &&
              EVP_DecryptUpdate(context, reinterpret_cast<unsigned char*>(plaintext.data()),
                                &length,
                                reinterpret_cast<const unsigned char*>(ciphertext.data()),
                                static_cast<int>(ciphertext.size())) == 1;
    total = length;
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(
                 context, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagBytes),
                 const_cast<char*>(tag.data())) == 1;
    }
    if (ok) {
        ok = EVP_DecryptFinal_ex(
                 context, reinterpret_cast<unsigned char*>(plaintext.data()) + total, &length) == 1;
        total += length;
    }
    EVP_CIPHER_CTX_free(context);
    if (!ok) {
        throw std::invalid_argument("sealed value failed authentication");
    }

    plaintext.resize(static_cast<std::size_t>(total));
    return plaintext;
}

}  // namespace sha::secret_box
