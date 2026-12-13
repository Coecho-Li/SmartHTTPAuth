// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

// Encryption for data that has to be stored but stay confidential at rest,
// such as TOTP secrets. The key lives in the data directory with mode 0600.
namespace sha::secret_box {

// Reads the 32 byte key from `path`, creating it with mode 0600 when missing.
// Throws std::runtime_error on I/O errors or a malformed key.
std::string load_or_create_key(const std::string& path);

// AES-256-GCM with a random 96 bit nonce. Output is unpadded base64url of
// nonce || tag || ciphertext.
std::string seal(std::string_view key, std::string_view plaintext);

// Reverses seal(); throws std::invalid_argument when the input is malformed
// or the authentication tag does not verify.
std::string open(std::string_view key, std::string_view sealed);

}  // namespace sha::secret_box
