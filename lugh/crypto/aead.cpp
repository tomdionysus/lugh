//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/crypto/aead.h"

#include <algorithm>
#include <exception>

namespace lugh::crypto {

Result<Bytes> seal(const AtRest& crypto, std::span<const unsigned char> key, std::span<const unsigned char> plaintext,
                   std::span<const unsigned char> associated) {
  using Answer = Result<Bytes>;
  if (key.size() != kAeadKeyBytes) return Answer::failure("an AES-256-GCM key is 32 bytes");
  try {
    Bytes out(kAeadNonceBytes);
    crypto.entropy.fill(out);
    const auto sealed = crypto.aead.seal(key, out, plaintext, associated);
    out.insert(out.end(), sealed.begin(), sealed.end());
    return Answer::success(std::move(out));
  } catch (const std::exception& e) {
    return Answer::failure(e.what());
  }
}

std::optional<SecureBuffer> open(const AtRest& crypto, std::span<const unsigned char> key, std::span<const unsigned char> sealed,
                                 std::span<const unsigned char> associated) {
  if (key.size() != kAeadKeyBytes || sealed.size() < kAeadOverhead) return std::nullopt;
  try {
    const auto plaintext = crypto.aead.open(key, sealed.first<kAeadNonceBytes>(), sealed.subspan(kAeadNonceBytes), associated);
    if (!plaintext) return std::nullopt;
    return SecureBuffer(plaintext->reveal().begin(), plaintext->reveal().end());
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

}  // namespace lugh::crypto
