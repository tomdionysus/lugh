//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <span>
#include <string_view>

#include "dannan/crypto/ports.h"
#include "dannan/identity/secure_memory.h"

// Bytes are Dannan's, for the whole stack (dannan/identity): Bytes anyone may see, and
// SecureBuffer for anything that holds a secret before it is sealed, on locked pages
// of its own, kept out of core dumps and wiped when freed, including when it grows.
namespace lugh {

using Bytes = dannan::identity::Bytes;
using SecureBuffer = dannan::identity::SecureBuffer;

inline std::span<const unsigned char> byte_span(std::string_view text) { return {reinterpret_cast<const unsigned char*>(text.data()), text.size()}; }

// `count` random bytes anyone may see: an id, a salt. Throws what the generator throws.
inline Bytes random_bytes(dannan::crypto::Entropy& entropy, std::size_t count) {
  Bytes out(count);
  entropy.fill(out);
  return out;
}

// `count` random bytes made in secure memory: a key, a token, a password.
inline SecureBuffer random_secret(dannan::crypto::Entropy& entropy, std::size_t count) {
  SecureBuffer out(count);
  entropy.fill(out);
  return out;
}

}  // namespace lugh
