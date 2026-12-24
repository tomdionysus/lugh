//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "lugh/crypto/ports.h"

// What the root gives the keyring and the store, on the real adapters: they keep no state, so
// every test shares the one set.
inline const lugh::crypto::AtRest& at_rest() {
  static dannan::crypto::openssl::SystemEntropy entropy;
  static const dannan::crypto::openssl::EvpAead aead(dannan::crypto::algorithm::aes_256_gcm);
  static const dannan::crypto::openssl::EvpHkdf kdf(dannan::crypto::algorithm::sha256);
  static const lugh::crypto::AtRest ports{entropy, aead, kdf};
  return ports;
}
