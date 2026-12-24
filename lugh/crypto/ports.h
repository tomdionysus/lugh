//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include "dannan/crypto/ports.h"

// Lugh's crypto goes through Dannan's ports (dannan/crypto/ports.h). The root builds the
// adapters and outlives everything it hands them to. What is stored fixes its algorithms, so
// they are named here and not taken from Dannan's Suite, which moves with the wire.
namespace lugh::crypto {

// What the keyring and the store seal with: AES-256-GCM, and HKDF-SHA256 for the key that
// wraps the keyring.
struct AtRest {
  dannan::crypto::Entropy& entropy;
  const dannan::crypto::Aead& aead;
  const dannan::crypto::Kdf& kdf;
};

// What stored passwords, client secrets, app passwords and recovery codes are made with:
// Argon2id, and what a new salt is drawn from.
struct PasswordPorts {
  dannan::crypto::Entropy& entropy;
  const dannan::crypto::PasswordHash& argon2id;
};

}  // namespace lugh::crypto
