//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>

#include "dannan/crypto/ports.h"
#include "dannan/identity/argon2.h"
#include "lugh/core/secret.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/core/status.h"

// Argon2id is Dannan's port (dannan/crypto/ports.h), and the ceiling on what costs a record
// may ask for is Dannan's too (Argon2Costs::valid()). What is here is the stretch into a
// growable secure buffer, with a failure as a Result.
namespace lugh::crypto {

using Argon2Costs = dannan::identity::Argon2Costs;

inline constexpr std::size_t kArgon2MinimumSalt = 8;

// A record's costs, as the port takes them.
inline dannan::crypto::PasswordCost cost_of(const Argon2Costs& costs) {
  dannan::crypto::PasswordCost out;
  out.memory_kib = costs.memory_kib;
  out.iterations = costs.iterations;
  out.lanes = costs.lanes;
  return out;
}

// Argon2id's tag, `length` bytes, into SecureBuffer; a failure as a Result.
inline Result<SecureBuffer> stretch(const dannan::crypto::PasswordHash& argon2id, const Secret& password, std::span<const unsigned char> salt,
                                    const Argon2Costs& costs, std::size_t length) {
  try {
    const auto tag = argon2id.derive(password, salt, cost_of(costs), length);
    return Result<SecureBuffer>::success(SecureBuffer(tag.reveal().begin(), tag.reveal().end()));
  } catch (const std::exception& e) {
    return Result<SecureBuffer>::failure(std::string("Argon2id: ") + e.what());
  }
}

}  // namespace lugh::crypto
