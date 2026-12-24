//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/authn/password_hash.h"

#include <algorithm>
#include <stdexcept>

#include "dannan/identity/crypto.h"

namespace lugh::authn {

// Lugh holds the costs to the ceiling read_password_hash applies, before any work, so it never
// writes a hash it would refuse.
Result<PasswordHash> hash_password(crypto::PasswordPorts ports, const Secret& secret, const crypto::Argon2Costs& params) {
  if (!params.valid()) return Result<PasswordHash>::failure("no password hash: the costs are out of bounds");
  try {
    PasswordHash out;
    out.costs = params;
    ports.entropy.fill(out.salt);
    const auto tag = ports.argon2id.derive(secret, out.salt, crypto::cost_of(params), out.hash.size());
    std::copy(tag.reveal().begin(), tag.reveal().end(), out.hash.begin());
    return Result<PasswordHash>::success(std::move(out));
  } catch (const std::exception& e) {
    return Result<PasswordHash>::failure(std::string("no password hash: ") + e.what());
  }
}

bool verify_password(const dannan::crypto::PasswordHash& argon2id, const Secret& secret, const PasswordHash& stored) {
  if (!stored.costs.valid()) return false;
  const auto tag = argon2id.derive(secret, stored.salt, crypto::cost_of(stored.costs), stored.hash.size());
  return dannan::identity::constant_time_equal(tag.reveal(), stored.hash);
}

std::optional<PasswordHash> read_password_hash(dannan::net::Reader& reader) {
  PasswordHash out;
  out.costs.memory_kib = reader.u32();
  out.costs.iterations = reader.u32();
  out.costs.lanes = reader.u32();
  const auto salt = reader.view_bytes(kPasswordSaltBytes * 4);
  const auto hash = reader.view_bytes(kPasswordHashBytes);
  if (!out.costs.valid() || salt.size() != kPasswordSaltBytes || hash.size() != kPasswordHashBytes) return std::nullopt;
  std::copy(salt.begin(), salt.end(), out.salt.begin());
  std::copy(hash.begin(), hash.end(), out.hash.begin());
  return out;
}

}  // namespace lugh::authn
