//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lugh/core/secure_bytes.h"
#include "lugh/core/status.h"
#include "lugh/crypto/ports.h"
#include "lugh/keys/keyring_format.h"

namespace lugh::keys {

inline constexpr std::size_t kMasterKeyBytes = 32;

// A node's keyring: the cluster's data encryption keys, held under this node's KEK. The
// KEK is derived from the master key, which is dropped once that is done; the keyring keeps
// the KEK, because sealing the file again after a rotation needs it.
//
// A value, copied and moved, so it holds no port: each call is given what it needs.
//
// Not thread-safe. The store, which is its one user, serialises changes.
class Keyring {
 public:
  // Empty, and with no KEK: what a failed Result holds.
  Keyring() = default;

  // A new keyring with no data keys, for a master key of kMasterKeyBytes.
  static Result<Keyring> create(const crypto::AtRest& crypto, KeyringHeader header, std::span<const unsigned char> master_key);

  // A keyring file opened with its master key. A wrong key and an altered file are the
  // same failure: neither can be told from the other, and neither should be trusted.
  static Result<Keyring> open(const crypto::AtRest& crypto, std::span<const unsigned char> file, std::span<const unsigned char> master_key);

  // The file, sealed again under a fresh nonce.
  Result<Bytes> seal(const crypto::AtRest& crypto) const;

  const KeyringHeader& header() const { return _header; }

  // The id, in hex, for a log line: it is not secret.
  std::string id_hex() const;

  std::size_t size() const { return _keys.size(); }

  // The newest epoch of a name, or null when there is none.
  const DataKey* current(std::string_view name) const;

  const DataKey* find(std::string_view name, std::uint32_t epoch) const;

  // A new key for the name, one epoch past the newest (the first is epoch 1). The answer is
  // the new epoch.
  Result<std::uint32_t> rotate(dannan::crypto::Entropy& entropy, std::string_view name);

  // A key made elsewhere: another node's, delivered when this one joins.
  Status add(DataKey key);

  // The same data keys under a new master key: rotating this node's master key, or moving
  // it from a passphrase to a credential. Nothing is re-sealed but this file.
  Status rekey(const crypto::AtRest& crypto, KeyringHeader header, std::span<const unsigned char> master_key);

 private:
  static Result<SecureBuffer> _derive_kek(const crypto::AtRest& crypto, const KeyringHeader& header, std::span<const unsigned char> master_key);
  static Status _check(const KeyringHeader& header);

  KeyringHeader _header;
  SecureBuffer _kek;
  std::vector<DataKey> _keys;
};

}  // namespace lugh::keys
