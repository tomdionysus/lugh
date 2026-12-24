//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

#include "dannan/crypto/ports.h"

// The signatures of tokens, client assertions and DPoP proofs, over Dannan's Signer and Verifier
// ports: the program's root names the algorithms' implementations, and nothing here makes one.
namespace lugh::client {

// What Lugh signs with and checks. The values are stored with the signing keys: never renumber.
enum class SigningAlgorithm : std::uint8_t { es256 = 0, ed25519 = 1, ml_dsa_65 = 2 };

// JOSE's names (RFC 7518, RFC 8037, RFC 9964): "ES256", "EdDSA", "ML-DSA-65".
const char* algorithm_name(SigningAlgorithm algorithm) noexcept;
// The algorithm JOSE calls `name`; nothing for any other.
std::optional<SigningAlgorithm> algorithm_named(std::string_view name) noexcept;
// How long a signature of it is, in bytes, in JOSE's form.
std::size_t signature_bytes(SigningAlgorithm algorithm) noexcept;

// A private signing key and the port that uses it, which outlives it. Immutable; copies share the
// key; signing is thread-safe.
class SigningKey {
 public:
  // A new key of the signer's algorithm. Throws std::invalid_argument for a signer of an algorithm
  // that is not one of SigningAlgorithm's.
  static SigningKey generate(const dannan::crypto::Signer& signer);
  // From PKCS#8 (DER). Throws std::invalid_argument for a key that is not the signer's algorithm's.
  static SigningKey from_pkcs8(const dannan::crypto::Signer& signer, std::span<const unsigned char> der);

  SigningAlgorithm algorithm() const noexcept { return _algorithm; }
  // PKCS#8 (DER), in secure memory.
  const dannan::crypto::Secret& to_pkcs8() const noexcept { return *_private; }
  // SubjectPublicKeyInfo (DER).
  const dannan::crypto::Bytes& public_key() const noexcept { return _public; }
  // In JOSE's form: signature_bytes() long, for ES256 r then s.
  dannan::crypto::Bytes sign(std::span<const unsigned char> message) const { return _signer->sign(*_private, message); }

 private:
  SigningKey(const dannan::crypto::Signer& signer, dannan::crypto::Secret key);

  SigningAlgorithm _algorithm;
  const dannan::crypto::Signer* _signer;
  std::shared_ptr<const dannan::crypto::Secret> _private;
  dannan::crypto::Bytes _public;
};

// The signer of each algorithm, from the root, which keeps them alive.
struct Signers {
  const dannan::crypto::Signer& es256;
  const dannan::crypto::Signer& ed25519;
  const dannan::crypto::Signer& ml_dsa_65;

  const dannan::crypto::Signer& of(SigningAlgorithm algorithm) const noexcept;
};

// The verifier of each algorithm, from the root, which keeps them alive.
struct Verifiers {
  const dannan::crypto::Verifier& es256;
  const dannan::crypto::Verifier& ed25519;
  const dannan::crypto::Verifier& ml_dsa_65;

  // Whether `signature` is `algorithm`'s of `message` under the SubjectPublicKeyInfo `public_key`.
  // Malformed input is false.
  bool verify(SigningAlgorithm algorithm, std::span<const unsigned char> public_key, std::span<const unsigned char> message,
              std::span<const unsigned char> signature) const noexcept;
};

}  // namespace lugh::client
