//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/signing.h"

#include <stdexcept>
#include <utility>

namespace lugh::client {

namespace {

SigningAlgorithm algorithm_of(const dannan::crypto::Signer& signer) {
  switch (signer.id()) {
    case dannan::crypto::algorithm::es256:
      return SigningAlgorithm::es256;
    case dannan::crypto::algorithm::ed25519:
      return SigningAlgorithm::ed25519;
    default:
      throw std::invalid_argument("tokens are signed with ES256 or EdDSA, not with this signer's algorithm");
  }
}

}  // namespace

const char* algorithm_name(SigningAlgorithm algorithm) noexcept { return algorithm == SigningAlgorithm::es256 ? "ES256" : "EdDSA"; }

SigningKey::SigningKey(const dannan::crypto::Signer& signer, dannan::crypto::Secret key)
    : _algorithm(algorithm_of(signer)),
      _signer(&signer),
      _private(std::make_shared<const dannan::crypto::Secret>(std::move(key))),
      _public(signer.public_key(*_private)) {}

SigningKey SigningKey::generate(const dannan::crypto::Signer& signer) { return SigningKey(signer, signer.generate()); }

SigningKey SigningKey::from_pkcs8(const dannan::crypto::Signer& signer, std::span<const unsigned char> der) {
  return SigningKey(signer, dannan::crypto::Secret(der));
}

bool Verifiers::verify(SigningAlgorithm algorithm, std::span<const unsigned char> public_key, std::span<const unsigned char> message,
                       std::span<const unsigned char> signature) const noexcept {
  switch (algorithm) {
    case SigningAlgorithm::es256:
      return es256.verify(public_key, message, signature);
    case SigningAlgorithm::ed25519:
      return ed25519.verify(public_key, message, signature);
  }
  return false;
}

}  // namespace lugh::client
