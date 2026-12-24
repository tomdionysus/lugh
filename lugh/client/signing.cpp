//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/client/signing.h"

#include <initializer_list>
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
    case dannan::crypto::algorithm::ml_dsa_65:
      return SigningAlgorithm::ml_dsa_65;
    default:
      throw std::invalid_argument("tokens are signed with ML-DSA-65, ES256 or EdDSA, not with this signer's algorithm");
  }
}

}  // namespace

const char* algorithm_name(SigningAlgorithm algorithm) noexcept {
  switch (algorithm) {
    case SigningAlgorithm::es256:
      return "ES256";
    case SigningAlgorithm::ed25519:
      return "EdDSA";
    case SigningAlgorithm::ml_dsa_65:
      return "ML-DSA-65";
  }
  return "";
}

std::optional<SigningAlgorithm> algorithm_named(std::string_view name) noexcept {
  for (const auto algorithm : {SigningAlgorithm::es256, SigningAlgorithm::ed25519, SigningAlgorithm::ml_dsa_65}) {
    if (name == algorithm_name(algorithm)) return algorithm;
  }
  return std::nullopt;
}

std::size_t signature_bytes(SigningAlgorithm algorithm) noexcept { return algorithm == SigningAlgorithm::ml_dsa_65 ? 3309 : 64; }

const dannan::crypto::Signer& Signers::of(SigningAlgorithm algorithm) const noexcept {
  switch (algorithm) {
    case SigningAlgorithm::es256:
      return es256;
    case SigningAlgorithm::ed25519:
      return ed25519;
    case SigningAlgorithm::ml_dsa_65:
      break;
  }
  return ml_dsa_65;
}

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
    case SigningAlgorithm::ml_dsa_65:
      return ml_dsa_65.verify(public_key, message, signature);
  }
  return false;
}

}  // namespace lugh::client
