//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// A relying party on the installed lugh-dev alone: a good token is taken, and one for another
// audience or past its lifetime is refused.

#include <cstdint>
#include <iostream>
#include <string>
#include <variant>

#include "dannan/contract/time_source.h"
#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "lugh/client/signing.h"
#include "lugh/client/testing.h"
#include "lugh/client/verifier.h"

namespace {

constexpr std::uint64_t kNow = 1'800'000'000;
constexpr const char* kIssuer = "https://login.example.com";

struct SetClock final : dannan::contract::WallClock {
  std::uint64_t seconds = kNow;
  std::uint64_t unix_ms() const noexcept override { return seconds * 1000; }
};

}  // namespace

int main() {
  dannan::crypto::openssl::SystemEntropy entropy;
  const dannan::crypto::openssl::EvpSigner signer(dannan::crypto::algorithm::es256, entropy);
  const dannan::crypto::openssl::EvpVerifier check_es256(dannan::crypto::algorithm::es256);
  const dannan::crypto::openssl::EvpVerifier check_ed25519(dannan::crypto::algorithm::ed25519);
  const dannan::crypto::openssl::EvpVerifier check_ml_dsa_65(dannan::crypto::algorithm::ml_dsa_65);
  const lugh::client::Verifiers verifiers{check_es256, check_ed25519, check_ml_dsa_65};
  const auto key = lugh::client::SigningKey::generate(signer);
  SetClock clock;
  lugh::client::Verifier verifier({kIssuer}, clock, verifiers);
  if (verifier.set_keys(kIssuer, lugh::client::testing::jwks(key, "k1")) != 1) {
    std::cerr << "relying_party: the issuer's key was not taken\n";
    return 1;
  }

  const auto token = lugh::client::testing::sign_access_token(
      key, "k1", {{"iss", kIssuer}, {"sub", "u1"}, {"aud", "my-api"}, {"client_id", "app1"}, {"iat", kNow}, {"exp", kNow + 300}, {"jti", "j1"}});
  const auto good = verifier.verify_access(token, "my-api");
  if (const auto* why = std::get_if<std::string>(&good)) {
    std::cerr << "relying_party: a good token was refused: " << *why << "\n";
    return 1;
  }
  if (!std::holds_alternative<std::string>(verifier.verify_access(token, "another-api"))) {
    std::cerr << "relying_party: a token for another audience was taken\n";
    return 1;
  }
  clock.seconds = kNow + 3600;
  if (!std::holds_alternative<std::string>(verifier.verify_access(token, "my-api"))) {
    std::cerr << "relying_party: an expired token was taken\n";
    return 1;
  }
  std::cout << "relying_party: ok\n";
  return 0;
}
