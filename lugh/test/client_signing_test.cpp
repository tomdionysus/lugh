//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>
#include <vector>

#include "dannan/crypto/algorithm.h"
#include "dannan/crypto/openssl/adapters.h"
#include "lugh/client/signing.h"
#include "lugh/test/fixtures/password_ports.h"

using lugh::client::SigningAlgorithm;
using lugh::client::SigningKey;

namespace {

constexpr SigningAlgorithm kBoth[] = {SigningAlgorithm::es256, SigningAlgorithm::ed25519};

SigningAlgorithm other_than(SigningAlgorithm algorithm) { return algorithm == SigningAlgorithm::es256 ? SigningAlgorithm::ed25519 : SigningAlgorithm::es256; }

const std::vector<unsigned char> kMessage{'h', 'e', 'l', 'l', 'o'};

}  // namespace

// The number is stored with each signing key: a change would read a stored key as the other's.
TEST(ClientSigning, TheStoredNumbersAndJosesNamesNeverChange) {
  EXPECT_EQ(static_cast<int>(SigningAlgorithm::es256), 0);
  EXPECT_EQ(static_cast<int>(SigningAlgorithm::ed25519), 1);
  EXPECT_STREQ(lugh::client::algorithm_name(SigningAlgorithm::es256), "ES256");
  EXPECT_STREQ(lugh::client::algorithm_name(SigningAlgorithm::ed25519), "EdDSA");
}

TEST(ClientSigning, AKeyIsItsSignersAlgorithmsAndSurvivesItsPkcs8) {
  for (const auto algorithm : kBoth) {
    SCOPED_TRACE(lugh::client::algorithm_name(algorithm));
    const auto key = SigningKey::generate(signers().of(algorithm));
    EXPECT_EQ(key.algorithm(), algorithm);
    const auto again = SigningKey::from_pkcs8(signers().of(algorithm), key.to_pkcs8().reveal());
    EXPECT_EQ(again.algorithm(), algorithm);
    EXPECT_EQ(again.public_key(), key.public_key());

    // RFC 7518 section 3.4 and RFC 8032 section 5.1.6: 64 bytes for both, never DER.
    const auto signature = again.sign(kMessage);
    EXPECT_EQ(signature.size(), 64u);
    EXPECT_TRUE(verifiers().verify(algorithm, key.public_key(), kMessage, signature));
  }
}

TEST(ClientSigning, AKeyOfAnotherAlgorithmIsRefused) {
  for (const auto algorithm : kBoth) {
    SCOPED_TRACE(lugh::client::algorithm_name(algorithm));
    const auto key = SigningKey::generate(signers().of(algorithm));
    EXPECT_THROW(SigningKey::from_pkcs8(signers().of(other_than(algorithm)), key.to_pkcs8().reveal()), std::invalid_argument);
    const std::vector<unsigned char> no_key{0x30, 0x00};
    EXPECT_THROW(SigningKey::from_pkcs8(signers().of(algorithm), no_key), std::invalid_argument);
  }
}

// A signer wired by mistake to an algorithm Lugh has no JOSE name for makes no key.
TEST(ClientSigning, ASignerOfAnAlgorithmLughDoesNotNameIsRefused) {
  const dannan::crypto::openssl::EvpSigner post_quantum(dannan::crypto::algorithm::ml_dsa_65, password_ports().entropy);
  EXPECT_THROW(SigningKey::generate(post_quantum), std::invalid_argument);
}

// The algorithm is the caller's, from the key it trusts, never the signature's own claim.
TEST(ClientSigning, ASignatureIsCheckedByTheNamedAlgorithmOnly) {
  for (const auto algorithm : kBoth) {
    SCOPED_TRACE(lugh::client::algorithm_name(algorithm));
    const auto key = SigningKey::generate(signers().of(algorithm));
    auto signature = key.sign(kMessage);
    EXPECT_FALSE(verifiers().verify(other_than(algorithm), key.public_key(), kMessage, signature));
    EXPECT_FALSE(verifiers().verify(algorithm, SigningKey::generate(signers().of(algorithm)).public_key(), kMessage, signature));
    EXPECT_FALSE(verifiers().verify(algorithm, {}, kMessage, signature));
    EXPECT_FALSE(verifiers().verify(algorithm, key.public_key(), kMessage, {}));
    signature.back() ^= 1;
    EXPECT_FALSE(verifiers().verify(algorithm, key.public_key(), kMessage, signature));
  }
}
