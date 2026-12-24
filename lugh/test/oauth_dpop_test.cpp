//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "dannan/test/fixtures/stepped_time.h"
#include "lugh/oauth/dpop.h"
#include "lugh/test/fixtures/dpop_proofs.h"

using namespace lugh::oauth;
using lugh::Fault;

namespace {

constexpr std::uint64_t kNow = 1792281600;
constexpr const char* kUrl = "https://id.example.com/oauth2/token";

struct Checking {
  dannan::test::SteppedTime time;
  dannan::test::SteppedWall wall{kNow * 1000};
  DpopChecker checker{time, wall, verifiers()};
};

// With the real verifiers, as every proof here is read.
auto parse_proof(std::string_view text) { return lugh::oauth::parse_proof(verifiers(), text); }

}  // namespace

// RFC 9449 section 6.1's key and the jkt it gives.
TEST(Dpop, ThumbprintIsRfc7638) {
  const auto key = lugh::client::from_jwk(
      boost::json::parse(R"({"kty":"EC","crv":"P-256","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs","y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"})")
          .as_object());
  ASSERT_TRUE(key);
  EXPECT_EQ(jwk_thumbprint(*key), "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
}

// RFC 9964 appendix A.1: the ML-DSA-65 key of a seed of zeros, whose kid is its thumbprint.
TEST(Dpop, ThumbprintOfAnAkpKeyIsRfc9964s) {
  const auto& signer = signers().ml_dsa_65;
  const std::vector<unsigned char> seed(32, 0);
  const auto key = signer.derive(dannan::crypto::Secret(seed));
  EXPECT_EQ(jwk_thumbprint({"", lugh::client::SigningAlgorithm::ml_dsa_65, signer.public_key(key)}), "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM");
}

TEST(Dpop, AProofOfEachAlgorithm) {
  for (const auto algorithm : {lugh::client::SigningAlgorithm::es256, lugh::client::SigningAlgorithm::ed25519, lugh::client::SigningAlgorithm::ml_dsa_65}) {
    DpopClient client(algorithm);
    const auto proof = parse_proof(client.proof("POST", kUrl, kNow));
    ASSERT_TRUE(proof);
    EXPECT_EQ(proof->htm, "POST");
    EXPECT_EQ(proof->htu, kUrl);
    EXPECT_EQ(proof->jkt, jwk_thumbprint({"", algorithm, client.key.public_key()}));
  }
}

TEST(Dpop, ProofsLughRefuses) {
  DpopClient client;
  const auto with_d = [&] {
    auto jwk = client.jwk();
    jwk["d"] = "private";
    return jwk;
  }();
  for (const auto& header : {boost::json::object{{"typ", "JWT"}}, boost::json::object{{"kid", "k1"}}, boost::json::object{{"alg", "EdDSA"}},
                             boost::json::object{{"alg", "none"}}, boost::json::object{{"jwk", with_d}}, boost::json::object{{"jwk", "a key"}}}) {
    EXPECT_FALSE(parse_proof(client.proof("POST", kUrl, kNow, std::nullopt, header))) << boost::json::serialize(header);
  }
  for (const auto& claims : {boost::json::object{{"jti", ""}}, boost::json::object{{"iat", "now"}}, boost::json::object{{"htm", 7}}}) {
    EXPECT_FALSE(parse_proof(client.proof("POST", kUrl, kNow, std::nullopt, {}, claims))) << boost::json::serialize(claims);
  }
  // Signed by one key, carrying another.
  DpopClient other;
  EXPECT_FALSE(parse_proof(client.proof("POST", kUrl, kNow, std::nullopt, boost::json::object{{"jwk", other.jwk()}})));
  EXPECT_FALSE(parse_proof("a.b.c"));
}

TEST(Dpop, TheCheckerHoldsAProofToItsRequest) {
  Checking checking;
  DpopClient client;
  EXPECT_TRUE(checking.checker.check(client.proof("POST", kUrl, kNow), "POST", kUrl).ok());
  EXPECT_EQ(checking.checker.check(client.proof("GET", kUrl, kNow), "POST", kUrl).fault, Fault::invalid);
  EXPECT_EQ(checking.checker.check(client.proof("POST", "https://id.example.com/other", kNow), "POST", kUrl).fault, Fault::invalid);
  EXPECT_EQ(checking.checker.check(client.proof("POST", kUrl, kNow - 301), "POST", kUrl).fault, Fault::invalid);
  EXPECT_EQ(checking.checker.check(client.proof("POST", kUrl, kNow + 301), "POST", kUrl).fault, Fault::invalid);
  EXPECT_TRUE(checking.checker.check(client.proof("POST", kUrl, kNow - 299), "POST", kUrl).ok());

  // Used once.
  const auto once = client.proof("POST", kUrl, kNow);
  EXPECT_TRUE(checking.checker.check(once, "POST", kUrl).ok());
  EXPECT_EQ(checking.checker.check(once, "POST", kUrl).fault, Fault::invalid);

  // For an access token, its hash.
  EXPECT_TRUE(checking.checker.check(client.proof("GET", kUrl, kNow, "the.token.itself"), "GET", kUrl, "the.token.itself").ok());
  EXPECT_EQ(checking.checker.check(client.proof("GET", kUrl, kNow, "another.token.here"), "GET", kUrl, "the.token.itself").fault, Fault::invalid);
  EXPECT_EQ(checking.checker.check(client.proof("GET", kUrl, kNow), "GET", kUrl, "the.token.itself").fault, Fault::invalid);
}

// RFC 9449 section 4.2: a proof is three base64url parts, a JSON header and claims, and a 64-byte
// signature; anything else is no proof.
TEST(Dpop, WhatIsNoProofAtAll) {
  DpopClient client;
  const auto good = client.proof("POST", kUrl, kNow);
  ASSERT_TRUE(parse_proof(good));
  EXPECT_FALSE(parse_proof(std::string(64 * 1024, 'a'))) << "too long";
  EXPECT_FALSE(parse_proof("nodots"));
  EXPECT_FALSE(parse_proof("one.dot"));
  EXPECT_FALSE(parse_proof(good + ".more"));
  const auto first = good.find('.');
  const auto second = good.find('.', first + 1);
  EXPECT_FALSE(parse_proof("W10" + good.substr(first))) << "a header that is an array";
  EXPECT_FALSE(parse_proof(good.substr(0, first) + ".!!" + good.substr(second))) << "claims that are not base64url";
  EXPECT_FALSE(parse_proof(good.substr(0, second) + ".AAAA")) << "a signature of the wrong size";
  for (const auto& claims : {boost::json::object{{"iat", -1}}, boost::json::object{{"jti", std::string(257, 'j')}}}) {
    EXPECT_FALSE(parse_proof(client.proof("POST", kUrl, kNow, std::nullopt, {}, claims))) << boost::json::serialize(claims);
  }
}

// The checker: a proof for another method is not this request's.
TEST(Dpop, AProofForAnotherMethod) {
  Checking checking;
  DpopClient client;
  EXPECT_EQ(checking.checker.check(client.proof("GET", kUrl, kNow), "POST", kUrl, std::nullopt).fault, Fault::invalid);
}

// A header that is not JSON, a signature that is not base64url, an htu or a jti that is no
// string: each is no proof, and the checker says so.
TEST(Dpop, PartsThatAreNotWhatTheyClaim) {
  DpopClient client;
  const auto good = client.proof("POST", kUrl, kNow);
  const auto first = good.find('.');
  const auto second = good.find('.', first + 1);
  EXPECT_FALSE(parse_proof("ew" + good.substr(first))) << "a header that is not JSON";
  EXPECT_FALSE(parse_proof(good.substr(0, second) + ".!!")) << "a signature that is not base64url";
  for (const auto& claims : {boost::json::object{{"htu", 7}}, boost::json::object{{"jti", 7}}}) {
    EXPECT_FALSE(parse_proof(client.proof("POST", kUrl, kNow, std::nullopt, {}, claims))) << boost::json::serialize(claims);
  }
  Checking checking;
  EXPECT_EQ(checking.checker.check("not.a.proof", "POST", kUrl).fault, Fault::invalid);
}
