//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/tokens/signing_keys.h"

using lugh::Outcome;
using lugh::Status;
using namespace lugh::client;
using namespace lugh::tokens;
using std::chrono::hours;

namespace {

class SigningKeysTest : public ::testing::Test {
 protected:
  std::shared_ptr<SigningKeys> opened() {
    auto keys = std::make_shared<SigningKeys>(rig.store, rig.wall, password_ports().entropy, signers(), rig.audit, SigningKeys::Settings{});
    const auto status = wait_for<Status>([&](lugh::Executor executor, auto done) { keys->open(kTestDeadline, executor, done); });
    EXPECT_TRUE(status.ok) << status.error;
    return keys;
  }

  Outcome<KeyInfo> rotate(const std::shared_ptr<SigningKeys>& keys, SigningAlgorithm algorithm) {
    return wait_for<Outcome<KeyInfo>>([&](lugh::Executor executor, auto done) { keys->rotate(rig.admin, algorithm, kTestDeadline, executor, done); });
  }

  // Whether a token `keys` signs now verifies against what `keys` publishes now.
  static bool signs_and_verifies(const SigningKeys& keys, SigningAlgorithm algorithm) {
    const auto signer = keys.signer(algorithm);
    if (!signer) return false;
    const auto jws = jws_parse(jws_sign(*signer->key, signer->kid, "at+jwt", boost::json::object{{"sub", "u"}}));
    return jws && jws_verify(verifiers(), *jws, keys.published());
  }

  AuthnRig rig;
};

}  // namespace

// A new cluster's first start makes a key of each algorithm, signing at once.
TEST_F(SigningKeysTest, TheFirstStartMakesAKeyOfEach) {
  const auto keys = opened();
  ASSERT_EQ(keys->keys().size(), 3u);
  EXPECT_TRUE(signs_and_verifies(*keys, SigningAlgorithm::es256));
  EXPECT_TRUE(signs_and_verifies(*keys, SigningAlgorithm::ed25519));
  EXPECT_TRUE(signs_and_verifies(*keys, SigningAlgorithm::ml_dsa_65));
  const auto jwks = keys->jwks();
  ASSERT_EQ(jwks.at("keys").as_array().size(), 3u);
  for (const auto& jwk : jwks.at("keys").as_array()) {
    EXPECT_FALSE(jwk.as_object().contains("d"));
    EXPECT_FALSE(jwk.as_object().contains("priv"));
  }
  EXPECT_TRUE(rig.audited("key.create"));
}

// A directory from before ML-DSA-65 gets its key at the first start after: the keys it had stay
// and sign as they did.
TEST_F(SigningKeysTest, AnUpgradeAddsTheAlgorithmThereWasNoKeyOf) {
  std::string es256;
  {
    const auto before = opened();
    es256 = before->signer(SigningAlgorithm::es256)->kid;
    ASSERT_TRUE(rig.store->remove_now(SigningKeys::kTable, before->signer(SigningAlgorithm::ml_dsa_65)->kid).ok());
  }
  const auto after = opened();
  EXPECT_EQ(after->keys().size(), 3u);
  EXPECT_EQ(after->signer(SigningAlgorithm::es256)->kid, es256);
  EXPECT_TRUE(signs_and_verifies(*after, SigningAlgorithm::ml_dsa_65));
}

// The keys are the store's: a restart signs with the same ones and makes no more.
TEST_F(SigningKeysTest, AStartReadsTheKeysThereAre) {
  const auto first = opened();
  const auto kid = first->signer(SigningAlgorithm::es256)->kid;
  const auto token = jws_sign(*first->signer(SigningAlgorithm::es256)->key, kid, "at+jwt", boost::json::object{{"sub", "u"}});

  const auto again = opened();
  EXPECT_EQ(again->keys().size(), 3u);
  EXPECT_EQ(again->signer(SigningAlgorithm::es256)->kid, kid);
  EXPECT_TRUE(jws_verify(verifiers(), *jws_parse(token), again->published()));
}

// A new key is published before it signs, and the old one stays published until every token
// it signed has expired (docs/architecture.md: "announced in JWKS before any token is signed
// with them").
TEST_F(SigningKeysTest, RotationPublishesFirstAndRetiresLater) {
  const auto keys = opened();
  const auto old_kid = keys->signer(SigningAlgorithm::es256)->kid;
  const auto old_token = jws_sign(*keys->signer(SigningAlgorithm::es256)->key, old_kid, "at+jwt", boost::json::object{{"sub", "u"}});

  const auto made = rotate(keys, SigningAlgorithm::es256);
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_TRUE(rig.audited("key.rotate"));
  // Published, not yet signing.
  EXPECT_EQ(keys->published().size(), 4u);
  EXPECT_EQ(keys->signer(SigningAlgorithm::es256)->kid, old_kid);

  rig.advance(hours(1));
  EXPECT_EQ(keys->signer(SigningAlgorithm::es256)->kid, made.value.kid);
  EXPECT_TRUE(signs_and_verifies(*keys, SigningAlgorithm::es256));
  EXPECT_TRUE(jws_verify(verifiers(), *jws_parse(old_token), keys->published()));

  rig.advance(hours(2));
  EXPECT_EQ(keys->published().size(), 3u);
  EXPECT_FALSE(jws_verify(verifiers(), *jws_parse(old_token), keys->published()));
  // Retired, not deleted.
  EXPECT_EQ(keys->keys().size(), 4u);
  // And a restart agrees.
  const auto again = opened();
  EXPECT_EQ(again->signer(SigningAlgorithm::es256)->kid, made.value.kid);
  EXPECT_EQ(again->published().size(), 3u);
  // The other algorithm was not touched.
  EXPECT_TRUE(signs_and_verifies(*keys, SigningAlgorithm::ed25519));
}

TEST_F(SigningKeysTest, RotationIsDueAfterNinetyDays) {
  const auto keys = opened();
  const auto due = [&] { return wait_for<Status>([&](lugh::Executor executor, auto done) { keys->rotate_due(kTestDeadline, executor, done); }); };
  ASSERT_TRUE(due().ok);
  EXPECT_EQ(keys->keys().size(), 3u);

  rig.advance(hours(24 * 90));
  ASSERT_TRUE(due().ok);
  EXPECT_EQ(keys->keys().size(), 6u);
  // Not again while the new ones wait to sign.
  ASSERT_TRUE(due().ok);
  EXPECT_EQ(keys->keys().size(), 6u);
}

TEST(SigningKeyRecord, RoundTripsAndRefusesWhatEncodingWouldNotMake) {
  std::vector<unsigned char> bytes;
  for (const auto of : {SigningAlgorithm::ed25519, SigningAlgorithm::ml_dsa_65}) {
    SigningKeys::Record record;
    record.algorithm = of;
    const auto key = SigningKey::generate(signers().of(of));
    const auto& pkcs8 = key.to_pkcs8();
    record.pkcs8 = lugh::SecureBuffer(pkcs8.reveal().begin(), pkcs8.reveal().end());
    record.created = 1;
    record.active_from = 2;
    record.retired_at = 3;
    const auto encoded = SigningKeys::encode(record);
    bytes.assign(encoded.begin(), encoded.end());
    const auto back = SigningKeys::decode(bytes);
    ASSERT_TRUE(back);
    EXPECT_EQ(back->algorithm, of);
    EXPECT_EQ(back->pkcs8, record.pkcs8);
    EXPECT_EQ(back->retired_at, 3u);
  }

  auto longer = bytes;
  longer.push_back(0);
  EXPECT_FALSE(SigningKeys::decode(longer));
  auto algorithm = bytes;
  algorithm[1] = 7;
  EXPECT_FALSE(SigningKeys::decode(algorithm));
}

// The store failing at each step: an open that cannot read or make its keys fails, and a
// rotation whose new key or whose retirement of the old cannot be written says which.
TEST_F(SigningKeysTest, WhenTheStoreCannotAnswer) {
  using lugh::store::StoreError;
  const auto opening = [&] {
    auto keys = std::make_shared<SigningKeys>(rig.store, rig.wall, password_ports().entropy, signers(), rig.audit, SigningKeys::Settings{});
    return wait_for<Status>([&](lugh::Executor executor, auto done) { keys->open(kTestDeadline, executor, done); });
  };
  rig.store->fail_reads(SigningKeys::kTable);
  EXPECT_FALSE(opening().ok);
  rig.store->fail_writes(SigningKeys::kTable, StoreError::failed);
  EXPECT_FALSE(opening().ok) << "the first key could not be saved";

  const auto keys = opened();
  rig.store->fail_writes(SigningKeys::kTable, StoreError::failed);
  EXPECT_EQ(rotate(keys, SigningAlgorithm::es256).fault, lugh::Fault::failed);
  // The new key written, the old one's retirement not (its record moved on meanwhile): said so,
  // naming both, and the old key still signs.
  const auto signer = keys->signer(SigningAlgorithm::es256);
  ASSERT_TRUE(signer);
  const auto old = rig.store->get_now(SigningKeys::kTable, signer->kid);
  ASSERT_TRUE(old);
  ASSERT_TRUE(rig.store->put_now(SigningKeys::kTable, signer->kid, old->value).ok());
  const auto made = rotate(keys, SigningAlgorithm::es256);
  EXPECT_EQ(made.fault, lugh::Fault::failed);
  EXPECT_NE(made.message.find("could not be marked retired"), std::string::npos) << made.message;
  EXPECT_TRUE(signs_and_verifies(*keys, SigningAlgorithm::es256));
}

// A stored key that does not decode, is not the algorithm it says, or is no key at all stops the
// open: a node does not sign with keys it cannot account for.
TEST_F(SigningKeysTest, AStoredKeyThatCannotBeReadStopsTheOpen) {
  const auto keys = opened();
  const auto stored = rig.store->list_now(SigningKeys::kTable);
  ASSERT_FALSE(stored.empty());
  auto record = SigningKeys::decode(stored[0].value);
  ASSERT_TRUE(record);
  const auto opening = [&] {
    auto again = std::make_shared<SigningKeys>(rig.store, rig.wall, password_ports().entropy, signers(), rig.audit, SigningKeys::Settings{});
    return wait_for<Status>([&](lugh::Executor executor, auto done) { again->open(kTestDeadline, executor, done); });
  };

  ASSERT_TRUE(rig.store->put_now(SigningKeys::kTable, "garbled", std::vector<unsigned char>{9}).ok());
  EXPECT_FALSE(opening().ok);
  ASSERT_TRUE(rig.store->remove_now(SigningKeys::kTable, "garbled").ok());

  auto mislabelled = *record;
  mislabelled.algorithm = mislabelled.algorithm == SigningAlgorithm::es256 ? SigningAlgorithm::ed25519 : SigningAlgorithm::es256;
  ASSERT_TRUE(rig.store->put_now(SigningKeys::kTable, "mislabelled", SigningKeys::encode(mislabelled)).ok());
  const auto refused = opening();
  EXPECT_FALSE(refused.ok);
  EXPECT_NE(refused.error.find("cannot be read"), std::string::npos) << refused.error;
  ASSERT_TRUE(rig.store->remove_now(SigningKeys::kTable, "mislabelled").ok());

  auto no_key = *record;
  no_key.pkcs8 = lugh::SecureBuffer{1, 2, 3};
  ASSERT_TRUE(rig.store->put_now(SigningKeys::kTable, "no-key", SigningKeys::encode(no_key)).ok());
  EXPECT_NE(opening().error.find("cannot be read"), std::string::npos);
  ASSERT_TRUE(rig.store->remove_now(SigningKeys::kTable, "no-key").ok());

  // The record: its format, and an algorithm beyond those there are.
  auto bytes = SigningKeys::encode(*record);
  bytes[0] = 9;
  EXPECT_FALSE(SigningKeys::decode(bytes));
  bytes = SigningKeys::encode(*record);
  bytes[1] = 9;
  EXPECT_FALSE(SigningKeys::decode(bytes));
}
