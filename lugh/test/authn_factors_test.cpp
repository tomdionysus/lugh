//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <set>

#include "lugh/authn/factors.h"
#include "lugh/authn/totp.h"
#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/test/fixtures/soft_authenticator.h"

using lugh::Fault;
using lugh::Secret;
using namespace lugh::authn;

namespace {

class FactorsTest : public ::testing::Test {
 protected:
  void SetUp() override { alice = rig.person("alice"); }

  // A confirmed TOTP factor: its setup.
  TotpSetup confirmed_totp() {
    auto setup = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>(
        [&](lugh::Executor executor, auto done) { factors->totp_begin(rig.admin, alice.id, "Lugh", "alice", kTestDeadline, executor, done); });
    EXPECT_TRUE(setup.ok()) << setup.message;
    EXPECT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                  factors->totp_confirm(rig.admin, alice.id, setup.value.factor_id, rig.code_for(setup.value.secret), kTestDeadline, executor, done);
                }).ok());
    rig.advance(std::chrono::seconds(30));
    return std::move(setup.value);
  }

  AuthnRig rig;
  std::shared_ptr<Factors>& factors = rig.factors;
  lugh::directory::User alice;
};

}  // namespace

TEST_F(FactorsTest, ATotpSecretCountsOnlyOnceConfirmed) {
  auto setup = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>(
      [&](lugh::Executor executor, auto done) { factors->totp_begin(rig.admin, alice.id, "Lugh", "alice", kTestDeadline, executor, done); });
  ASSERT_TRUE(setup.ok());
  EXPECT_EQ(setup.value.secret.size(), 32u);
  EXPECT_EQ(lugh::secret_text(setup.value.uri).rfind("otpauth://totp/Lugh:alice?secret=", 0), 0u);
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));
  ASSERT_EQ(read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
              factors->list(alice.id, kTestDeadline, executor, done);
            }).size(),
            1u);
  EXPECT_FALSE(
      read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) { factors->list(alice.id, kTestDeadline, executor, done); })[0]
          .confirmed);

  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_confirm(rig.admin, alice.id, setup.value.factor_id, "000000", kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));

  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->totp_confirm(rig.admin, alice.id, setup.value.factor_id, rig.code_for(setup.value.secret), kTestDeadline, executor, done);
              }).ok());
  EXPECT_TRUE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_confirm(rig.admin, alice.id, setup.value.factor_id, rig.code_for(setup.value.secret), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_TRUE(rig.audited("factor.totp.begin"));
  EXPECT_TRUE(rig.audited("factor.totp.confirm"));
}

TEST_F(FactorsTest, BeginningAgainReplacesAnUnconfirmedSecret) {
  const auto first = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>([&](lugh::Executor executor, auto done) {
                       factors->totp_begin(rig.admin, alice.id, "Lugh", "alice", kTestDeadline, executor, done);
                     }).value;
  const auto second = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>([&](lugh::Executor executor, auto done) {
                        factors->totp_begin(rig.admin, alice.id, "Lugh", "alice", kTestDeadline, executor, done);
                      }).value;
  EXPECT_NE(first.factor_id, second.factor_id);
  ASSERT_EQ(read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
              factors->list(alice.id, kTestDeadline, executor, done);
            }).size(),
            1u);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_confirm(rig.admin, alice.id, first.factor_id, rig.code_for(first.secret), kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
}

TEST_F(FactorsTest, ACodeWorksOnce) {
  const auto setup = confirmed_totp();
  const auto code = rig.code_for(setup.secret);
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->totp_check(alice.id, code, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_check(alice.id, code, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);

  // Nor does the code before it, once a later one has been used.
  rig.advance(std::chrono::seconds(30));
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_check(alice.id, rig.code_for(setup.secret, -1), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->totp_check(alice.id, rig.code_for(setup.secret), kTestDeadline, executor, done);
              }).ok());
}

TEST_F(FactorsTest, TheUsedStepSurvivesARestart) {
  const auto setup = confirmed_totp();
  const auto code = rig.code_for(setup.secret);
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->totp_check(alice.id, code, kTestDeadline, executor, done);
              }).ok());
  auto again =
      std::make_shared<Factors>(rig.logger, rig.store, rig.uses, rig.wall, rig.audit, test_pool(), password_ports(), totp_crypto(), verifiers(), kTestArgon2);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              again->totp_check(alice.id, code, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
}

TEST_F(FactorsTest, ACodeIsOnlyForItsOwner) {
  const auto setup = confirmed_totp();
  const auto bob = rig.person("bob");
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_check(bob.id, rig.code_for(setup.secret), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_confirm(rig.admin, bob.id, setup.factor_id, rig.code_for(setup.secret), kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->remove(rig.admin, bob.id, setup.factor_id, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
}

// HMAC-SHA1 is taken only under its Relaxation: a line for each right code, and none for a wrong
// one, which let nobody in.
TEST_F(FactorsTest, EachRightCodeWarnsOfItsRelaxation) {
  const auto warned = [&] { return rig.logger->count(dannan::status::LogLevel::warn, "relaxation totp.sha1 used"); };
  const auto setup = confirmed_totp();
  EXPECT_EQ(warned(), 1u) << "the code that confirmed it";

  const auto code = rig.code_for(setup.secret);
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->totp_check(alice.id, code, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(warned(), 2u);

  ASSERT_FALSE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                 factors->totp_check(alice.id, code, kTestDeadline, executor, done);
               }).ok())
      << "used already";
  EXPECT_EQ(warned(), 2u);
}

// Refused by the operator, a right code is answered as a wrong one, for a factor enrolled before the
// setting and for one being enrolled now.
TEST_F(FactorsTest, WithTheRelaxationRefusedNoCodeIsRight) {
  const auto setup = confirmed_totp();
  const auto log = std::make_shared<RecordingSink>();
  auto strict =
      std::make_shared<Factors>(log, rig.store, rig.uses, rig.wall, rig.audit, test_pool(), password_ports(), totp_crypto(true), verifiers(), kTestArgon2);
  const auto check = [&](const std::shared_ptr<Factors>& in, const std::string& code) {
    return wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) { in->totp_check(alice.id, code, kTestDeadline, executor, done); });
  };
  const auto right = rig.code_for(setup.secret);
  const auto wrong = right == "000000" ? "000001" : "000000";
  const auto refused = check(strict, right);
  EXPECT_EQ(refused.fault, Fault::refused);
  EXPECT_EQ(refused.message, check(strict, wrong).message) << "the answer does not say the code was right";
  EXPECT_EQ(log->count(dannan::status::LogLevel::info, "relaxation totp.sha1 refused"), 1u);
  EXPECT_EQ(log->count(dannan::status::LogLevel::warn, "relaxation totp.sha1"), 0u);

  const auto bob = rig.person("bob");
  const auto begun = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>(
      [&](lugh::Executor executor, auto done) { strict->totp_begin(rig.admin, bob.id, "Lugh", "bob", kTestDeadline, executor, done); });
  ASSERT_TRUE(begun.ok()) << begun.message;
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              strict->totp_confirm(rig.admin, bob.id, begun.value.factor_id, rig.code_for(begun.value.secret), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { strict->has_second_factor(bob.id, kTestDeadline, executor, done); }));

  // The step was not spent by the refusal: with the setting taken back, the same code is good.
  EXPECT_TRUE(check(factors, right).ok());
}

TEST_F(FactorsTest, RecoveryCodes) {
  const auto codes = wait_for<lugh::Outcome<std::vector<lugh::Secret>>>(
      [&](lugh::Executor executor, auto done) { factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(codes.ok());
  ASSERT_EQ(codes.value.size(), Factors::kRecoveryCodes);

  std::set<std::string> distinct;
  for (const auto& code : codes.value) {
    // "abcd-efgh-ijkl-mnop"
    ASSERT_EQ(code.size(), 19u);
    EXPECT_EQ(lugh::secret_text(code)[4], '-');
    distinct.insert(std::string(lugh::secret_text(code)));
  }
  EXPECT_EQ(distinct.size(), Factors::kRecoveryCodes);
  // Codes stand in for a factor; they are not one.
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));

  const auto used = wait_for<lugh::Outcome<std::size_t>>(
      [&](lugh::Executor executor, auto done) { factors->recovery_use(alice.id, copy_of(codes.value[3]), kTestDeadline, executor, done); });
  ASSERT_TRUE(used.ok());
  EXPECT_EQ(used.value, 9u);
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, copy_of(codes.value[3]), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);

  // As typed: upper case, no dashes, spaces.
  std::string typed;
  for (const char c : lugh::secret_text(codes.value[4])) {
    if (c != '-') typed.push_back(static_cast<char>(std::toupper(c)));
  }
  typed.insert(8, " ");
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, lugh::text_secret(typed), kTestDeadline, executor, done);
            }).value,
            8u);
  EXPECT_EQ(
      read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) { factors->list(alice.id, kTestDeadline, executor, done); })
          .at(0)
          .remaining,
      8u);
}

TEST_F(FactorsTest, AWrongRecoveryCodeIsRefused) {
  const auto codes = wait_for<lugh::Outcome<std::vector<lugh::Secret>>>([&](lugh::Executor executor, auto done) {
                       factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done);
                     }).value;
  // The right slot, the wrong rest.
  std::string wrong(lugh::secret_text(codes[0]));
  wrong.back() = wrong.back() == 'a' ? 'b' : 'a';
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, lugh::text_secret(wrong), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, lugh::text_secret("not a code"), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, lugh::text_secret(""), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_EQ(
      read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) { factors->list(alice.id, kTestDeadline, executor, done); })
          .at(0)
          .remaining,
      10u);
}

TEST_F(FactorsTest, NewRecoveryCodesReplaceTheOld) {
  const auto old = wait_for<lugh::Outcome<std::vector<lugh::Secret>>>([&](lugh::Executor executor, auto done) {
                     factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done);
                   }).value;
  const auto fresh = wait_for<lugh::Outcome<std::vector<lugh::Secret>>>([&](lugh::Executor executor, auto done) {
                       factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done);
                     }).value;
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, copy_of(old[0]), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_TRUE(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
                factors->recovery_use(alice.id, copy_of(fresh[0]), kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
              factors->list(alice.id, kTestDeadline, executor, done);
            }).size(),
            1u);
}

TEST_F(FactorsTest, TheStoredRecordsHoldNoCode) {
  const auto codes = wait_for<lugh::Outcome<std::vector<lugh::Secret>>>([&](lugh::Executor executor, auto done) {
                       factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done);
                     }).value;
  for (const auto& record : rig.store->list_now(Factors::kTable)) {
    const std::string value(record.value.begin(), record.value.end());
    for (const auto& code : codes) {
      std::string normal;
      for (const char c : lugh::secret_text(code)) {
        if (c != '-') normal.push_back(static_cast<char>(std::toupper(c)));
      }
      EXPECT_EQ(value.find(normal), std::string::npos);
    }
  }
}

TEST_F(FactorsTest, RemoveAndForget) {
  const auto setup = confirmed_totp();
  wait_for<lugh::Outcome<std::vector<lugh::Secret>>>(
      [&](lugh::Executor executor, auto done) { factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done); });
  ASSERT_EQ(read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
              factors->list(alice.id, kTestDeadline, executor, done);
            }).size(),
            2u);

  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->remove(rig.admin, alice.id, setup.factor_id, kTestDeadline, executor, done);
              }).ok());
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->remove(rig.admin, alice.id, setup.factor_id, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);

  confirmed_totp();
  ASSERT_TRUE(wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { factors->forget(rig.admin, alice.id, kTestDeadline, executor, done); }).ok);
  EXPECT_TRUE(read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
                factors->list(alice.id, kTestDeadline, executor, done);
              }).empty());
  EXPECT_TRUE(rig.audited("factor.reset"));
}

TEST_F(FactorsTest, RecordsRoundTripAndRefuseTheRest) {
  TotpRecord totp;
  totp.confirmed = true;
  totp.created = 7;
  totp.secret = lugh::SecureBuffer(20, 0x11);
  const auto encoded = encode(totp);
  const auto back = decode_totp(encoded);
  ASSERT_TRUE(back);
  EXPECT_TRUE(back->confirmed);
  EXPECT_EQ(back->secret, totp.secret);
  EXPECT_FALSE(decode_recovery(encoded));
  for (std::size_t length = 0; length < encoded.size(); ++length) EXPECT_FALSE(decode_totp(std::span(encoded).first(length))) << length;

  auto earlier = encoded;
  earlier[0] = 1;
  EXPECT_FALSE(decode_totp(earlier)) << "the format that kept the last step beside the secret";
  auto flagged = encoded;
  flagged[2] = 0x02;
  EXPECT_FALSE(decode_totp(flagged)) << "a flag beyond confirmed";
}

// WebAuthn credentials (TODO/2026-11-15-p11-webauthn.md, W3), with the software authenticator.
class WebAuthnFactorsTest : public FactorsTest {
 protected:
  static constexpr const char* kWebAuthnChallenge = "a challenge of 32 bytes, random!";

  static lugh::webauthn::Expected webauthn_expected() {
    lugh::webauthn::Expected out;
    out.rp_id = "localhost";
    out.origins = {"https://localhost"};
    out.challenge = kWebAuthnChallenge;
    out.user_verification = true;
    return out;
  }

  static lugh::Bytes bytes_of(const std::vector<std::uint8_t>& in) { return lugh::Bytes(in.begin(), in.end()); }

  lugh::Outcome<FactorInfo> register_with(const soft_authenticator::Authenticator& authenticator, const std::string& user_id, std::string name = "laptop") {
    const auto made = authenticator.create(kWebAuthnChallenge);
    return wait_for<lugh::Outcome<FactorInfo>>([&](lugh::Executor executor, auto done) {
      factors->webauthn_register(rig.admin, user_id, name, webauthn_expected(), bytes_of(made.client_data_json), bytes_of(made.attestation_object),
                                 kTestDeadline, executor, done);
    });
  }

  lugh::Outcome<lugh::webauthn::Asserted> assert_with(soft_authenticator::Authenticator& authenticator, const std::string& user_id) {
    const auto proof = authenticator.get(kWebAuthnChallenge);
    const std::string id(authenticator.credential_id().begin(), authenticator.credential_id().end());
    return wait_for<lugh::Outcome<lugh::webauthn::Asserted>>([&](lugh::Executor executor, auto done) {
      factors->webauthn_check(user_id, webauthn_expected(), id, bytes_of(proof.client_data_json), bytes_of(proof.authenticator_data), bytes_of(proof.signature),
                              kTestDeadline, executor, done);
    });
  }
};

TEST_F(WebAuthnFactorsTest, ARegisteredCredentialIsASecondFactor) {
  soft_authenticator::Authenticator authenticator;
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));
  const auto made = register_with(authenticator, alice.id);
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_EQ(made.value.kind, FactorKind::webauthn);
  EXPECT_EQ(made.value.name, "laptop");
  EXPECT_EQ(made.value.aaguid, "0102030405060708090a0b0c0d0e0f10");
  EXPECT_EQ(made.value.id.rfind(alice.id + "/webauthn/", 0), 0u);
  EXPECT_TRUE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));

  const auto ids =
      read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { factors->webauthn_credentials(alice.id, kTestDeadline, executor, done); });
  ASSERT_EQ(ids.size(), 1u);
  EXPECT_EQ(ids[0], std::string(authenticator.credential_id().begin(), authenticator.credential_id().end()));
  EXPECT_TRUE(rig.audited("factor.webauthn.register"));
}

TEST_F(WebAuthnFactorsTest, AnAssertionMovesTheCountAndTheLastUse) {
  soft_authenticator::Authenticator authenticator;
  ASSERT_TRUE(register_with(authenticator, alice.id).ok());
  rig.advance(std::chrono::seconds(100));
  const auto first = assert_with(authenticator, alice.id);
  ASSERT_TRUE(first.ok()) << first.message;
  EXPECT_EQ(first.value.sign_count, 1u);
  const auto listed = read_value<std::vector<FactorInfo>>([&](lugh::Executor executor, auto done) { factors->list(alice.id, kTestDeadline, executor, done); });
  ASSERT_EQ(listed.size(), 1u);
  EXPECT_NE(listed[0].last_used, 0u);

  // The count stored moved: an assertion that repeats it is a clone's.
  authenticator.sign_count = 0;
  EXPECT_EQ(assert_with(authenticator, alice.id).fault, Fault::refused);
  EXPECT_TRUE(assert_with(authenticator, alice.id).ok()) << "2, past the 1 stored";
}

TEST_F(WebAuthnFactorsTest, ACredentialIsOnlyItsOwnersAndOnlyOnce) {
  const auto bob = rig.person("bob");
  soft_authenticator::Authenticator authenticator;
  ASSERT_TRUE(register_with(authenticator, alice.id).ok());
  EXPECT_EQ(register_with(authenticator, alice.id, "again").fault, Fault::duplicate);
  EXPECT_EQ(register_with(authenticator, bob.id).fault, Fault::duplicate) << "registered to anyone";
  EXPECT_EQ(assert_with(authenticator, bob.id).fault, Fault::refused) << "alice's credential, offered for bob";
}

TEST_F(WebAuthnFactorsTest, ACeremonyThatFailsRegistersNothing) {
  soft_authenticator::Authenticator elsewhere;
  elsewhere.origin = "https://evil.example";
  EXPECT_EQ(register_with(elsewhere, alice.id).fault, Fault::refused);
  EXPECT_TRUE(rig.audited("factor.webauthn.register.refused"));
  soft_authenticator::Authenticator unnamed;
  EXPECT_EQ(register_with(unnamed, alice.id, "").fault, Fault::invalid);
  EXPECT_EQ(register_with(unnamed, alice.id, std::string(65, 'n')).fault, Fault::invalid);
  EXPECT_FALSE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));
}

TEST_F(WebAuthnFactorsTest, AResetForgetsCredentials) {
  soft_authenticator::Authenticator authenticator;
  ASSERT_TRUE(register_with(authenticator, alice.id).ok());
  ASSERT_TRUE(wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { factors->forget(rig.admin, alice.id, kTestDeadline, executor, done); }).ok);
  EXPECT_EQ(assert_with(authenticator, alice.id).fault, Fault::refused);
  EXPECT_TRUE(register_with(authenticator, alice.id).ok()) << "the same authenticator may be registered again after a reset";
}

TEST(WebAuthnRecord, EncodesAndDecodes) {
  WebAuthnRecord record;
  record.created = 1;
  record.last_used = 2;
  record.name = "key";
  record.credential_id = "id";
  record.key.kind = lugh::webauthn::PublicKey::Kind::rs256;
  record.key.modulus = std::string(256, 'n');
  record.key.exponent = std::string("\x01\x00\x01", 3);
  record.sign_count = 7;
  record.backup_eligible = true;
  record.backed_up = true;
  const auto decoded = decode_webauthn(encode(record));
  ASSERT_TRUE(decoded);
  EXPECT_EQ(decoded->key.modulus, record.key.modulus);
  EXPECT_EQ(decoded->sign_count, 7u);
  EXPECT_TRUE(decoded->backed_up);

  record.backup_eligible = false;
  EXPECT_FALSE(decode_webauthn(encode(record))) << "backed up but not eligible is no record";
  record.backed_up = false;
  record.credential_id.clear();
  EXPECT_FALSE(decode_webauthn(encode(record))) << "a credential with no id";
}

// A record under the person's factors that no reader understands (a newer format, or damage) is
// left out of what they are shown, and does not stop the rest from working.
TEST_F(FactorsTest, ARecordThatCannotBeReadIsLeftOut) {
  const auto setup = confirmed_totp();
  const std::vector<unsigned char> unknown_kind{1, 0x7f};
  const std::vector<unsigned char> damaged{1, static_cast<unsigned char>(FactorKind::webauthn), 0xff, 0xff};
  ASSERT_TRUE(rig.store->put_now(Factors::kTable, alice.id + "/totp/0000000000000001", unknown_kind).ok());
  ASSERT_TRUE(rig.store->put_now(Factors::kTable, alice.id + "/webauthn/0000000000000002", damaged).ok());
  const auto listed =
      read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) { factors->list(alice.id, kTestDeadline, executor, done); });
  ASSERT_EQ(listed.size(), 1u);
  EXPECT_EQ(listed[0].kind, FactorKind::totp);
  EXPECT_TRUE(read_value<bool>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }));
  EXPECT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                factors->totp_check(alice.id, rig.code_for(setup.secret), kTestDeadline, executor, done);
              }).ok());
}

// Someone who never had recovery codes has none to use.
TEST_F(FactorsTest, NoRecoveryCodesNoneToUse) {
  EXPECT_EQ(wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor executor, auto done) {
              factors->recovery_use(alice.id, lugh::text_secret("ABCD-EFGH-JKLM-NPQR"), kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
}

namespace {

using lugh::store::StoreError;

// Each operation when the store cannot answer: a read that fails, or a write the store refuses.
// Nothing is taken for a wrong code, and nothing changes.
class FactorFaultsTest : public WebAuthnFactorsTest {
 protected:
  void fail_read() { rig.store->fail_reads(Factors::kTable); }
  void fail_write(StoreError error = StoreError::failed) { rig.store->fail_writes(Factors::kTable, error); }

  lugh::Outcome<TotpSetup> begin() {
    return wait_for<lugh::Outcome<TotpSetup>>(
        [&](lugh::Executor executor, auto done) { factors->totp_begin(rig.admin, alice.id, "Lugh", "alice", kTestDeadline, executor, done); });
  }
  lugh::Outcome<> confirm(const TotpSetup& setup) {
    return wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
      factors->totp_confirm(rig.admin, alice.id, setup.factor_id, rig.code_for(setup.secret), kTestDeadline, executor, done);
    });
  }
  lugh::Outcome<> check(const Secret& secret) {
    return wait_for<lugh::Outcome<lugh::Nothing>>(
        [&](lugh::Executor executor, auto done) { factors->totp_check(alice.id, rig.code_for(secret), kTestDeadline, executor, done); });
  }
  lugh::Outcome<std::vector<Secret>> generate() {
    return wait_for<lugh::Outcome<std::vector<Secret>>>(
        [&](lugh::Executor executor, auto done) { factors->recovery_generate(rig.admin, alice.id, kTestDeadline, executor, done); });
  }
  lugh::Outcome<std::size_t> use(const Secret& code) {
    return wait_for<lugh::Outcome<std::size_t>>(
        [&](lugh::Executor executor, auto done) { factors->recovery_use(alice.id, lugh::Secret(code.reveal()), kTestDeadline, executor, done); });
  }
  lugh::Outcome<FactorInfo> rename(const std::string& factor_id, const std::string& name) {
    return wait_for<lugh::Outcome<FactorInfo>>(
        [&](lugh::Executor executor, auto done) { factors->webauthn_rename(rig.admin, alice.id, factor_id, name, kTestDeadline, executor, done); });
  }
  lugh::Outcome<> remove(const std::string& factor_id) {
    return wait_for<lugh::Outcome<lugh::Nothing>>(
        [&](lugh::Executor executor, auto done) { factors->remove(rig.admin, alice.id, factor_id, kTestDeadline, executor, done); });
  }
  lugh::Status forget() {
    return wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { factors->forget(rig.admin, alice.id, kTestDeadline, executor, done); });
  }
  std::vector<FactorInfo> listed() {
    return read_value<std::vector<FactorInfo>>([&](lugh::Executor executor, auto done) { factors->list(alice.id, kTestDeadline, executor, done); });
  }
};

}  // namespace

TEST_F(FactorFaultsTest, ReadsThatFail) {
  const auto setup = confirmed_totp();
  const auto codes = generate();
  ASSERT_TRUE(codes.ok());
  soft_authenticator::Authenticator authenticator;
  const auto credential = register_with(authenticator, alice.id);
  ASSERT_TRUE(credential.ok());

  fail_read();
  EXPECT_EQ(wait_for<lugh::Outcome<std::vector<FactorInfo>>>([&](lugh::Executor executor, auto done) {
              factors->list(alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  fail_read();
  EXPECT_EQ(
      wait_for<lugh::Outcome<bool>>([&](lugh::Executor executor, auto done) { factors->has_second_factor(alice.id, kTestDeadline, executor, done); }).fault,
      Fault::failed);
  fail_read();
  EXPECT_EQ(wait_for<lugh::Outcome<std::vector<std::string>>>([&](lugh::Executor executor, auto done) {
              factors->webauthn_credentials(alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  fail_read();
  EXPECT_EQ(begin().fault, Fault::failed);
  fail_read();
  EXPECT_EQ(confirm(setup).fault, Fault::failed);
  fail_read();
  EXPECT_EQ(check(setup.secret).fault, Fault::failed);
  fail_read();
  EXPECT_EQ(generate().fault, Fault::failed);
  fail_read();
  EXPECT_EQ(use(codes.value[0]).fault, Fault::failed);
  fail_read();
  EXPECT_EQ(register_with(authenticator, alice.id, "again").fault, Fault::failed);
  fail_read();
  EXPECT_EQ(assert_with(authenticator, alice.id).fault, Fault::failed);
  fail_read();
  EXPECT_EQ(rename(credential.value.id, "renamed").fault, Fault::failed);
  fail_read();
  EXPECT_EQ(remove(credential.value.id).fault, Fault::failed);
  fail_read();
  EXPECT_FALSE(forget().ok);

  // None of it used a code or changed a record.
  EXPECT_EQ(listed().size(), 3u);
  EXPECT_TRUE(check(setup.secret).ok());
  EXPECT_EQ(use(codes.value[0]).value, Factors::kRecoveryCodes - 1);
  EXPECT_TRUE(assert_with(authenticator, alice.id).ok());
}

TEST_F(FactorFaultsTest, WritesTheStoreRefuses) {
  fail_write();
  EXPECT_EQ(begin().fault, Fault::failed);
  EXPECT_TRUE(listed().empty());

  const auto setup = begin();
  ASSERT_TRUE(setup.ok());
  fail_write();
  EXPECT_EQ(confirm(setup.value).fault, Fault::failed);
  EXPECT_FALSE(listed()[0].confirmed);
  EXPECT_EQ(confirm(setup.value).fault, Fault::refused) << "the code was used by the attempt that failed";
  rig.advance(std::chrono::seconds(30));
  ASSERT_TRUE(confirm(setup.value).ok());
  rig.advance(std::chrono::seconds(30));

  fail_write();
  EXPECT_EQ(generate().fault, Fault::failed);
  const auto codes = generate();
  ASSERT_TRUE(codes.ok());

  soft_authenticator::Authenticator authenticator;
  fail_write();
  EXPECT_EQ(register_with(authenticator, alice.id).fault, Fault::failed);
  const auto credential = register_with(authenticator, alice.id);
  ASSERT_TRUE(credential.ok());
  fail_write();
  EXPECT_EQ(assert_with(authenticator, alice.id).fault, Fault::failed);
  fail_write(StoreError::conflict);
  EXPECT_EQ(assert_with(authenticator, alice.id).fault, Fault::refused);
  EXPECT_TRUE(assert_with(authenticator, alice.id).ok());

  fail_write();
  EXPECT_EQ(rename(credential.value.id, "renamed").fault, Fault::failed);
  fail_write();
  EXPECT_EQ(remove(credential.value.id).fault, Fault::failed);
  fail_write();
  EXPECT_FALSE(forget().ok);
  EXPECT_FALSE(listed().empty());
  EXPECT_TRUE(forget().ok);
  EXPECT_TRUE(listed().empty());
}

// A right code that the cluster could not be asked to take lets nobody in, and is not called wrong.
TEST_F(FactorFaultsTest, ACodeThatCannotBeTakenLetsNobodyIn) {
  const auto begun = begin();
  ASSERT_TRUE(begun.ok());
  rig.uses->fail_next();
  EXPECT_EQ(confirm(begun.value).fault, Fault::unavailable);
  EXPECT_FALSE(listed()[0].confirmed);
  ASSERT_TRUE(confirm(begun.value).ok()) << "nothing was taken";
  rig.advance(std::chrono::seconds(30));

  rig.uses->fail_next();
  EXPECT_EQ(check(begun.value.secret).fault, Fault::unavailable);
  EXPECT_TRUE(check(begun.value.secret).ok());

  const auto codes = generate();
  ASSERT_TRUE(codes.ok());
  rig.uses->fail_next();
  EXPECT_EQ(use(codes.value[0]).fault, Fault::unavailable);
  EXPECT_EQ(use(codes.value[0]).value, Factors::kRecoveryCodes - 1);
}

// Taken, and the answer lost: the code is spent, and the next one serves.
TEST_F(FactorFaultsTest, ACodeTakenWithoutAnAnswerIsSpent) {
  const auto setup = confirmed_totp();
  rig.uses->lose_next();
  EXPECT_EQ(check(setup.secret).fault, Fault::unavailable);
  EXPECT_EQ(check(setup.secret).fault, Fault::refused);
  rig.advance(std::chrono::seconds(30));
  EXPECT_TRUE(check(setup.secret).ok());

  const auto codes = generate();
  ASSERT_TRUE(codes.ok());
  rig.uses->lose_next();
  EXPECT_EQ(use(codes.value[0]).fault, Fault::unavailable);
  EXPECT_EQ(use(codes.value[0]).fault, Fault::refused);
  EXPECT_EQ(use(codes.value[1]).value, Factors::kRecoveryCodes - 2);
}

// A wrong code asks the cluster nothing, so guesses cost it no quorum and spend nothing.
TEST_F(FactorFaultsTest, AWrongCodeTakesNothing) {
  const auto setup = confirmed_totp();
  const auto codes = generate();
  ASSERT_TRUE(codes.ok());
  const auto before = rig.uses->asked();
  const auto wrong = rig.code_for(setup.secret) == "000000" ? "000001" : "000000";
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              factors->totp_check(alice.id, wrong, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  std::string rest(lugh::secret_text(codes.value[0]));
  rest.back() = rest.back() == 'a' ? 'b' : 'a';
  EXPECT_EQ(use(lugh::text_secret(rest)).fault, Fault::refused);
  EXPECT_EQ(rig.uses->asked(), before);
}

// The count is a courtesy: without it the list is still answered, and says that it is not known.
TEST_F(FactorFaultsTest, AListWhoseCountCannotBeRead) {
  const auto setup = confirmed_totp();
  ASSERT_TRUE(generate().ok());
  const auto recovery = [&] {
    for (const auto& factor : listed()) {
      if (factor.kind == FactorKind::recovery) return factor.remaining;
    }
    ADD_FAILURE() << "no recovery codes listed";
    return std::optional<std::size_t>{};
  };
  rig.uses->fail_next();
  EXPECT_EQ(recovery(), std::nullopt);
  EXPECT_EQ(recovery(), Factors::kRecoveryCodes);
  EXPECT_EQ(listed().size(), 2u);
}

// Two phones, each with its own secret: what one used is nothing to the other.
TEST_F(FactorFaultsTest, EachTotpFactorHasItsOwnSteps) {
  const auto first = confirmed_totp();
  const auto second = confirmed_totp();
  EXPECT_TRUE(check(first.secret).ok());
  EXPECT_TRUE(check(second.secret).ok());
  EXPECT_EQ(check(first.secret).fault, Fault::refused);
  EXPECT_EQ(check(second.secret).fault, Fault::refused);
}

// What was used goes with the factor it was used of.
TEST_F(FactorFaultsTest, WhatWasUsedGoesWithItsFactor) {
  const auto recovery_id = [&] {
    for (const auto& factor : listed()) {
      if (factor.kind == FactorKind::recovery) return factor.id;
    }
    return std::string();
  };
  const auto setup = confirmed_totp();
  ASSERT_TRUE(rig.uses->keeps(setup.factor_id));
  ASSERT_TRUE(remove(setup.factor_id).ok());
  EXPECT_FALSE(rig.uses->keeps(setup.factor_id));

  const auto old = generate();
  ASSERT_TRUE(old.ok());
  const auto old_id = recovery_id();
  ASSERT_TRUE(use(old.value[0]).ok());
  ASSERT_TRUE(rig.uses->keeps(old_id));
  const auto fresh = generate();
  ASSERT_TRUE(fresh.ok());
  EXPECT_FALSE(rig.uses->keeps(old_id));

  const auto fresh_id = recovery_id();
  ASSERT_TRUE(use(fresh.value[0]).ok());
  ASSERT_TRUE(rig.uses->keeps(fresh_id));
  ASSERT_TRUE(forget().ok);
  EXPECT_FALSE(rig.uses->keeps(fresh_id));
}

TEST_F(FactorFaultsTest, RenamingACredential) {
  soft_authenticator::Authenticator authenticator;
  const auto credential = register_with(authenticator, alice.id);
  ASSERT_TRUE(credential.ok());
  EXPECT_EQ(rename(credential.value.id, "").fault, Fault::invalid);
  EXPECT_EQ(rename(credential.value.id, std::string(65, 'n')).fault, Fault::invalid);
  EXPECT_EQ(rename("someone-else/webauthn/0000000000000001", "key").fault, Fault::not_found);
  EXPECT_EQ(rename(alice.id + "/webauthn/0000000000000001", "key").fault, Fault::not_found);
  const auto setup = confirmed_totp();
  EXPECT_EQ(rename(setup.factor_id, "key").fault, Fault::not_found) << "a TOTP secret is not a credential";
  const auto damaged = alice.id + "/webauthn/00000000000000dd";
  ASSERT_TRUE(rig.store->put_now(Factors::kTable, damaged, std::vector<unsigned char>{1, 0x7f}).ok());
  EXPECT_EQ(rename(damaged, "key").fault, Fault::not_found) << "a record that is not a credential";
  const auto renamed = rename(credential.value.id, "work laptop");
  ASSERT_TRUE(renamed.ok());
  EXPECT_EQ(renamed.value.name, "work laptop");
  EXPECT_TRUE(rig.audited("factor.webauthn.rename"));
}

// Two credentials: an assertion is checked against the one it names, past the other.
TEST_F(FactorFaultsTest, TheCredentialAnAssertionNames) {
  soft_authenticator::Authenticator first;
  soft_authenticator::Authenticator second;
  ASSERT_TRUE(register_with(first, alice.id, "first").ok());
  ASSERT_TRUE(register_with(second, alice.id, "second").ok());
  EXPECT_TRUE(assert_with(first, alice.id).ok());
  EXPECT_TRUE(assert_with(second, alice.id).ok());
}

// A record under one kind's keys that is not of that kind, or is damaged, is passed over by
// every reader of that kind, and an unconfirmed TOTP secret signs no one in.
TEST_F(FactorFaultsTest, RecordsOfAnotherKindAreLeftOut) {
  const std::vector<unsigned char> damaged{1, 0x7f};
  ASSERT_TRUE(rig.store->put_now(Factors::kTable, alice.id + "/totp/00000000000000aa", damaged).ok());
  ASSERT_TRUE(rig.store->put_now(Factors::kTable, alice.id + "/webauthn/00000000000000cc", damaged).ok());

  const auto unconfirmed = begin();
  ASSERT_TRUE(unconfirmed.ok());
  EXPECT_EQ(check(unconfirmed.value.secret).fault, Fault::refused);
  const auto setup = confirmed_totp();
  EXPECT_TRUE(check(setup.secret).ok());
  EXPECT_TRUE(read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) {
                factors->webauthn_credentials(alice.id, kTestDeadline, executor, done);
              }).empty());
  // A new set of codes replaces every record before it, so the damaged one comes after, keyed
  // ahead of the set.
  const auto codes = generate();
  ASSERT_TRUE(codes.ok());
  ASSERT_TRUE(rig.store->put_now(Factors::kTable, alice.id + "/recovery/0000000000000000", damaged).ok());
  EXPECT_EQ(use(codes.value[0]).value, Factors::kRecoveryCodes - 1);
}

// The stored WebAuthn record: each key kind's own fields, and nothing else.
TEST(WebAuthnRecord, EachKeyKindAndItsFields) {
  WebAuthnRecord record;
  record.name = "key";
  record.credential_id = "id";
  record.key.kind = lugh::webauthn::PublicKey::Kind::eddsa;
  record.key.der = lugh::Bytes(44, 0x30);
  const auto eddsa = decode_webauthn(encode(record));
  ASSERT_TRUE(eddsa);
  EXPECT_EQ(eddsa->key.kind, lugh::webauthn::PublicKey::Kind::eddsa);
  EXPECT_EQ(eddsa->key.der, record.key.der);

  record.key.der.clear();
  EXPECT_FALSE(decode_webauthn(encode(record))) << "no key";

  // An RS256 key with each part missing; then one relabelled ES256, which carries no exponent.
  record.key.kind = lugh::webauthn::PublicKey::Kind::rs256;
  record.key.modulus = std::string(256, 'n');
  EXPECT_FALSE(decode_webauthn(encode(record))) << "no exponent";
  record.key.modulus.clear();
  record.key.exponent = std::string("\x01\x00\x01", 3);
  EXPECT_FALSE(decode_webauthn(encode(record))) << "no modulus";
  record.key.modulus = std::string(256, 'n');
  auto relabelled = encode(record);
  // The format and kind, two u64s, then the name and the credential id, each a u32 length and its bytes.
  constexpr std::size_t kKeyKind = 2 + 8 + 8 + (4 + 3) + (4 + 2);
  ASSERT_EQ(relabelled[kKeyKind], static_cast<unsigned char>(lugh::webauthn::PublicKey::Kind::rs256));
  relabelled[kKeyKind] = static_cast<unsigned char>(lugh::webauthn::PublicKey::Kind::es256);
  EXPECT_FALSE(decode_webauthn(relabelled));
  relabelled[kKeyKind] = 9;
  EXPECT_FALSE(decode_webauthn(relabelled)) << "no such key kind";

  // A flag beyond backup eligible and backed up: the byte before the 16-byte AAGUID.
  auto flagged = encode(record);
  ASSERT_TRUE(decode_webauthn(flagged));
  flagged[flagged.size() - 17] = 0x04;
  EXPECT_FALSE(decode_webauthn(flagged));
}

// The stored recovery codes: each slot a selector of four characters and a hash.
TEST(RecoveryRecord, EachSlotAsWritten) {
  const auto hash = hash_password(password_ports(), lugh::text_secret("c"), {64, 1, 1});
  ASSERT_TRUE(hash.ok);
  RecoveryRecord record;
  record.created = 1;
  record.slots.push_back(RecoverySlot{"ABCD", hash.value});
  const auto good = encode(record);
  ASSERT_TRUE(decode_recovery(good));

  record.slots[0].selector = "ABC";
  EXPECT_FALSE(decode_recovery(encode(record))) << "a selector too short";

  auto earlier = good;
  earlier[0] = 1;
  EXPECT_FALSE(decode_recovery(earlier)) << "the format that kept which were used";
  // The format and kind, the u64 created, the u8 count, the selector (a u32 length and four
  // bytes), then the hash.
  constexpr std::size_t kHash = 2 + 8 + 1 + (4 + 4);
  auto costly = good;
  costly[kHash] = 0x7f;  // the hash's memory_kib, far past the bound
  EXPECT_FALSE(decode_recovery(costly));
  auto many = good;
  many[2 + 8] = 17;
  EXPECT_FALSE(decode_recovery(many)) << "at most 16 slots";
}
