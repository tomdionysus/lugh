//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// The token issuer at its own level (lugh/oauth/issuer.h): a person's claims (OIDC Core 5.1) for
// who they are and what they asked; tokens refused for one who cannot have them, and failed when
// the store cannot say; an ID token hint taken only as this issuer's own; and nothing signed
// before a key signs.

#include <gtest/gtest.h>

#include "lugh/client/jose.h"
#include "lugh/directory/records.h"
#include "lugh/oauth/issuer.h"
#include "lugh/test/fixtures/signin_rig.h"

using lugh::Fault;
using lugh::Outcome;
using lugh::client::SigningAlgorithm;
using lugh::oauth::CodeGrant;
using lugh::oauth::Issued;

namespace {

class IssuerTest : public ::testing::Test {
 protected:
  Outcome<boost::json::object> claims(const std::string& user_id, std::vector<std::string> scopes, std::optional<lugh::apps::App> through = std::nullopt) {
    return wait_for<Outcome<boost::json::object>>(
        [&](lugh::Executor executor, auto done) { rig.issuer->person_claims(user_id, scopes, through, kTestDeadline, executor, done); });
  }
  Outcome<Issued> for_person(const CodeGrant& grant) {
    return wait_for<Outcome<Issued>>(
        [&](lugh::Executor executor, auto done) { rig.issuer->for_person(app, app.signing, grant, kTestDeadline, executor, done); });
  }
  void disable(const std::string& user_id) {
    ASSERT_TRUE(wait_for<Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                  rig.directory->disable_user(rig.admin, user_id, true, std::nullopt, kTestDeadline, executor, done);
                }).ok());
  }

  SigninRig rig;
  lugh::apps::App app = [] {
    lugh::apps::App out;
    out.client_id = "app_client";
    out.audiences = {"lugh"};
    return out;
  }();
};

}  // namespace

// Only a person enrolled and not disabled has claims; the directory failing is a failure.
TEST_F(IssuerTest, WhoMayHaveClaims) {
  const auto alice = rig.enrolled("alice");
  EXPECT_EQ(claims("no-such-user", {"openid"}).fault, Fault::refused);
  const auto bob = rig.person("bob");
  EXPECT_EQ(claims(bob.id, {"openid"}).fault, Fault::refused) << "not enrolled";
  const auto carol = rig.enrolled("carol");
  disable(carol.id);
  EXPECT_EQ(claims(carol.id, {"openid"}).fault, Fault::refused) << "disabled";

  rig.shared.spoil();
  EXPECT_EQ(claims(alice.id, {"openid"}).fault, Fault::failed);
  EXPECT_EQ(claims(alice.id, {"openid", "groups"}).fault, Fault::failed);
  rig.shared.mend();
}

// profile gives the names held, and no empty ones; email only an address there is; the roles
// only of groups the person is in, and no roles claim when they are in none of them.
TEST_F(IssuerTest, TheClaimsForWhatWasAsked) {
  const auto alice = rig.enrolled("alice");
  auto plain = claims(alice.id, {"openid", "profile", "email"});
  ASSERT_TRUE(plain.ok()) << plain.message;
  EXPECT_FALSE(plain.value.contains("given_name")) << "none held";
  EXPECT_FALSE(plain.value.contains("family_name"));
  EXPECT_EQ(plain.value.at("email"), "alice@example.com");

  lugh::directory::UserChange change;
  change.given_name = "Alice";
  change.family_name = "Smith";
  ASSERT_TRUE(wait_for<Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                rig.directory->update_user(rig.admin, alice.id, change, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  const auto named = claims(alice.id, {"openid", "profile"});
  ASSERT_TRUE(named.ok()) << named.message;
  EXPECT_EQ(named.value.at("given_name"), "Alice");
  EXPECT_EQ(named.value.at("family_name"), "Smith");
  EXPECT_EQ(named.value.at("name"), "alice");

  // A service: no display name, so its login name; no address, so no email claim.
  const auto service = wait_for<Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    rig.directory->create_user(rig.admin, {lugh::directory::Kind::service, "bot", "", "", "", ""}, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(service.ok());
  const auto bot = claims(service.value.id, {"openid", "profile", "email"});
  ASSERT_TRUE(bot.ok()) << bot.message;
  EXPECT_EQ(bot.value.at("name"), "bot");
  EXPECT_FALSE(bot.value.contains("email"));

  auto with_roles = app;
  with_roles.roles = {lugh::apps::RoleMapping{"a-group-she-is-not-in", {"operator"}}};
  const auto roleless = claims(alice.id, {"openid"}, with_roles);
  ASSERT_TRUE(roleless.ok());
  EXPECT_FALSE(roleless.value.contains("roles"));
  EXPECT_FALSE(roleless.value.contains("groups")) << "not asked for";
}

// An application may match an account by address, so one that turned out to be another's is never told.
TEST_F(IssuerTest, ALostAddressIsNotClaimed) {
  const auto alice = rig.enrolled("alice");
  rig.shared.edit_user(alice.id, [](auto& user, auto stamp) { user.email.lose(stamp); });
  const auto told = claims(alice.id, {"openid", "profile", "email"});
  ASSERT_TRUE(told.ok()) << told.message;
  EXPECT_FALSE(told.value.contains("email"));
  EXPECT_FALSE(told.value.contains("email_verified"));
  EXPECT_EQ(told.value.at("preferred_username"), "alice") << "the name is still theirs";
}

// Tokens for a person who cannot have them are refused; scopes that cannot be read fail.
TEST_F(IssuerTest, TokensForAPerson) {
  const auto alice = rig.enrolled("alice");
  CodeGrant grant;
  grant.client_id = app.client_id;
  grant.user_id = alice.id;
  grant.scopes = {"openid"};
  rig.shared.spoil();
  EXPECT_EQ(for_person(grant).fault, Fault::failed);
  rig.shared.mend();
  disable(alice.id);
  EXPECT_EQ(for_person(grant).fault, Fault::refused);
}

// An ID token hint (OIDC RP-Initiated Logout) is only an ID token this issuer signed, naming a
// client and a subject.
TEST_F(IssuerTest, AnIdTokenHintIsThisIssuersOwn) {
  EXPECT_FALSE(rig.issuer->id_token_hint("not a token"));
  const auto signer = rig.keys->signer(SigningAlgorithm::ml_dsa_65);
  ASSERT_TRUE(signer);
  const auto sign = [&](const std::string& typ, const boost::json::object& claims) { return lugh::client::jws_sign(*signer->key, signer->kid, typ, claims); };
  const boost::json::object good{{"iss", SigninRig::kIssuer}, {"aud", "app_client"}, {"sub", "u1"}, {"sid", "s1"}};
  const auto hint = rig.issuer->id_token_hint(sign("JWT", good));
  ASSERT_TRUE(hint);
  EXPECT_EQ(hint->client_id, "app_client");
  EXPECT_EQ(hint->subject, "u1");

  EXPECT_FALSE(rig.issuer->id_token_hint(sign("at+jwt", good))) << "an access token is no ID token";
  auto elsewhere = good;
  elsewhere["iss"] = "https://other.example";
  EXPECT_FALSE(rig.issuer->id_token_hint(sign("JWT", elsewhere)));
  auto no_client = good;
  no_client.erase("aud");
  EXPECT_FALSE(rig.issuer->id_token_hint(sign("JWT", no_client)));
  auto no_subject = good;
  no_subject.erase("sub");
  EXPECT_FALSE(rig.issuer->id_token_hint(sign("JWT", no_subject)));
  const auto stranger = lugh::client::SigningKey::generate(signers().es256);
  EXPECT_FALSE(rig.issuer->id_token_hint(lugh::client::jws_sign(stranger, signer->kid, "JWT", good))) << "not signed by this issuer";
}

// An access token whose jti is revoked no longer verifies; one with no jti revokes nothing; an
// opaque handle this node never gave verifies as nothing.
TEST_F(IssuerTest, RevokedAndUnknownTokens) {
  auto opaque = app;
  opaque.client_scopes = {"lugh:directory.read"};
  opaque.opaque_access_tokens = true;
  const auto issued = rig.issuer->for_client(opaque, opaque.signing, {}, std::nullopt);
  ASSERT_TRUE(issued.ok()) << issued.message;
  const auto bearer = rig.issuer->verify(issued.value.access_token, std::nullopt);
  ASSERT_TRUE(bearer);
  EXPECT_TRUE(bearer->opaque);
  EXPECT_FALSE(rig.issuer->verify(issued.value.access_token + "x", std::nullopt));

  auto without_jti = *bearer;
  without_jti.claims.erase("jti");
  rig.issuer->revoke_access(without_jti);
  EXPECT_TRUE(rig.issuer->verify(issued.value.access_token, std::nullopt));
  rig.issuer->revoke_access(*bearer);
  EXPECT_FALSE(rig.issuer->verify(issued.value.access_token, std::nullopt));
  EXPECT_EQ(rig.issuer->for_client(opaque, opaque.signing, {"lugh:directory.write"}, std::nullopt).fault, Fault::invalid);
}

// Each token is signed with what reads it: the access token as its caller found, the ID token and
// the logout token as the application's record says. Each one signed with ES256 is a use of the
// Relaxation, written once, naming the application; ML-DSA-65 writes nothing.
TEST_F(IssuerTest, EachTokenIsSignedForItsReader) {
  const auto alice = rig.enrolled("alice");
  CodeGrant grant;
  grant.client_id = app.client_id;
  grant.user_id = alice.id;
  grant.scopes = {"openid"};
  const auto warned = [&] { return rig.logger->count(dannan::status::LogLevel::warn, "tokens.es256"); };
  const auto algorithm = [](const std::string& token) { return lugh::client::jws_parse(token)->algorithm; };

  const auto newer = for_person(grant);
  ASSERT_TRUE(newer.ok()) << newer.message;
  EXPECT_EQ(algorithm(newer.value.access_token), SigningAlgorithm::ml_dsa_65);
  EXPECT_EQ(algorithm(*newer.value.id_token), SigningAlgorithm::ml_dsa_65);
  EXPECT_EQ(algorithm(rig.issuer->logout_token(app, alice.id, "s1").value), SigningAlgorithm::ml_dsa_65);
  EXPECT_EQ(warned(), 0u);

  app.signing = SigningAlgorithm::es256;
  EXPECT_TRUE(rig.issuer->signs(app, SigningAlgorithm::es256));
  EXPECT_EQ(warned(), 0u) << "asking is no use of it";
  const auto mixed = wait_for<Outcome<Issued>>(
      [&](lugh::Executor executor, auto done) { rig.issuer->for_person(app, SigningAlgorithm::ml_dsa_65, grant, kTestDeadline, executor, done); });
  ASSERT_TRUE(mixed.ok()) << mixed.message;
  EXPECT_EQ(algorithm(mixed.value.access_token), SigningAlgorithm::ml_dsa_65);
  EXPECT_EQ(algorithm(*mixed.value.id_token), SigningAlgorithm::es256);
  EXPECT_EQ(warned(), 1u);
  EXPECT_EQ(algorithm(rig.issuer->logout_token(app, alice.id, "s1").value), SigningAlgorithm::es256);
  EXPECT_EQ(warned(), 2u);
  EXPECT_EQ(rig.logger->count(dannan::status::LogLevel::warn, app.client_id), 2u) << "each names the application";
}

// Refused, ES256 signs nothing and ML-DSA-65 still does.
TEST(Issuer, ARefusedEs256SignsNothing) {
  SigninRig rig(true);
  lugh::apps::App app;
  app.client_id = "app_client";
  EXPECT_TRUE(rig.issuer->signs(app, SigningAlgorithm::ml_dsa_65));
  EXPECT_TRUE(rig.issuer->for_client(app, SigningAlgorithm::ml_dsa_65, {}).ok());

  app.signing = SigningAlgorithm::es256;
  EXPECT_FALSE(rig.issuer->signs(app, SigningAlgorithm::es256));
  const auto refused = rig.issuer->for_client(app, SigningAlgorithm::es256, {});
  EXPECT_EQ(refused.fault, Fault::failed);
  EXPECT_NE(refused.message.find("tls.relaxations.tokens.es256.refuse"), std::string::npos) << refused.message;
  EXPECT_EQ(rig.issuer->logout_token(app, "u1", "s1").fault, Fault::failed);
  EXPECT_EQ(rig.logger->count(dannan::status::LogLevel::warn, "tokens.es256"), 0u);
}

// Before a key signs, nothing is signed: tokens fail, and there is no logout token.
TEST(Issuer, NothingIsSignedBeforeAKeySigns) {
  AuthnRig rig;
  auto& entropy = password_ports().entropy;
  const auto unopened = std::make_shared<lugh::tokens::SigningKeys>(rig.store, rig.wall, entropy, signers(), rig.audit, lugh::tokens::SigningKeys::Settings{});
  const auto issuer = std::make_shared<lugh::oauth::TokenIssuer>(
      unopened, "https://id.example.com", rig.wall, rig.time, entropy, verifiers(), rig.directory, rig.grants,
      lugh::oauth::Es256Signing{{"tokens.es256", "a token signed with ES256", false}, dannan::status::ScopedLogger(rig.logger, "tokens")});
  lugh::apps::App app;
  app.client_id = "app_client";
  EXPECT_FALSE(issuer->signs(app, app.signing));
  EXPECT_EQ(issuer->for_client(app, app.signing, {}, std::nullopt).fault, Fault::failed);
  EXPECT_EQ(wait_for<Outcome<Issued>>([&](lugh::Executor executor, auto done) {
              issuer->for_person(app, app.signing, CodeGrant{}, kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  EXPECT_EQ(issuer->logout_token(app, "u1", "s1").fault, Fault::failed);
}
