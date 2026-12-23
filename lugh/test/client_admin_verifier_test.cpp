//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// lugh::client::AdminVerifier: Dannan's admin kit asks who a bearer token names through
// dannan::admin::Verifier (dannan/admin/api.h), and this answers for Lugh's access tokens (RFC
// 9068). From the port's contract and docs/admin-verifier.md: a token for the service resolves to
// its subject, the service's own scopes, acr and auth_time (the kit's step-up reads both) and its
// exp; a token that is refused, or bound to a key the port cannot see, names nobody (401); while
// no keys have been read for a trusted issuer the verifier cannot say (503, never 401); and the
// answer is posted, never given inline. Only what a consumer has: the installed headers and
// lugh/client/testing.h.

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "dannan/admin/api.h"
#include "dannan/test/fixtures/stepped_time.h"
#include "lugh/client/admin_verifier.h"
#include "lugh/client/testing.h"
#include "lugh/client/verifier.h"

using namespace lugh::client;
using dannan::admin::Verdict;
using std::chrono::seconds;
// GoogleTest has a ::testing of its own.
namespace lt = lugh::client::testing;

namespace {

constexpr std::uint64_t kNow = 1'800'000'000;
constexpr const char* kIssuer = "https://lugh.example";
constexpr const char* kKid = "k1";

// One issuer and a service, "hearth", that trusts it.
struct Rig {
  dannan::test::SteppedWall wall{kNow * 1000};
  dannan::identity::SigningKey key = dannan::identity::SigningKey::generate(dannan::identity::SigningAlgorithm::es256);
  Verifier verifier{{kIssuer}, wall};
  AdminVerifier admin{verifier, "hearth"};

  explicit Rig(bool with_keys = true) {
    if (with_keys) verifier.set_keys(kIssuer, lt::jwks(key, kKid));
  }

  // A person's token for the console, as Lugh issues one: the service among its audiences, the
  // scopes of every audience, and how and when the person signed on.
  boost::json::object person() const {
    return {{"iss", kIssuer},
            {"sub", "u-17"},
            {"aud", boost::json::array{"hearth", "lugh"}},
            {"client_id", "console"},
            {"iat", kNow},
            {"nbf", kNow},
            {"exp", kNow + 300},
            {"jti", "j1"},
            {"scope", "hearth:read hearth:rooms.write lugh:directory.read"},
            {"acr", "urn:lugh:acr:phr"},
            {"amr", boost::json::array{"hwk", "user"}},
            {"auth_time", kNow - 40},
            {"sid", "s1"}};
  }

  std::string sign(const boost::json::object& claims, const std::string& kid = kKid) const { return lt::sign_access_token(key, kid, claims); }
};

}  // namespace

TEST(ClientAdminVerifier, NeedsTheServicesName) {
  Rig rig;
  EXPECT_THROW(AdminVerifier(rig.verifier, ""), std::invalid_argument);
}

TEST(ClientAdminVerifier, APersonsTokenResolvesToWhoTheyAreAndWhatTheyMayDoHere) {
  Rig rig;
  const auto verdict = rig.admin.verdict(rig.sign(rig.person()));
  ASSERT_EQ(verdict.kind, Verdict::Kind::resolved) << verdict.why;
  EXPECT_EQ(verdict.principal.subject, "u-17");
  // Lugh's access tokens carry no name.
  EXPECT_FALSE(verdict.principal.name);
  // Only this service's scopes: another audience's are not the kit's to weigh.
  EXPECT_EQ(verdict.principal.scopes, (std::vector<std::string>{"hearth:read", "hearth:rooms.write"}));
  // What the kit's step-up reads, the time in the port's milliseconds.
  EXPECT_EQ(verdict.principal.acr, std::optional<std::string>("urn:lugh:acr:phr"));
  EXPECT_EQ(verdict.principal.auth_time_unix_ms, std::optional<std::uint64_t>((kNow - 40) * 1000));
  // An event stream ends when the token does.
  EXPECT_EQ(verdict.expires_unix_ms, std::optional<std::uint64_t>((kNow + 300) * 1000));
}

TEST(ClientAdminVerifier, AScopeOfAServiceWhoseNameOnlyBeginsAlikeIsNotKept) {
  Rig rig;
  auto claims = rig.person();
  claims["scope"] = "hearthstone:admin hearth hearth:read  hearth-old:read";
  const auto verdict = rig.admin.verdict(rig.sign(claims));
  ASSERT_EQ(verdict.kind, Verdict::Kind::resolved) << verdict.why;
  EXPECT_EQ(verdict.principal.scopes, std::vector<std::string>{"hearth:read"});
}

TEST(ClientAdminVerifier, ATokenWithNoneOfTheServicesScopesStillNamesItsSubject) {
  // The kit answers 403 for a principal without the route's scope; that is its to say, not 401.
  Rig rig;
  auto claims = rig.person();
  claims["scope"] = "lugh:directory.read";
  const auto verdict = rig.admin.verdict(rig.sign(claims));
  ASSERT_EQ(verdict.kind, Verdict::Kind::resolved) << verdict.why;
  EXPECT_EQ(verdict.principal.subject, "u-17");
  EXPECT_TRUE(verdict.principal.scopes.empty());
}

TEST(ClientAdminVerifier, AProgramsTokenSaysNothingOfASignOn) {
  // A client's own token (client credentials) has no acr and no auth_time: a route that asks for
  // step-up then refuses it, which is the kit's reading of their absence.
  Rig rig;
  const auto token = rig.sign(
      {{"iss", kIssuer}, {"sub", "backup-job"}, {"aud", "hearth"}, {"client_id", "backup-job"}, {"exp", kNow + 300}, {"jti", "j2"}, {"scope", "hearth:read"}});
  const auto verdict = rig.admin.verdict(token);
  ASSERT_EQ(verdict.kind, Verdict::Kind::resolved) << verdict.why;
  EXPECT_EQ(verdict.principal.subject, "backup-job");
  EXPECT_EQ(verdict.principal.scopes, std::vector<std::string>{"hearth:read"});
  EXPECT_FALSE(verdict.principal.acr);
  EXPECT_FALSE(verdict.principal.auth_time_unix_ms);
}

TEST(ClientAdminVerifier, AnAcrOrAuthTimeOfTheWrongTypeIsAbsent) {
  Rig rig;
  auto claims = rig.person();
  claims["acr"] = 2;
  claims["auth_time"] = "yesterday";
  auto verdict = rig.admin.verdict(rig.sign(claims));
  ASSERT_EQ(verdict.kind, Verdict::Kind::resolved) << verdict.why;
  EXPECT_FALSE(verdict.principal.acr);
  EXPECT_FALSE(verdict.principal.auth_time_unix_ms);

  claims["auth_time"] = -5;
  verdict = rig.admin.verdict(rig.sign(claims));
  ASSERT_EQ(verdict.kind, Verdict::Kind::resolved) << verdict.why;
  EXPECT_FALSE(verdict.principal.auth_time_unix_ms);
}

TEST(ClientAdminVerifier, ATokenForAnotherServiceNamesNobodyHere) {
  Rig rig;
  auto claims = rig.person();
  claims["aud"] = boost::json::array{"lir", "lugh"};
  const auto verdict = rig.admin.verdict(rig.sign(claims));
  EXPECT_EQ(verdict.kind, Verdict::Kind::unresolved);
  EXPECT_FALSE(verdict.why.empty());
  // Nothing of a refused token is handed on.
  EXPECT_TRUE(verdict.principal.subject.empty());
  EXPECT_TRUE(verdict.principal.scopes.empty());
  EXPECT_FALSE(verdict.expires_unix_ms);
}

TEST(ClientAdminVerifier, ARefusedTokenNamesNobody) {
  Rig rig;
  const auto good = rig.sign(rig.person());
  ASSERT_EQ(rig.admin.verdict(good).kind, Verdict::Kind::resolved);

  // Not a token at all, and no token.
  EXPECT_EQ(rig.admin.verdict("not-a-token").kind, Verdict::Kind::unresolved);
  EXPECT_EQ(rig.admin.verdict("").kind, Verdict::Kind::unresolved);
  // Signed by a key the issuer never published, under the kid it did.
  const auto other = dannan::identity::SigningKey::generate(dannan::identity::SigningAlgorithm::es256);
  EXPECT_EQ(rig.admin.verdict(lt::sign_access_token(other, kKid, rig.person())).kind, Verdict::Kind::unresolved);
  // From an issuer this service does not trust.
  auto elsewhere = rig.person();
  elsewhere["iss"] = "https://lugh.elsewhere.example";
  EXPECT_EQ(rig.admin.verdict(rig.sign(elsewhere)).kind, Verdict::Kind::unresolved);
  // An ID token is no credential for an API.
  const auto id = lt::sign_id_token(rig.key, kKid, {{"iss", kIssuer}, {"sub", "u-17"}, {"aud", "hearth"}, {"iat", kNow}, {"exp", kNow + 300}});
  EXPECT_EQ(rig.admin.verdict(id).kind, Verdict::Kind::unresolved);
  // Past its exp and the clocks' allowance: the same token, later.
  rig.wall.advance(seconds(300 + kClockSkewSeconds));
  EXPECT_EQ(rig.admin.verdict(good).kind, Verdict::Kind::unresolved);
}

TEST(ClientAdminVerifier, ATokenBoundToAKeyOrACertificateNamesNobody) {
  // The port is given the token's text alone, so no proof of the key (RFC 9449) and no client
  // certificate (RFC 8705) can be checked against it; a bound token taken as a bearer token
  // would be a stolen one's use.
  Rig rig;
  auto dpop = rig.person();
  dpop["cnf"] = boost::json::object{{"jkt", "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}};
  auto verdict = rig.admin.verdict(rig.sign(dpop));
  EXPECT_EQ(verdict.kind, Verdict::Kind::unresolved);
  EXPECT_TRUE(verdict.principal.subject.empty());

  auto mtls = rig.person();
  mtls["cnf"] = boost::json::object{{"x5t#S256", std::string(43, 'A')}};
  verdict = rig.admin.verdict(rig.sign(mtls));
  EXPECT_EQ(verdict.kind, Verdict::Kind::unresolved);
  EXPECT_TRUE(verdict.principal.subject.empty());
}

TEST(ClientAdminVerifier, WhileNoKeysAreReadItCannotSayAndAsksForThem) {
  // The issuer has not been reached since this service started: a good token cannot be told
  // from a bad one, so the answer is "cannot say" (503), which sends nobody to sign on again.
  Rig rig(false);
  std::vector<std::string> asked;
  rig.verifier.on_missing_keys([&](const std::string& issuer) { asked.push_back(issuer); });
  const auto token = rig.sign(rig.person());

  const auto before = rig.admin.verdict(token);
  EXPECT_EQ(before.kind, Verdict::Kind::failed);
  EXPECT_FALSE(before.why.empty());
  EXPECT_TRUE(before.principal.subject.empty());
  EXPECT_EQ(asked, std::vector<std::string>{kIssuer});

  // What is plainly no token of a trusted issuer is refused all the same, keys or none.
  EXPECT_EQ(rig.admin.verdict("not-a-token").kind, Verdict::Kind::unresolved);
  auto elsewhere = rig.person();
  elsewhere["iss"] = "https://lugh.elsewhere.example";
  EXPECT_EQ(rig.admin.verdict(rig.sign(elsewhere)).kind, Verdict::Kind::unresolved);

  rig.verifier.set_keys(kIssuer, lt::jwks(rig.key, kKid));
  EXPECT_EQ(rig.admin.verdict(token).kind, Verdict::Kind::resolved);
}

TEST(ClientAdminVerifier, AKidTheIssuersKeysDoNotHoldIsRefusedAndTheKeysLookedForAgain) {
  // Keys are read, and the token names another: anyone can write a kid, so it is refused (401),
  // and the key source is cued in case the issuer has rotated.
  Rig rig;
  std::vector<std::string> asked;
  rig.verifier.on_missing_keys([&](const std::string& issuer) { asked.push_back(issuer); });
  EXPECT_EQ(rig.admin.verdict(rig.sign(rig.person(), "k2")).kind, Verdict::Kind::unresolved);
  EXPECT_EQ(asked, std::vector<std::string>{kIssuer});
}

TEST(ClientAdminVerifier, TheAnswerIsPostedNeverGivenInline) {
  Rig rig;
  boost::asio::io_context io;
  std::vector<Verdict> answers;
  rig.admin.verify(rig.sign(rig.person()), io.get_executor(), [&](Verdict verdict) { answers.push_back(std::move(verdict)); });
  rig.admin.verify("not-a-token", io.get_executor(), [&](Verdict verdict) { answers.push_back(std::move(verdict)); });
  // Already known, and still not told on the caller's stack.
  EXPECT_TRUE(answers.empty());
  io.run();
  ASSERT_EQ(answers.size(), 2u);
  EXPECT_EQ(answers[0].kind, Verdict::Kind::resolved);
  EXPECT_EQ(answers[0].principal.subject, "u-17");
  EXPECT_EQ(answers[1].kind, Verdict::Kind::unresolved);
}

TEST(ClientAdminVerifier, ItIsTheKitsVerifier) {
  // Through the port, as dannan::admin::Api holds it.
  Rig rig(false);
  dannan::admin::Verifier& port = rig.admin;
  boost::asio::io_context io;
  std::optional<Verdict> answer;
  port.verify(rig.sign(rig.person()), io.get_executor(), [&](Verdict verdict) { answer = std::move(verdict); });
  io.run();
  ASSERT_TRUE(answer);
  EXPECT_EQ(answer->kind, Verdict::Kind::failed);
}
