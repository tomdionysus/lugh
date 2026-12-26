//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <functional>

#include "dannan/identity/crypto.h"
#include "lugh/api/app_routes.h"
#include "lugh/api/scopes.h"
#include "lugh/apps/shared_app.h"
#include "lugh/client/jose.h"
#include "lugh/core/encoding.h"
#include "lugh/directory/image.h"
#include "lugh/directory/records.h"
#include "lugh/oauth/consents.h"
#include "lugh/scopes/scope.h"
#include "lugh/session/sessions.h"
#include "lugh/signin/html.h"
#include "lugh/test/fixtures/dpop_proofs.h"
#include "lugh/test/fixtures/signin_rig.h"
#include "lugh/test/fixtures/soft_authenticator.h"

using lugh::http::verb;
using Strings = std::vector<std::string>;

namespace {

constexpr const char* kPassword = "correct horse battery";
constexpr const char* kRedirect = "https://client.example.com/cb";
// RFC 7636 appendix B.
constexpr const char* kVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
constexpr const char* kChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

std::string query_value(const std::string& uri, const std::string& name) {
  const auto question = uri.find('?');
  if (question == std::string::npos) return {};
  std::size_t at = question + 1;
  while (at < uri.size()) {
    const auto end = std::min(uri.find('&', at), uri.size());
    const auto part = uri.substr(at, end - at);
    const auto equals = part.find('=');
    if (part.substr(0, equals) == name) return dannan::encoding::percent_decode(part.substr(equals + 1), dannan::encoding::Decoding::form);
    at = end + 1;
  }
  return {};
}

std::string basic(const std::string& client_id, const std::string& secret) {
  const auto text = client_id + ":" + secret;
  auto encoded = lugh::encoding::base64url(lugh::byte_span(text));
  for (auto& c : encoded) c = c == '-' ? '+' : (c == '_' ? '/' : c);
  while (encoded.size() % 4) encoded.push_back('=');
  return "Basic " + encoded;
}

boost::json::object claims_of(const std::string& token) { return lugh::client::jws_parse(token)->claims; }

class OAuthFlowTest : public ::testing::Test {
 protected:
  explicit OAuthFlowTest(bool refuse_es256 = false) : rig(refuse_es256) {}

  void SetUp() override {
    alice = rig.enrolled("alice");
    staff = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
              rig.directory->create_group(rig.admin, "staff", "", kTestDeadline, executor, done);
            }).value;
    ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                  rig.directory->add_member(rig.admin, staff.id, alice.id, kTestDeadline, executor, done);
                }).ok());
    ASSERT_TRUE(wait_for<lugh::Outcome<lugh::scopes::Granted>>([&](lugh::Executor executor, auto done) {
                  rig.grants->group_set(rig.admin, staff.id, {"lugh:directory.read"}, std::nullopt, kTestDeadline, executor, done);
                }).ok());
  }

  // A web application allowed to staff; first party unless said otherwise.
  std::pair<lugh::apps::App, std::string> register_web(bool first_party = true, std::uint8_t grants = lugh::apps::kAuthorizationCode, bool opaque = false) {
    lugh::apps::App draft;
    draft.name = "Client";
    draft.kind = lugh::apps::Kind::web;
    draft.auth = lugh::apps::ClientAuth::client_secret_basic;
    draft.grants = grants;
    draft.redirect_uris = {kRedirect};
    draft.scopes = {"openid", "profile", "email", "groups", "offline_access", "lugh:directory.read"};
    draft.audiences = {"lugh"};
    draft.first_party = first_party;
    draft.opaque_access_tokens = opaque;
    auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
        [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    const auto id = made.value.app.client_id;
    EXPECT_TRUE(wait_for<lugh::Outcome<lugh::apps::App>>([&](lugh::Executor executor, auto done) {
                  rig.apps->access_set(rig.admin, id, staff.id, true, kTestDeadline, executor, done);
                }).ok());
    return {made.value.app, std::string(lugh::secret_text(*made.value.secret))};
  }

  static constexpr const char* kScope = "openid%20profile%20groups%20lugh%3Adirectory.read";
  static constexpr const char* kOfflineScope = "openid%20profile%20groups%20offline_access%20lugh%3Adirectory.read";

  std::string authorize_target(const std::string& client_id, const std::string& extra = "", const std::string& scope = kScope) {
    return "/oauth2/authorize?response_type=code&client_id=" + client_id + "&redirect_uri=" + dannan::encoding::percent_encode(kRedirect) + "&scope=" + scope +
           "&state=st8&nonce=n0nce&code_challenge=" + kChallenge + "&code_challenge_method=S256" + extra;
  }

  // Through the sign-in the authorisation request sends the browser to; what resuming it answers.
  SigninRig::Page resume_after_sign_in(const std::string& signin_location) {
    EXPECT_EQ(signin_location.rfind("/signin?continue=", 0), 0u) << signin_location;
    const auto form = rig.get(signin_location);
    const auto resume = form.between("name=\"continue\" value=\"", "\"");
    EXPECT_FALSE(resume.empty());
    const auto password = rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}, {"continue", resume}});
    EXPECT_EQ(password.location(), "/signin/factor");
    const auto factor = rig.get("/signin/factor");
    const auto done = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}});
    EXPECT_EQ(done.location().rfind("/oauth2/authorize/resume?id=", 0), 0u) << done.location();
    return rig.get(done.location());
  }

  // The same; the final redirect.
  std::string sign_in_through(const std::string& signin_location) { return resume_after_sign_in(signin_location).location(); }

  // Signed in as alice, with her password and TOTP, outside any authorisation request.
  void sign_in_alice() {
    ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
    ASSERT_EQ(rig.post("/signin/factor", {{"csrf", rig.get("/signin/factor").csrf()}, {"code", rig.code_for(rig.secret)}}).location(), "/signin/done");
  }

  // An administrator's change to an application.
  void change_app(const std::string& client_id, const std::function<void(lugh::apps::App&)>& change) {
    auto app = wait_for<lugh::Outcome<std::optional<lugh::apps::App>>>(
        [&](lugh::Executor executor, auto done) { rig.apps->app(client_id, kTestDeadline, executor, done); });
    ASSERT_TRUE(app.ok() && app.value) << client_id;
    change(*app.value);
    const auto replaced = wait_for<lugh::Outcome<lugh::apps::App>>(
        [&](lugh::Executor executor, auto done) { rig.apps->replace(rig.admin, *app.value, std::nullopt, kTestDeadline, executor, done); });
    ASSERT_TRUE(replaced.ok()) << replaced.message;
  }

  SigninRig::Page redeem(const std::string& client_id, const std::string& secret, const std::string& code, const std::string& verifier = kVerifier) {
    return rig.request(verb::post, "/oauth2/token",
                       {{"grant_type", "authorization_code"}, {"code", code}, {"redirect_uri", kRedirect}, {"code_verifier", verifier}},
                       {{"Authorization", basic(client_id, secret)}});
  }

  SigninRig rig;
  lugh::directory::User alice;
  lugh::directory::Group staff;
};

// The same, on a directory that refuses to sign with ES256.
class OAuthFlowWithoutEs256Test : public OAuthFlowTest {
 protected:
  OAuthFlowWithoutEs256Test() : OAuthFlowTest(true) {}
};

std::string error_of(const SigninRig::Page& page) { return std::string(boost::json::parse(page.body).at("error").as_string()); }

lugh::client::SigningAlgorithm algorithm_of(const std::string& token) { return lugh::client::jws_parse(token)->algorithm; }

}  // namespace

// The access token is signed with what its audiences read, the ID token with what the application
// does: ML-DSA-65, until a record says ES256.
TEST_F(OAuthFlowTest, TokensAreSignedAsTheRecordsSay) {
  using lugh::client::SigningAlgorithm;
  const auto [app, secret] = register_web();
  sign_in_alice();
  const auto tokens = [&, id = app.client_id, secret = secret] {
    const auto answer = redeem(id, secret, query_value(rig.get(authorize_target(id)).location(), "code"));
    EXPECT_EQ(answer.status, 200u) << answer.body;
    const auto body = boost::json::parse(answer.body);
    return std::pair(algorithm_of(std::string(body.at("access_token").as_string())), algorithm_of(std::string(body.at("id_token").as_string())));
  };
  EXPECT_EQ(tokens(), std::pair(SigningAlgorithm::ml_dsa_65, SigningAlgorithm::ml_dsa_65));

  lugh::apps::App api;
  api.name = "toms";
  api.kind = lugh::apps::Kind::api;
  api.prefix = "toms";
  api.signing = SigningAlgorithm::es256;
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::apps::Apps::Made>>([&](lugh::Executor executor, auto done) {
                rig.apps->create(rig.admin, api, kTestDeadline, executor, done);
              }).ok());
  change_app(app.client_id, [](lugh::apps::App& changed) { changed.audiences = {"lugh", "toms"}; });
  EXPECT_EQ(tokens(), std::pair(SigningAlgorithm::es256, SigningAlgorithm::ml_dsa_65)) << "one of its audiences reads only ES256";

  change_app(app.client_id, [](lugh::apps::App& changed) {
    changed.audiences = {"lugh"};
    changed.signing = SigningAlgorithm::es256;
  });
  EXPECT_EQ(tokens(), std::pair(SigningAlgorithm::es256, SigningAlgorithm::es256));
}

// Refused before anything is spent: once the record is put right, the same code and the same
// refresh token are still good.
TEST_F(OAuthFlowWithoutEs256Test, ARefusalSpendsNoCodeAndNoRefreshToken) {
  using lugh::client::SigningAlgorithm;
  const auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken);
  const auto reads = [&, id = app.client_id](SigningAlgorithm algorithm) { change_app(id, [&](lugh::apps::App& changed) { changed.signing = algorithm; }); };
  sign_in_alice();
  reads(SigningAlgorithm::es256);
  const auto code = query_value(rig.get(authorize_target(app.client_id, "", kOfflineScope)).location(), "code");
  const auto refused = redeem(app.client_id, secret, code);
  EXPECT_EQ(refused.status, 500u) << refused.body;
  EXPECT_EQ(error_of(refused), "server_error");

  reads(SigningAlgorithm::ml_dsa_65);
  const auto tokens = redeem(app.client_id, secret, code);
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto refresh_token = std::string(boost::json::parse(tokens.body).at("refresh_token").as_string());
  const auto refresh = [&, id = app.client_id, secret = secret] {
    return rig.request(verb::post, "/oauth2/token", {{"grant_type", "refresh_token"}, {"refresh_token", refresh_token}},
                       {{"Authorization", basic(id, secret)}});
  };
  reads(SigningAlgorithm::es256);
  EXPECT_EQ(refresh().status, 500u);
  reads(SigningAlgorithm::ml_dsa_65);
  EXPECT_EQ(refresh().status, 200u);
}

// The whole of it: no session, so to sign-in; back with a code; the code for tokens.
TEST_F(OAuthFlowTest, TheCodeFlowWithPkce) {
  const auto [app, secret] = register_web();
  const auto first = rig.get(authorize_target(app.client_id));
  ASSERT_EQ(first.status, 303u) << first.body;
  const auto back = sign_in_through(first.location());
  ASSERT_EQ(back.rfind(kRedirect, 0), 0u) << back;
  EXPECT_EQ(query_value(back, "state"), "st8");
  EXPECT_EQ(query_value(back, "iss"), SigninRig::kIssuer);
  const auto code = query_value(back, "code");
  ASSERT_FALSE(code.empty());

  const auto tokens = redeem(app.client_id, secret, code);
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  EXPECT_EQ(tokens.header("Cache-Control"), "no-store");
  const auto body = boost::json::parse(tokens.body);
  EXPECT_EQ(body.at("token_type"), "Bearer");
  EXPECT_EQ(body.at("expires_in"), 300);
  EXPECT_EQ(body.at("scope"), "groups lugh:directory.read openid profile");

  const auto access = std::string(body.at("access_token").as_string());
  const auto access_claims = claims_of(access);
  EXPECT_EQ(lugh::client::jws_parse(access)->typ, "at+jwt");
  EXPECT_EQ(access_claims.at("sub"), boost::json::value(alice.id));
  EXPECT_EQ(access_claims.at("client_id"), boost::json::value(app.client_id));
  EXPECT_EQ(access_claims.at("aud"), (boost::json::array{"lugh"}));
  EXPECT_EQ(access_claims.at("acr"), "urn:lugh:acr:mfa");
  EXPECT_EQ(access_claims.at("amr"), (boost::json::array{"pwd", "otp"}));

  const auto id = claims_of(std::string(body.at("id_token").as_string()));
  EXPECT_EQ(id.at("iss"), boost::json::value(SigninRig::kIssuer));
  EXPECT_EQ(id.at("aud"), boost::json::value(app.client_id));
  EXPECT_EQ(id.at("nonce"), "n0nce");
  EXPECT_EQ(id.at("preferred_username"), "alice");
  EXPECT_EQ(id.at("groups"), (boost::json::array{"staff"}));
  // OIDC Core 3.1.3.6: the left half of SHA-256 of the access token.
  const auto hash = dannan::identity::sha256(lugh::byte_span(access));
  EXPECT_EQ(id.at("at_hash"), boost::json::value(lugh::encoding::base64url(std::span<const unsigned char>(hash.bytes).first(16))));

  // At mfa the token reads what is alice's own, and is challenged to step up (RFC 9470) before it
  // administers or changes anything of hers. A scope it lacks is refused as that.
  const auto as_token = [&](verb method, const std::string& target, const std::string& json = "") {
    return rig.send(method, target, json, {{"Content-Type", "application/json"}, {"Authorization", "Bearer " + access}});
  };
  EXPECT_EQ(as_token(verb::get, "/api/v1/me").status, 200u);
  const auto sessions = as_token(verb::get, "/api/v1/me/sessions");
  ASSERT_EQ(sessions.status, 200u) << sessions.body;
  const auto sid = std::string(boost::json::parse(sessions.body).at("sessions").as_array().at(0).at("sid").as_string());
  EXPECT_EQ(as_token(verb::get, "/api/v1/me/app-passwords").status, 200u);
  for (const auto& challenged :
       {as_token(verb::get, "/api/v1/users"), as_token(verb::delete_, "/api/v1/me/sessions/" + sid),
        as_token(verb::post, "/api/v1/me/app-passwords", R"({"name":"mail"})"), as_token(verb::delete_, "/api/v1/me/app-passwords/anything")}) {
    EXPECT_EQ(challenged.status, 401u) << challenged.body;
    EXPECT_EQ(boost::json::parse(challenged.body).at("error").at("code"), "phr_required");
    EXPECT_EQ(challenged.header("WWW-Authenticate"), "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:lugh:acr:phr\"");
  }
  EXPECT_EQ(boost::json::parse(as_token(verb::get, "/api/v1/me/sessions").body).at("sessions").as_array().size(), 1u) << "nothing was ended";
  EXPECT_EQ(as_token(verb::post, "/api/v1/users").status, 403u);
  // And userinfo with what she let it see.
  const auto info = rig.request(verb::get, "/oauth2/userinfo", {}, {{"Authorization", "Bearer " + access}});
  ASSERT_EQ(info.status, 200u) << info.body;
  EXPECT_EQ(boost::json::parse(info.body).at("sub"), boost::json::value(alice.id));

  // A code works once.
  EXPECT_EQ(boost::json::parse(redeem(app.client_id, secret, code).body).at("error"), "invalid_grant");
}

TEST_F(OAuthFlowTest, ACodeIsBoundToItsClientRedirectAndVerifier) {
  const auto [app, secret] = register_web();
  const auto [other, other_secret] = register_web();
  rig.get(authorize_target(app.client_id));
  const auto first = rig.get(authorize_target(app.client_id));
  const auto code = [&] {
    const auto back = rig.get(authorize_target(app.client_id));
    return query_value(back.location(), "code");
  };
  // Signed in once, the next request goes straight back with a code.
  sign_in_through(first.location());

  EXPECT_EQ(boost::json::parse(redeem(app.client_id, secret, code(), std::string(43, 'a')).body).at("error"), "invalid_grant");
  EXPECT_EQ(boost::json::parse(redeem(other.client_id, other_secret, code()).body).at("error"), "invalid_grant");
  const auto wrong_secret = redeem(app.client_id, "not it", code());
  EXPECT_EQ(wrong_secret.status, 401u);
  EXPECT_EQ(boost::json::parse(wrong_secret.body).at("error"), "invalid_client");
  const auto other_uri =
      rig.request(verb::post, "/oauth2/token",
                  {{"grant_type", "authorization_code"}, {"code", code()}, {"redirect_uri", "https://client.example.com/x"}, {"code_verifier", kVerifier}},
                  {{"Authorization", basic(app.client_id, secret)}});
  EXPECT_EQ(boost::json::parse(other_uri.body).at("error"), "invalid_grant");
  EXPECT_EQ(redeem(app.client_id, secret, code()).status, 200u);
}

TEST_F(OAuthFlowTest, RefusalsAtTheAuthorizationEndpoint) {
  const auto [app, secret] = register_web();
  // An unknown client or redirect: a page on Lugh, never a redirect.
  EXPECT_EQ(rig.get("/oauth2/authorize?client_id=app_nobody").status, 400u);
  const auto bad_uri = rig.get("/oauth2/authorize?response_type=code&client_id=" + app.client_id + "&redirect_uri=https%3A%2F%2Fevil.example.com%2Fcb");
  EXPECT_EQ(bad_uri.status, 400u);
  EXPECT_TRUE(bad_uri.location().empty());
  // Anything else goes back with state and iss.
  const auto no_pkce = rig.get(authorize_target(app.client_id, "&code_challenge_method=plain"));
  EXPECT_EQ(query_value(no_pkce.location(), "error"), "invalid_request");
  EXPECT_EQ(query_value(no_pkce.location(), "state"), "st8");
  // prompt=none without a session.
  const auto silent = rig.get(authorize_target(app.client_id, "&prompt=none"));
  EXPECT_EQ(query_value(silent.location(), "error"), "login_required");
  // phr (P11): asked for and not yet held, the user goes to sign in, as for any other level.
  const auto phr = rig.get(authorize_target(app.client_id, "&acr_values=urn%3Alugh%3Aacr%3Aphr"));
  EXPECT_EQ(phr.location().rfind("/signin?continue=", 0), 0u) << phr.location();
}

// A session at mfa is not enough for an application that needs phr: back to sign in, or, asked
// not to prompt, login_required.
TEST_F(OAuthFlowTest, PhrIsNotMetByAnMfaSession) {
  const auto [app, secret] = register_web();
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  ASSERT_EQ(rig.post("/signin/factor", {{"csrf", rig.get("/signin/factor").csrf()}, {"code", rig.code_for(rig.secret)}}).location(), "/signin/done");
  const auto phr = rig.get(authorize_target(app.client_id, "&acr_values=urn%3Alugh%3Aacr%3Aphr"));
  EXPECT_EQ(phr.location().rfind("/signin?continue=", 0), 0u) << phr.location();
  EXPECT_EQ(query_value(phr.location(), "acr"), "urn:lugh:acr:phr") << "the level wanted goes with it";
  const auto silent = rig.get(authorize_target(app.client_id, "&acr_values=urn%3Alugh%3Aacr%3Aphr&prompt=none"));
  EXPECT_EQ(query_value(silent.location(), "error"), "login_required");
}

// An application's own least level (its acr) is asked for, as a request's acr_values is.
TEST_F(OAuthFlowTest, TheApplicationsLeastLevelIsMet) {
  const auto [app, secret] = register_web();
  change_app(app.client_id, [](lugh::apps::App& changed) { changed.acr = "urn:lugh:acr:phr"; });
  sign_in_alice();
  const auto asked = rig.get(authorize_target(app.client_id));
  EXPECT_EQ(asked.location().rfind("/signin?continue=", 0), 0u) << asked.location();
  EXPECT_EQ(query_value(asked.location(), "acr"), "urn:lugh:acr:phr");
}

// max_age (OIDC Core 3.1.2.1), from the request or the application: a sign-in older than it is
// done again; a younger one is enough.
TEST_F(OAuthFlowTest, MaxAgeSendsAnOldSignInBack) {
  const auto [app, secret] = register_web();
  sign_in_alice();
  EXPECT_FALSE(query_value(rig.get(authorize_target(app.client_id, "&max_age=600")).location(), "code").empty()) << "a fresh sign-in is young enough";
  rig.advance(std::chrono::minutes(11));
  EXPECT_EQ(rig.get(authorize_target(app.client_id, "&max_age=600")).location().rfind("/signin?continue=", 0), 0u);
  EXPECT_FALSE(query_value(rig.get(authorize_target(app.client_id)).location(), "code").empty()) << "without max_age the session is enough";

  change_app(app.client_id, [](lugh::apps::App& changed) { changed.max_age = 600; });
  EXPECT_EQ(rig.get(authorize_target(app.client_id)).location().rfind("/signin?continue=", 0), 0u) << "the application's own max_age";
  const auto silent = rig.get(authorize_target(app.client_id, "&prompt=none"));
  EXPECT_EQ(query_value(silent.location(), "error"), "login_required");
}

// prompt=login (OIDC Core 3.1.2.1): signed in or not, the person signs in again, and a sign-in
// made after the request was asked meets it.
TEST_F(OAuthFlowTest, PromptLoginSignsInAgain) {
  const auto [app, secret] = register_web();
  sign_in_alice();
  const auto asked = rig.get(authorize_target(app.client_id, "&prompt=login"));
  ASSERT_EQ(asked.location().rfind("/signin?continue=", 0), 0u) << asked.location();
  // Into the next TOTP step, since a code is good once.
  rig.advance(std::chrono::seconds(31));
  const auto back = sign_in_through(asked.location());
  EXPECT_FALSE(query_value(back, "code").empty()) << back;
}

// prompt=none where consent is still to be given: consent_required, never a page.
TEST_F(OAuthFlowTest, PromptNoneWithoutConsent) {
  const auto [app, secret] = register_web(false);
  sign_in_alice();
  const auto silent = rig.get(authorize_target(app.client_id, "&prompt=none"));
  EXPECT_EQ(query_value(silent.location(), "error"), "consent_required");
  EXPECT_EQ(query_value(silent.location(), "state"), "st8");
}

// Disabled or removed while its user was signing in: the request it was waiting with signs no one
// in.
TEST_F(OAuthFlowTest, AnApplicationGoneWhileSigningInSignsNoOneIn) {
  const auto [app, secret] = register_web();
  const auto first = rig.get(authorize_target(app.client_id));
  change_app(app.client_id, [](lugh::apps::App& changed) { changed.state = lugh::apps::State::disabled; });
  const auto disabled = resume_after_sign_in(first.location());
  EXPECT_EQ(disabled.status, 400u);
  EXPECT_TRUE(disabled.says("not allowed to sign anyone in")) << disabled.body;
  EXPECT_TRUE(disabled.location().empty());

  const auto [other, other_secret] = register_web();
  const auto pending = rig.get(authorize_target(other.client_id, "&prompt=login"));
  ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                rig.apps->remove(rig.admin, other.client_id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  rig.advance(std::chrono::seconds(31));
  const auto removed = resume_after_sign_in(pending.location());
  EXPECT_EQ(removed.status, 400u);
  EXPECT_TRUE(removed.location().empty());
}

// What cannot even say which application it is for, or names a pushed request it may not use.
TEST_F(OAuthFlowTest, RequestsThatNameNoUsableApplication) {
  const auto [app, secret] = register_web();
  const auto [other, other_secret] = register_web();
  EXPECT_EQ(rig.get("/oauth2/authorize?response_type=code").status, 400u);
  EXPECT_EQ(rig.get("/oauth2/authorize?client_id=" + app.client_id + "&request_uri=https%3A%2F%2Fevil.example.com%2Fr").status, 400u);
  const auto pushed = rig.request(verb::post, "/oauth2/par",
                                  {{"response_type", "code"},
                                   {"redirect_uri", kRedirect},
                                   {"scope", "openid"},
                                   {"state", "p1"},
                                   {"nonce", "n1"},
                                   {"code_challenge", kChallenge},
                                   {"code_challenge_method", "S256"}},
                                  {{"Authorization", basic(app.client_id, secret)}});
  ASSERT_EQ(pushed.status, 201u) << pushed.body;
  const auto uri = std::string(boost::json::parse(pushed.body).at("request_uri").as_string());
  const auto stolen = rig.get("/oauth2/authorize?client_id=" + other.client_id + "&request_uri=" + dannan::encoding::percent_encode(uri));
  EXPECT_EQ(stolen.status, 400u);
  EXPECT_TRUE(stolen.location().empty());
  // The token endpoint's body is a form, one value per name.
  const auto twice = rig.send(verb::post, "/oauth2/token", "grant_type=client_credentials&grant_type=client_credentials",
                              {{"Content-Type", "application/x-www-form-urlencoded"}, {"Authorization", basic(app.client_id, secret)}});
  EXPECT_EQ(twice.status, 400u);
  EXPECT_EQ(boost::json::parse(twice.body).at("error"), "invalid_request");
}

TEST_F(OAuthFlowTest, OnlyTheAppsGroupsMayUseIt) {
  const auto [app, secret] = register_web();
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::apps::App>>([&](lugh::Executor executor, auto done) {
                rig.apps->access_set(rig.admin, app.client_id, staff.id, false, kTestDeadline, executor, done);
              }).ok());
  const auto back = sign_in_through(rig.get(authorize_target(app.client_id)).location());
  EXPECT_EQ(query_value(back, "error"), "access_denied");
}

// A third-party application asks once; a first-party one never.
TEST_F(OAuthFlowTest, ConsentForThirdParties) {
  const auto [app, secret] = register_web(false);
  const auto at_consent = sign_in_through(rig.get(authorize_target(app.client_id)).location());
  ASSERT_EQ(at_consent.rfind("/oauth2/consent?id=", 0), 0u) << at_consent;
  const auto page = rig.get(at_consent);
  ASSERT_EQ(page.status, 200u) << page.body;
  EXPECT_TRUE(page.says("Client"));
  EXPECT_TRUE(page.says("See which groups you are in"));
  const auto id = page.between("name=\"id\" value=\"", "\"");

  EXPECT_EQ(rig.post("/oauth2/consent", {{"csrf", "forged"}, {"id", id}, {"decision", "allow"}}).status, 400u);
  const auto allowed = rig.post("/oauth2/consent", {{"csrf", page.csrf()}, {"id", id}, {"decision", "allow"}});
  EXPECT_FALSE(query_value(allowed.location(), "code").empty()) << allowed.location();
  EXPECT_TRUE(rig.audited("consent.grant"));
  // Asked again for the same: straight back.
  EXPECT_FALSE(query_value(rig.get(authorize_target(app.client_id)).location(), "code").empty());
  // prompt=consent asks anyway; denying sends access_denied.
  const auto again = rig.get(rig.get(authorize_target(app.client_id, "&prompt=consent")).location());
  const auto denied = rig.post("/oauth2/consent", {{"csrf", again.csrf()}, {"id", again.between("name=\"id\" value=\"", "\"")}, {"decision", "deny"}});
  EXPECT_EQ(query_value(denied.location(), "error"), "access_denied");
}

// The application gets a handle that says nothing; Lugh reads it for whoever may ask.
TEST_F(OAuthFlowTest, AnOpaqueAccessToken) {
  const auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode, true);

  const auto first = rig.get(authorize_target(app.client_id));
  const auto tokens = redeem(app.client_id, secret, query_value(sign_in_through(first.location()), "code"));
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto body = boost::json::parse(tokens.body);
  const auto access = std::string(body.at("access_token").as_string());
  ASSERT_EQ(access.rfind("lo_", 0), 0u);
  EXPECT_FALSE(lugh::client::jws_parse(access));

  // The ID token's at_hash is of what the client was given (OIDC Core 3.1.3.6).
  const auto digest = dannan::identity::sha256(lugh::byte_span(access));
  const auto expected = lugh::encoding::base64url(std::span<const unsigned char>(digest.bytes).first(16));
  EXPECT_EQ(claims_of(std::string(body.at("id_token").as_string())).at("at_hash"), boost::json::value(expected));

  // Good at userinfo, and read by introspection with the same claims a JWT would carry.
  const auto bearer = std::vector<std::pair<std::string, std::string>>{{"Authorization", "Bearer " + access}};
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 200u);
  const auto looked = rig.request(verb::post, "/oauth2/introspect", {{"token", access}}, {{"Authorization", basic(app.client_id, secret)}});
  ASSERT_EQ(looked.status, 200u) << looked.body;
  const auto claims = boost::json::parse(looked.body);
  EXPECT_EQ(claims.at("active"), true);
  EXPECT_EQ(claims.at("sub"), boost::json::value(alice.id));
  EXPECT_EQ(claims.at("client_id"), boost::json::value(app.client_id));

  // Never at the API, though its audiences name it and its scopes would do.
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, bearer).status, 401u);

  // A handle Lugh did not make, and one revoked.
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, {{"Authorization", "Bearer lo_madeup"}}).status, 401u);
  EXPECT_EQ(rig.request(verb::post, "/oauth2/revoke", {{"token", access}}, {{"Authorization", basic(app.client_id, secret)}}).status, 200u);
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 401u);
  const auto after = rig.request(verb::post, "/oauth2/introspect", {{"token", access}}, {{"Authorization", basic(app.client_id, secret)}});
  EXPECT_EQ(boost::json::parse(after.body).at("active"), false);
}

// Its life is the signed token's.
TEST_F(OAuthFlowTest, AnOpaqueAccessTokenExpires) {
  const auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode, true);
  const auto first = rig.get(authorize_target(app.client_id));
  const auto tokens = redeem(app.client_id, secret, query_value(sign_in_through(first.location()), "code"));
  const auto access = std::string(boost::json::parse(tokens.body).at("access_token").as_string());
  const auto bearer = std::vector<std::pair<std::string, std::string>>{{"Authorization", "Bearer " + access}};
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 200u);
  rig.advance(std::chrono::seconds(300 + 61));
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 401u);
}

// A client acting for itself, and bound to its key: the proof is over the handle it was given.
TEST_F(OAuthFlowTest, AnOpaqueTokenBoundToAKey) {
  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::client_secret_basic;
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read"};
  draft.audiences = {"lugh"};
  draft.sender = lugh::apps::SenderConstraint::dpop;
  draft.opaque_access_tokens = true;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto credential = basic(made.value.app.client_id, std::string(lugh::secret_text(*made.value.secret)));
  DpopClient client;
  const auto now = rig.wall.unix_ms() / 1000;
  const auto issued = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}},
                                  {{"Authorization", credential}, {"DPoP", client.proof("POST", std::string(SigninRig::kIssuer) + "/oauth2/token", now)}});
  ASSERT_EQ(issued.status, 200u) << issued.body;
  const auto access = std::string(boost::json::parse(issued.body).at("access_token").as_string());
  ASSERT_EQ(access.rfind("lo_", 0), 0u);
  const auto looked = rig.request(verb::post, "/oauth2/introspect", {{"token", access}}, {{"Authorization", credential}});
  ASSERT_EQ(looked.status, 200u) << looked.body;
  const auto claims = boost::json::parse(looked.body);
  EXPECT_EQ(claims.at("active"), true);
  EXPECT_EQ(claims.at("cnf").at("jkt"), boost::json::value(lugh::oauth::jwk_thumbprint({"", client.key.algorithm(), client.key.public_key()})));
  // The API refuses it however it is presented.
  const auto users = std::string(SigninRig::kIssuer) + "/api/v1/users";
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "DPoP " + access}, {"DPoP", client.proof("GET", users, now, access)}}).status, 401u);
}

// form-action 'self' follows a form's redirects, so what follows a form leaves Lugh by a page,
// under the page policy, with the code in it escaped; a plain request still redirects.
TEST_F(OAuthFlowTest, AfterAFormTheWayBackIsAPage) {
  const auto [app, secret] = register_web(false);
  const auto first = rig.get(authorize_target(app.client_id));
  const auto form = rig.get(first.location());
  const auto resume = form.between("name=\"continue\" value=\"", "\"");
  rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}, {"continue", resume}});
  const auto factor = rig.get("/signin/factor");
  const auto done = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}});
  const auto at_consent = rig.get(done.location());
  ASSERT_EQ(at_consent.status, 303u) << at_consent.body;
  const auto page = rig.get(at_consent.location());

  const auto allowed = rig.post("/oauth2/consent", {{"csrf", page.csrf()}, {"id", page.between("name=\"id\" value=\"", "\"")}, {"decision", "allow"}});
  EXPECT_EQ(allowed.status, 200u);
  EXPECT_TRUE(allowed.leaves());
  EXPECT_TRUE(allowed.header("Location").empty());
  EXPECT_EQ(allowed.header("Content-Security-Policy"), lugh::signin::kPagePolicy);
  EXPECT_EQ(allowed.header("Cache-Control"), "no-store");
  EXPECT_TRUE(allowed.says("&amp;state=st8"));
  EXPECT_FALSE(query_value(allowed.location(), "code").empty());
  EXPECT_EQ(query_value(allowed.location(), "state"), "st8");
  ASSERT_EQ(redeem(app.client_id, secret, query_value(allowed.location(), "code")).status, 200u);

  // Already allowed, with a session: nothing but links led here.
  const auto plain = rig.get(authorize_target(app.client_id));
  EXPECT_EQ(plain.status, 303u);
  EXPECT_FALSE(plain.leaves());
}

// After a sign-in the code comes by a page too, and refusals the same way.
TEST_F(OAuthFlowTest, AfterASignInTheWayBackIsAPage) {
  const auto [app, secret] = register_web();
  const auto first = rig.get(authorize_target(app.client_id));
  const auto form = rig.get(first.location());
  const auto resume = form.between("name=\"continue\" value=\"", "\"");
  rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}, {"continue", resume}});
  const auto factor = rig.get("/signin/factor");
  const auto done = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}});
  const auto back = rig.get(done.location());
  EXPECT_EQ(back.status, 200u) << back.body;
  EXPECT_TRUE(back.leaves());
  EXPECT_FALSE(query_value(back.location(), "code").empty());
}

// A client acting for itself: client credentials, its own scopes, a service caller at the API.
TEST_F(OAuthFlowTest, ClientCredentials) {
  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::client_secret_basic;
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read", "lugh:audit.read"};
  draft.audiences = {"lugh"};
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok());
  const auto id = made.value.app.client_id;
  const auto secret = std::string(lugh::secret_text(*made.value.secret));

  const auto token = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}, {"scope", "lugh:directory.read"}},
                                 {{"Authorization", basic(id, secret)}});
  ASSERT_EQ(token.status, 200u) << token.body;
  const auto access = std::string(boost::json::parse(token.body).at("access_token").as_string());
  EXPECT_EQ(claims_of(access).at("sub"), boost::json::value(id));
  EXPECT_FALSE(boost::json::parse(token.body).as_object().contains("id_token"));
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "Bearer " + access}}).status, 200u);
  // It holds directory.read, not directory.write.
  EXPECT_EQ(rig.request(verb::post, "/api/v1/users", {}, {{"Authorization", "Bearer " + access}}).status, 403u);
  // Not userinfo: there is no person.
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, {{"Authorization", "Bearer " + access}}).status, 401u);

  const auto too_much =
      rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}, {"scope", "lugh:apps.write"}}, {{"Authorization", basic(id, secret)}});
  EXPECT_EQ(boost::json::parse(too_much.body).at("error"), "invalid_scope");
  // A bad token is no caller, and never falls back to a session.
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "Bearer " + access + "x"}}).status, 401u);
}

// private_key_jwt: an assertion signed with a key the client registered, used once.
TEST_F(OAuthFlowTest, PrivateKeyJwt) {
  const auto key = lugh::client::SigningKey::generate(signers().es256);
  const auto jwk = *lugh::client::public_jwk({"k1", lugh::client::SigningAlgorithm::es256, key.public_key()});
  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::private_key_jwt;
  draft.jwks = boost::json::serialize(boost::json::object{{"keys", boost::json::array{jwk}}});
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read"};
  draft.audiences = {"lugh"};
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  const auto now = rig.wall.unix_ms() / 1000;
  const auto assertion = [&](const std::string& jti, std::uint64_t exp, const std::string& aud) {
    return lugh::client::jws_sign(key, "k1", "JWT", boost::json::object{{"iss", id}, {"sub", id}, {"aud", aud}, {"exp", exp}, {"jti", jti}});
  };
  const auto ask = [&](const std::string& signed_assertion) {
    return rig.request(verb::post, "/oauth2/token",
                       {{"grant_type", "client_credentials"},
                        {"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
                        {"client_assertion", signed_assertion}});
  };
  const std::string endpoint = std::string(SigninRig::kIssuer) + "/oauth2/token";
  EXPECT_EQ(ask(assertion("j1", now + 60, endpoint)).status, 200u);
  EXPECT_EQ(ask(assertion("j1", now + 60, endpoint)).status, 401u);
  EXPECT_EQ(ask(assertion("j2", now + 60, "https://elsewhere.example.com")).status, 401u);
  EXPECT_EQ(ask(assertion("j3", now - 1, endpoint)).status, 401u);
  EXPECT_EQ(ask(assertion("j4", now + 3600, endpoint)).status, 401u);
  const auto stranger = lugh::client::SigningKey::generate(signers().es256);
  EXPECT_EQ(
      ask(lugh::client::jws_sign(stranger, "k1", "JWT", boost::json::object{{"iss", id}, {"sub", id}, {"aud", endpoint}, {"exp", now + 60}, {"jti", "j5"}}))
          .status,
      401u);
}

// RFC 7523 section 3 and RFC 7521 section 4.2: every claim of a client assertion is checked; and
// RFC 6749 section 2.3: a client presents one credential, the one it registered, in its place.
TEST_F(OAuthFlowTest, EveryPartOfAClientCredentialIsChecked) {
  const auto key = lugh::client::SigningKey::generate(signers().es256);
  const auto jwk = *lugh::client::public_jwk({"k1", lugh::client::SigningAlgorithm::es256, key.public_key()});
  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::private_key_jwt;
  draft.jwks = boost::json::serialize(boost::json::object{{"keys", boost::json::array{jwk}}});
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read"};
  draft.audiences = {"lugh"};
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  const auto now = rig.wall.unix_ms() / 1000;
  const std::string issuer = SigninRig::kIssuer;
  const std::string endpoint = issuer + "/oauth2/token";
  constexpr const char* kJwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

  int jtis = 0;
  const auto claims = [&] {
    return boost::json::object{{"iss", id}, {"sub", id}, {"aud", endpoint}, {"exp", now + 60}, {"jti", "j" + std::to_string(++jtis)}};
  };
  const auto sign = [&](const boost::json::object& with) { return lugh::client::jws_sign(key, "k1", "JWT", with); };
  const auto ask = [&](std::map<std::string, std::string> form, std::vector<std::pair<std::string, std::string>> headers = {}) {
    form.emplace("grant_type", "client_credentials");
    return rig.request(verb::post, "/oauth2/token", form, headers).status;
  };
  const auto asserting = [&](const boost::json::object& with) { return ask({{"client_assertion_type", kJwtBearer}, {"client_assertion", sign(with)}}); };
  const auto without = [&](const char* claim) {
    auto out = claims();
    out.erase(claim);
    return out;
  };
  const auto changed = [&](const char* claim, boost::json::value value) {
    auto out = claims();
    out[claim] = std::move(value);
    return out;
  };

  for (const auto* claim : {"iss", "sub", "aud", "exp", "jti"}) EXPECT_EQ(asserting(without(claim)), 401u) << "no " << claim;
  EXPECT_EQ(asserting(changed("iss", 7)), 401u);
  EXPECT_EQ(asserting(changed("iss", "no-such-client")), 401u);
  EXPECT_EQ(asserting(changed("sub", 7)), 401u);
  EXPECT_EQ(asserting(changed("sub", "another-client")), 401u);
  EXPECT_EQ(asserting(changed("aud", boost::json::array{"https://elsewhere.example.com", 7})), 401u);
  EXPECT_EQ(asserting(changed("exp", "soon")), 401u);
  EXPECT_EQ(asserting(changed("jti", 7)), 401u);
  EXPECT_EQ(asserting(changed("jti", "")), 401u);
  // The audience is this server, by its issuer or the endpoint the assertion is sent to, alone or
  // among others.
  EXPECT_EQ(asserting(changed("aud", boost::json::array{"https://elsewhere.example.com", endpoint})), 200u);
  EXPECT_EQ(asserting(changed("aud", boost::json::string(issuer))), 200u);
  EXPECT_EQ(asserting(changed("aud", boost::json::string(issuer + "/oauth2/par"))), 200u);

  // The assertion's own form.
  EXPECT_EQ(ask({{"client_assertion_type", "urn:example:other"}, {"client_assertion", sign(claims())}}), 401u);
  EXPECT_EQ(ask({{"client_assertion_type", kJwtBearer}, {"client_assertion", "not.a.jwt"}}), 401u);
  EXPECT_EQ(ask({{"client_assertion_type", kJwtBearer}, {"client_assertion", sign(claims())}, {"client_id", "another-client"}}), 401u);
  EXPECT_EQ(ask({{"client_assertion_type", kJwtBearer}, {"client_assertion", sign(claims())}, {"client_id", id}}), 200u) << "client_id may repeat it";

  // One credential, in its place.
  EXPECT_EQ(ask({{"client_assertion_type", kJwtBearer}, {"client_assertion", sign(claims())}, {"client_secret", "s"}}), 401u);
  EXPECT_EQ(ask({{"client_assertion_type", kJwtBearer}, {"client_assertion", sign(claims())}}, {{"Authorization", basic(id, "s")}}), 401u);
  EXPECT_EQ(ask({}, {{"Authorization", basic(id, "s")}}), 401u) << "this client signs an assertion";
  EXPECT_EQ(ask({}), 401u) << "no client at all";
  EXPECT_EQ(ask({}, {{"Authorization", "Bearer " + id}}), 401u);
  EXPECT_EQ(ask({}, {{"Authorization", "Basic !!!"}}), 401u);
  EXPECT_EQ(ask({}, {{"Authorization", "Basic " + std::string("bm9jb2xvbg==")}}), 401u) << "no colon";

  // A disabled client is no client, whatever it signs.
  change_app(id, [](lugh::apps::App& app) { app.state = lugh::apps::State::disabled; });
  EXPECT_EQ(asserting(claims()), 401u);
}

// A public client presents nothing, and a certificate-bound one only its certificate.
TEST_F(OAuthFlowTest, AClientPresentsOnlyWhatItRegistered) {
  lugh::apps::App spa;
  spa.name = "spa";
  spa.kind = lugh::apps::Kind::spa;
  spa.auth = lugh::apps::ClientAuth::none;
  spa.grants = lugh::apps::kAuthorizationCode;
  spa.redirect_uris = {kRedirect};
  spa.scopes = {"openid"};
  lugh::apps::App hub;
  hub.name = "hub";
  hub.kind = lugh::apps::Kind::service;
  hub.auth = lugh::apps::ClientAuth::tls_client_auth;
  hub.tls_thumbprint = std::string(43, 'A');
  hub.grants = lugh::apps::kClientCredentials;
  hub.client_scopes = {"lugh:directory.read"};
  for (const auto& draft : {spa, hub}) {
    const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
        [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    ASSERT_TRUE(made.ok()) << made.message;
    const auto answer =
        rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}}, {{"Authorization", basic(made.value.app.client_id, "s")}});
    EXPECT_EQ(answer.status, 401u) << draft.name;
    EXPECT_EQ(boost::json::parse(answer.body).at("error"), "invalid_client") << draft.name;
  }
}

// RFC 9126: the parameters pushed by an authenticated client, used by reference once.
TEST_F(OAuthFlowTest, PushedAuthorizationRequests) {
  const auto [app, secret] = register_web();
  const auto pushed = rig.request(verb::post, "/oauth2/par",
                                  {{"response_type", "code"},
                                   {"redirect_uri", kRedirect},
                                   {"scope", "openid"},
                                   {"state", "p1"},
                                   {"nonce", "n1"},
                                   {"code_challenge", kChallenge},
                                   {"code_challenge_method", "S256"}},
                                  {{"Authorization", basic(app.client_id, secret)}});
  ASSERT_EQ(pushed.status, 201u) << pushed.body;
  const auto uri = std::string(boost::json::parse(pushed.body).at("request_uri").as_string());
  EXPECT_EQ(uri.rfind("urn:ietf:params:oauth:request_uri:", 0), 0u);
  const auto target = "/oauth2/authorize?client_id=" + app.client_id + "&request_uri=" + dannan::encoding::percent_encode(uri);
  const auto first = rig.get(target);
  EXPECT_EQ(first.location().rfind("/signin?continue=", 0), 0u) << first.body;
  // Used once.
  EXPECT_EQ(rig.get(target).status, 400u);
  // Refused without the client's credential.
  EXPECT_EQ(rig.request(verb::post, "/oauth2/par", {{"response_type", "code"}, {"client_id", app.client_id}}).status, 401u);
}

namespace {

// The first tokens of a refreshing application, signed in as alice.
struct Refreshing {
  lugh::apps::App app;
  std::string secret;
  boost::json::value tokens;
};

}  // namespace

class OAuthRefreshTest : public OAuthFlowTest {
 protected:
  Refreshing start() {
    auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken);
    const auto back = sign_in_through(rig.get(authorize_target(app.client_id, "", kOfflineScope)).location());
    const auto tokens = redeem(app.client_id, secret, query_value(back, "code"));
    EXPECT_EQ(tokens.status, 200u) << tokens.body;
    return {app, secret, boost::json::parse(tokens.body)};
  }

  SigninRig::Page refresh(const Refreshing& with, const std::string& token, const std::string& scope = "") {
    std::map<std::string, std::string> form{{"grant_type", "refresh_token"}, {"refresh_token", token}};
    if (!scope.empty()) form["scope"] = scope;
    return rig.request(verb::post, "/oauth2/token", form, {{"Authorization", basic(with.app.client_id, with.secret)}});
  }

  SigninRig::Page client_post(const Refreshing& with, const std::string& path, const std::string& token) {
    return rig.request(verb::post, path, {{"token", token}}, {{"Authorization", basic(with.app.client_id, with.secret)}});
  }

  static std::string text(const boost::json::value& value, const char* name) { return std::string(value.at(name).as_string()); }
};

// RFC 9700 section 4.14.2: rotated on every use; an old one used again revokes the family.
TEST_F(OAuthRefreshTest, RotationAndReuse) {
  const auto with = start();
  const auto first = text(with.tokens, "refresh_token");
  EXPECT_EQ(first.rfind("rt.", 0), 0u);

  const auto second = refresh(with, first);
  ASSERT_EQ(second.status, 200u) << second.body;
  const auto renewed = boost::json::parse(second.body);
  const auto next = text(renewed, "refresh_token");
  EXPECT_NE(next, first);
  EXPECT_FALSE(renewed.as_object().contains("id_token"));
  EXPECT_EQ(claims_of(text(renewed, "access_token")).at("sub"), boost::json::value(alice.id));

  // The first again: reuse. It fails, and so does the newest after it.
  EXPECT_EQ(boost::json::parse(refresh(with, first).body).at("error"), "invalid_grant");
  EXPECT_EQ(boost::json::parse(refresh(with, next).body).at("error"), "invalid_grant");
  EXPECT_TRUE(rig.audited("refresh.revoke"));
}

// OpenID Connect Core section 11: a refresh token only where the person allowed offline_access,
// even to an application registered with the grant.
TEST_F(OAuthRefreshTest, ARefreshTokenNeedsOfflineAccess) {
  auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken);
  const auto back = sign_in_through(rig.get(authorize_target(app.client_id)).location());
  const auto tokens = redeem(app.client_id, secret, query_value(back, "code"));
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto body = boost::json::parse(tokens.body).as_object();
  EXPECT_TRUE(body.contains("access_token"));
  EXPECT_FALSE(body.contains("refresh_token"));

  // Asked for, but the application lacks the grant: none either. Alice is still signed in, so
  // the authorization answers straight back to the application.
  auto [plain, plain_secret] = register_web(true, lugh::apps::kAuthorizationCode);
  const auto plain_back = rig.get(authorize_target(plain.client_id, "", kOfflineScope)).location();
  ASSERT_EQ(plain_back.rfind(kRedirect, 0), 0u) << plain_back;
  const auto plain_tokens = redeem(plain.client_id, plain_secret, query_value(plain_back, "code"));
  ASSERT_EQ(plain_tokens.status, 200u) << plain_tokens.body;
  EXPECT_FALSE(boost::json::parse(plain_tokens.body).as_object().contains("refresh_token"));
}

TEST_F(OAuthRefreshTest, ARefreshMayNarrowNeverWiden) {
  const auto with = start();
  const auto narrower = refresh(with, text(with.tokens, "refresh_token"), "openid");
  ASSERT_EQ(narrower.status, 200u) << narrower.body;
  EXPECT_EQ(boost::json::parse(narrower.body).at("scope"), "openid");
  const auto token = text(boost::json::parse(narrower.body), "refresh_token");
  EXPECT_EQ(boost::json::parse(refresh(with, token, "openid email").body).at("error"), "invalid_scope");
}

// Bounded application sessions (docs/architecture.md): when the Lugh session ends, so does the
// family, and the application's next refresh fails.
TEST_F(OAuthRefreshTest, ItEndsWithTheSession) {
  const auto with = start();
  const auto done = rig.get("/signin/done");
  ASSERT_EQ(rig.post("/signout", {{"csrf", done.csrf()}}).status, 200u);
  EXPECT_EQ(boost::json::parse(refresh(with, text(with.tokens, "refresh_token")).body).at("error"), "invalid_grant");
}

// A name that turned out to be another's ends what its holder was signed in to, offline access too, and another name does not bring it back.
TEST_F(OAuthRefreshTest, ItEndsWithTheName) {
  const auto with = start();
  rig.shared.edit_user(alice.id, [](auto& user, auto stamp) { user.name.lose(stamp); });
  ASSERT_TRUE(wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { rig.sessions->refresh(kTestDeadline, executor, done); }).ok);

  lugh::directory::UserChange renamed;
  renamed.name = "alicia";
  const auto again = wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->update_user(rig.admin, alice.id, renamed, std::nullopt, kTestDeadline, executor, done); });
  ASSERT_TRUE(again.ok()) << again.message;
  ASSERT_FALSE(again.value.disabled);
  EXPECT_EQ(boost::json::parse(refresh(with, text(with.tokens, "refresh_token")).body).at("error"), "invalid_grant");
}

TEST_F(OAuthRefreshTest, ItEndsAtItsLifetimes) {
  const auto with = start();
  // The application's idle lifetime is a day; the session's is a day too, so use the session
  // within it and leave the family idle past its own.
  rig.advance(std::chrono::hours(23));
  EXPECT_EQ(rig.get("/signin/done").status, 200u);
  rig.advance(std::chrono::hours(2));
  EXPECT_EQ(boost::json::parse(refresh(with, text(with.tokens, "refresh_token")).body).at("error"), "invalid_grant");
}

// RFC 7009: the client's own tokens stopped; always 200.
TEST_F(OAuthRefreshTest, Revocation) {
  const auto with = start();
  const auto access = text(with.tokens, "access_token");
  const auto bearer = std::vector<std::pair<std::string, std::string>>{{"Authorization", "Bearer " + access}};
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 200u);

  const auto [other, other_secret] = register_web();
  EXPECT_EQ(rig.request(verb::post, "/oauth2/revoke", {{"token", access}}, {{"Authorization", basic(other.client_id, other_secret)}}).status, 200u);
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 200u);

  EXPECT_EQ(client_post(with, "/oauth2/revoke", access).status, 200u);
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 401u);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, bearer).status, 401u);

  EXPECT_EQ(client_post(with, "/oauth2/revoke", text(with.tokens, "refresh_token")).status, 200u);
  EXPECT_EQ(boost::json::parse(refresh(with, text(with.tokens, "refresh_token")).body).at("error"), "invalid_grant");
  EXPECT_EQ(client_post(with, "/oauth2/revoke", "not a token at all").status, 200u);
}

// RFC 7662: active, and its claims, for the client that holds it.
TEST_F(OAuthRefreshTest, Introspection) {
  const auto with = start();
  const auto active = client_post(with, "/oauth2/introspect", text(with.tokens, "access_token"));
  ASSERT_EQ(active.status, 200u) << active.body;
  const auto body = boost::json::parse(active.body);
  EXPECT_EQ(body.at("active"), true);
  EXPECT_EQ(body.at("sub"), boost::json::value(alice.id));
  EXPECT_EQ(boost::json::parse(client_post(with, "/oauth2/introspect", text(with.tokens, "refresh_token")).body).at("active"), true);
  EXPECT_EQ(boost::json::parse(client_post(with, "/oauth2/introspect", "rubbish").body).at("active"), false);

  // Another client learns nothing.
  const auto [other, other_secret] = register_web();
  const auto theirs =
      rig.request(verb::post, "/oauth2/introspect", {{"token", text(with.tokens, "access_token")}}, {{"Authorization", basic(other.client_id, other_secret)}});
  EXPECT_EQ(boost::json::parse(theirs.body).at("active"), false);
}

// RFC 9449: a token bound to the client's key; without a proof by that key it is nothing.
TEST_F(OAuthFlowTest, DpopBindsTheToken) {
  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::client_secret_basic;
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read"};
  draft.audiences = {"lugh"};
  draft.sender = lugh::apps::SenderConstraint::dpop;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  const auto credential = basic(id, std::string(lugh::secret_text(*made.value.secret)));
  const auto now = rig.wall.unix_ms() / 1000;
  const std::string token_url = std::string(SigninRig::kIssuer) + "/oauth2/token";
  DpopClient client;

  // This client's tokens are bound: no proof, no token.
  const auto unbound = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}}, {{"Authorization", credential}});
  EXPECT_EQ(boost::json::parse(unbound.body).at("error"), "invalid_dpop_proof");

  const auto issued = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}},
                                  {{"Authorization", credential}, {"DPoP", client.proof("POST", token_url, now)}});
  ASSERT_EQ(issued.status, 200u) << issued.body;
  const auto body = boost::json::parse(issued.body);
  EXPECT_EQ(body.at("token_type"), "DPoP");
  const auto access = std::string(body.at("access_token").as_string());
  EXPECT_EQ(claims_of(access).at("cnf").at("jkt"), boost::json::value(lugh::oauth::jwk_thumbprint({"", client.key.algorithm(), client.key.public_key()})));

  const std::string users_url = std::string(SigninRig::kIssuer) + "/api/v1/users";
  // As a bearer token, refused.
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "Bearer " + access}}).status, 401u);
  // With a proof by its key, for this request and token: accepted, once.
  const auto proof = client.proof("GET", users_url, now, access);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "DPoP " + access}, {"DPoP", proof}}).status, 200u);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "DPoP " + access}, {"DPoP", proof}}).status, 401u);
  // Without a proof, with one for another URL, or by another key: refused.
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "DPoP " + access}}).status, 401u);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "DPoP " + access}, {"DPoP", client.proof("GET", token_url, now, access)}}).status,
            401u);
  DpopClient thief;
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "DPoP " + access}, {"DPoP", thief.proof("GET", users_url, now, access)}}).status,
            401u);
  // A proof that does not check out is refused at the token endpoint too.
  const auto stale = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}},
                                 {{"Authorization", credential}, {"DPoP", client.proof("POST", token_url, now - 3600)}});
  EXPECT_EQ(boost::json::parse(stale.body).at("error"), "invalid_dpop_proof");
}

// A family made with a proof refreshes only with a proof by the same key.
TEST_F(OAuthRefreshTest, ABoundFamilyNeedsItsKey) {
  auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken);
  const auto back = sign_in_through(rig.get(authorize_target(app.client_id, "", kOfflineScope)).location());
  const auto now = rig.wall.unix_ms() / 1000;
  const std::string token_url = std::string(SigninRig::kIssuer) + "/oauth2/token";
  DpopClient client;
  const auto tokens =
      rig.request(verb::post, "/oauth2/token",
                  {{"grant_type", "authorization_code"}, {"code", query_value(back, "code")}, {"redirect_uri", kRedirect}, {"code_verifier", kVerifier}},
                  {{"Authorization", basic(app.client_id, secret)}, {"DPoP", client.proof("POST", token_url, now)}});
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto refresh_token = std::string(boost::json::parse(tokens.body).at("refresh_token").as_string());
  const auto ask = [&](std::vector<std::pair<std::string, std::string>> headers) {
    headers.emplace_back("Authorization", basic(app.client_id, secret));
    return rig.request(verb::post, "/oauth2/token", {{"grant_type", "refresh_token"}, {"refresh_token", refresh_token}}, headers);
  };
  EXPECT_EQ(boost::json::parse(ask({}).body).at("error"), "invalid_dpop_proof");
  DpopClient other;
  EXPECT_EQ(boost::json::parse(ask({{"DPoP", other.proof("POST", token_url, now)}}).body).at("error"), "invalid_dpop_proof");
  const auto good = ask({{"DPoP", client.proof("POST", token_url, now)}});
  ASSERT_EQ(good.status, 200u) << good.body;
  EXPECT_EQ(boost::json::parse(good.body).at("token_type"), "DPoP");
}

// RFC 8705: a client known by its certificate, and tokens bound to it. The router is reached
// here as the mTLS listener would pass it a request: with the certificate's headers set.
TEST_F(OAuthFlowTest, TlsClientAuthAndCertificateBoundTokens) {
  const auto make = [&](const std::string& thumbprint, const std::string& subject, lugh::apps::SenderConstraint sender) {
    lugh::apps::App draft;
    draft.name = "hub";
    draft.kind = lugh::apps::Kind::service;
    draft.auth = lugh::apps::ClientAuth::tls_client_auth;
    draft.tls_thumbprint = thumbprint;
    draft.tls_subject = subject;
    draft.grants = lugh::apps::kClientCredentials;
    draft.client_scopes = {"lugh:directory.read"};
    draft.audiences = {"lugh"};
    draft.sender = sender;
    const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
        [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    return made.value.app.client_id;
  };
  // Thumbprints as the server writes them: a SHA-256, base64url.
  const auto print_of = [](unsigned char fill) { return lugh::encoding::base64url(std::vector<unsigned char>(32, fill)); };
  const auto thumbprint = print_of(0x54);
  const auto other_print = print_of(0x58);
  const auto with_certificate = [](const std::string& print, const std::string& subject, bool verified) {
    return std::vector<std::pair<std::string, std::string>>{
        {"Lugh-Client-Cert-Thumbprint", print}, {"Lugh-Client-Cert-Subject", subject}, {"Lugh-Client-Cert-Chain", verified ? "verified" : "unverified"}};
  };
  const auto ask = [&](const std::string& client_id, std::vector<std::pair<std::string, std::string>> headers) {
    return rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}, {"client_id", client_id}}, std::move(headers));
  };

  // By thumbprint: any certificate whose key the client holds.
  const auto by_print = make(thumbprint, "", lugh::apps::SenderConstraint::none);
  EXPECT_EQ(ask(by_print, with_certificate(thumbprint, "CN=anything", false)).status, 200u);
  EXPECT_EQ(ask(by_print, with_certificate(other_print, "CN=anything", false)).status, 401u);
  EXPECT_EQ(ask(by_print, {}).status, 401u);

  // By subject: only a certificate that chains to the client CA.
  const auto by_subject = make("", "CN=hub,O=Example", lugh::apps::SenderConstraint::none);
  EXPECT_EQ(ask(by_subject, with_certificate(std::string(43, 'S'), "CN=hub,O=Example", true)).status, 200u);
  EXPECT_EQ(ask(by_subject, with_certificate(std::string(43, 'S'), "CN=hub,O=Example", false)).status, 401u);
  EXPECT_EQ(ask(by_subject, with_certificate(std::string(43, 'S'), "CN=other", true)).status, 401u);

  // Bound to the certificate: cnf.x5t#S256, and good only where that certificate is presented.
  const auto bound = make(thumbprint, "", lugh::apps::SenderConstraint::mtls);
  const auto issued = ask(bound, with_certificate(thumbprint, "", false));
  ASSERT_EQ(issued.status, 200u) << issued.body;
  const auto access = std::string(boost::json::parse(issued.body).at("access_token").as_string());
  EXPECT_EQ(claims_of(access).at("cnf").at("x5t#S256"), boost::json::value(thumbprint));
  auto with_token = with_certificate(thumbprint, "", false);
  with_token.emplace_back("Authorization", "Bearer " + access);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, with_token).status, 200u);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, {{"Authorization", "Bearer " + access}}).status, 401u);
  auto other_certificate = with_certificate(other_print, "", false);
  other_certificate.emplace_back("Authorization", "Bearer " + access);
  EXPECT_EQ(rig.request(verb::get, "/api/v1/users", {}, other_certificate).status, 401u);
}

// RFC 8628: the TV asks, its user approves on a phone, the TV polls for its tokens.
TEST_F(OAuthFlowTest, TheDeviceGrant) {
  lugh::apps::App draft;
  draft.name = "TV";
  draft.kind = lugh::apps::Kind::native;
  draft.grants = lugh::apps::kDeviceCode | lugh::apps::kRefreshToken;
  draft.scopes = {"openid", "profile", "offline_access"};
  draft.first_party = true;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::apps::App>>([&](lugh::Executor executor, auto done) {
                rig.apps->access_set(rig.admin, id, staff.id, true, kTestDeadline, executor, done);
              }).ok());

  const auto asked = rig.post("/oauth2/device", {{"client_id", id}, {"scope", "openid profile offline_access"}});
  ASSERT_EQ(asked.status, 200u) << asked.body;
  const auto codes = boost::json::parse(asked.body);
  const auto device_code = std::string(codes.at("device_code").as_string());
  const auto user_code = std::string(codes.at("user_code").as_string());
  EXPECT_EQ(codes.at("verification_uri"), boost::json::value(std::string(SigninRig::kIssuer) + "/signin/device"));
  EXPECT_EQ(codes.at("interval"), 5);
  const auto poll = [&] {
    return boost::json::parse(
        rig.post("/oauth2/token", {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"}, {"device_code", device_code}, {"client_id", id}}).body);
  };
  EXPECT_EQ(poll().at("error"), "authorization_pending");

  // The user, on another device: signs in on the way, carrying the code.
  const auto first = rig.get("/signin/device?user_code=" + user_code);
  ASSERT_EQ(first.status, 303u);
  const auto form = rig.get(first.location());
  const auto resume = form.between("name=\"continue\" value=\"", "\"");
  ASSERT_EQ(resume.rfind("device-", 0), 0u);
  rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}, {"continue", resume}});
  const auto factor = rig.get("/signin/factor");
  const auto back = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}});
  ASSERT_EQ(back.location().rfind("/signin/device?user_code=", 0), 0u) << back.location();
  const auto approval = rig.get(back.location());
  ASSERT_EQ(approval.status, 200u) << approval.body;
  EXPECT_TRUE(approval.says("Connect TV?"));
  EXPECT_TRUE(approval.says(user_code));
  const auto allowed = rig.post("/signin/device", {{"csrf", approval.csrf()}, {"user_code", user_code}, {"decision", "allow"}});
  EXPECT_TRUE(allowed.says("Your device is signed in"));

  rig.advance(std::chrono::seconds(10));
  const auto tokens = poll();
  ASSERT_TRUE(tokens.as_object().contains("access_token")) << boost::json::serialize(tokens);
  EXPECT_TRUE(tokens.as_object().contains("id_token"));
  EXPECT_TRUE(tokens.as_object().contains("refresh_token"));
  EXPECT_EQ(claims_of(std::string(tokens.at("access_token").as_string())).at("sub"), boost::json::value(alice.id));
  // Answered once.
  rig.advance(std::chrono::seconds(10));
  EXPECT_EQ(poll().at("error"), "invalid_grant");

  // A code typed wrong is said so; a denied one ends with access_denied.
  EXPECT_TRUE(rig.get("/signin/device?user_code=BCDF-GHJK").says("not one waiting"));
  const auto second = boost::json::parse(rig.post("/oauth2/device", {{"client_id", id}}).body);
  const auto page = rig.get("/signin/device?user_code=" + std::string(second.at("user_code").as_string()));
  rig.post("/signin/device", {{"csrf", page.csrf()}, {"user_code", std::string(second.at("user_code").as_string())}, {"decision", "deny"}});
  EXPECT_EQ(boost::json::parse(rig.post("/oauth2/token", {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"},
                                                          {"device_code", std::string(second.at("device_code").as_string())},
                                                          {"client_id", id}})
                                   .body)
                .at("error"),
            "access_denied");
}

// phr met (P11): an application asks for it, and a password with a security key reaches it, so
// the code comes back and its tokens say so.
TEST_F(OAuthFlowTest, PhrIsMetByAPasswordAndASecurityKey) {
  const auto b64 = [](const std::vector<std::uint8_t>& bytes) { return lugh::encoding::base64url(bytes); };
  soft_authenticator::Authenticator key;
  key.rp_id = SigninRig::kRpId;
  key.origin = SigninRig::kIssuer;
  key.user_verified = false;
  const auto created = key.create("registration challenge, 32 bytes");
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
                rig.factors->webauthn_register(rig.admin, alice.id, "key", {SigninRig::kRpId, {SigninRig::kIssuer}, "registration challenge, 32 bytes", false},
                                               lugh::Bytes(created.client_data_json.begin(), created.client_data_json.end()),
                                               lugh::Bytes(created.attestation_object.begin(), created.attestation_object.end()), kTestDeadline, executor,
                                               done);
              }).ok());

  const auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken);
  const auto first = rig.get(authorize_target(app.client_id, "&acr_values=urn%3Alugh%3Aacr%3Aphr", kOfflineScope));
  const auto form = rig.get(first.location());
  const auto resume = form.between("name=\"continue\" value=\"", "\"");
  const auto wanted = form.between("name=\"acr\" value=\"", "\"");
  EXPECT_EQ(wanted, "urn:lugh:acr:phr");
  ASSERT_EQ(rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}, {"continue", resume}, {"acr", wanted}}).location(),
            "/signin/factor");
  const auto factor = rig.get("/signin/factor");
  EXPECT_FALSE(factor.says("name=\"code\"")) << "only the key is asked for";
  const auto fetched =
      rig.send(verb::post, "/signin/webauthn/options", R"({"purpose":"factor"})", {{"Content-Type", "application/json"}, {"X-CSRF-Token", factor.csrf()}});
  ASSERT_EQ(fetched.status, 200u) << fetched.body;
  const auto challenge = std::string(boost::json::parse(fetched.body).at("challenge").as_string());
  const auto raw = lugh::encoding::base64url_decode(challenge);
  ASSERT_TRUE(raw);
  const auto proof = key.get(std::string(raw->begin(), raw->end()));
  const auto done = rig.post("/signin/webauthn", {{"csrf", factor.csrf()},
                                                  {"purpose", "factor"},
                                                  {"challenge", challenge},
                                                  {"id", b64(key.credential_id())},
                                                  {"client_data", b64(proof.client_data_json)},
                                                  {"authenticator_data", b64(proof.authenticator_data)},
                                                  {"signature", b64(proof.signature)}});
  ASSERT_EQ(done.location().rfind("/oauth2/authorize/resume?id=", 0), 0u) << done.status << " " << done.body;
  const auto back = rig.get(done.location()).location();
  const auto code = query_value(back, "code");
  ASSERT_FALSE(code.empty()) << back;

  const auto tokens = redeem(app.client_id, secret, code);
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto body = boost::json::parse(tokens.body);
  const auto access = claims_of(std::string(body.at("access_token").as_string()));
  EXPECT_EQ(access.at("acr"), "urn:lugh:acr:phr");
  EXPECT_EQ(access.at("amr"), (boost::json::array{"pwd", "hwk"}));
  EXPECT_EQ(claims_of(std::string(body.at("id_token").as_string())).at("acr"), "urn:lugh:acr:phr");

  // It administers within its scopes, and makes and revokes an app password of alice's.
  const auto with_token = [&](const std::string& token, verb method, const std::string& target, const std::string& json = "") {
    return rig.send(method, target, json, {{"Content-Type", "application/json"}, {"Authorization", "Bearer " + token}});
  };
  const auto at_phr = std::string(body.at("access_token").as_string());
  EXPECT_EQ(with_token(at_phr, verb::get, "/api/v1/users").status, 200u);
  const auto made = with_token(at_phr, verb::post, "/api/v1/me/app-passwords", R"({"name":"mail"})");
  ASSERT_EQ(made.status, 201u) << made.body;
  const auto app_password = std::string(boost::json::parse(made.body).at("id").as_string());
  EXPECT_EQ(with_token(at_phr, verb::delete_, "/api/v1/me/app-passwords/" + app_password).status, 204u);

  // A refresh for less keeps the sign-in it came from: its level, its factors and when it was.
  const auto refreshed = [&](const std::string& token, const std::string& scope) {
    const auto answer = rig.request(verb::post, "/oauth2/token", {{"grant_type", "refresh_token"}, {"refresh_token", token}, {"scope", scope}},
                                    {{"Authorization", basic(app.client_id, secret)}});
    EXPECT_EQ(answer.status, 200u) << answer.body;
    return boost::json::parse(answer.body);
  };
  rig.advance(std::chrono::seconds(60));
  const auto narrowed = refreshed(std::string(body.at("refresh_token").as_string()), "openid lugh:directory.read offline_access");
  const auto less = claims_of(std::string(narrowed.at("access_token").as_string()));
  EXPECT_EQ(less.at("scope"), "lugh:directory.read offline_access openid");
  EXPECT_EQ(less.at("acr"), "urn:lugh:acr:phr");
  EXPECT_EQ(less.at("amr"), access.at("amr"));
  EXPECT_EQ(less.at("auth_time"), access.at("auth_time"));

  // Without one of Lugh's scopes it opens nothing here, though its audiences name Lugh.
  const auto none = std::string(refreshed(std::string(narrowed.at("refresh_token").as_string()), "openid").at("access_token").as_string());
  EXPECT_EQ(claims_of(none).at("aud"), (boost::json::array{"lugh"}));
  for (const auto* target : {"/api/v1/me", "/api/v1/me/sessions", "/api/v1/me/app-passwords"}) {
    EXPECT_EQ(with_token(none, verb::get, target).status, 403u) << target;
  }

  // The other token still ends the session, which is hers.
  const auto sessions = boost::json::parse(with_token(at_phr, verb::get, "/api/v1/me/sessions").body).at("sessions").as_array();
  ASSERT_EQ(sessions.size(), 1u);
  EXPECT_EQ(with_token(at_phr, verb::delete_, "/api/v1/me/sessions/" + std::string(sessions[0].at("sid").as_string())).status, 204u);
}

// RFC 6749 section 5.2: a client asks only for the grants it was registered with, and a grant
// Lugh has never heard of is unsupported_grant_type.
TEST_F(OAuthFlowTest, AClientUsesOnlyItsOwnGrants) {
  const auto [web, web_secret] = register_web();
  const auto error_for = [&](const std::string& client_id, const std::string& secret, std::map<std::string, std::string> form) {
    const auto answer = rig.request(verb::post, "/oauth2/token", form, {{"Authorization", basic(client_id, secret)}});
    EXPECT_EQ(answer.status, 400u) << answer.body;
    return std::string(boost::json::parse(answer.body).at("error").as_string());
  };
  EXPECT_EQ(error_for(web.client_id, web_secret, {{"grant_type", "client_credentials"}}), "unauthorized_client");
  EXPECT_EQ(error_for(web.client_id, web_secret, {{"grant_type", "refresh_token"}, {"refresh_token", "x"}}), "unauthorized_client");
  EXPECT_EQ(error_for(web.client_id, web_secret, {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"}, {"device_code", "x"}}),
            "unauthorized_client");
  EXPECT_EQ(error_for(web.client_id, web_secret, {{"grant_type", "password"}, {"username", "alice"}, {"password", kPassword}}), "unsupported_grant_type");

  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::client_secret_basic;
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read"};
  draft.audiences = {"lugh"};
  const auto service = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(service.ok()) << service.message;
  EXPECT_EQ(error_for(service.value.app.client_id, std::string(lugh::secret_text(*service.value.secret)),
                      {{"grant_type", "authorization_code"}, {"code", "x"}, {"redirect_uri", kRedirect}, {"code_verifier", kVerifier}}),
            "unauthorized_client");
}

// RFC 8705 section 3: a client whose tokens are bound to its certificate is given none where
// no certificate was presented, however else it authenticated.
TEST_F(OAuthFlowTest, ACertificateBoundClientNeedsItsCertificate) {
  lugh::apps::App draft;
  draft.name = "hub";
  draft.kind = lugh::apps::Kind::service;
  draft.auth = lugh::apps::ClientAuth::client_secret_basic;
  draft.grants = lugh::apps::kClientCredentials;
  draft.client_scopes = {"lugh:directory.read"};
  draft.audiences = {"lugh"};
  draft.sender = lugh::apps::SenderConstraint::mtls;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto answer = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}},
                                  {{"Authorization", basic(made.value.app.client_id, std::string(lugh::secret_text(*made.value.secret)))}});
  EXPECT_EQ(answer.status, 400u);
  EXPECT_EQ(boost::json::parse(answer.body).at("error"), "invalid_request");
}

// RFC 7662 section 2.1: introspection is for a client that can authenticate; a public client
// cannot, so it is refused rather than told anything.
TEST_F(OAuthFlowTest, APublicClientCannotIntrospect) {
  lugh::apps::App draft;
  draft.name = "TV";
  draft.kind = lugh::apps::Kind::native;
  draft.grants = lugh::apps::kDeviceCode;
  draft.scopes = {"openid"};
  draft.first_party = true;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto answer = rig.post("/oauth2/introspect", {{"client_id", made.value.app.client_id}, {"token", "anything"}});
  EXPECT_EQ(answer.status, 401u);
  EXPECT_EQ(boost::json::parse(answer.body).at("error"), "invalid_client");
}

// RFC 8628 sections 3.4 and 3.5: polling faster than the interval is slow_down, and a code
// nobody answered within its lifetime is expired_token, after which it is gone.
TEST_F(OAuthFlowTest, ADevicePollsAtItsIntervalAndItsCodeExpires) {
  lugh::apps::App draft;
  draft.name = "TV";
  draft.kind = lugh::apps::Kind::native;
  draft.grants = lugh::apps::kDeviceCode;
  draft.scopes = {"openid"};
  draft.first_party = true;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  const auto codes = boost::json::parse(rig.post("/oauth2/device", {{"client_id", id}}).body);
  const auto device_code = std::string(codes.at("device_code").as_string());
  const auto poll = [&] {
    return std::string(
        boost::json::parse(
            rig.post("/oauth2/token", {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"}, {"device_code", device_code}, {"client_id", id}}).body)
            .at("error")
            .as_string());
  };
  EXPECT_EQ(poll(), "authorization_pending");
  EXPECT_EQ(poll(), "slow_down");
  // Each slow_down adds five seconds to the interval (now ten); five on is too soon, and adds five again.
  rig.advance(std::chrono::seconds(5));
  EXPECT_EQ(poll(), "slow_down");
  rig.advance(std::chrono::seconds(16));
  EXPECT_EQ(poll(), "authorization_pending");

  rig.advance(lugh::oauth::DeviceGrants::kLifetime);
  EXPECT_EQ(poll(), "expired_token");
  EXPECT_EQ(poll(), "invalid_grant") << "an expired code is gone";
}

// The user's side of the device grant: the page to type a code on, an answer that did not
// come from that page, and a user the application is not allowed to.
TEST_F(OAuthFlowTest, TheDevicePagesRefuseWhatTheyShould) {
  lugh::apps::App draft;
  draft.name = "TV";
  draft.kind = lugh::apps::Kind::native;
  draft.grants = lugh::apps::kDeviceCode;
  draft.scopes = {"openid"};
  draft.first_party = true;
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  // Allowed to staff, which alice is not in for this test's own group.
  const auto others = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                        rig.directory->create_group(rig.admin, "others", "", kTestDeadline, executor, done);
                      }).value;
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::apps::App>>([&](lugh::Executor executor, auto done) {
                rig.apps->access_set(rig.admin, id, others.id, true, kTestDeadline, executor, done);
              }).ok());
  const auto codes = boost::json::parse(rig.post("/oauth2/device", {{"client_id", id}}).body);
  const auto user_code = std::string(codes.at("user_code").as_string());

  rig.at_phr(alice.id);
  const auto entry = rig.get("/signin/device");
  ASSERT_EQ(entry.status, 200u);
  EXPECT_TRUE(entry.says("Type the code your device shows."));

  const auto forged = rig.post("/signin/device", {{"csrf", "forged"}, {"user_code", user_code}, {"decision", "allow"}});
  EXPECT_TRUE(forged.says("That answer did not come from Lugh&#39;s own page.") || forged.says("That answer did not come from Lugh's own page."))
      << forged.body;

  const auto page = rig.get("/signin/device?user_code=" + user_code);
  ASSERT_EQ(page.status, 200u) << page.body;
  const auto refused = rig.post("/signin/device", {{"csrf", page.csrf()}, {"user_code", user_code}, {"decision", "allow"}});
  EXPECT_TRUE(refused.says("You are not allowed to use this application.")) << refused.body;
  EXPECT_EQ(boost::json::parse(rig.post("/oauth2/token", {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"},
                                                          {"device_code", std::string(codes.at("device_code").as_string())},
                                                          {"client_id", id}})
                                   .body)
                .at("error"),
            "access_denied");
}

// OIDC Core 5.1: with the email scope, the address and email_verified false (Lugh records what an
// administrator gave, unproved); and an application's roles for the groups the person is in.
TEST_F(OAuthFlowTest, EmailAndRolesClaims) {
  const auto [app, secret] = register_web();
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::apps::App>>([&](lugh::Executor executor, auto done) {
                rig.apps->roles_set(rig.admin, app.client_id, staff.id, {"operator", "auditor"}, kTestDeadline, executor, done);
              }).ok());
  const auto target = "/oauth2/authorize?response_type=code&client_id=" + app.client_id + "&redirect_uri=" + dannan::encoding::percent_encode(kRedirect) +
                      "&scope=openid%20email&state=st8&nonce=n0nce&code_challenge=" + kChallenge + "&code_challenge_method=S256";
  const auto back = sign_in_through(rig.get(target).location());
  const auto tokens = redeem(app.client_id, secret, query_value(back, "code"));
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto access = std::string(boost::json::parse(tokens.body).at("access_token").as_string());
  const auto info = rig.request(verb::get, "/oauth2/userinfo", {}, {{"Authorization", "Bearer " + access}});
  ASSERT_EQ(info.status, 200u) << info.body;
  const auto claims = boost::json::parse(info.body);
  EXPECT_EQ(claims.at("email"), "alice@example.com");
  EXPECT_EQ(claims.at("email_verified"), false);
  EXPECT_EQ(claims.at("roles"), (boost::json::array{"auditor", "operator"}));
  EXPECT_FALSE(claims.as_object().contains("groups")) << "no groups scope asked";
}

// RFC 6749 section 2.3.1: a Basic header whose name or secret is not form-encoded is no client.
TEST_F(OAuthFlowTest, ABasicHeaderThatDoesNotDecodeIsNoClient) {
  const auto [app, secret] = register_web(true, lugh::apps::kAuthorizationCode);
  const auto text = std::string("%zz:") + secret;
  auto encoded = lugh::encoding::base64url(lugh::byte_span(text));
  for (auto& c : encoded) c = c == '-' ? '+' : (c == '_' ? '/' : c);
  while (encoded.size() % 4) encoded.push_back('=');
  const auto answer = rig.request(verb::post, "/oauth2/introspect", {{"token", "anything"}}, {{"Authorization", "Basic " + encoded}});
  EXPECT_EQ(answer.status, 401u);
  EXPECT_EQ(boost::json::parse(answer.body).at("error"), "invalid_client");
}

namespace {

constexpr const char* kDeviceGrant = "urn:ietf:params:oauth:grant-type:device_code";
constexpr const char* kForm = "application/x-www-form-urlencoded";

// The endpoints' answers to what they must refuse, and to a store that cannot answer, each
// endpoint in turn.
class OAuthEndpointsTest : public OAuthFlowTest {
 protected:
  // A device application allowed to staff.
  std::string make_tv(const std::string& acr = "") {
    lugh::apps::App draft;
    draft.name = "TV";
    draft.kind = lugh::apps::Kind::native;
    draft.grants = lugh::apps::kDeviceCode;
    draft.scopes = {"openid", "profile"};
    draft.first_party = true;
    draft.acr = acr;
    const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
        [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    const auto id = made.value.app.client_id;
    EXPECT_TRUE(wait_for<lugh::Outcome<lugh::apps::App>>([&](lugh::Executor executor, auto done) {
                  rig.apps->access_set(rig.admin, id, staff.id, true, kTestDeadline, executor, done);
                }).ok());
    return id;
  }
  std::string user_code_for(const std::string& client_id) {
    const auto asked = rig.post("/oauth2/device", {{"client_id", client_id}});
    EXPECT_EQ(asked.status, 200u) << asked.body;
    return std::string(boost::json::parse(asked.body).at("user_code").as_string());
  }
  void remove_app(const std::string& client_id) {
    ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                  rig.apps->remove(rig.admin, client_id, std::nullopt, kTestDeadline, executor, done);
                }).ok());
  }
  static std::string error_of(const SigninRig::Page& page) { return std::string(boost::json::parse(page.body).at("error").as_string()); }
  // A body that is not a form of one value per name.
  SigninRig::Page not_a_form(const std::string& path) { return rig.send(verb::post, path, "client_id=a&client_id=b", {{"Content-Type", kForm}}); }
};

}  // namespace

// RFC 8628 section 3.1, and the token endpoint's grants: a client asks only for what is its own.
TEST_F(OAuthEndpointsTest, TheDeviceAndTokenEndpointsRefuse) {
  const auto tv = make_tv();
  const auto [web, secret] = register_web();
  const std::vector<std::pair<std::string, std::string>> as_web{{"Authorization", basic(web.client_id, secret)}};

  EXPECT_EQ(error_of(not_a_form("/oauth2/device")), "invalid_request");
  EXPECT_EQ(rig.post("/oauth2/device", {{"client_id", "no-such-client"}}).status, 401u);
  EXPECT_EQ(error_of(rig.request(verb::post, "/oauth2/device", {}, as_web)), "unauthorized_client");
  EXPECT_EQ(error_of(rig.post("/oauth2/device", {{"client_id", tv}, {"scope", "a\"b"}})), "invalid_scope");
  EXPECT_EQ(error_of(rig.post("/oauth2/device", {{"client_id", tv}, {"scope", "openid email"}})), "invalid_scope");

  // Grants the client does not have.
  EXPECT_EQ(error_of(rig.request(verb::post, "/oauth2/token", {{"grant_type", "refresh_token"}, {"refresh_token", "rt.x"}}, as_web)), "unauthorized_client");
  EXPECT_EQ(error_of(rig.request(verb::post, "/oauth2/token", {{"grant_type", kDeviceGrant}, {"device_code", "x"}}, as_web)), "unauthorized_client");

  // A scope that is not well formed.
  lugh::apps::App hub;
  hub.name = "hub";
  hub.kind = lugh::apps::Kind::service;
  hub.auth = lugh::apps::ClientAuth::client_secret_basic;
  hub.grants = lugh::apps::kClientCredentials;
  hub.client_scopes = {"lugh:directory.read"};
  hub.audiences = {"lugh"};
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, hub, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const std::vector<std::pair<std::string, std::string>> as_service{
      {"Authorization", basic(made.value.app.client_id, std::string(lugh::secret_text(*made.value.secret)))}};
  EXPECT_EQ(error_of(rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}, {"scope", "a\"b"}}, as_service)), "invalid_scope");
  const auto [refreshing, refreshing_secret] = register_web(true, lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken);
  EXPECT_EQ(error_of(rig.request(verb::post, "/oauth2/token", {{"grant_type", "refresh_token"}, {"refresh_token", "rt.x"}, {"scope", "a\"b"}},
                                 {{"Authorization", basic(refreshing.client_id, refreshing_secret)}})),
            "invalid_scope");
}

// RFC 7009, RFC 7662, RFC 9126 and RFC 8628: each client endpoint refuses a body that is not a
// form and a client it cannot authenticate, and fails, never refuses, when the directory cannot say.
TEST_F(OAuthEndpointsTest, EachClientEndpointAuthenticatesItsClient) {
  const auto [web, secret] = register_web();
  for (const auto* path : {"/oauth2/revoke", "/oauth2/introspect", "/oauth2/par", "/oauth2/device"}) {
    EXPECT_EQ(not_a_form(path).status, 400u) << path;
    EXPECT_EQ(rig.request(verb::post, path, {{"token", "x"}}, {{"Authorization", basic(web.client_id, "wrong")}}).status, 401u) << path;
    rig.shared.spoil();
    EXPECT_EQ(rig.request(verb::post, path, {{"token", "x"}}, {{"Authorization", basic(web.client_id, secret)}}).status, 500u) << path;
    rig.shared.mend();
  }
  const std::vector<std::pair<std::string, std::string>> as_web{{"Authorization", basic(web.client_id, secret)}};

  // A refresh token no family holds is inactive.
  const auto unknown = rig.request(verb::post, "/oauth2/introspect", {{"token", "rt.no-such-family"}}, as_web);
  ASSERT_EQ(unknown.status, 200u) << unknown.body;
  EXPECT_EQ(boost::json::parse(unknown.body).at("active"), false);

  // A pushed request carries its parameters, never a reference to another, and is checked as
  // the authorization endpoint checks it.
  EXPECT_EQ(error_of(rig.request(verb::post, "/oauth2/par", {{"request_uri", "urn:ietf:params:oauth:request_uri:x"}}, as_web)), "invalid_request");
  const auto unsupported = rig.request(verb::post, "/oauth2/par", {{"response_type", "token"}, {"redirect_uri", kRedirect}, {"scope", "openid"}}, as_web);
  EXPECT_EQ(unsupported.status, 400u) << unsupported.body;
}

// The user's side of the device grant, past what TheDevicePagesRefuseWhatTheyShould covers.
TEST_F(OAuthEndpointsTest, TheDevicePagesWhenTheApplicationOrTheStoreFails) {
  const auto tv = make_tv();
  sign_in_alice();

  // The application gone between the device's request and the user's page.
  const auto gone = make_tv();
  const auto gone_code = user_code_for(gone);
  remove_app(gone);
  EXPECT_TRUE(rig.get("/signin/device?user_code=" + gone_code).says("The application could not be read."));

  const auto answer = [&](const std::string& code, const std::string& decision) {
    const auto page = rig.get("/signin/device?user_code=" + code);
    return rig.post("/signin/device", {{"csrf", page.csrf()}, {"user_code", code}, {"decision", decision}});
  };

  // Denied: the device is told so.
  const auto denied_code = user_code_for(tv);
  EXPECT_TRUE(answer(denied_code, "deny").says("The device was not allowed."));
  // A code no device is waiting on.
  const auto live = rig.get("/signin/device?user_code=" + user_code_for(tv));
  EXPECT_TRUE(rig.post("/signin/device", {{"csrf", live.csrf()}, {"user_code", "BCDF-GHJK"}, {"decision", "allow"}}).says("no longer waiting"));

  // The application gone between the page and the answer.
  const auto later = make_tv();
  const auto later_code = user_code_for(later);
  const auto page = rig.get("/signin/device?user_code=" + later_code);
  remove_app(later);
  EXPECT_TRUE(rig.post("/signin/device", {{"csrf", page.csrf()}, {"user_code", later_code}, {"decision", "allow"}}).says("The application could not be read."));

  // The directory cannot be read, the application first of what is asked of it; then the session cannot be written.
  const auto groups_code = user_code_for(tv);
  const auto groups_page = rig.get("/signin/device?user_code=" + groups_code);
  rig.shared.spoil();
  EXPECT_TRUE(
      rig.post("/signin/device", {{"csrf", groups_page.csrf()}, {"user_code", groups_code}, {"decision", "allow"}}).says("The application could not be read."));
  rig.shared.mend();
  const auto noted_code = user_code_for(tv);
  const auto noted_page = rig.get("/signin/device?user_code=" + noted_code);
  rig.store->fail_writes(lugh::session::Sessions::kTable, lugh::store::StoreError::failed);
  EXPECT_TRUE(rig.post("/signin/device", {{"csrf", noted_page.csrf()}, {"user_code", noted_code}, {"decision", "allow"}}).says("no longer waiting"));

  // An application that needs phr, and a sign-in at mfa.
  const auto strong = make_tv("urn:lugh:acr:phr");
  EXPECT_TRUE(answer(user_code_for(strong), "allow").says("needs a stronger sign-in"));

  // Without a session, an answer is not from Lugh's page.
  rig.jar.clear();
  EXPECT_TRUE(rig.post("/signin/device", {{"csrf", "x"}, {"user_code", denied_code}, {"decision", "allow"}}).says("did not come from Lugh"));
}

// The consent page and its answer, and the way back after a sign-in, when what they name is gone.
TEST_F(OAuthEndpointsTest, ConsentWhenTheRequestOrTheApplicationIsGone) {
  EXPECT_TRUE(rig.get("/oauth2/authorize/resume?id=nothing").says("took too long, or was already used"));
  EXPECT_TRUE(rig.get("/oauth2/consent?id=nothing").says("took too long, or was already answered")) << "no session";

  const auto [app, secret] = register_web(false);
  const auto target = authorize_target(app.client_id, "", "openid%20email%20profile");
  const auto at_consent = sign_in_through(rig.get(target).location());
  ASSERT_EQ(at_consent.rfind("/oauth2/consent?id=", 0), 0u) << at_consent;
  const auto page = rig.get(at_consent);
  EXPECT_TRUE(page.says("See your email address"));
  EXPECT_TRUE(rig.get("/oauth2/consent?id=nothing").says("took too long, or was already answered"));
  EXPECT_TRUE(rig.post("/oauth2/consent", {{"csrf", page.csrf()}, {"id", "nothing"}, {"decision", "allow"}}).says("took too long, or was already answered"));

  // The consent cannot be kept: back to the client with server_error, and no code.
  const auto id = page.between("name=\"id\" value=\"", "\"");
  rig.shared.space.fail_next_commit = lugh::Fault::failed;
  const auto unkept = rig.post("/oauth2/consent", {{"csrf", page.csrf()}, {"id", id}, {"decision", "allow"}});
  EXPECT_EQ(query_value(unkept.location(), "error"), "server_error") << unkept.location();
  EXPECT_TRUE(query_value(unkept.location(), "code").empty());

  // The application removed while its consent page waits.
  const auto again = rig.get(target).location();
  ASSERT_EQ(again.rfind("/oauth2/consent?id=", 0), 0u) << again;
  remove_app(app.client_id);
  EXPECT_TRUE(rig.get(again).says("The application could not be read."));
}

// Edits made on two nodes apart can come to an application that is not sound: enabled or not, it signs nobody in and its
// secret opens nothing, until an administrator mends it.
TEST_F(OAuthEndpointsTest, AnApplicationThatIsNotSoundServesNobody) {
  const auto [app, secret] = register_web();
  auto merged = lugh::apps::SharedApp::make(app, 1);
  merged.rotate(app.secrets.at(0).hash, 1, 1);
  auto unsound = app;
  unsound.access_seconds = 1;
  ASSERT_TRUE(merged.edit(unsound, 2));
  rig.shared.space.commit({{lugh::directory::app_key(app.client_id), {encode(merged)}}});
  rig.shared.followed();

  const auto refused = rig.get(authorize_target(app.client_id));
  EXPECT_EQ(refused.status, 400u);
  EXPECT_TRUE(refused.location().empty());
  const auto client = rig.request(verb::post, "/oauth2/introspect", {{"token", "x"}}, {{"Authorization", basic(app.client_id, secret)}});
  EXPECT_EQ(client.status, 401u) << client.body;
}

// OIDC Core 5.3: userinfo answers a person's token, and says why it does not.
TEST_F(OAuthEndpointsTest, UserinfoRefusesOrFails) {
  const auto [app, secret] = register_web();
  const auto back = sign_in_through(rig.get(authorize_target(app.client_id)).location());
  const auto tokens = redeem(app.client_id, secret, query_value(back, "code"));
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto access = std::string(boost::json::parse(tokens.body).at("access_token").as_string());
  const std::vector<std::pair<std::string, std::string>> bearer{{"Authorization", "Bearer " + access}};

  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo").status, 401u);
  rig.shared.spoil();
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, bearer).status, 500u);
  rig.shared.mend();
  EXPECT_EQ(rig.request(verb::post, "/oauth2/userinfo", {}, bearer).status, 200u);

  // A disabled person's token opens nothing.
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                rig.directory->disable_user(rig.admin, alice.id, true, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  const auto refused = rig.request(verb::get, "/oauth2/userinfo", {}, bearer);
  EXPECT_EQ(refused.status, 401u);
  EXPECT_TRUE(refused.says("invalid_token")) << refused.body;
}

namespace {

class OAuthGrantFailureTest : public OAuthRefreshTest {
 protected:
  // Another family for the same application, signed in already: the code comes straight back.
  std::string another_family(const Refreshing& with) {
    const auto back = rig.get(authorize_target(with.app.client_id, "", kOfflineScope)).location();
    const auto tokens = redeem(with.app.client_id, with.secret, query_value(back, "code"));
    EXPECT_EQ(tokens.status, 200u) << tokens.body;
    return std::string(boost::json::parse(tokens.body).at("refresh_token").as_string());
  }
  std::string code_for(const Refreshing& with, const std::string& scope = kScope) {
    return query_value(rig.get(authorize_target(with.app.client_id, "", scope)).location(), "code");
  }
  static std::string error_of(const SigninRig::Page& page) { return std::string(boost::json::parse(page.body).at("error").as_string()); }
  void disable_alice() {
    ASSERT_TRUE(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                  rig.directory->disable_user(rig.admin, alice.id, true, std::nullopt, kTestDeadline, executor, done);
                }).ok());
  }
};

}  // namespace

// RFC 6749 section 5.2: each grant's tokens are made only for a person who may still have them,
// and a directory or a store that cannot answer at the token endpoint is a server error, never a bad grant.
TEST_F(OAuthGrantFailureTest, TheTokensOfEachGrantWhenTheyCannotBeMade) {
  const auto with = start();

  // The code: the person's scopes cannot be read, then the refresh family cannot be written.
  const auto first_code = code_for(with);
  rig.shared.spoil();
  const auto unread = redeem(with.app.client_id, with.secret, first_code);
  EXPECT_EQ(unread.status, 500u) << unread.body;
  EXPECT_EQ(error_of(unread), "server_error");
  rig.shared.mend();
  const auto offline_code = code_for(with, kOfflineScope);
  rig.store->fail_writes(lugh::oauth::RefreshTokens::kTable, lugh::store::StoreError::failed);
  const auto unwritten = redeem(with.app.client_id, with.secret, offline_code);
  EXPECT_EQ(unwritten.status, 500u) << unwritten.body;

  // A refresh whose tokens cannot be made: the scopes unread.
  const auto family = another_family(with);
  rig.shared.spoil();
  EXPECT_EQ(error_of(refresh(with, family)), "server_error");
  rig.shared.mend();

  // The person disabled: a code and a refresh are each a grant no longer good.
  const auto code = code_for(with);
  const auto other = another_family(with);
  disable_alice();
  EXPECT_EQ(error_of(redeem(with.app.client_id, with.secret, code)), "invalid_grant");
  EXPECT_EQ(error_of(refresh(with, other)), "invalid_grant");
}

// RFC 7009 and RFC 7662: a request that names no token is answered as one naming a token that
// is not good: revoked nothing, and inactive.
TEST_F(OAuthGrantFailureTest, NoTokenNamed) {
  const auto with = start();
  EXPECT_EQ(rig.request(verb::post, "/oauth2/revoke", {}, {{"Authorization", basic(with.app.client_id, with.secret)}}).status, 200u);
  const auto inspected = rig.request(verb::post, "/oauth2/introspect", {}, {{"Authorization", basic(with.app.client_id, with.secret)}});
  ASSERT_EQ(inspected.status, 200u) << inspected.body;
  EXPECT_EQ(boost::json::parse(inspected.body).at("active"), false);
}

// Lugh's profile requires state (docs/oauth.md): a request without it is
// sent back to the client as invalid_request, with no state, since it gave none.
TEST_F(OAuthGrantFailureTest, NoStateIsRefusedBackToTheClient) {
  const auto [app, secret] = register_web();
  const auto target = "/oauth2/authorize?response_type=code&client_id=" + app.client_id + "&redirect_uri=" + dannan::encoding::percent_encode(kRedirect) +
                      "&scope=openid&nonce=n0nce&code_challenge=" + kChallenge + "&code_challenge_method=S256";
  const auto refused = rig.get(target).location();
  EXPECT_EQ(query_value(refused, "error"), "invalid_request") << refused;
  EXPECT_EQ(refused.find("state="), std::string::npos);
  EXPECT_FALSE(query_value(refused, "iss").empty()) << "RFC 9207: the issuer is named";
}

// OIDC Core 5.3: userinfo is a person's; a service's token opens it to no one.
TEST_F(OAuthGrantFailureTest, UserinfoIsNoServicesToOpen) {
  lugh::apps::App hub;
  hub.name = "hub";
  hub.kind = lugh::apps::Kind::service;
  hub.auth = lugh::apps::ClientAuth::client_secret_basic;
  hub.grants = lugh::apps::kClientCredentials;
  hub.client_scopes = {"lugh:directory.read"};
  hub.audiences = {"lugh"};
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, hub, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto tokens = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}},
                                  {{"Authorization", basic(made.value.app.client_id, std::string(lugh::secret_text(*made.value.secret)))}});
  ASSERT_EQ(tokens.status, 200u) << tokens.body;
  const auto access = std::string(boost::json::parse(tokens.body).at("access_token").as_string());
  EXPECT_EQ(rig.request(verb::get, "/oauth2/userinfo", {}, {{"Authorization", "Bearer " + access}}).status, 401u);
}

// RFC 7662 section 2.1: an api may introspect a token issued to another client when the token is
// for that api: its audiences hold the api's prefix.
TEST_F(OAuthGrantFailureTest, AnApiIntrospectsTokensForIt) {
  lugh::apps::App api;
  api.name = "toms";
  api.kind = lugh::apps::Kind::api;
  api.prefix = "toms";
  api.auth = lugh::apps::ClientAuth::client_secret_basic;
  const auto made_api = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, api, kTestDeadline, executor, done); });
  ASSERT_TRUE(made_api.ok()) << made_api.message;
  const std::vector<std::pair<std::string, std::string>> as_api{
      {"Authorization", basic(made_api.value.app.client_id, std::string(lugh::secret_text(*made_api.value.secret)))}};

  lugh::apps::App hub;
  hub.name = "hub";
  hub.kind = lugh::apps::Kind::service;
  hub.auth = lugh::apps::ClientAuth::client_secret_basic;
  hub.grants = lugh::apps::kClientCredentials;
  hub.client_scopes = {"lugh:directory.read"};
  hub.audiences = {"lugh", "toms"};
  const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, hub, kTestDeadline, executor, done); });
  ASSERT_TRUE(made.ok()) << made.message;
  const auto for_toms = [&](const lugh::apps::Apps::Made& client) {
    const auto tokens = rig.request(verb::post, "/oauth2/token", {{"grant_type", "client_credentials"}},
                                    {{"Authorization", basic(client.app.client_id, std::string(lugh::secret_text(*client.secret)))}});
    EXPECT_EQ(tokens.status, 200u) << tokens.body;
    return std::string(boost::json::parse(tokens.body).at("access_token").as_string());
  };
  const auto inspected = rig.request(verb::post, "/oauth2/introspect", {{"token", for_toms(made.value)}}, as_api);
  ASSERT_EQ(inspected.status, 200u) << inspected.body;
  EXPECT_EQ(boost::json::parse(inspected.body).at("active"), true);

  // A token whose audiences do not hold the api's prefix is not the api's to see.
  auto elsewhere = hub;
  elsewhere.name = "elsewhere";
  elsewhere.audiences = {"lugh"};
  const auto other = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, elsewhere, kTestDeadline, executor, done); });
  ASSERT_TRUE(other.ok());
  EXPECT_EQ(boost::json::parse(rig.request(verb::post, "/oauth2/introspect", {{"token", for_toms(other.value)}}, as_api).body).at("active"), false);
}

// The device and consent answers: a body that is not a form, no decision (a denial), and the
// application that cannot be read.
TEST_F(OAuthEndpointsTest, AnswersThatAreNotFormsOrDecisions) {
  const auto tv = make_tv();
  sign_in_alice();
  const auto code = user_code_for(tv);
  const auto page = rig.get("/signin/device?user_code=" + code);
  EXPECT_TRUE(rig.send(verb::post, "/signin/device", "csrf=a&csrf=b", {{"Content-Type", kForm}}).says("did not come from Lugh"));
  rig.shared.spoil();
  EXPECT_TRUE(rig.get("/signin/device?user_code=" + code).says("The application could not be read."));
  EXPECT_TRUE(rig.post("/signin/device", {{"csrf", page.csrf()}, {"user_code", code}, {"decision", "allow"}}).says("The application could not be read."));
  rig.shared.mend();
  EXPECT_TRUE(rig.post("/signin/device", {{"csrf", page.csrf()}, {"user_code", code}}).says("The device was not allowed.")) << "no decision is a denial";

  const auto [app, secret] = register_web(false);
  const auto at_consent = rig.get(authorize_target(app.client_id)).location();
  ASSERT_EQ(at_consent.rfind("/oauth2/consent?id=", 0), 0u) << at_consent;
  rig.shared.spoil();
  EXPECT_TRUE(rig.get(at_consent).says("The application could not be read."));
  rig.shared.mend();
  const auto consent = rig.get(at_consent);
  const auto id = consent.between("name=\"id\" value=\"", "\"");
  EXPECT_TRUE(rig.send(verb::post, "/oauth2/consent", "csrf=a&csrf=b", {{"Content-Type", kForm}}).says("did not come from Lugh"));
  const auto denied = rig.post("/oauth2/consent", {{"csrf", consent.csrf()}, {"id", id}});
  EXPECT_EQ(query_value(denied.location(), "error"), "access_denied") << "no decision is a denial";
  rig.jar.clear();
  EXPECT_TRUE(rig.post("/oauth2/consent", {{"csrf", consent.csrf()}, {"id", id}, {"decision", "allow"}}).says("did not come from Lugh")) << "no session";
}

// A rotated secret works beside the new one for the overlap, then not at all; and a public or a
// certificate-bound client that signs an assertion presents what it never registered.
TEST_F(OAuthFlowTest, ARotatedSecretAndAssertionsFromClientsThatSignNothing) {
  const auto [app, old_secret] = register_web();
  const auto rotated = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
      [&](lugh::Executor executor, auto done) { rig.apps->secret_rotate(rig.admin, app.client_id, kTestDeadline, executor, done); });
  ASSERT_TRUE(rotated.ok() && rotated.value.secret) << rotated.message;
  const std::string fresh(lugh::secret_text(*rotated.value.secret));
  const auto revoking = [&](const std::string& secret) {
    return rig.request(verb::post, "/oauth2/revoke", {{"token", "nothing"}}, {{"Authorization", basic(app.client_id, secret)}}).status;
  };
  EXPECT_EQ(revoking(fresh), 200u);
  EXPECT_EQ(revoking(old_secret), 200u) << "within the overlap";
  rig.advance(std::chrono::hours(25));
  EXPECT_EQ(revoking(fresh), 200u);
  EXPECT_EQ(revoking(old_secret), 401u) << "past the overlap";

  const auto key = lugh::client::SigningKey::generate(signers().es256);
  lugh::apps::App spa;
  spa.name = "spa";
  spa.kind = lugh::apps::Kind::spa;
  spa.auth = lugh::apps::ClientAuth::none;
  spa.grants = lugh::apps::kAuthorizationCode;
  spa.redirect_uris = {kRedirect};
  spa.scopes = {"openid"};
  lugh::apps::App hub;
  hub.name = "hub";
  hub.kind = lugh::apps::Kind::service;
  hub.auth = lugh::apps::ClientAuth::tls_client_auth;
  hub.tls_thumbprint = std::string(43, 'A');
  hub.grants = lugh::apps::kClientCredentials;
  hub.client_scopes = {"lugh:directory.read"};
  const auto now = rig.wall.unix_ms() / 1000;
  for (const auto& draft : {spa, hub}) {
    const auto made = wait_for<lugh::Outcome<lugh::apps::Apps::Made>>(
        [&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    ASSERT_TRUE(made.ok()) << made.message;
    const auto id = made.value.app.client_id;
    const auto assertion = lugh::client::jws_sign(
        key, "k1", "JWT",
        boost::json::object{{"iss", id}, {"sub", id}, {"aud", std::string(SigninRig::kIssuer)}, {"exp", now + 60}, {"jti", "j-" + draft.name}});
    const auto answer = rig.request(
        verb::post, "/oauth2/revoke",
        {{"token", "nothing"}, {"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, {"client_assertion", assertion}}, {});
    EXPECT_EQ(answer.status, 401u) << draft.name;
  }
}

// The consent and resume pages with what they need missing: no id, no csrf, no decision (which
// is no consent).
TEST_F(OAuthFlowTest, ConsentAndResumeWithPartsMissing) {
  const auto [app, secret] = register_web(false);
  const auto at_consent = sign_in_through(rig.get(authorize_target(app.client_id)).location());
  ASSERT_EQ(at_consent.rfind("/oauth2/consent?id=", 0), 0u) << at_consent;
  const auto page = rig.get(at_consent);
  const auto id = page.between("name=\"id\" value=\"", "\"");
  EXPECT_EQ(rig.get("/oauth2/consent").status, 400u);
  EXPECT_EQ(rig.get("/oauth2/authorize/resume").status, 400u);
  EXPECT_EQ(rig.post("/oauth2/consent", {{"id", id}, {"decision", "allow"}}).status, 400u) << "no csrf";
  EXPECT_EQ(rig.post("/oauth2/consent", {{"csrf", page.csrf()}, {"decision", "allow"}}).status, 400u) << "no id";
  const auto undecided = rig.post("/oauth2/consent", {{"csrf", page.csrf()}, {"id", id}});
  EXPECT_EQ(query_value(undecided.location(), "error"), "access_denied");
}

// Who may register applications but holds none of Lugh's other writing scopes, a first-party client of theirs, and an
// administrator who opens one link while signed in: no page is shown, so the administrator's token must be out of reach.
TEST_F(OAuthFlowTest, AClientMadeWithAppsWriteDoesNotTakeAnAdministratorsToken) {
  lugh::api::AppRoutes app_routes(rig.apps, rig.reach);
  app_routes.register_routes(*rig.router);
  const auto mallory = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    rig.directory->create_user(rig.admin, {lugh::directory::Kind::person, "mallory", "", "Mallory", "", ""}, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(mallory.ok()) << mallory.message;
  const auto granting = [&](const std::string& name, Strings scopes, const std::string& member) {
    const auto made = wait_for<lugh::Outcome<lugh::directory::Group>>(
        [&](lugh::Executor executor, auto done) { rig.directory->create_group(rig.admin, name, "", kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    EXPECT_TRUE(wait_for<lugh::Outcome<lugh::scopes::Granted>>([&](lugh::Executor executor, auto done) {
                  rig.grants->group_set(rig.admin, made.value.id, scopes, std::nullopt, kTestDeadline, executor, done);
                }).ok());
    EXPECT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
                  rig.directory->add_member(rig.admin, made.value.id, member, kTestDeadline, executor, done);
                }).ok());
    return made.value.id;
  };
  const auto administrators = granting("administrators", lugh::api::all_scopes(), alice.id);
  granting("registrars", {lugh::api::kDirectoryRead, lugh::api::kAppsWrite}, mallory.value.id);

  rig.at_phr(mallory.value.id);
  const auto made = rig.json(verb::post, "/api/v1/apps",
                             std::string(R"({"name":"Hub","kind":"web","client_authentication":"client_secret_basic","first_party":true,
                                             "grant_types":["authorization_code"],"audiences":["lugh"],
                                             "scopes":["openid","lugh:policies.write"],"redirect_uris":[")") +
                                 kRedirect + "\"]}");
  EXPECT_EQ(made.status, 403u) << made.body;
  if (made.status != 201u) return;

  const auto client = boost::json::parse(made.body).as_object();
  const auto client_id = std::string(client.at("client_id").as_string());
  EXPECT_EQ(rig.json(verb::put, "/api/v1/apps/" + client_id + "/access/" + administrators, "").status, 200u);

  rig.at_phr(alice.id);
  const auto back = rig.get(authorize_target(client_id, "", "openid%20lugh%3Apolicies.write"));
  const auto code = query_value(back.location(), "code");
  EXPECT_TRUE(code.empty()) << "one request, and no page, gave the client a code";
  if (code.empty()) return;
  const auto tokens = redeem(client_id, std::string(client.at("client_secret").as_string()), code);
  EXPECT_NE(tokens.status, 200u) << "the administrator's token, with " << boost::json::parse(tokens.body).at("scope");
}
