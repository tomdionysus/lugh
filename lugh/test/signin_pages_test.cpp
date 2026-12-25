//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/authn/factors.h"
#include "lugh/authn/genesis.h"
#include "lugh/directory/records.h"
#include "lugh/scopes/scope.h"
#include "lugh/session/sessions.h"
#include "lugh/signin/html.h"
#include "lugh/test/fixtures/signin_rig.h"

using lugh::http::verb;

namespace {

constexpr const char* kPassword = "correct horse battery";

}  // namespace

// The whole of an ordinary sign-in: the password, a TOTP code, the session, signing out.
TEST(SigninPages, PasswordThenCodeThenSignedIn) {
  SigninRig rig;
  rig.enrolled("alice");

  const auto form = rig.get("/signin");
  ASSERT_EQ(form.status, 200u);
  EXPECT_FALSE(form.csrf().empty());
  EXPECT_TRUE(rig.jar.count("__Host-lugh_signin"));
  EXPECT_EQ(form.header("Content-Security-Policy"), lugh::signin::kPagePolicy);
  EXPECT_EQ(form.header("Cache-Control"), "no-store");

  const auto password = rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}});
  ASSERT_EQ(password.status, 303u) << password.body;
  EXPECT_EQ(password.location(), "/signin/factor");
  EXPECT_FALSE(rig.jar.count("__Host-lugh_session"));

  const auto factor = rig.get("/signin/factor");
  ASSERT_EQ(factor.status, 200u);
  const auto signed_in = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}});
  ASSERT_EQ(signed_in.status, 303u) << signed_in.body;
  EXPECT_EQ(signed_in.location(), "/signin/done");
  ASSERT_TRUE(rig.jar.count("__Host-lugh_session"));
  EXPECT_NE(signed_in.header("Set-Cookie").find("HttpOnly"), std::string::npos);
  EXPECT_TRUE(rig.audited("session.start"));

  const auto done = rig.get("/signin/done");
  ASSERT_EQ(done.status, 200u);
  EXPECT_TRUE(done.says("alice"));
  // Signed in, the form sends you on.
  EXPECT_EQ(rig.get("/signin").location(), "/signin/done");

  // Signing out needs the session's own token.
  const auto handle = rig.jar.at("__Host-lugh_session");
  EXPECT_EQ(rig.post("/signout", {{"csrf", "forged"}}).status, 403u);
  EXPECT_TRUE(rig.sessions->find(handle));
  const auto out = rig.post("/signout", {{"csrf", done.csrf()}});
  ASSERT_EQ(out.status, 200u);
  EXPECT_FALSE(rig.jar.count("__Host-lugh_session"));
  EXPECT_FALSE(rig.sessions->find(handle));
  EXPECT_TRUE(rig.audited("session.end"));
  EXPECT_EQ(rig.get("/signin/done").location(), "/signin");
}

TEST(SigninPages, RefusalsSayLittleAndEscapeWhatTheyRepeat) {
  SigninRig rig;
  rig.enrolled("alice");

  const auto wrong = rig.sign_in("alice", "not the password");
  EXPECT_EQ(wrong.status, 401u);
  EXPECT_TRUE(wrong.says("That name and password do not match."));
  const auto unknown = rig.sign_in("<script>x</script>", "whatever it is");
  EXPECT_EQ(unknown.status, 401u);
  EXPECT_TRUE(unknown.says("That name and password do not match."));
  EXPECT_FALSE(unknown.says("<script>x"));
  EXPECT_TRUE(unknown.says("&lt;script&gt;x&lt;/script&gt;"));

  // A form without the visitor's token, as another site would post it.
  const auto forged = rig.post("/signin", {{"csrf", "made up"}, {"login", "alice"}, {"password", kPassword}});
  EXPECT_EQ(forged.status, 403u);
  rig.jar.clear();
  const auto no_cookie = rig.post("/signin", {{"login", "alice"}, {"password", kPassword}});
  EXPECT_EQ(no_cookie.status, 403u);
  EXPECT_EQ(rig.request(verb::post, "/signin").status, 403u);
}

TEST(SigninPages, AWrongCodeIsToldAndTheLimitHolds) {
  SigninRig rig;
  rig.enrolled("alice");
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  for (int i = 0; i < 4; ++i) {
    const auto factor = rig.get("/signin/factor");
    const auto wrong = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", "000000"}});
    EXPECT_EQ(wrong.status, 401u);
    EXPECT_TRUE(wrong.says("That code is not right."));
  }
  const auto factor = rig.get("/signin/factor");
  const auto ended = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", "000000"}});
  EXPECT_EQ(ended.status, 401u);
  EXPECT_TRUE(ended.says("Start again"));
  // The sign-in is over: the code page sends you back to the start.
  EXPECT_EQ(rig.get("/signin/factor").location(), "/signin");
}

TEST(SigninPages, ARecoveryCodeSaysHowManyAreLeft) {
  SigninRig rig;
  rig.enrolled("alice");
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  const auto factor = rig.get("/signin/factor");
  const auto used = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"recovery", std::string(lugh::secret_text(rig.recovery.at(0)))}});
  ASSERT_EQ(used.status, 200u) << used.body;
  EXPECT_TRUE(used.says("You have 9 left"));
  EXPECT_TRUE(rig.jar.count("__Host-lugh_session"));
}

// A new person: the enrolment link, a password, a TOTP factor, the recovery codes once.
TEST(SigninPages, EnrolmentFromALink) {
  SigninRig rig;
  const auto bob = rig.person("bob");
  const auto token =
      wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) { rig.links->issue(rig.admin, bob.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(token.ok());
  const auto path = "/signin/enrol/" + std::string(lugh::secret_text(token.value));

  const auto form = rig.get(path);
  ASSERT_EQ(form.status, 200u);
  EXPECT_TRUE(rig.post(path, {{"csrf", form.csrf()}, {"password", kPassword}, {"password_again", "something else"}}).says("not the same"));
  const auto set = rig.post(path, {{"csrf", form.csrf()}, {"password", kPassword}, {"password_again", kPassword}});
  ASSERT_EQ(set.status, 303u) << set.body;
  EXPECT_EQ(set.location(), "/signin/enrol/totp");

  const auto add = rig.get("/signin/enrol/totp");
  ASSERT_EQ(add.status, 200u) << add.body;
  const auto secret = add.totp_secret();
  ASSERT_FALSE(secret.empty());
  EXPECT_TRUE(add.says("otpauth://totp/"));
  EXPECT_TRUE(add.says("<svg class=\"qr\""));

  // A wrong code keeps the same secret on the page.
  const auto wrong = rig.post("/signin/enrol/totp", {{"csrf", add.csrf()}, {"code", "000000"}});
  EXPECT_EQ(wrong.status, 401u);
  EXPECT_EQ(wrong.totp_secret(), secret);

  const auto codes = rig.post("/signin/enrol/totp", {{"csrf", add.csrf()}, {"code", rig.code_for(lugh::text_secret(secret))}});
  ASSERT_EQ(codes.status, 200u) << codes.body;
  EXPECT_TRUE(codes.says("Your recovery codes"));
  EXPECT_TRUE(rig.jar.count("__Host-lugh_session"));

  // The link is spent.
  const auto again = rig.get(path);
  EXPECT_EQ(rig.post(path, {{"csrf", again.csrf()}, {"password", kPassword}, {"password_again", kPassword}}).status, 401u);
}

// Root's first sign-in goes from genesis's password to enrolment, once.
TEST(SigninPages, RootsFirstSignIn) {
  SigninRig rig(false, FollowedSpace::Begun::no);
  const auto password = wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
    lugh::authn::Genesis(password_ports().entropy, rig.directory, rig.passwords, rig.links, rig.grants, rig.audit).run(kTestDeadline, executor, done);
  });
  ASSERT_TRUE(password.ok());
  const auto first = rig.sign_in("root", std::string(lugh::secret_text(password.value)));
  ASSERT_EQ(first.status, 303u) << first.body;
  EXPECT_EQ(first.location(), "/signin/enrol/totp");
  const auto add = rig.get("/signin/enrol/totp");
  const auto codes = rig.post("/signin/enrol/totp", {{"csrf", add.csrf()}, {"code", rig.code_for(lugh::text_secret(add.totp_secret()))}});
  ASSERT_EQ(codes.status, 200u) << codes.body;

  // Root's session holds every Lugh scope; a TOTP sign-in is mfa, so administering waits for a
  // passkey (the maintainer, 2026-11-16).
  const auto me = rig.get("/api/v1/me");
  ASSERT_EQ(me.status, 200u) << me.body;
  const auto body = boost::json::parse(me.body);
  EXPECT_EQ(body.at("user").at("name"), "root");
  EXPECT_EQ(body.at("scopes").as_array().size(), lugh::scopes::lugh_scopes().size());
  const auto users = rig.get("/api/v1/users");
  EXPECT_EQ(users.status, 403u);
  EXPECT_EQ(boost::json::parse(users.body).at("error").at("code"), "phr_required");
}

// A session opens the API; a change through it needs its CSRF token, which /api/v1/me gives.
TEST(SigninPages, TheApiThroughASession) {
  SigninRig rig;
  rig.enrolled("alice");
  EXPECT_EQ(rig.get("/api/v1/me").status, 401u);
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  const auto factor = rig.get("/signin/factor");
  ASSERT_EQ(rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}}).status, 303u);

  const auto me = rig.get("/api/v1/me");
  ASSERT_EQ(me.status, 200u) << me.body;
  const auto body = boost::json::parse(me.body);
  EXPECT_EQ(body.at("session").at("acr"), "urn:lugh:acr:mfa");
  EXPECT_TRUE(body.at("scopes").as_array().empty());
  const auto token = std::string(body.at("session").at("csrf_token").as_string());

  // Alice holds no scope: reading users is refused for want of one, not for want of a caller.
  EXPECT_EQ(rig.get("/api/v1/users").status, 403u);
  // A change without the token is no caller at all.
  EXPECT_EQ(rig.request(verb::post, "/api/v1/users", {}, {{"Content-Type", "application/json"}}).status, 401u);
  EXPECT_EQ(rig.request(verb::post, "/api/v1/users", {}, {{"Content-Type", "application/json"}, {"X-CSRF-Token", token}}).status, 403u);
  EXPECT_EQ(rig.request(verb::post, "/api/v1/users", {}, {{"Content-Type", "application/json"}, {"X-CSRF-Token", token + "x"}}).status, 401u);
}

// The dashboard (P7) sends a sign-in, and a step-up, with continue=dashboard, and is where it
// comes back: the root, never a place the request names.
TEST(SigninPages, TheDashboardIsWhereItsSignInReturns) {
  SigninRig rig;
  rig.enrolled("alice");
  const auto form = rig.get("/signin?continue=dashboard");
  ASSERT_EQ(form.status, 200u);
  ASSERT_EQ(rig.post("/signin", {{"csrf", form.csrf()}, {"login", "alice"}, {"password", kPassword}, {"continue", "dashboard"}}).location(), "/signin/factor");
  const auto factor = rig.get("/signin/factor");
  const auto done = rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}});
  EXPECT_EQ(done.status, 303u) << done.body;
  EXPECT_EQ(done.location(), "/");

  // Signed in at mfa, asking for phr: the form again, not "signed in already".
  const auto step_up = rig.get("/signin?continue=dashboard&acr=urn:lugh:acr:phr");
  EXPECT_EQ(step_up.status, 200u);
  EXPECT_FALSE(step_up.csrf().empty());
  // Anything else as continue goes nowhere but the sign-in's own pages.
  EXPECT_EQ(rig.get("/signin").location(), "/signin/done");
  EXPECT_EQ(rig.get("/signin?continue=https://evil.example/").location(), "/signin/done");
}

// The pages' own stylesheet, cached for an hour: it is the same for everyone.
TEST(SigninPages, TheStylesheet) {
  SigninRig rig;
  const auto css = rig.get("/signin/style.css");
  ASSERT_EQ(css.status, 200u);
  EXPECT_EQ(css.header("Content-Type"), "text/css; charset=utf-8");
  EXPECT_EQ(css.header("Cache-Control"), "public, max-age=3600");
  EXPECT_FALSE(css.body.empty());
}

// A form is read exactly or not at all (forms.h): a malformed escape, or a field named twice,
// is refused before the CSRF token or the password is looked at.
TEST(SigninPages, AFormThatCannotBeReadIsRefused) {
  SigninRig rig;
  rig.enrolled("alice");
  const auto form = rig.get("/signin");
  for (const auto& body : {std::string("csrf=") + form.csrf() + "&login=alice&password=%zz", std::string("csrf=") + form.csrf() + "&login=a&login=b"}) {
    const auto refused = rig.send(verb::post, "/signin", body, {{"Content-Type", "application/x-www-form-urlencoded"}});
    EXPECT_EQ(refused.status, 400u) << body;
    EXPECT_TRUE(refused.says("That form could not be read")) << body;
  }
  EXPECT_FALSE(rig.audited("signin.password.refused")) << "nothing was tried";
}

// Past the account's back-off, the page says how long to wait, in the page and in Retry-After
// (RFC 9110 section 10.2.3), and the right password does not get through meanwhile.
TEST(SigninPages, GuessingBacksOffWithRetryAfter) {
  SigninRig rig;
  rig.enrolled("alice");
  for (int i = 0; i < 5; ++i) EXPECT_EQ(rig.sign_in("alice", "wrong password here").status, 401u);
  const auto waiting = rig.sign_in("alice", kPassword);
  ASSERT_EQ(waiting.status, 429u) << waiting.body;
  EXPECT_EQ(waiting.header("Retry-After"), "1");
  EXPECT_TRUE(waiting.says("Wait 1 second, then try again."));
  EXPECT_FALSE(rig.jar.count("__Host-lugh_session"));

  rig.advance(std::chrono::seconds(1));
  EXPECT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
}

namespace {

constexpr const char* kFormType = "application/x-www-form-urlencoded";

// Through the enrolment link's page to the TOTP step: the visitor is at enrolment.
void at_enrolment(SigninRig& rig, const std::string& name) {
  const auto user = rig.person(name);
  const auto token =
      wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) { rig.links->issue(rig.admin, user.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(token.ok());
  const auto path = "/signin/enrol/" + std::string(lugh::secret_text(token.value));
  const auto form = rig.get(path);
  ASSERT_EQ(rig.post(path, {{"csrf", form.csrf()}, {"password", kPassword}, {"password_again", kPassword}}).location(), "/signin/enrol/totp");
}

SigninRig::Page options(SigninRig& rig, const std::string& csrf, const std::string& body) {
  return rig.send(verb::post, "/signin/webauthn/options", body, {{"Content-Type", "application/json"}, {"X-CSRF-Token", csrf}});
}

}  // namespace

// A directory or a store that cannot answer is "not now" (500), never a refusal: at the password,
// at the session a code would open, at the signed-in page and at signing out.
TEST(SigninPages, AStoreThatCannotAnswerIsNotNow) {
  SigninRig rig;
  rig.enrolled("alice");
  rig.shared.spoil();
  const auto unread = rig.sign_in("alice", kPassword);
  EXPECT_EQ(unread.status, 500u);
  EXPECT_TRUE(unread.says("Signing in could not be completed"));
  rig.shared.mend();

  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  const auto factor = rig.get("/signin/factor");
  rig.store->fail_writes(lugh::session::Sessions::kTable, lugh::store::StoreError::failed);
  EXPECT_EQ(rig.post("/signin/factor", {{"csrf", factor.csrf()}, {"code", rig.code_for(rig.secret)}}).status, 500u);
  EXPECT_FALSE(rig.jar.count("__Host-lugh_session"));

  rig.advance(std::chrono::seconds(30));
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  ASSERT_EQ(rig.post("/signin/factor", {{"csrf", rig.get("/signin/factor").csrf()}, {"code", rig.code_for(rig.secret)}}).location(), "/signin/done");
  const auto done = rig.get("/signin/done");
  rig.shared.spoil();
  EXPECT_EQ(rig.get("/signin/done").status, 500u);
  rig.shared.mend();
  EXPECT_EQ(rig.send(verb::post, "/signout", "csrf=a&csrf=b", {{"Content-Type", kFormType}}).status, 403u);
  EXPECT_EQ(rig.post("/signout", {{"csrf", done.csrf()}}).status, 200u);
  EXPECT_EQ(rig.post("/signout", {}).status, 200u) << "signed out already, it says so again";

  // The enrolment page's factor cannot be begun.
  at_enrolment(rig, "bob");
  rig.shared.spoil();
  EXPECT_EQ(rig.get("/signin/enrol/totp").status, 500u);
  rig.shared.mend();
}

// Each step's page, reached out of turn, sends the visitor back to the start; a form that
// cannot be read is refused at every step.
TEST(SigninPages, EachStepOutOfTurn) {
  SigninRig rig;
  rig.enrolled("alice");
  EXPECT_EQ(rig.get("/signin/factor").location(), "/signin");
  EXPECT_EQ(rig.get("/signin/enrol/totp").location(), "/signin");
  const auto start = rig.get("/signin");
  EXPECT_EQ(rig.post("/signin/factor", {{"csrf", start.csrf()}, {"code", "000000"}}).location(), "/signin");
  EXPECT_EQ(rig.post("/signin/enrol/totp", {{"csrf", start.csrf()}, {"code", "000000"}}).location(), "/signin");
  for (const auto* path : {"/signin/factor", "/signin/enrol/totp", "/signin/enrol/some-token", "/signin/webauthn"}) {
    EXPECT_EQ(rig.send(verb::post, path, "csrf=a&csrf=b", {{"Content-Type", kFormType}}).status, 400u) << path;
  }

  // At the second factor, enrolment is not open.
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  EXPECT_EQ(rig.get("/signin/enrol/totp").location(), "/signin");
  // At enrolment, before its factor is begun, a code confirms nothing.
  at_enrolment(rig, "bob");
  EXPECT_EQ(rig.post("/signin/enrol/totp", {{"csrf", rig.get("/signin").csrf()}, {"code", "000000"}}).location(), "/signin");
}

// Where a sign-in returns is Lugh's own: an authorisation request's id, base64url and short,
// or nothing.
TEST(SigninPages, OnlyAnIdLughMadeIsCarried) {
  SigninRig rig;
  EXPECT_FALSE(rig.get("/signin?continue=" + std::string(65, 'a')).says("name=\"continue\""));
  EXPECT_FALSE(rig.get("/signin?continue=a.b").says("name=\"continue\""));
  EXPECT_TRUE(rig.get("/signin?continue=" + std::string(64, 'a')).says("name=\"continue\""));
  // A session cookie that names no session is not signed in.
  rig.jar["__Host-lugh_session"] = "no-such-session";
  EXPECT_EQ(rig.get("/signin").status, 200u);
}

// The back-off grows, and the page says it in seconds.
TEST(SigninPages, ALongerWaitIsInSeconds) {
  SigninRig rig;
  rig.enrolled("alice");
  for (int i = 0; i < 5; ++i) rig.sign_in("alice", "wrong password here");
  rig.advance(std::chrono::seconds(1));
  rig.sign_in("alice", "wrong password here");
  const auto waiting = rig.sign_in("alice", kPassword);
  ASSERT_EQ(waiting.status, 429u) << waiting.body;
  EXPECT_TRUE(waiting.says(" seconds, then try again.")) << waiting.body;
}

// The WebAuthn options and results: for a purpose this sign-in is at, and nothing else.
TEST(SigninPages, WebAuthnOutOfTurnOrUnanswered) {
  SigninRig rig;
  rig.enrolled("alice");
  const auto csrf = rig.get("/signin").csrf();
  EXPECT_EQ(options(rig, csrf, "{}").status, 400u);
  EXPECT_EQ(options(rig, csrf, R"({"purpose":7})").status, 400u);
  EXPECT_EQ(options(rig, csrf, R"({"purpose":"anything"})").status, 400u);
  EXPECT_EQ(options(rig, csrf, R"({"purpose":"factor"})").status, 409u);
  EXPECT_EQ(options(rig, csrf, R"({"purpose":"enrol"})").status, 409u);

  // A challenge this visitor holds, offered for a step it is not at: back to the start.
  for (const auto* purpose : {"factor", "enrol"}) {
    const auto issued = options(rig, csrf, R"({"purpose":"passkey"})");
    ASSERT_EQ(issued.status, 200u) << issued.body;
    const auto challenge = std::string(boost::json::parse(issued.body).at("challenge").as_string());
    EXPECT_EQ(rig.post("/signin/webauthn", {{"csrf", csrf}, {"purpose", purpose}, {"challenge", challenge}}).location(), "/signin") << purpose;
  }
  const auto issued = options(rig, csrf, R"({"purpose":"passkey"})");
  const auto challenge = std::string(boost::json::parse(issued.body).at("challenge").as_string());
  EXPECT_EQ(rig.post("/signin/webauthn", {{"csrf", csrf}, {"purpose", "anything"}, {"challenge", challenge}}).status, 400u);

  // At the second factor, the credentials cannot be read.
  ASSERT_EQ(rig.sign_in("alice", kPassword).location(), "/signin/factor");
  rig.store->fail_reads(lugh::authn::Factors::kTable);
  EXPECT_EQ(options(rig, rig.get("/signin/factor").csrf(), R"({"purpose":"factor"})").status, 500u);

  // At enrolment: the person, then the credentials, cannot be read.
  at_enrolment(rig, "bob");
  const auto enrolling = rig.get("/signin/enrol/totp").csrf();
  rig.shared.spoil();
  EXPECT_EQ(options(rig, enrolling, R"({"purpose":"enrol"})").status, 500u);
  rig.shared.mend();
  rig.store->fail_reads(lugh::authn::Factors::kTable);
  EXPECT_EQ(options(rig, enrolling, R"({"purpose":"enrol"})").status, 500u);
  EXPECT_EQ(options(rig, enrolling, R"({"purpose":"enrol"})").status, 200u);
}

// A node with no relying party configured offers no WebAuthn: its options and its result say so,
// and where an application wants phr, the factor page says this server cannot give it.
TEST(SigninPages, WithoutARelyingPartyThereIsNoWebAuthn) {
  SigninRig rig;
  rig.enrolled("alice");
  auto router = std::make_shared<lugh::http::Router>(
      rig.io.get_executor(), std::make_shared<lugh::http::Throttle>(rig.time, lugh::http::RateLimits{{1000, 1000}, {1000, 1000}}),
      std::make_shared<lugh::session::SessionCallers>(rig.sessions, [](const lugh::http::HttpRequest&) { return std::optional<lugh::http::Caller>{}; }));
  lugh::signin::Pages plain(rig.authenticator, rig.directory, rig.sessions, rig.pre);
  plain.register_routes(*router);

  std::string cookie;
  const auto send = [&](verb method, const std::string& target, const std::string& body, std::vector<std::pair<std::string, std::string>> headers = {}) {
    if (!cookie.empty()) headers.emplace_back("Cookie", cookie);
    const auto answer = ::call(rig.io, router->middleware("/signin"), method, target, "192.0.2.90", body, headers);
    EXPECT_TRUE(answer.answered) << target;
    const std::string set(answer.response->base()[lugh::http::field::set_cookie]);
    if (!set.empty()) cookie = set.substr(0, set.find(';'));
    return answer;
  };
  const auto form = send(verb::get, "/signin", "");
  const std::string body(form.response->body());
  const auto at = body.find("name=\"csrf\" value=\"") + 19;
  const auto csrf = body.substr(at, body.find('"', at) - at);
  ASSERT_FALSE(csrf.empty());

  EXPECT_EQ(send(verb::post, "/signin/webauthn/options", R"({"purpose":"passkey"})", {{"Content-Type", "application/json"}, {"X-CSRF-Token", csrf}})
                .response->result_int(),
            404);
  EXPECT_EQ(
      send(verb::post, "/signin/webauthn", "csrf=" + csrf + "&purpose=passkey", {{"Content-Type", "application/x-www-form-urlencoded"}}).response->result_int(),
      404);

  // A password sign-in asked for at phr: the factor page offers no code, and says why.
  const auto password = send(verb::post, "/signin", "csrf=" + csrf + "&login=alice&password=correct+horse+battery&acr=urn%3Alugh%3Aacr%3Aphr",
                             {{"Content-Type", "application/x-www-form-urlencoded"}});
  ASSERT_EQ(password.response->result_int(), 303) << password.response->body();
  const auto factor = send(verb::get, "/signin/factor", "");
  EXPECT_NE(std::string(factor.response->body()).find("which this server does not offer"), std::string::npos) << factor.response->body();
}

// One stage's step taken at the other: a visitor enrolling reaches no second-factor step, and one
// at the second factor no enrolment step; each is sent back to the start, or told to start again.
TEST(SigninPages, EachStageKeepsToItsOwnSteps) {
  SigninRig enrolling;
  at_enrolment(enrolling, "bob");
  const auto enrol_page = enrolling.get("/signin/enrol/totp");
  ASSERT_EQ(enrol_page.status, 200u);
  EXPECT_EQ(enrolling.get("/signin/factor").location(), "/signin");
  EXPECT_EQ(enrolling.post("/signin/factor", {{"csrf", enrol_page.csrf()}, {"code", "000000"}}).location(), "/signin");
  EXPECT_EQ(options(enrolling, enrol_page.csrf(), R"({"purpose":"factor"})").status, 409u);

  SigninRig second;
  second.enrolled("alice");
  ASSERT_EQ(second.sign_in("alice", kPassword).location(), "/signin/factor");
  const auto factor_page = second.get("/signin/factor");
  EXPECT_EQ(second.post("/signin/enrol/totp", {{"csrf", factor_page.csrf()}, {"code", "000000"}}).location(), "/signin");
  EXPECT_EQ(options(second, factor_page.csrf(), R"({"purpose":"enrol"})").status, 409u);
}
