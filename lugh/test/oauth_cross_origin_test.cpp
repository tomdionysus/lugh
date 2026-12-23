//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/oauth/metadata_routes.h"
#include "lugh/test/fixtures/route_call.h"
#include "lugh/test/fixtures/signin_rig.h"

namespace http = lugh::http;
using lugh::Outcome;
using lugh::apps::App;
using lugh::apps::Apps;

namespace {

const std::string kConsole = "https://admin.example.com";

// The routes as the node mounts them, with one single-page application registered at kConsole:
// which of them a page there may call (the maintainer, 2026-12-24: the endpoints a browser's
// OAuth client uses, for registered applications' origins).
class CrossOriginTest : public ::testing::Test {
 protected:
  CrossOriginTest() {
    metadata.register_routes(*rig.router);
    App draft;
    draft.name = "console";
    draft.kind = lugh::apps::Kind::spa;
    draft.auth = lugh::apps::ClientAuth::none;
    draft.grants = lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken;
    draft.redirect_uris = {kConsole + "/signed-on"};
    draft.scopes = {"openid"};
    const auto made =
        wait_for<Outcome<Apps::Made>>([&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    console = made.value.app;
  }

  static const char* prefix_of(const std::string& target) {
    for (const auto* prefix : {"/api", "/oauth2", "/.well-known", "/signout", "/signin"}) {
      if (target.rfind(prefix, 0) == 0) return prefix;
    }
    return "/";
  }

  std::shared_ptr<http::HttpResponse> from(const std::string& origin, http::verb method, const std::string& target) {
    return call(rig.io, rig.router->middleware(prefix_of(target)), method, target, "192.0.2.80", "", {{http::field::origin, origin}}).response;
  }

  std::shared_ptr<http::HttpResponse> preflight(const std::string& origin, const std::string& target, const std::string& method) {
    return call(rig.io, rig.router->middleware(prefix_of(target)), http::verb::options, target, "192.0.2.80", "",
                {{http::field::origin, origin},
                 {http::field::access_control_request_method, method},
                 {http::field::access_control_request_headers, "authorization"}})
        .response;
  }

  static std::string header(const http::HttpResponse& response, http::field name) { return std::string(response.base()[name]); }

  SigninRig rig;
  lugh::oauth::MetadataRoutes metadata{rig.keys, {SigninRig::kIssuer, false}};
  App console;
};

}  // namespace

TEST_F(CrossOriginTest, TheEndpointsABrowsersClientCallsAnswerItsPreflight) {
  const std::vector<std::pair<std::string, std::string>> routes = {
      {"/oauth2/token", "POST"},
      {"/oauth2/revoke", "POST"},
      {"/oauth2/userinfo", "GET, POST"},
      {"/oauth2/jwks", "GET"},
      {"/.well-known/openid-configuration", "GET"},
      {"/.well-known/oauth-authorization-server", "GET"},
  };
  for (const auto& [target, methods] : routes) {
    const auto response = preflight(kConsole, target, methods.substr(0, methods.find(',')));
    EXPECT_EQ(response->result(), http::status::no_content) << target;
    EXPECT_EQ(header(*response, http::field::access_control_allow_origin), kConsole) << target;
    EXPECT_EQ(header(*response, http::field::access_control_allow_methods), methods) << target;
    EXPECT_EQ(preflight("https://elsewhere.example.com", target, "POST")->result(), http::status::forbidden) << target;
  }
}

// Everything else is Lugh's own pages and API, or a server's endpoint: the browser's same-origin
// rule stays whole there. Introspection and the device grant are confidential clients' and
// devices', and a pushed request is left out until a page needs it.
TEST_F(CrossOriginTest, NoOtherRouteIsCrossOrigin) {
  const std::vector<std::pair<std::string, http::verb>> routes = {
      {"/oauth2/introspect", http::verb::post},
      {"/oauth2/par", http::verb::post},
      {"/oauth2/device", http::verb::post},
      {"/oauth2/authorize", http::verb::get},
      {"/oauth2/consent", http::verb::post},
      {"/oauth2/logout", http::verb::get},
      {"/signin", http::verb::get},
      {"/signin/device", http::verb::post},
      {"/api/v1/me", http::verb::get},
      {"/api/v1/users", http::verb::get},
  };
  for (const auto& [target, method] : routes) {
    const auto asked = preflight(kConsole, target, std::string(to_string(method)));
    EXPECT_EQ(asked->result(), http::status::method_not_allowed) << target;
    EXPECT_EQ(asked->count(http::field::access_control_allow_origin), 0u) << target;
    const auto response = from(kConsole, method, target);
    EXPECT_EQ(response->count(http::field::access_control_allow_origin), 0u) << target;
    EXPECT_EQ(response->count(http::field::access_control_allow_credentials), 0u) << target;
  }
}

// A refusal is readable too: the page's client needs the error and the challenge to act on.
TEST_F(CrossOriginTest, ARefusalCarriesTheHeadersAsAnAnswerDoes) {
  const auto token = from(kConsole, http::verb::post, "/oauth2/token");
  EXPECT_GE(token->result_int(), 400u);
  EXPECT_LT(token->result_int(), 500u);
  EXPECT_EQ(header(*token, http::field::access_control_allow_origin), kConsole);
  EXPECT_EQ(header(*token, http::field::cache_control), "no-store");

  const auto userinfo = from(kConsole, http::verb::get, "/oauth2/userinfo");
  EXPECT_EQ(userinfo->result(), http::status::unauthorized);
  EXPECT_EQ(userinfo->count(http::field::www_authenticate), 1u);
  EXPECT_EQ(header(*userinfo, http::field::access_control_allow_origin), kConsole);
  EXPECT_EQ(header(*userinfo, http::field::access_control_expose_headers), "WWW-Authenticate, Retry-After");
}

// The keys and the metadata stay cacheable by anyone; the cache is told the answer differs by origin.
TEST_F(CrossOriginTest, TheKeysAndTheMetadataStayPublicAndVaryByOrigin) {
  for (const auto* target : {"/oauth2/jwks", "/.well-known/openid-configuration"}) {
    const auto response = from(kConsole, http::verb::get, target);
    ASSERT_EQ(response->result(), http::status::ok) << target;
    EXPECT_EQ(header(*response, http::field::access_control_allow_origin), kConsole) << target;
    EXPECT_EQ(header(*response, http::field::vary), "Origin") << target;
    EXPECT_EQ(header(*response, http::field::cache_control).rfind("public, max-age=", 0), 0u) << target;

    const auto other = from("https://elsewhere.example.com", http::verb::get, target);
    EXPECT_EQ(other->result(), http::status::ok) << target;
    EXPECT_EQ(other->count(http::field::access_control_allow_origin), 0u) << target;
    EXPECT_EQ(header(*other, http::field::vary), "Origin") << target;
  }
}

// Wired to the applications themselves: disabling the one application closes its origin.
TEST_F(CrossOriginTest, TheOriginClosesWithItsApplication) {
  ASSERT_EQ(preflight(kConsole, "/oauth2/token", "POST")->result(), http::status::no_content);
  console.state = lugh::apps::State::disabled;
  ASSERT_TRUE(wait_for<Outcome<App>>([&](lugh::Executor executor, auto done) {
                rig.apps->replace(rig.admin, console, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(preflight(kConsole, "/oauth2/token", "POST")->result(), http::status::forbidden);
  EXPECT_EQ(from(kConsole, http::verb::get, "/oauth2/jwks")->count(http::field::access_control_allow_origin), 0u);
}
