//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/apps/apps.h"
#include "lugh/oauth/spa_origins.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Outcome;
using lugh::apps::App;
using lugh::apps::Apps;
using lugh::apps::ClientAuth;
using lugh::apps::Kind;
using lugh::apps::State;

namespace {

// Whose pages may call the OAuth endpoints from a browser: those of a registered single-page
// application, at the origin of one of its redirect URIs (the maintainer, 2026-12-24).
class SpaOriginsTest : public ::testing::Test {
 protected:
  App create(App draft) {
    const auto made =
        wait_for<Outcome<Apps::Made>>([&](lugh::Executor executor, auto done) { rig.apps->create(rig.admin, draft, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    return made.value.app;
  }

  App spa(const std::string& name, std::vector<std::string> redirect_uris) {
    App app;
    app.name = name;
    app.kind = Kind::spa;
    app.auth = ClientAuth::none;
    app.grants = lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken;
    app.redirect_uris = std::move(redirect_uris);
    app.scopes = {"openid"};
    return create(app);
  }

  bool allowed(const std::string& origin) {
    return wait_for<bool>([&](lugh::Executor executor, auto done) { origins.allowed(origin, executor, done); });
  }

  AuthnRig rig;
  lugh::oauth::SpaOrigins origins{rig.apps};
};

}  // namespace

TEST_F(SpaOriginsTest, TheOriginOfASinglePageApplicationsRedirectUriIsAllowed) {
  spa("console", {"https://admin.example.com/signed-on", "https://Staging.Example.com:8443/signed-on"});
  EXPECT_TRUE(allowed("https://admin.example.com"));
  EXPECT_TRUE(allowed("https://staging.example.com:8443")) << "a browser sends the host in lower case";
}

// The header is compared as a browser serialises an origin, and exactly: no prefix, no other
// port or scheme, no path, and never the opaque origin.
TEST_F(SpaOriginsTest, AnythingElseIsNot) {
  spa("console", {"https://admin.example.com/signed-on", "https://staging.example.com:8443/signed-on"});
  for (const auto* other : {"https://elsewhere.example.com", "https://admin.example.com.evil.example", "https://admin.example.com:8443",
                            "http://admin.example.com", "https://staging.example.com", "https://admin.example.com/", "https://admin.example.com/signed-on",
                            "https://ADMIN.example.com", "admin.example.com", "null", "", "*"}) {
    EXPECT_FALSE(allowed(other)) << other;
  }
  EXPECT_FALSE(allowed(std::string(4096, 'a')));
}

TEST_F(SpaOriginsTest, WithNoApplicationsNoOriginIsAllowed) { EXPECT_FALSE(allowed("https://admin.example.com")); }

// A web application's server calls the endpoints itself, a native one has no page and a
// service no user: only the kind that runs in a browser opens its origin.
TEST_F(SpaOriginsTest, OnlyASinglePageApplicationOpensItsOrigin) {
  App web;
  web.name = "web";
  web.kind = Kind::web;
  web.auth = ClientAuth::client_secret_basic;
  web.grants = lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken;
  web.redirect_uris = {"https://web.example.com/callback"};
  web.scopes = {"openid"};
  create(web);

  App native;
  native.name = "native";
  native.kind = Kind::native;
  native.auth = ClientAuth::none;
  native.grants = lugh::apps::kAuthorizationCode | lugh::apps::kRefreshToken;
  native.redirect_uris = {"https://native.example.com/callback", "http://127.0.0.1:51004/cb"};
  native.scopes = {"openid"};
  create(native);

  EXPECT_FALSE(allowed("https://web.example.com"));
  EXPECT_FALSE(allowed("https://native.example.com"));
  EXPECT_FALSE(allowed("http://127.0.0.1:51004"));
}

// Nothing is remembered between requests: the origin closes with the application.
TEST_F(SpaOriginsTest, ADisabledOrRemovedApplicationsOriginClosesAtOnce) {
  auto console = spa("console", {"https://admin.example.com/signed-on"});
  const auto other = spa("other", {"https://other.example.com/signed-on"});
  ASSERT_TRUE(allowed("https://admin.example.com"));
  ASSERT_TRUE(allowed("https://other.example.com"));

  console.state = State::disabled;
  const auto disabled =
      wait_for<Outcome<App>>([&](lugh::Executor executor, auto done) { rig.apps->replace(rig.admin, console, std::nullopt, kTestDeadline, executor, done); });
  ASSERT_TRUE(disabled.ok()) << disabled.message;
  EXPECT_FALSE(allowed("https://admin.example.com"));
  EXPECT_TRUE(allowed("https://other.example.com"));

  const auto removed = wait_for<Outcome<>>(
      [&](lugh::Executor executor, auto done) { rig.apps->remove(rig.admin, other.client_id, std::nullopt, kTestDeadline, executor, done); });
  ASSERT_TRUE(removed.ok()) << removed.message;
  EXPECT_FALSE(allowed("https://other.example.com"));
}

// Two applications at one origin: the origin stays open while either is enabled.
TEST_F(SpaOriginsTest, AnOriginSharedByTwoApplicationsNeedsOnlyOne) {
  auto first = spa("first", {"https://apps.example.com/one"});
  spa("second", {"https://apps.example.com/two"});
  first.state = State::disabled;
  ASSERT_TRUE(wait_for<Outcome<App>>([&](lugh::Executor executor, auto done) {
                rig.apps->replace(rig.admin, first, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_TRUE(allowed("https://apps.example.com"));
}

// What cannot be read allows nobody, and the next request reads again.
TEST_F(SpaOriginsTest, AStoreThatCannotBeReadAllowsNoOrigin) {
  spa("console", {"https://admin.example.com/signed-on"});
  rig.store->fail_reads(lugh::apps::kTable);
  EXPECT_FALSE(allowed("https://admin.example.com"));
  EXPECT_TRUE(allowed("https://admin.example.com"));
}
