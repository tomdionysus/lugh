//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>

#include "lugh/oauth/consents.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Outcome;
using lugh::oauth::Consents;
using Strings = std::vector<std::string>;

namespace {

// What a person has let a third-party application have: asked for once, then remembered, and a
// second consent adds to the first (it never narrows what was given).
class ConsentsTest : public ::testing::Test {
 protected:
  Outcome<> grant(const std::string& user, const std::string& client, Strings scopes) {
    return wait_for<Outcome<>>(
        [&](lugh::Executor executor, auto done) { consents->grant(rig.admin, user, client, std::move(scopes), kTestDeadline, executor, done); });
  }

  Outcome<Strings> scopes(const std::string& user, const std::string& client) {
    return wait_for<Outcome<Strings>>([&](lugh::Executor executor, auto done) { consents->scopes(user, client, kTestDeadline, executor, done); });
  }

  AuthnRig rig;
  std::shared_ptr<Consents> consents = std::make_shared<Consents>(rig.store, rig.audit);
};

Strings sorted(Strings in) {
  std::sort(in.begin(), in.end());
  return in;
}

}  // namespace

TEST_F(ConsentsTest, NoneUntilGiven) {
  const auto none = scopes("u1", "app_tv");
  ASSERT_TRUE(none.ok()) << none.message;
  EXPECT_TRUE(none.value.empty());
}

TEST_F(ConsentsTest, ASecondConsentAddsToTheFirst) {
  ASSERT_TRUE(grant("u1", "app_tv", {"openid", "profile"}).ok());
  ASSERT_TRUE(grant("u1", "app_tv", {"email", "openid"}).ok());
  const auto held = scopes("u1", "app_tv");
  ASSERT_TRUE(held.ok()) << held.message;
  EXPECT_EQ(sorted(held.value), (Strings{"email", "openid", "profile"})) << "united, each once";
  EXPECT_TRUE(rig.audited("consent.grant"));

  // Per person and per application.
  EXPECT_TRUE(scopes("u2", "app_tv").value.empty());
  EXPECT_TRUE(scopes("u1", "app_radio").value.empty());
}

// A record that does not decode is a fault, never read as no consent (which would ask again) or
// as whatever it seems to say.
TEST_F(ConsentsTest, ARecordThatDoesNotDecode) {
  rig.store->put_now(Consents::kTable, "u1/app_tv", lugh::SecureBuffer{0xff, 0x00, 0x01}, std::nullopt);
  const auto read = scopes("u1", "app_tv");
  EXPECT_EQ(read.fault, Fault::failed);
  EXPECT_NE(read.message.find("does not decode"), std::string::npos) << read.message;
  const auto added = grant("u1", "app_tv", {"openid"});
  EXPECT_EQ(added.fault, Fault::failed) << "nor is it written over";
}
