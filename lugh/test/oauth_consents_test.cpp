//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "lugh/directory/image.h"
#include "lugh/directory/shared_access.h"
#include "lugh/oauth/consents.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Outcome;
using lugh::directory::consent_key;
using lugh::oauth::Consents;
using Strings = std::vector<std::string>;

namespace {

lugh::SecureBuffer consent_to(const Strings& scopes, lugh::directory::Stamp stamp) {
  lugh::directory::SharedScopes consent;
  consent.set(scopes, stamp);
  return encode(consent);
}

// What a person has let a third-party application have: asked for once, then remembered, and a
// second consent adds to the first (it never narrows what was given).
class ConsentsTest : public ::testing::Test {
 protected:
  ConsentsTest() { rig.directory->dependent_add(consents); }

  Outcome<> grant(const std::string& user, const std::string& client, Strings scopes) {
    return wait_for<Outcome<>>(
        [&](lugh::Executor executor, auto done) { consents->grant(rig.admin, user, client, std::move(scopes), kTestDeadline, executor, done); });
  }

  Outcome<Strings> scopes(const std::string& user, const std::string& client) {
    return wait_for<Outcome<Strings>>([&](lugh::Executor executor, auto done) { consents->scopes(user, client, kTestDeadline, executor, done); });
  }

  Outcome<> remove(const std::string& user) {
    return wait_for<Outcome<>>(
        [&](lugh::Executor executor, auto done) { rig.directory->remove_user(rig.admin, user, std::nullopt, kTestDeadline, executor, done); });
  }

  bool kept(const std::string& user, const std::string& client) const { return rig.shared.space.everything().contains(consent_key(user, client)); }

  std::ptrdiff_t audited(const std::string& action) const {
    const auto all = rig.actions();
    return std::count(all.begin(), all.end(), action);
  }

  AuthnRig rig;
  std::shared_ptr<Consents> consents = std::make_shared<Consents>(rig.changes, rig.shared.space, rig.wall);
};

Strings sorted(Strings in) {
  std::sort(in.begin(), in.end());
  return in;
}

}  // namespace

TEST_F(ConsentsTest, NoneUntilGiven) {
  const auto none = scopes(rig.person("alice").id, "app_tv");
  ASSERT_TRUE(none.ok()) << none.message;
  EXPECT_TRUE(none.value.empty());
}

TEST_F(ConsentsTest, ASecondConsentAddsToTheFirst) {
  const auto alice = rig.person("alice").id;
  const auto bob = rig.person("bob").id;
  ASSERT_TRUE(grant(alice, "app_tv", {"openid", "profile"}).ok());
  ASSERT_TRUE(grant(alice, "app_tv", {"email", "openid"}).ok());
  const auto held = scopes(alice, "app_tv");
  ASSERT_TRUE(held.ok()) << held.message;
  EXPECT_EQ(sorted(held.value), (Strings{"email", "openid", "profile"})) << "united, each once";
  EXPECT_EQ(audited("consent.grant"), 2);

  // Per person and per application.
  EXPECT_TRUE(scopes(bob, "app_tv").value.empty());
  EXPECT_TRUE(scopes(alice, "app_radio").value.empty());
}

TEST_F(ConsentsTest, WhatWasConsentedToAlreadyIsNoChange) {
  const auto alice = rig.person("alice").id;
  ASSERT_TRUE(grant(alice, "app_tv", {"openid", "profile"}).ok());
  const auto before = rig.shared.space.everything();
  ASSERT_TRUE(grant(alice, "app_tv", {"profile"}).ok());
  EXPECT_EQ(rig.shared.space.everything(), before);
  EXPECT_EQ(audited("consent.grant"), 1);
}

// Two nodes out of touch each keep a consent, and both arrive.
TEST_F(ConsentsTest, ConsentsGivenApartBothStand) {
  const auto alice = rig.person("alice").id;
  rig.shared.space.commit({{consent_key(alice, "app_tv"), {consent_to({"openid", "profile"}, 1), consent_to({"email"}, 2)}}});
  EXPECT_EQ(sorted(scopes(alice, "app_tv").value), (Strings{"email", "openid", "profile"}));

  ASSERT_TRUE(grant(alice, "app_tv", {"groups"}).ok());
  EXPECT_EQ(sorted(scopes(alice, "app_tv").value), (Strings{"email", "groups", "openid", "profile"}));
  EXPECT_EQ(rig.shared.space.everything().at(consent_key(alice, "app_tv")).size(), 1u) << "one record again";
}

// The person let the application have it, and signs in, though this node hears no other.
TEST_F(ConsentsTest, IsGivenThoughTheOtherNodesAreAway) {
  const auto alice = rig.person("alice").id;
  rig.shared.space.majority = false;
  EXPECT_TRUE(grant(alice, "app_tv", {"openid"}).ok());
  EXPECT_EQ(scopes(alice, "app_tv").value, Strings{"openid"});
}

TEST_F(ConsentsTest, NobodyIsNotAskedFor) {
  EXPECT_EQ(grant("no-such-user", "app_tv", {"openid"}).fault, Fault::not_found);
  const auto alice = rig.person("alice").id;
  ASSERT_TRUE(remove(alice).ok());
  EXPECT_EQ(grant(alice, "app_tv", {"openid"}).fault, Fault::not_found);
  EXPECT_FALSE(kept(alice, "app_tv"));
  EXPECT_FALSE(rig.audited("consent.grant"));
}

TEST_F(ConsentsTest, GoWithThePerson) {
  const auto alice = rig.person("alice").id;
  const auto bob = rig.person("bob").id;
  for (const auto* client : {"app_radio", "app_tv", "app_wiki"}) ASSERT_TRUE(grant(alice, client, {"openid"}).ok());
  ASSERT_TRUE(grant(bob, "app_tv", {"openid"}).ok());
  // One of theirs cannot be read, and goes too.
  rig.shared.space.commit({{consent_key(alice, "app_zither"), {lugh::SecureBuffer{0xff, 0x00, 0x01}}}});

  rig.shared.space.page = 2;
  ASSERT_TRUE(remove(alice).ok());
  for (const auto* client : {"app_radio", "app_tv", "app_wiki", "app_zither"}) EXPECT_FALSE(kept(alice, client)) << client;
  EXPECT_TRUE(kept(bob, "app_tv"));
  EXPECT_EQ(audited("consent.forget"), 1);

  // Nothing to remove is nothing to say.
  const auto carol = rig.person("carol").id;
  ASSERT_TRUE(remove(carol).ok());
  EXPECT_EQ(audited("consent.forget"), 1);
}

// A record that does not decode is a fault, never read as no consent (which would ask again) or
// as whatever it seems to say. It stops nobody else.
TEST_F(ConsentsTest, ARecordThatDoesNotDecode) {
  const auto alice = rig.person("alice").id;
  rig.shared.space.commit({{consent_key(alice, "app_tv"), {lugh::SecureBuffer{0xff, 0x00, 0x01}}}});
  const auto read = scopes(alice, "app_tv");
  EXPECT_EQ(read.fault, Fault::failed);
  EXPECT_NE(read.message.find("cannot read"), std::string::npos) << read.message;
  const auto added = grant(alice, "app_tv", {"openid"});
  EXPECT_EQ(added.fault, Fault::failed) << "nor is it written over";

  EXPECT_TRUE(rig.shared.followed().ok()) << "the directory is served";
  EXPECT_TRUE(grant(alice, "app_radio", {"openid"}).ok());
}

// A space that does not answer is not a person who consented to nothing.
TEST_F(ConsentsTest, WhenTheDirectoryCannotAnswer) {
  const auto alice = rig.person("alice").id;
  rig.shared.space.fail_next = Fault::unavailable;
  EXPECT_EQ(scopes(alice, "app_tv").fault, Fault::unavailable);
  rig.shared.space.fail_next_commit = Fault::failed;
  EXPECT_EQ(grant(alice, "app_tv", {"openid"}).fault, Fault::failed);
  EXPECT_FALSE(kept(alice, "app_tv"));
}
