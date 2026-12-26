//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <optional>
#include <set>
#include <string>
#include <vector>

#include "lugh/apps/app.h"
#include "lugh/apps/shared_app.h"
#include "lugh/directory/image.h"
#include "lugh/directory/shared_access.h"

// The directory in memory, from the designs (TODO/2026-12-24-p83-directory.md, "Reading: the view" and "What must be unique";
// TODO/2026-12-25-p84-access.md, "The records").
using namespace lugh::directory;
using lugh::SecureBuffer;

namespace {

constexpr Stamp kStart = 1'800'000'000'000'000;

SharedUser person(const std::string& name, const std::string& email = "") {
  NewSharedUser made;
  made.name = name;
  made.email = email;
  return SharedUser::make(made, kStart);
}

SecureBuffer membership(const std::string& group, const std::string& user) { return encode(Membership{"", group, user, kStart / 1'000'000}); }

SharedScopes scopes(const std::vector<std::string>& wanted, Stamp stamp = kStart) {
  SharedScopes made;
  made.set(wanted, stamp);
  return made;
}

SharedPolicy policy(std::optional<lugh::authn::Assurance> level, Stamp stamp = kStart) {
  SharedPolicy made;
  made.set(level, stamp);
  return made;
}

// An api with the scope prefix `prefix`, as an administrator registers one.
lugh::apps::App api(const std::string& prefix) {
  lugh::apps::App made;
  made.name = prefix;
  made.kind = lugh::apps::Kind::api;
  made.prefix = prefix;
  return made;
}

using lugh::apps::serves;
using lugh::apps::SharedApp;

using Scopes = std::vector<std::string>;
using lugh::authn::Assurance;

class DirectoryImage : public ::testing::Test {
 protected:
  void put(const std::string& id, const SharedUser& user) { ASSERT_TRUE(image.put(user_key(id), {encode(user)})); }
  void put(const std::string& id, const SharedGroup& group) { ASSERT_TRUE(image.put(group_key(id), {encode(group)})); }
  void put(const std::string& id, const SharedApp& app) { ASSERT_TRUE(image.put(app_key(id), {encode(app)})); }
  void join(const std::string& group, const std::string& user, const std::string& instance) {
    ASSERT_TRUE(image.put(membership_key(group, user, instance), {membership(group, user)}));
  }

  Image image;
};

}  // namespace

// Without the genesis record there is no directory, whatever else the space holds.
TEST_F(DirectoryImage, HasBegunOnceTheGenesisIsThere) {
  put("u1", person("alice"));
  EXPECT_FALSE(image.has_begun());
  ASSERT_TRUE(image.put(std::string(kGenesisKey), {encode_genesis(kStart), encode_genesis(kStart + 1)}));
  EXPECT_TRUE(image.has_begun());
}

// Two geneses made apart write one membership at two times.
TEST_F(DirectoryImage, OfOneMembershipWrittenTwiceTheEarlierStands) {
  put("u1", person("alice"));
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  const Membership early{"", "g1", "u1", 100};
  const Membership late{"", "g1", "u1", 200};
  for (const auto& values : {std::vector<SecureBuffer>{encode(early), encode(late)}, std::vector<SecureBuffer>{encode(late), encode(early)}}) {
    ASSERT_TRUE(image.put(membership_key("g1", "u1", "0a"), values));
    ASSERT_EQ(image.memberships().size(), 1u);
    EXPECT_EQ(image.memberships()[0].added, 100u);
  }
}

TEST_F(DirectoryImage, FindsAPersonByIdNameAndAddress) {
  put("u1", person("alice", "alice@example.test"));
  ASSERT_NE(image.user("u1"), nullptr);
  EXPECT_EQ(image.user("u1")->name, "alice");
  ASSERT_NE(image.user_by_name("alice").record, nullptr);
  EXPECT_EQ(image.user_by_name("alice").record->id, "u1");
  EXPECT_EQ(image.user_by_email("alice@example.test").record->id, "u1");
  EXPECT_EQ(image.user("u2"), nullptr);
  EXPECT_EQ(image.user_by_name("bob").record, nullptr);
  EXPECT_FALSE(image.user_by_name("bob").ambiguous);
}

TEST_F(DirectoryImage, ManyWithoutAnAddressAreNotOneAddressTwice) {
  put("u1", person("alice"));
  put("u2", person("bob"));
  EXPECT_EQ(image.user_by_email("").record, nullptr);
  EXPECT_FALSE(image.user_by_email("").ambiguous);
}

TEST_F(DirectoryImage, ARenameLeavesNothingAtTheOldName) {
  auto alice = person("alice", "alice@example.test");
  put("u1", alice);
  alice.name.set("alicia", kStart + 1);
  put("u1", alice);
  EXPECT_EQ(image.user_by_name("alice").record, nullptr);
  EXPECT_EQ(image.user_by_name("alicia").record->id, "u1");
}

TEST_F(DirectoryImage, ANameHeldTwiceIsAmbiguousUntilOneIsRenamed) {
  put("u1", person("alice"));
  auto other = person("alice");
  put("u2", other);
  EXPECT_EQ(image.user_by_name("alice").record, nullptr);
  EXPECT_TRUE(image.user_by_name("alice").ambiguous);
  EXPECT_NE(image.user("u1"), nullptr) << "both are kept, and found by id";
  EXPECT_NE(image.user("u2"), nullptr);

  other.name.set("alice2", kStart + 1);
  put("u2", other);
  EXPECT_EQ(image.user_by_name("alice").record->id, "u1");
  EXPECT_FALSE(image.user_by_name("alice").ambiguous);
}

// The rest of the unique values: TODO/2026-12-26-cluster-model.md, "Unique values".
TEST_F(DirectoryImage, AConfirmedNameIsItsHoldersWhoeverElseWantsIt) {
  auto alice = person("alice", "alice@example.test");
  auto other = person("alice", "alice@example.test");
  put("u1", alice);
  put("u2", other);
  ASSERT_TRUE(image.user_by_name("alice").ambiguous);
  EXPECT_EQ(image.claiming(), (std::set<std::string>{user_key("u1"), user_key("u2")}));

  alice.name.hold(alice.name.wanted(), kStart + 1);
  alice.email.hold(alice.email.wanted(), kStart + 1);
  put("u1", alice);
  ASSERT_NE(image.user_by_name("alice").record, nullptr);
  EXPECT_EQ(image.user_by_name("alice").record->id, "u1");
  EXPECT_EQ(image.user_by_email("alice@example.test").record->id, "u1");
  EXPECT_EQ(image.claiming(), std::set<std::string>{user_key("u2")});
}

TEST_F(DirectoryImage, WhoeverLostANameIsFoundByTheMarkedOneAndCannotSignIn) {
  const std::string id = "0123456789abcdef0123456789abcdef";
  auto other = person("alice", "al@example.test");
  other.name.lose(kStart + 1);
  other.email.hold(other.email.wanted(), kStart + 1);
  put(id, other);
  EXPECT_EQ(image.user_by_name("alice").record, nullptr);
  const auto* found = image.user_by_name("alice~0123456789ab").record;
  ASSERT_NE(found, nullptr);
  EXPECT_TRUE(found->disabled);
  EXPECT_EQ(found->name_claim, Claim::lost);
  EXPECT_EQ(image.user_by_email("al@example.test").record, found) << "found, and refused as disabled";
  EXPECT_TRUE(image.claiming().empty());

  other.name.set("alba", kStart + 2);
  put(id, other);
  EXPECT_EQ(image.user_by_name("alice~0123456789ab").record, nullptr);
  ASSERT_NE(image.user_by_name("alba").record, nullptr);
  EXPECT_FALSE(image.user_by_name("alba").record->disabled);
}

TEST_F(DirectoryImage, ALostAddressLeadsNobodyAndDisablesNobody) {
  auto alice = person("alice", "alice@example.test");
  alice.email.lose(kStart + 1);
  put("u1", alice);
  EXPECT_EQ(image.user_by_email("alice@example.test").record, nullptr);
  EXPECT_FALSE(image.user_by_email("alice@example.test").ambiguous);
  EXPECT_FALSE(image.user_by_name("alice").record->disabled);
}

TEST_F(DirectoryImage, AGroupThatLostItsNameStillGrants) {
  auto staff = SharedGroup::make("staff", "", std::nullopt, kStart);
  staff.name.lose(kStart + 1);
  put("0123456789abcdef0123456789abcdef", staff);
  put("u1", person("alice"));
  join("0123456789abcdef0123456789abcdef", "u1", "0a");
  ASSERT_TRUE(image.put(grant_key("0123456789abcdef0123456789abcdef"), {encode(scopes({"users.read"}))}));
  EXPECT_EQ(image.group_by_name("staff").record, nullptr);
  ASSERT_NE(image.group_by_name("staff~0123456789ab").record, nullptr);
  EXPECT_EQ(image.scopes_of("u1"), Scopes{"users.read"});
}

TEST_F(DirectoryImage, ARemovedRecordClaimsNothing) {
  auto alice = person("alice");
  put("u1", alice);
  alice.remove(kStart + 1);
  put("u1", alice);
  EXPECT_TRUE(image.claiming().empty());
}

// The older account keeps it, whichever is heard of first; made in one second, the one of the lower id.
TEST_F(DirectoryImage, ANumberTwoHaveIsTheOlderAccounts) {
  constexpr Stamp kSecond = 1'000'000;
  const auto numbered = [](const std::string& name, Stamp made) {
    NewSharedUser asked;
    asked.name = name;
    auto user = SharedUser::make(asked, made);
    user.posix_number.set(1000, made + 1);
    return user;
  };
  const auto expect_kept = [this](const std::string& id, bool kept) {
    SCOPED_TRACE(id);
    auto read = image.users();
    std::erase_if(read, [&](const User& user) { return user.id != id; });
    read.push_back(image.judged(*image.user(id)));
    ASSERT_EQ(read.size(), 2u);
    for (const auto& one : read) {
      EXPECT_EQ(one.posix_number, kept ? std::optional<std::uint32_t>(1000) : std::nullopt);
      EXPECT_EQ(one.number_lost, kept ? std::nullopt : std::optional<std::uint32_t>(1000));
    }
  };
  put("u1", numbered("later", kStart + 5 * kSecond));
  // A group's number is its own series.
  put("g1", SharedGroup::make("staff", "", 1000, kStart));
  expect_kept("u1", true);

  put("u3", numbered("older", kStart));
  expect_kept("u3", true);
  expect_kept("u1", false);
  put("u2", numbered("as old", kStart));
  expect_kept("u2", true);
  expect_kept("u3", false);
  expect_kept("u1", false);

  // Those who had it before are gone: it is the next one's again.
  for (const auto* id : {"u2", "u3"}) {
    auto gone = numbered(id, kStart);
    gone.remove(kStart + 9 * kSecond);
    put(id, gone);
  }
  expect_kept("u1", true);

  EXPECT_EQ(image.groups().at(0).posix_number, 1000u);
  put("g2", SharedGroup::make("others", "", 1000, kStart));
  EXPECT_EQ(image.groups().at(0).posix_number, 1000u);
  EXPECT_FALSE(image.groups().at(1).posix_number);
  EXPECT_EQ(image.groups().at(1).number_lost, 1000u);
}

TEST_F(DirectoryImage, SiblingsReadAsTheirMergeAndAreSaidToBeUnsettled) {
  auto a = person("alice");
  a.display_name.set("Al", kStart + 1);
  auto b = person("alice");
  b.disable(kStart + 2);
  ASSERT_TRUE(image.put(user_key("u1"), {encode(a), encode(b)}));
  EXPECT_EQ(image.user("u1")->display_name, "Al");
  EXPECT_TRUE(image.user("u1")->disabled);
  EXPECT_EQ(image.unsettled(), std::set<std::string>{user_key("u1")});

  put("u1", merge(a, b));
  EXPECT_TRUE(image.unsettled().empty());
}

TEST_F(DirectoryImage, ARemovedPersonIsNotThereAndTheirNameIsFree) {
  auto alice = person("alice", "alice@example.test");
  put("u1", alice);
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  join("g1", "u1", "i1");
  alice.remove(kStart + 1);
  put("u1", alice);
  EXPECT_EQ(image.user("u1"), nullptr);
  EXPECT_TRUE(image.users().empty());
  EXPECT_EQ(image.user_by_name("alice").record, nullptr);
  EXPECT_TRUE(image.members("g1").empty()) << "a membership left behind counts for nothing";
  EXPECT_TRUE(image.memberships().empty());

  put("u2", person("alice"));
  EXPECT_EQ(image.user_by_name("alice").record->id, "u2");
}

TEST_F(DirectoryImage, MembershipsWhicheverComesFirst) {
  join("g1", "u1", "i1");
  EXPECT_TRUE(image.members("g1").empty()) << "neither is known yet";
  put("u1", person("alice"));
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  EXPECT_EQ(image.members("g1"), std::vector<std::string>{"u1"});
  EXPECT_EQ(image.groups_of("u1"), std::vector<std::string>{"g1"});

  // Added on two nodes at once: in the group once, and still in it when one instance goes.
  join("g1", "u1", "i2");
  EXPECT_EQ(image.members("g1"), std::vector<std::string>{"u1"});
  EXPECT_EQ(image.memberships().size(), 2u);
  EXPECT_EQ(image.memberships()[0].key, "g1/u1/i1");
  ASSERT_TRUE(image.put(membership_key("g1", "u1", "i1"), {}));
  EXPECT_EQ(image.members("g1"), std::vector<std::string>{"u1"});
  ASSERT_TRUE(image.put(membership_key("g1", "u1", "i2"), {}));
  EXPECT_TRUE(image.members("g1").empty());
  EXPECT_TRUE(image.groups_of("u1").empty());
}

TEST_F(DirectoryImage, ACopyDoesNotMoveWithTheOneItWasMadeFrom) {
  put("u1", person("alice"));
  const Image before = image;
  auto alice = person("alicia");
  put("u1", alice);
  EXPECT_EQ(before.user("u1")->name, "alice");
  EXPECT_NE(before.user_by_name("alice").record, nullptr);
}

TEST_F(DirectoryImage, AGrantCountsWhileItsGroupIsThereWhicheverComesFirst) {
  ASSERT_TRUE(image.put(grant_key("g1"), {encode(scopes({"toms:dns", "openid"}))}));
  join("g1", "u1", "i1");
  put("u1", person("alice"));
  EXPECT_TRUE(image.granted("g1").scopes.empty()) << "the group is not known yet";
  EXPECT_TRUE(image.scopes_of("u1").empty());

  auto staff = SharedGroup::make("staff", "", std::nullopt, kStart);
  put("g1", staff);
  EXPECT_EQ(image.granted("g1").scopes, (Scopes{"openid", "toms:dns"}));
  EXPECT_NE(image.granted("g1").version, 0u);
  EXPECT_EQ(image.scopes_of("u1"), (Scopes{"openid", "toms:dns"}));

  staff.remove(kStart + 1);
  put("g1", staff);
  EXPECT_TRUE(image.granted("g1").scopes.empty());
  EXPECT_EQ(image.granted("g1").version, 0u);
  EXPECT_TRUE(image.scopes_of("u1").empty()) << "what a removed group left behind counts for nothing";
}

TEST_F(DirectoryImage, APersonHoldsWhatAllTheirGroupsGrantEachOnce) {
  put("u1", person("alice"));
  put("u2", person("bob"));
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  put("g2", SharedGroup::make("operators", "", std::nullopt, kStart));
  join("g1", "u1", "i1");
  join("g2", "u1", "i2");
  ASSERT_TRUE(image.put(grant_key("g1"), {encode(scopes({"openid", "toms:dns"}))}));
  ASSERT_TRUE(image.put(grant_key("g2"), {encode(scopes({"lugh:directory.read", "openid"}))}));
  EXPECT_EQ(image.scopes_of("u1"), (Scopes{"lugh:directory.read", "openid", "toms:dns"}));
  EXPECT_TRUE(image.scopes_of("u2").empty());
  EXPECT_EQ(image.granted("g3").version, 0u);

  ASSERT_TRUE(image.put(grant_key("g2"), {}));
  EXPECT_EQ(image.scopes_of("u1"), (Scopes{"openid", "toms:dns"}));
}

TEST_F(DirectoryImage, AGrantsVersionIsItsRecords) {
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  auto grant = scopes({"openid"});
  ASSERT_TRUE(image.put(grant_key("g1"), {encode(grant)}));
  const auto first = image.granted("g1").version;
  ASSERT_TRUE(image.put(grant_key("g1"), {encode(grant)}));
  EXPECT_EQ(image.granted("g1").version, first);
  grant.set({}, kStart + 1);
  ASSERT_TRUE(image.put(grant_key("g1"), {encode(grant)}));
  EXPECT_TRUE(image.granted("g1").scopes.empty());
  EXPECT_NE(image.granted("g1").version, first);
  EXPECT_NE(image.granted("g1").version, 0u) << "emptied is not never granted";
}

TEST_F(DirectoryImage, PoliciesOfEveryoneAndOfALiveGroup) {
  EXPECT_EQ(image.policy(), std::nullopt);
  ASSERT_TRUE(image.put(std::string(kGlobalPolicyKey), {encode(policy(Assurance::pwd))}));
  EXPECT_EQ(image.policy(), Assurance::pwd);

  ASSERT_TRUE(image.put(group_policy_key("g1"), {encode(policy(Assurance::phr))}));
  EXPECT_EQ(image.group_policy("g1"), std::nullopt) << "the group is not known yet";
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  EXPECT_EQ(image.group_policy("g1"), Assurance::phr);

  auto lowered = policy(Assurance::phr);
  lowered.set(std::nullopt, kStart + 1);
  ASSERT_TRUE(image.put(group_policy_key("g1"), {encode(lowered)}));
  EXPECT_EQ(image.group_policy("g1"), std::nullopt);
  ASSERT_TRUE(image.put(std::string(kGlobalPolicyKey), {}));
  EXPECT_EQ(image.policy(), std::nullopt);
}

TEST_F(DirectoryImage, ApplicationsAndThePrefixesOfTheLiveOnes) {
  EXPECT_FALSE(image.app("app_1"));
  put("app_1", SharedApp::make(api("toms"), kStart));
  put("app_2", SharedApp::make(api("macha"), kStart));
  ASSERT_TRUE(image.app("app_1"));
  EXPECT_EQ(image.app("app_1")->client_id, "app_1");
  EXPECT_TRUE(serves(*image.app("app_1")));
  EXPECT_EQ(image.apps().size(), 2u);
  EXPECT_EQ(image.prefixes(), (Scopes{"macha", "toms"}));

  // Disabled it is registered still, and serves nobody.
  auto disabled = api("toms");
  disabled.state = lugh::apps::State::disabled;
  auto shared = SharedApp::make(api("toms"), kStart);
  ASSERT_TRUE(shared.edit(disabled, kStart + 1));
  put("app_1", shared);
  EXPECT_FALSE(serves(*image.app("app_1")));
  EXPECT_TRUE(image.app("app_1")->fault.empty());
  EXPECT_EQ(image.prefixes(), (Scopes{"macha", "toms"}));

  // Removed it is not there, and its prefix was given all the same.
  shared.remove(kStart + 2);
  put("app_1", shared);
  EXPECT_FALSE(image.app("app_1"));
  EXPECT_EQ(image.apps().size(), 1u);
  EXPECT_EQ(image.prefixes(), Scopes{"macha"});
  EXPECT_FALSE(image.api_by_prefix("toms").record);
  EXPECT_TRUE(image.prefix_given("toms"));
  EXPECT_FALSE(image.prefix_given("dagda"));
}

// Two nodes apart each registered an api with one prefix: neither serves until one is removed.
TEST_F(DirectoryImage, OfTwoApisWithOnePrefixNeitherServes) {
  put("app_1", SharedApp::make(api("toms"), kStart));
  auto second = SharedApp::make(api("toms"), kStart + 1);
  put("app_2", second);
  for (const auto* id : {"app_1", "app_2"}) {
    ASSERT_TRUE(image.app(id));
    EXPECT_EQ(image.app(id)->fault, "another api is registered with the scope prefix toms");
    EXPECT_FALSE(serves(*image.app(id)));
  }
  EXPECT_TRUE(image.api_by_prefix("toms").ambiguous);
  EXPECT_TRUE(image.prefixes().empty());

  second.remove(kStart + 2);
  put("app_2", second);
  EXPECT_TRUE(serves(*image.app("app_1")));
  EXPECT_FALSE(image.api_by_prefix("toms").ambiguous);
  EXPECT_EQ(image.prefixes(), Scopes{"toms"});
}

TEST_F(DirectoryImage, APrefixIsServedByTheApiThatHasItWhoeverElseWantsIt) {
  auto first = SharedApp::make(api("toms"), kStart);
  put("app_1", first);
  put("app_2", SharedApp::make(api("toms"), kStart));
  ASSERT_TRUE(image.api_by_prefix("toms").ambiguous);

  ASSERT_TRUE(first.prefix.hold(first.prefix.wanted(), kStart + 1));
  put("app_1", first);
  EXPECT_TRUE(serves(*image.app("app_1")));
  EXPECT_FALSE(serves(*image.app("app_2")));
  EXPECT_FALSE(image.api_by_prefix("toms").ambiguous);
  ASSERT_TRUE(image.api_by_prefix("toms").record);
  EXPECT_EQ(image.api_by_prefix("toms").record->client_id, "app_1");
  EXPECT_EQ(image.prefixes(), Scopes{"toms"});
}

// A prefix is never given again, so one that a removed api had leads to nobody and serves nobody.
TEST_F(DirectoryImage, APrefixARemovedApiHadServesNoOther) {
  auto first = SharedApp::make(api("toms"), kStart);
  ASSERT_TRUE(first.prefix.hold(first.prefix.wanted(), kStart + 1));
  first.remove(kStart + 2);
  put("app_1", first);
  put("app_2", SharedApp::make(api("toms"), kStart));
  EXPECT_FALSE(serves(*image.app("app_2")));
  EXPECT_FALSE(image.api_by_prefix("toms").record);
  EXPECT_TRUE(image.prefixes().empty());
}

// It says so by itself, whether or not the api that has the prefix is known here.
TEST_F(DirectoryImage, AnApiThatLostItsPrefixServesNobodyAndSaysWhy) {
  auto lost = SharedApp::make(api("toms"), kStart);
  lost.prefix.lose(kStart + 1);
  put("app_1", lost);
  ASSERT_TRUE(image.app("app_1"));
  EXPECT_FALSE(image.app("app_1")->fault.empty());
  EXPECT_FALSE(serves(*image.app("app_1")));
  EXPECT_FALSE(image.api_by_prefix("toms").record);
  EXPECT_TRUE(image.prefixes().empty());
}

// One removed before its prefix was decided is still to settle, so that the prefix is given even then.
TEST_F(DirectoryImage, AnApiIsToSettleUntilItsPrefixIsDecidedRemovedOrNot) {
  auto app = SharedApp::make(api("toms"), kStart);
  put("app_1", app);
  EXPECT_EQ(image.claiming(), std::set<std::string>{app_key("app_1")});
  app.remove(kStart + 1);
  put("app_1", app);
  EXPECT_EQ(image.claiming(), std::set<std::string>{app_key("app_1")});
  ASSERT_TRUE(app.prefix.hold(app.prefix.wanted(), kStart + 2));
  put("app_1", app);
  EXPECT_TRUE(image.claiming().empty());

  // Whatever has no prefix has nothing to settle.
  auto web = api("");
  web.kind = lugh::apps::Kind::web;
  put("app_2", SharedApp::make(web, kStart));
  EXPECT_TRUE(image.claiming().empty());
}

// Two edits, each sound where it was made, can come to an application that is not.
TEST_F(DirectoryImage, AnApplicationThatIsNotSoundSaysWhyAndServesNobody) {
  auto unsound = api("toms");
  unsound.access_seconds = 1;
  auto shared = SharedApp::make(api("toms"), kStart);
  ASSERT_TRUE(shared.edit(unsound, kStart + 1));
  put("app_1", shared);
  ASSERT_TRUE(image.app("app_1"));
  EXPECT_FALSE(image.app("app_1")->fault.empty());
  EXPECT_EQ(image.app("app_1")->state, lugh::apps::State::enabled);
  EXPECT_FALSE(serves(*image.app("app_1")));

  ASSERT_TRUE(shared.edit(api("toms"), kStart + 2));
  put("app_1", shared);
  EXPECT_TRUE(serves(*image.app("app_1")));
}

TEST_F(DirectoryImage, WhatItCannotReadChangesNothing) {
  put("u1", person("alice"));
  EXPECT_FALSE(image.put(user_key("u1"), {SecureBuffer{9, 9, 9}}));
  EXPECT_FALSE(image.put(user_key("u1"), {encode(person("alicia")), SecureBuffer{9, 9, 9}}));
  EXPECT_FALSE(image.put(group_key("g1"), {encode(person("bob"))})) << "a user's bytes under a group's key";
  EXPECT_FALSE(image.put(membership_key("g1", "u1", "i1"), {membership("g1", "u2")})) << "a value that is not its key's";
  EXPECT_FALSE(image.put("elsewhere/u1", {encode(person("alice"))}));
  EXPECT_FALSE(image.put("member/g1/u1", {membership("g1", "u1")}));
  put("g1", SharedGroup::make("staff", "", std::nullopt, kStart));
  ASSERT_TRUE(image.put(grant_key("g1"), {encode(scopes({"openid"}))}));
  ASSERT_TRUE(image.put(std::string(kGlobalPolicyKey), {encode(policy(Assurance::phr))}));
  EXPECT_FALSE(image.put(grant_key("g1"), {SecureBuffer{9}}));
  EXPECT_FALSE(image.put(grant_key("g1"), {encode(policy(Assurance::pwd))})) << "a policy's bytes under a grant's key";
  EXPECT_FALSE(image.put(std::string(kGlobalPolicyKey), {SecureBuffer{9}}));
  EXPECT_FALSE(image.put(group_policy_key("g1"), {SecureBuffer{9}}));
  put("app_1", SharedApp::make(api("toms"), kStart));
  EXPECT_FALSE(image.put(app_key("app_1"), {SecureBuffer{9}}));
  EXPECT_FALSE(image.put(app_key("app_1"), {encode(person("alice"))})) << "a user's bytes under an application's key";
  ASSERT_NE(image.user("u1"), nullptr);
  EXPECT_EQ(image.user("u1")->name, "alice");
  EXPECT_EQ(image.granted("g1").scopes, Scopes{"openid"});
  EXPECT_EQ(image.policy(), Assurance::phr);
  ASSERT_TRUE(image.app("app_1"));
  EXPECT_EQ(image.app("app_1")->name, "toms");
}
