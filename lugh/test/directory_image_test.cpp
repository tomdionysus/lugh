//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "lugh/directory/image.h"

// The directory in memory, from the design (TODO/2026-12-24-p83-directory.md, "Reading: the view" and "What must be unique").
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

class DirectoryImage : public ::testing::Test {
 protected:
  void put(const std::string& id, const SharedUser& user) { ASSERT_TRUE(image.put(user_key(id), {encode(user)})); }
  void put(const std::string& id, const SharedGroup& group) { ASSERT_TRUE(image.put(group_key(id), {encode(group)})); }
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

TEST_F(DirectoryImage, ANumberHeldTwiceIsSaid) {
  auto alice = person("alice");
  alice.posix_number.set(1000, kStart + 1);
  auto bob = person("bob");
  bob.posix_number.set(1000, kStart + 1);
  put("u1", alice);
  EXPECT_FALSE(image.user_number_repeated(1000));
  // A group's number is its own series.
  put("g1", SharedGroup::make("staff", "", 1000, kStart));
  EXPECT_FALSE(image.user_number_repeated(1000));
  put("u2", bob);
  EXPECT_TRUE(image.user_number_repeated(1000));
  EXPECT_FALSE(image.group_number_repeated(1000));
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

TEST_F(DirectoryImage, WhatItCannotReadChangesNothing) {
  put("u1", person("alice"));
  EXPECT_FALSE(image.put(user_key("u1"), {SecureBuffer{9, 9, 9}}));
  EXPECT_FALSE(image.put(user_key("u1"), {encode(person("alicia")), SecureBuffer{9, 9, 9}}));
  EXPECT_FALSE(image.put(group_key("g1"), {encode(person("bob"))})) << "a user's bytes under a group's key";
  EXPECT_FALSE(image.put(membership_key("g1", "u1", "i1"), {membership("g1", "u2")})) << "a value that is not its key's";
  EXPECT_FALSE(image.put("elsewhere/u1", {encode(person("alice"))}));
  EXPECT_FALSE(image.put("member/g1/u1", {membership("g1", "u1")}));
  ASSERT_NE(image.user("u1"), nullptr);
  EXPECT_EQ(image.user("u1")->name, "alice");
}
