//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <optional>
#include <span>
#include <string>
#include <vector>

#include "lugh/directory/shared_access.h"
#include "lugh/directory/stamps.h"
#include "lugh/test/fixtures/merging.h"

// Marks, the sets made of them, and the grants and policies made of those, from the design (TODO/2026-12-25-p84-access.md,
// "The records").
using namespace lugh::directory;
using lugh::SecureBuffer;
using lugh::authn::Assurance;
using lugh::test::merged_in_every_order;

namespace {

constexpr Stamp kStart = 1'800'000'000'000'000;

using Words = std::vector<std::string>;

SharedScopes granted(const Words& scopes) {
  SharedScopes out;
  out.set(scopes, kStart);
  return out;
}

SharedPolicy asking(Assurance level) {
  SharedPolicy out;
  out.set(level, kStart);
  return out;
}

}  // namespace

TEST(Marks, ALoweringUndoesOnlyTheRaisingItSaw) {
  Mark seen;
  seen.raise(kStart);
  auto lowered = seen;
  lowered.lower();
  EXPECT_FALSE(merge(seen, lowered).is_raised()) << "the raising it answered";

  auto raised_again = seen;
  raised_again.raise(kStart + 1);
  EXPECT_TRUE(merge(lowered, raised_again).is_raised()) << "one it had not seen";
  EXPECT_TRUE(merge(raised_again, lowered).is_raised());
}

TEST(MarkedSets, AreInOrderAndEachOnce) {
  MarkedSet set;
  EXPECT_TRUE(set.set({"b", "a", "b"}, kStart));
  EXPECT_EQ(set.values(), (Words{"a", "b"}));
  EXPECT_TRUE(set.contains("a"));
  EXPECT_FALSE(set.contains("c"));
  EXPECT_FALSE(set.set({"a", "b"}, kStart + 1)) << "the same again is no change";
}

TEST(MarkedSets, WhatIsWithdrawnCanBeGivenAgain) {
  MarkedSet set;
  set.set({"a", "b"}, kStart);
  EXPECT_TRUE(set.set({"b"}, kStart + 1));
  EXPECT_FALSE(set.contains("a"));
  EXPECT_TRUE(set.set({"a", "b"}, kStart + 2));
  EXPECT_TRUE(set.contains("a"));
}

TEST(MarkedSets, AWithdrawalIsForgottenOnlyAfterItsTime) {
  const auto size = [](const MarkedSet& set) {
    lugh::SecureWriter writer;
    set.write(writer);
    return writer.take().size();
  };
  MarkedSet set;
  set.set({"a", "b"}, kStart);
  const auto both = size(set);
  set.set({"b"}, kStart + 1);
  EXPECT_EQ(size(set), both) << "remembered";
  set.set({"b", "c"}, kStart + kRemembered);
  EXPECT_GT(size(set), both) << "still remembered, a moment short";
  set.set({"b"}, kStart + kRemembered + 1);
  EXPECT_EQ(size(set), both) << "a gone, c now the one remembered";
}

TEST(SharedAccess, AScopeWithdrawnAndAnotherGivenApartBothStand) {
  auto a = granted({"lugh:users", "lugh:groups"});
  auto b = a;
  EXPECT_TRUE(a.set({"lugh:groups"}, a.next_stamp(kStart + 1)));
  EXPECT_TRUE(b.set({"lugh:users", "lugh:groups", "lugh:audit"}, b.next_stamp(kStart + 2)));
  const auto both = merged_in_every_order<SharedScopes>({a, b, granted({"lugh:users", "lugh:groups"})});
  EXPECT_EQ(both.scopes.values(), (Words{"lugh:audit", "lugh:groups"}));
  EXPECT_EQ(both.updated, kStart + 2);
}

TEST(SharedAccess, AnEditThatDidNotSeeAWithdrawalDoesNotUndoIt) {
  const auto before = granted({"lugh:users"});
  auto withdrawn = before;
  withdrawn.set({}, before.next_stamp(kStart + 1));
  auto edited = before;
  edited.set({"lugh:users", "lugh:audit"}, before.next_stamp(kStart + 9));
  EXPECT_EQ(merged_in_every_order<SharedScopes>({withdrawn, edited}).scopes.values(), Words{"lugh:audit"});

  auto given_again = withdrawn;
  given_again.set({"lugh:users"}, given_again.next_stamp(kStart + 10));
  EXPECT_EQ(merged_in_every_order<SharedScopes>({before, withdrawn, given_again}).scopes.values(), Words{"lugh:users"}) << "one that did see it does";
}

TEST(SharedAccess, SettingWhatIsSetAlreadyIsNoChange) {
  auto scopes = granted({"lugh:users"});
  EXPECT_FALSE(scopes.set({"lugh:users"}, kStart + 5));
  EXPECT_EQ(scopes.updated, kStart);
  auto policy = asking(Assurance::mfa);
  EXPECT_FALSE(policy.set(Assurance::mfa, kStart + 5));
  EXPECT_EQ(policy.updated, kStart);
}

TEST(SharedAccess, APolicyIsTheLevelLastSetAndNoneOnceCleared) {
  SharedPolicy policy;
  EXPECT_EQ(policy.level(), std::nullopt);
  Stamp at = kStart;
  for (const std::optional<Assurance> to : {std::optional(Assurance::pwd), std::optional(Assurance::phr), std::optional(Assurance::mfa),
                                            std::optional<Assurance>(), std::optional(Assurance::phr), std::optional(Assurance::pwd)}) {
    EXPECT_TRUE(policy.set(to, ++at));
    EXPECT_EQ(policy.level(), to);
  }
}

TEST(SharedAccess, OfTwoPoliciesSetApartTheStricterStands) {
  const auto before = asking(Assurance::phr);
  const auto set = [&](std::optional<Assurance> to, Stamp stamp) {
    auto out = before;
    out.set(to, stamp);
    return out;
  };
  EXPECT_EQ(merged_in_every_order<SharedPolicy>({set(Assurance::mfa, kStart + 1), set(Assurance::pwd, kStart + 2), before}).level(), Assurance::mfa)
      << "both lowered it";
  EXPECT_EQ(merged_in_every_order<SharedPolicy>({set(std::nullopt, kStart + 9), set(Assurance::pwd, kStart + 1)}).level(), Assurance::pwd)
      << "cleared by one that had not seen it set";

  const auto low = asking(Assurance::pwd);
  auto raised = low;
  raised.set(Assurance::phr, kStart + 1);
  auto cleared = low;
  cleared.set(std::nullopt, kStart + 2);
  EXPECT_EQ(merged_in_every_order<SharedPolicy>({raised, cleared}).level(), Assurance::phr);
}

TEST(SharedAccess, ALevelLoweredTwiceThroughOneAlreadySetStillStands) {
  // phr after mfa, so mfa is raised already when one node comes back down to it.
  auto before = asking(Assurance::mfa);
  before.set(Assurance::phr, kStart + 1);
  auto to_mfa = before;
  to_mfa.set(Assurance::mfa, kStart + 2);
  auto to_pwd = before;
  to_pwd.set(Assurance::pwd, kStart + 3);
  EXPECT_EQ(merged_in_every_order<SharedPolicy>({to_mfa, to_pwd}).level(), Assurance::mfa);
}

TEST(SharedAccess, RoundTripsAndWhatIsNotOne) {
  auto scopes = granted({"lugh:users", "lugh:audit"});
  scopes.set({"lugh:audit"}, kStart + 1);
  auto policy = asking(Assurance::phr);
  policy.set(Assurance::mfa, kStart + 1);
  ASSERT_EQ(decode_shared_scopes(encode(scopes)), scopes);
  ASSERT_EQ(decode_shared_policy(encode(policy)), policy);
  EXPECT_FALSE(decode_shared_policy(encode(scopes)));
  EXPECT_FALSE(decode_shared_scopes(encode(policy)));
  const auto bytes = encode(scopes);
  for (std::size_t length = 0; length < bytes.size(); ++length) {
    EXPECT_FALSE(decode_shared_scopes(std::span<const unsigned char>(bytes.data(), length))) << length;
  }
  auto longer = bytes;
  longer.push_back(0);
  EXPECT_FALSE(decode_shared_scopes(longer));
}

TEST(SharedAccess, OneValueThatCannotBeReadIsNoAnswer) {
  const auto sound = encode(asking(Assurance::phr));
  EXPECT_EQ(read_policy({sound})->level(), Assurance::phr);
  EXPECT_FALSE(read_policy({sound, SecureBuffer{1, 2, 3}}));
  EXPECT_FALSE(read_policy({}));
  EXPECT_FALSE(read_scopes({SecureBuffer{1, 2, 3}}));
}
