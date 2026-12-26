//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "lugh/directory/claimed.h"
#include "lugh/directory/records.h"
#include "lugh/test/fixtures/merging.h"

// A unique value and what is decided of it, from the design (TODO/2026-12-26-cluster-model.md, "Unique values").
using namespace lugh::directory;
using lugh::test::merged_in_every_order;
using Holdings = std::vector<Holding>;

namespace lugh::directory {

// For merged_in_every_order, which compares bytes.
SecureBuffer encode(const Claimed& claimed) {
  SecureWriter writer;
  claimed.write(writer);
  return writer.take();
}

}  // namespace lugh::directory

namespace {

constexpr Stamp kStart = 1'800'000'000'000'000;
const Holding kAlice{"alice", kStart};
const Holding kAlicia{"alicia", kStart + 2};

Claimed held(const Holding& holding) {
  Claimed out(holding.value, holding.asked);
  EXPECT_TRUE(out.hold(holding, holding.asked + 1));
  return out;
}

// Was alice, is alicia, and holds both.
Claimed renamed() {
  auto name = held(kAlice);
  name.set(kAlicia.value, kAlicia.asked);
  EXPECT_TRUE(name.hold(kAlicia, kStart + 3));
  return name;
}

}  // namespace

TEST(Claimed, IsUnconfirmedUntilItIsDecided) {
  EXPECT_EQ(Claimed().claim(), Claim::none);
  Claimed won("alice", kStart);
  EXPECT_EQ(won.claim(), Claim::unconfirmed);
  EXPECT_EQ(won.wanted(), kAlice);
  auto lost = won;
  won.hold(kAlice, kStart + 1);
  EXPECT_EQ(won.claim(), Claim::confirmed);
  lost.lose(kStart + 1);
  EXPECT_EQ(lost.claim(), Claim::lost);
}

TEST(Claimed, WhatWasDecidedIsOfTheValueItWasDecidedOf) {
  auto name = held(kAlice);
  name.set("alicia", kStart + 2);
  EXPECT_EQ(name.claim(), Claim::unconfirmed);

  Claimed lost("bob", kStart);
  lost.lose(kStart + 1);
  lost.set("rob", kStart + 2);
  EXPECT_EQ(lost.claim(), Claim::unconfirmed);
  lost.set("bob", kStart + 3);
  EXPECT_EQ(lost.claim(), Claim::unconfirmed) << "asked for again";
}

TEST(Claimed, SettingALostValueAgainAsksForItAgain) {
  Claimed name("alice", kStart);
  name.lose(kStart + 1);
  const auto before = name;
  name.set("alice", kStart + 2);
  EXPECT_EQ(name.claim(), Claim::unconfirmed);
  EXPECT_EQ(merged_in_every_order<Claimed>({before, name}).claim(), Claim::unconfirmed);

  auto kept = held(kAlice);
  const auto same = kept;
  kept.set("alice", kStart + 9);
  EXPECT_EQ(kept, same) << "nothing to do for one that is its own";
}

// "A thing that takes a name back rewrites the claim with the later version, and the name is unconfirmed until that is decided".
TEST(Claimed, AValueTakenBackIsUnconfirmedUntilItIsClaimedAnew) {
  auto name = held(kAlice);
  name.set("alicia", kStart + 2);
  name.set("alice", kStart + 4);
  EXPECT_EQ(name.claim(), Claim::unconfirmed);
  EXPECT_FALSE(name.is_settled());
  EXPECT_EQ(name.wanted(), (Holding{"alice", kStart + 4}));

  EXPECT_TRUE(name.hold(name.wanted(), kStart + 5));
  EXPECT_EQ(name.claim(), Claim::confirmed);
  EXPECT_EQ(name.outgrown(), Holdings{kAlice}) << "the first is still to be crossed off";
}

// A node whose copy is older than the claim that the cluster decided, which another node asked for.
TEST(Claimed, AClaimLaterThanTheCopyConfirmsItToo) {
  auto name = Claimed("alice", kStart);
  EXPECT_TRUE(name.hold({"alice", kStart + 4}, kStart + 5));
  EXPECT_EQ(name.claim(), Claim::confirmed);
}

// "when its own copy of the field covers a later version than the claim's".
TEST(Claimed, IsPastAClaimOnlyWhenItWasChangedAfterIt) {
  Claimed name("alicia", kStart + 2);
  EXPECT_TRUE(name.is_past(kAlice));
  EXPECT_FALSE(name.is_past({"alice", kStart + 3})) << "it was alice again since, which has still to arrive here";
  EXPECT_FALSE(name.is_past(kAlicia));
  // Two changes made apart at one microsecond: the greater value stands in every copy, so only the other claim is past.
  EXPECT_TRUE(name.is_past({"alice", kStart + 2}));
  EXPECT_FALSE(name.is_past({"bob", kStart + 2}));

  Claimed cleared("", kStart + 2);
  EXPECT_TRUE(cleared.is_past(kAlice));
}

TEST(Claimed, KeepsTheOldClaimUntilTheNewValueIsItsOwn) {
  auto name = held(kAlice);
  EXPECT_EQ(name.outgrown(), Holdings{});
  name.set("alicia", kStart + 2);
  EXPECT_EQ(name.outgrown(), Holdings{}) << "not decided yet";

  auto lost = name;
  lost.lose(kStart + 3);
  EXPECT_EQ(lost.outgrown(), Holdings{}) << "it has no other name";

  name.hold(kAlicia, kStart + 3);
  EXPECT_EQ(name.outgrown(), Holdings{kAlice});

  auto cleared = held({"alice@example.test", kStart});
  cleared.set("", kStart + 2);
  EXPECT_EQ(cleared.outgrown(), (Holdings{{"alice@example.test", kStart}}));
}

// The name was taken back on a node this one has not heard from, and shown there as confirmed.
TEST(Claimed, AClaimLaterThanTheCopyIsNotOutgrown) {
  auto name = renamed();
  EXPECT_TRUE(name.hold({"alice", kStart + 4}, kStart + 5));
  EXPECT_EQ(name.outgrown(), Holdings{kAlice});
}

// "A rename that loses goes back to the name it had" (the cluster design, 3.7): what there is to go back to.
TEST(Claimed, ALostValueKeepsTheClaimsItCanGoBackTo) {
  auto name = held(kAlice);
  EXPECT_EQ(name.kept(), Holdings{}) << "the claim to the value it has is not one to go back to";
  name.set("alicia", kStart + 2);
  EXPECT_EQ(name.kept(), Holdings{kAlice});
  name.lose(kStart + 3);
  EXPECT_EQ(name.kept(), Holdings{kAlice});

  auto back = name;
  back.set("alice", kStart + 4);
  EXPECT_EQ(back.claim(), Claim::unconfirmed) << "asked for anew";
  EXPECT_EQ(back.kept(), Holdings{});

  Claimed never("bob", kStart);
  never.lose(kStart + 1);
  EXPECT_EQ(never.kept(), Holdings{});
}

TEST(Claimed, TheLatestNameItHadIsTheFirstToGoBackTo) {
  auto name = renamed();
  name.set("ally", kStart + 4);
  EXPECT_EQ(name.kept(), (Holdings{kAlicia, kAlice}));
}

TEST(Claimed, AClaimGivenUpIsNotHeldAgain) {
  auto name = renamed();
  EXPECT_FALSE(name.is_settled());
  const auto before = name;
  name.give_up(kAlice, kStart + 4);
  EXPECT_EQ(name.outgrown(), Holdings{});
  EXPECT_EQ(name.claim(), Claim::confirmed);
  EXPECT_TRUE(name.is_settled());
  EXPECT_FALSE(name.hold(kAlice, kStart + 5)) << "an answer from before it was given up";
  EXPECT_TRUE(merged_in_every_order<Claimed>({before, name}).is_settled());
}

// Set back by a node that has not seen the old claim given up: neither copy, nor both together, counts on that claim.
TEST(Claimed, AClaimGivenUpElsewhereIsNotCountedOn) {
  const auto before = renamed();
  auto given_up = before;
  given_up.give_up(kAlice, kStart + 4);
  auto elsewhere = before;
  elsewhere.set("alice", kStart + 5);
  EXPECT_EQ(elsewhere.claim(), Claim::unconfirmed);
  EXPECT_EQ(merged_in_every_order<Claimed>({elsewhere, given_up}).claim(), Claim::unconfirmed);

  elsewhere.hold(elsewhere.wanted(), kStart + 6);
  EXPECT_EQ(merged_in_every_order<Claimed>({elsewhere, given_up}).claim(), Claim::confirmed);
}

TEST(Claimed, AClaimToAValueItNoLongerHasIsKeptToBeGivenUp) {
  auto name = held(kAlicia);
  EXPECT_TRUE(name.hold(kAlice, kStart + 4));
  EXPECT_FALSE(name.hold(kAlice, kStart + 5)) << "known already";
  EXPECT_EQ(name.claim(), Claim::confirmed);
  EXPECT_EQ(name.outgrown(), Holdings{kAlice});
}

TEST(Claimed, TwoNodesThatWinDifferentValuesLeaveNoClaimForgotten) {
  auto a = held(kAlice);
  auto b = a;
  a.set("alicia", kStart + 2);
  a.hold(kAlicia, kStart + 3);
  b.set("ally", kStart + 4);
  b.hold({"ally", kStart + 4}, kStart + 5);
  const auto both = merged_in_every_order<Claimed>({a, b});
  EXPECT_EQ(both.value, "ally");
  EXPECT_EQ(both.claim(), Claim::confirmed);
  EXPECT_EQ(both.outgrown(), (Holdings{kAlicia, kAlice}));
}

TEST(Claimed, AVersionLeavesOutTheClaimsHeldAndNotALoss) {
  EXPECT_EQ(renamed().as_edited(), Claimed("alicia", kStart + 2));
  Claimed lost("bob", kStart);
  lost.lose(kStart + 1);
  EXPECT_EQ(lost.as_edited().claim(), Claim::lost);
}

TEST(Claimed, RoundTripsAndRefusesWhatIsCutShort) {
  auto name = renamed();
  name.give_up(kAlice, kStart + 4);
  // An application's name may hold any character, and a value is not looked into.
  name.set("a/b", kStart + 5);
  name.hold(name.wanted(), kStart + 6);
  name.set("ally", kStart + 7);
  name.lose(kStart + 8);
  const auto bytes = encode(name);
  const auto read = [](std::span<const unsigned char> value) {
    return lugh::decode_whole<Claimed>(value, [](dannan::net::Reader& reader) { return Claimed::read(reader); });
  };
  const auto back = read(bytes);
  ASSERT_TRUE(back);
  EXPECT_EQ(*back, name);
  EXPECT_EQ(back->kept(), (Holdings{{"a/b", kStart + 5}, kAlicia}));
  for (std::size_t length = 0; length < bytes.size(); ++length) {
    EXPECT_FALSE(read(std::span<const unsigned char>(bytes.data(), length))) << length;
  }
}

TEST(Claimed, AMarkedNameIsOneNobodyCanTake) {
  EXPECT_EQ(marked_name("alice", "0123456789abcdef0123456789abcdef"), "alice~0123456789ab");
  EXPECT_FALSE(normal_name(marked_name("alice", "0123456789abcdef0123456789abcdef")));
}

TEST(Claimed, ARecordIsLookedUpByItsNameOrItsMarkedOne) {
  EXPECT_EQ(sought_name("Alice"), "alice");
  EXPECT_EQ(sought_name("Alice~0123456789AB"), "alice~0123456789ab");
  EXPECT_FALSE(sought_name("alice~"));
  EXPECT_FALSE(sought_name("alice~0123456789a"));
  EXPECT_FALSE(sought_name("alice~0123456789abc"));
  EXPECT_FALSE(sought_name("alice~0123~456789a"));
  EXPECT_FALSE(sought_name("~0123456789ab"));
  EXPECT_FALSE(sought_name("al ice"));
}
