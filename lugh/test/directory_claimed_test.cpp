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
const Holding kAlice{"alice", "a1"};
const Holding kAlicia{"alicia", "b1"};

Claimed held(const Holding& holding) {
  Claimed out(holding.value, kStart);
  EXPECT_TRUE(out.hold(holding, kStart + 1));
  return out;
}

// Was alice, is alicia, and holds both.
Claimed renamed() {
  auto name = held(kAlice);
  name.set("alicia", kStart + 2);
  EXPECT_TRUE(name.hold(kAlicia, kStart + 3));
  return name;
}

}  // namespace

TEST(Claimed, IsUnconfirmedUntilItIsDecided) {
  EXPECT_EQ(Claimed().claim(), Claim::none);
  Claimed won("alice", kStart);
  EXPECT_EQ(won.claim(), Claim::unconfirmed);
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

  auto cleared = held({"alice@example.test", "c1"});
  cleared.set("", kStart + 2);
  EXPECT_EQ(cleared.outgrown(), (Holdings{{"alice@example.test", "c1"}}));
}

// "A rename that loses goes back to the old name" (the cluster design, 3.7): what there is to go back to.
TEST(Claimed, ALostValueKeepsTheClaimsItCanGoBackTo) {
  auto name = held(kAlice);
  EXPECT_EQ(name.kept(), Holdings{}) << "the claim to the value it has is not one to go back to";
  name.set("alicia", kStart + 2);
  EXPECT_EQ(name.kept(), Holdings{kAlice});
  name.lose(kStart + 3);
  EXPECT_EQ(name.kept(), Holdings{kAlice});

  auto back = name;
  back.set("alice", kStart + 4);
  EXPECT_EQ(back.claim(), Claim::confirmed) << "its own all along";
  EXPECT_EQ(back.kept(), Holdings{});

  name.leave(kAlice, kStart + 4);
  EXPECT_EQ(name.kept(), Holdings{}) << "one being given up is not counted on";

  Claimed never("bob", kStart);
  never.lose(kStart + 1);
  EXPECT_EQ(never.kept(), Holdings{});
}

TEST(Claimed, IsGivenUpInThreeSteps) {
  auto name = renamed();
  EXPECT_FALSE(name.is_settled());
  name.leave(kAlice, kStart + 4);
  EXPECT_EQ(name.outgrown(), Holdings{});
  EXPECT_EQ(name.leaving(), Holdings{kAlice}) << "remembered until the claim is removed";
  EXPECT_EQ(name.claim(), Claim::confirmed);
  EXPECT_FALSE(name.is_settled());

  name.left(kAlice, kStart + 5);
  EXPECT_EQ(name.leaving(), Holdings{});
  EXPECT_EQ(name.outgrown(), Holdings{});
  EXPECT_TRUE(name.is_settled());
}

TEST(Claimed, AValueBeingGivenUpIsNotCountedOn) {
  const auto before = renamed();
  auto name = before;
  name.leave(kAlice, kStart + 4);

  // Set back at that moment, here and by a node that has not seen it given up.
  auto here = name;
  here.set("alice", kStart + 5);
  EXPECT_EQ(here.claim(), Claim::unconfirmed);
  auto elsewhere = before;
  elsewhere.set("alice", kStart + 5);
  ASSERT_EQ(elsewhere.claim(), Claim::confirmed);
  EXPECT_EQ(merged_in_every_order<Claimed>({elsewhere, name}).claim(), Claim::unconfirmed);

  name.left(kAlice, kStart + 6);
  EXPECT_EQ(merged_in_every_order<Claimed>({elsewhere, name}).claim(), Claim::unconfirmed) << "the claim is gone: it is asked for again";
}

TEST(Claimed, AClaimGivenUpIsNotTakenForALaterOneToTheSameValue) {
  auto name = renamed();
  name.leave(kAlice, kStart + 4);
  const auto leaving = name;
  name.left(kAlice, kStart + 5);
  name.set("alice", kStart + 6);
  EXPECT_FALSE(name.hold(kAlice, kStart + 7)) << "an answer from before it was given up";
  EXPECT_EQ(name.claim(), Claim::unconfirmed);

  const Holding again{"alice", "a2"};
  EXPECT_TRUE(name.hold(again, kStart + 8));
  EXPECT_EQ(name.claim(), Claim::confirmed);
  // A node that was giving the first one up as well, and is late to say so.
  auto late = leaving;
  late.left(kAlice, kStart + 9);
  const auto both = merged_in_every_order<Claimed>({name, late});
  EXPECT_EQ(both.claim(), Claim::confirmed);
  EXPECT_EQ(both.leaving(), Holdings{});
}

TEST(Claimed, AClaimToAValueItNoLongerHasIsKeptToBeGivenUp) {
  auto name = held(kAlicia);
  EXPECT_TRUE(name.hold(kAlice, kStart + 2));
  EXPECT_FALSE(name.hold(kAlice, kStart + 3)) << "known already";
  EXPECT_EQ(name.claim(), Claim::confirmed);
  EXPECT_EQ(name.outgrown(), Holdings{kAlice});
}

TEST(Claimed, TwoNodesThatWinDifferentValuesLeaveNoClaimForgotten) {
  auto a = held(kAlice);
  auto b = a;
  a.set("alicia", kStart + 2);
  a.hold(kAlicia, kStart + 3);
  b.set("ally", kStart + 4);
  b.hold({"ally", "c1"}, kStart + 5);
  const auto both = merged_in_every_order<Claimed>({a, b});
  EXPECT_EQ(both.value, "ally");
  EXPECT_EQ(both.claim(), Claim::confirmed);
  EXPECT_EQ(both.outgrown(), (Holdings{kAlice, kAlicia}));
}

TEST(Claimed, AVersionLeavesOutTheClaimsHeldAndNotALoss) {
  auto name = renamed();
  name.leave(kAlice, kStart + 4);
  EXPECT_EQ(name.as_edited(), Claimed("alicia", kStart + 2));
  Claimed lost("bob", kStart);
  lost.lose(kStart + 1);
  EXPECT_EQ(lost.as_edited().claim(), Claim::lost);
}

TEST(Claimed, RoundTripsAndRefusesWhatIsCutShort) {
  auto name = renamed();
  name.leave(kAlice, kStart + 4);
  name.set("ally", kStart + 5);
  name.lose(kStart + 6);
  const auto bytes = encode(name);
  const auto read = [](std::span<const unsigned char> value) {
    return lugh::decode_whole<Claimed>(value, [](dannan::net::Reader& reader) { return Claimed::read(reader); });
  };
  const auto back = read(bytes);
  ASSERT_TRUE(back);
  EXPECT_EQ(*back, name);
  for (std::size_t length = 0; length < bytes.size(); ++length) {
    EXPECT_FALSE(read(std::span<const unsigned char>(bytes.data(), length))) << length;
  }
}

TEST(Claimed, AMarkedNameIsOneNobodyCanTake) {
  EXPECT_EQ(marked_name("alice", "0123456789abcdef0123456789abcdef"), "alice~0123456789ab");
  EXPECT_FALSE(normal_name(marked_name("alice", "0123456789abcdef0123456789abcdef")));
}
