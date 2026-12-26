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
using Values = std::vector<std::string>;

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

Claimed held(const std::string& name) {
  Claimed out(name, kStart);
  out.confirm(kStart + 1);
  return out;
}

}  // namespace

TEST(Claimed, IsUnconfirmedUntilItIsDecided) {
  EXPECT_EQ(Claimed().claim(), Claim::none);
  Claimed won("alice", kStart);
  EXPECT_EQ(won.claim(), Claim::unconfirmed);
  auto lost = won;
  won.confirm(kStart + 1);
  EXPECT_EQ(won.claim(), Claim::confirmed);
  lost.lose(kStart + 1);
  EXPECT_EQ(lost.claim(), Claim::lost);
}

TEST(Claimed, WhatWasDecidedIsOfTheValueItWasDecidedOf) {
  auto name = held("alice");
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

  auto kept = held("carol");
  const auto same = kept;
  kept.set("carol", kStart + 9);
  EXPECT_EQ(kept, same) << "nothing to do for one that is its own";
}

TEST(Claimed, KeepsTheOldClaimUntilTheNewValueIsItsOwn) {
  auto name = held("alice");
  EXPECT_EQ(name.outgrown(), Values{});
  name.set("alicia", kStart + 2);
  EXPECT_EQ(name.outgrown(), Values{}) << "not decided yet";

  auto lost = name;
  lost.lose(kStart + 3);
  EXPECT_EQ(lost.outgrown(), Values{}) << "it has no other name";

  name.confirm(kStart + 3);
  EXPECT_EQ(name.outgrown(), Values{"alice"});

  auto cleared = held("alice@example.test");
  cleared.set("", kStart + 2);
  EXPECT_EQ(cleared.outgrown(), Values{"alice@example.test"});
}

TEST(Claimed, IsGivenUpInThreeSteps) {
  auto name = held("alice");
  name.set("alicia", kStart + 2);
  name.confirm(kStart + 3);

  name.leave("alice", kStart + 4);
  EXPECT_EQ(name.outgrown(), Values{});
  EXPECT_EQ(name.leaving(), Values{"alice"}) << "remembered until the claim is removed";
  EXPECT_EQ(name.claim(), Claim::confirmed);

  name.left("alice", kStart + 5);
  EXPECT_EQ(name.leaving(), Values{});
}

TEST(Claimed, AValueBeingGivenUpIsNotCountedOn) {
  auto name = held("alice");
  name.set("alicia", kStart + 2);
  name.confirm(kStart + 3);
  const auto before = name;
  name.leave("alice", kStart + 4);

  // Set back at that moment, here and by a node that has not seen it given up.
  auto here = name;
  here.set("alice", kStart + 5);
  EXPECT_EQ(here.claim(), Claim::unconfirmed);
  auto elsewhere = before;
  elsewhere.set("alice", kStart + 5);
  ASSERT_EQ(elsewhere.claim(), Claim::confirmed);
  EXPECT_EQ(merged_in_every_order<Claimed>({elsewhere, name}).claim(), Claim::unconfirmed);

  name.left("alice", kStart + 6);
  auto after = merged_in_every_order<Claimed>({elsewhere, name});
  EXPECT_EQ(after.claim(), Claim::unconfirmed) << "the claim is gone: it is asked for again";
  after.confirm(kStart + 7);
  EXPECT_EQ(after.claim(), Claim::confirmed);
}

TEST(Claimed, TwoNodesThatConfirmDifferentValuesLeaveNoClaimForgotten) {
  auto a = held("alice");
  auto b = a;
  a.set("alicia", kStart + 2);
  a.confirm(kStart + 3);
  b.set("ally", kStart + 4);
  b.confirm(kStart + 5);
  const auto both = merged_in_every_order<Claimed>({a, b});
  EXPECT_EQ(both.value, "ally");
  EXPECT_EQ(both.claim(), Claim::confirmed);
  EXPECT_EQ(both.outgrown(), (Values{"alice", "alicia"}));
}

TEST(Claimed, RoundTripsAndRefusesWhatIsCutShort) {
  auto name = held("alice");
  name.set("alicia", kStart + 2);
  name.confirm(kStart + 3);
  name.leave("alice", kStart + 4);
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
