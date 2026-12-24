//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "lugh/directory/shared_records.h"

// The records of the shared directory and their merge, from the design (TODO/2026-12-24-p83-directory.md, "The records").
using namespace lugh::directory;
using lugh::SecureBuffer;

namespace {

constexpr std::uint64_t kStart = 1'800'000'000'000'000;

SharedUser alice() {
  NewSharedUser made;
  made.name = "alice";
  made.email = "alice@example.test";
  made.display_name = "Alice";
  return SharedUser::make(made, kStart);
}

SharedGroup staff() { return SharedGroup::make("staff", "Everyone", 100, kStart); }

// Every order of `siblings`, folded one at a time, gives one record.
template <typename Record>
Record merged_in_every_order(std::vector<Record> siblings) {
  std::vector<std::size_t> order(siblings.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::optional<Record> first;
  do {
    Record folded = siblings[order[0]];
    for (std::size_t i = 1; i < order.size(); ++i) folded = merge(folded, siblings[order[i]]);
    if (!first) first = folded;
    EXPECT_EQ(encode(folded), encode(*first));
  } while (std::next_permutation(order.begin(), order.end()));
  EXPECT_EQ(encode(merge(*first, *first)), encode(*first)) << "merging again changes nothing";
  for (const auto& sibling : siblings) EXPECT_EQ(encode(merge(*first, sibling)), encode(*first)) << "what is already in it changes nothing";
  return *first;
}

}  // namespace

TEST(SharedRecords, RoundTrip) {
  auto user = alice();
  user.posix_number.set(1000, user.next_stamp(kStart + 5));
  user.disable(user.next_stamp(kStart + 6));
  const auto back = decode_shared_user(encode(user));
  ASSERT_TRUE(back);
  EXPECT_EQ(*back, user);

  const auto group = decode_shared_group(encode(staff()));
  ASSERT_TRUE(group);
  EXPECT_EQ(*group, staff());
}

TEST(SharedRecords, WhatIsNotOne) {
  auto removed = alice();
  removed.remove(removed.next_stamp(kStart + 1));
  for (const auto& bytes : {encode(alice()), encode(removed)}) {
    for (std::size_t length = 0; length < bytes.size(); ++length) {
      EXPECT_FALSE(decode_shared_user(std::span<const unsigned char>(bytes.data(), length))) << length;
    }
    auto longer = bytes;
    longer.push_back(0);
    EXPECT_FALSE(decode_shared_user(longer));
    auto format = bytes;
    format[0] = 0;
    EXPECT_FALSE(decode_shared_user(format));
    EXPECT_FALSE(decode_shared_group(bytes)) << "a user is not a group";
  }
}

TEST(SharedRecords, AStampPassesWhatWasReadWhateverTheClockSays) {
  const auto user = alice();
  EXPECT_EQ(user.next_stamp(kStart + 10), kStart + 10);
  EXPECT_EQ(user.next_stamp(kStart - 1'000'000), kStart + 1) << "a clock behind the record's";
  EXPECT_EQ(user.next_stamp(kStart), kStart + 1);
}

TEST(SharedRecords, EditsToTwoFieldsBothStand) {
  auto a = alice();
  a.name.set("alicia", kStart + 1);
  a.touch(kStart + 1);
  auto b = alice();
  b.email.set("al@example.test", kStart + 2);
  b.touch(kStart + 2);
  const auto both = merged_in_every_order<SharedUser>({a, b, alice()});
  EXPECT_EQ(both.name.value, "alicia");
  EXPECT_EQ(both.email.value, "al@example.test");
  EXPECT_EQ(both.updated, kStart + 2);
}

TEST(SharedRecords, TheLaterEditOfOneFieldStandsAndATieIsTheSameEitherWay) {
  auto a = alice();
  a.display_name.set("Zed", kStart + 1);
  auto b = alice();
  b.display_name.set("Al", kStart + 2);
  EXPECT_EQ(merged_in_every_order<SharedUser>({a, b}).display_name.value, "Al");

  auto c = alice();
  c.display_name.set("Alba", kStart + 2);
  EXPECT_EQ(merged_in_every_order<SharedUser>({a, b, c}).display_name.value, "Alba");
}

TEST(SharedRecords, AnEnableUndoesOnlyTheDisablingItSaw) {
  auto disabled = alice();
  disabled.disable(kStart + 1);
  ASSERT_TRUE(disabled.is_disabled());

  auto enabled = disabled;
  enabled.enable(kStart + 5);
  EXPECT_FALSE(enabled.is_disabled());
  EXPECT_FALSE(merged_in_every_order<SharedUser>({enabled, disabled}).is_disabled()) << "the disabling it answered does not come back";

  // Disabled again elsewhere, by someone who had not seen the enable, and earlier by the clock.
  auto again = disabled;
  again.enable(kStart + 2);
  again.disable(kStart + 3);
  EXPECT_TRUE(merged_in_every_order<SharedUser>({enabled, again, disabled}).is_disabled());
}

TEST(SharedRecords, ADisablingStandsAgainstAnEditThatDidNotSeeIt) {
  auto disabled = alice();
  disabled.disable(kStart + 1);
  auto edited = alice();
  edited.display_name.set("Al", kStart + 9);
  const auto merged = merged_in_every_order<SharedUser>({disabled, edited});
  EXPECT_TRUE(merged.is_disabled());
  EXPECT_EQ(merged.display_name.value, "Al");
}

TEST(SharedRecords, AResetStandsAgainstAnEnrolmentThatDidNotSeeIt) {
  EXPECT_FALSE(alice().is_enrolled()) << "a person starts not enrolled";
  auto enrolled = alice();
  enrolled.enrol(kStart + 1);
  ASSERT_TRUE(enrolled.is_enrolled());
  EXPECT_TRUE(merged_in_every_order<SharedUser>({alice(), enrolled}).is_enrolled());

  auto reset = enrolled;
  reset.reset(kStart + 2);
  EXPECT_FALSE(reset.is_enrolled());
  auto enrolled_again = enrolled;
  enrolled_again.enrol(kStart + 7);
  EXPECT_FALSE(merged_in_every_order<SharedUser>({reset, enrolled_again}).is_enrolled());

  NewSharedUser service;
  service.kind = Kind::service;
  service.name = "backup";
  EXPECT_TRUE(SharedUser::make(service, kStart).is_enrolled());
}

TEST(SharedRecords, ARemovalWinsAndKeepsNothingOfThePerson) {
  auto removed = alice();
  removed.remove(kStart + 1);
  auto edited = alice();
  edited.display_name.set("Al", kStart + 9);
  const auto merged = merged_in_every_order<SharedUser>({removed, edited, alice()});
  EXPECT_TRUE(merged.is_removed());
  const auto bytes = encode(merged);
  const std::string text(bytes.begin(), bytes.end());
  EXPECT_EQ(text.find("alice"), std::string::npos);
  EXPECT_EQ(text.find("Al"), std::string::npos);

  auto elsewhere = alice();
  elsewhere.remove(kStart + 4);
  EXPECT_TRUE(merged_in_every_order<SharedUser>({removed, elsewhere}).is_removed());
}

TEST(SharedRecords, AGroupMergesAsAUserDoes) {
  auto a = staff();
  a.name.set("team", kStart + 1);
  auto b = staff();
  b.description.set("All of us", kStart + 2);
  const auto both = merged_in_every_order<SharedGroup>({a, b});
  EXPECT_EQ(both.name.value, "team");
  EXPECT_EQ(both.description.value, "All of us");
  EXPECT_EQ(both.posix_number.value, 100u);

  auto removed = staff();
  removed.remove(kStart + 1);
  EXPECT_TRUE(merged_in_every_order<SharedGroup>({b, removed}).is_removed());
}

TEST(SharedRecords, TheVersionIsTheRecordsOwn) {
  auto a = alice();
  a.name.set("alicia", kStart + 1);
  auto b = alice();
  b.email.set("al@example.test", kStart + 1);
  const auto merged = merge(a, b);

  EXPECT_NE(version_of(encode(a)), version_of(encode(b))) << "two nodes' different edits of one record";
  EXPECT_NE(version_of(encode(merged)), version_of(encode(a)));
  EXPECT_EQ(version_of(encode(merged)), version_of(encode(merge(b, a)))) << "settled on either node";
  EXPECT_NE(version_of(encode(merged)), 0u) << "zero says there is no record";
  EXPECT_LT(version_of(encode(merged)), std::uint64_t{1} << 53) << "JSON holds it exactly";
}

TEST(SharedRecords, TheUserTheRestOfLughSees) {
  auto shared = alice();
  shared.disable(kStart + 2'000'000);
  const auto seen = user_of("the-id", shared);
  EXPECT_EQ(seen.id, "the-id");
  EXPECT_EQ(seen.version, version_of(encode(shared)));
  EXPECT_EQ(seen.name, "alice");
  EXPECT_EQ(seen.email, "alice@example.test");
  EXPECT_TRUE(seen.disabled);
  EXPECT_FALSE(seen.enrolled);
  EXPECT_EQ(seen.created, kStart / 1'000'000) << "seconds, as the API gives them";
  EXPECT_EQ(seen.updated, kStart / 1'000'000 + 2);

  const auto group = group_of("g", staff());
  EXPECT_EQ(group.name, "staff");
  EXPECT_EQ(group.posix_number, 100u);
  EXPECT_EQ(group.version, version_of(encode(staff())));
}
