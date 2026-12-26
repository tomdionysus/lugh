//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/core/waits.h"

namespace {

using lugh::Fault;
using lugh::Outcome;
using lugh::Waits;
using lugh::waits_of;

TEST(WaitsTest, EachIsReadBackFromTheRefusalThatCarriesIt) {
  for (const auto& [waits, name] : lugh::kWaits) {
    const auto refusal = lugh::waiting_for<int>(waits);
    EXPECT_EQ(refusal.fault, Fault::unavailable) << name;
    EXPECT_EQ(refusal.message, name);
    EXPECT_EQ(waits_of(refusal), waits) << name;
  }
}

// At the console a person reads words, not the name, and any other failure as it was written.
TEST(WaitsTest, APersonIsToldInWords) {
  for (const auto& [waits, name] : lugh::kWaits) {
    const auto words = lugh::said(lugh::waiting_for(waits));
    EXPECT_NE(words, name);
    EXPECT_NE(words.find(' '), std::string::npos) << name;
  }
  EXPECT_EQ(lugh::said(Outcome<>::failure(Fault::unavailable, "this node is stopping")), "this node is stopping");
}

// A message that only mentions a name is for the log, and one that is not a refusal says nothing of what it waits for.
TEST(WaitsTest, OnlyAnExactNameOnAnUnavailableIsOne) {
  EXPECT_FALSE(waits_of(Outcome<>::failure(Fault::unavailable, "no_majority: two of three are silent")));
  EXPECT_FALSE(waits_of(Outcome<>::failure(Fault::unavailable, "")));
  EXPECT_FALSE(waits_of(Outcome<>::failure(Fault::timed_out, "no_majority")));
  EXPECT_FALSE(waits_of(Outcome<>::failure(Fault::refused, "not_founded")));
  EXPECT_FALSE(waits_of(Outcome<>::success()));
}

}  // namespace
