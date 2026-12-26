//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <memory>
#include <optional>
#include <string>

#include "lugh/core/waits.h"
#include "lugh/directory/image.h"
#include "lugh/directory/readiness.h"
#include "lugh/directory/shared_records.h"

// When a node may be sent traffic, from the design (TODO/2026-12-26-cluster-model.md, "Readiness").
using namespace lugh::directory;
using dannan::status::Health;
using lugh::Fault;
using lugh::Outcome;
using lugh::SecureBuffer;

namespace {

Outcome<Follower::View> loaded(bool begun = true) {
  auto image = std::make_shared<Image>();
  if (begun) {
    EXPECT_TRUE(image->put(std::string(kGenesisKey), {encode_genesis(1'800'000'000'000'000)}));
  }
  return Outcome<Follower::View>::success(std::move(image));
}

Reach caught_up() { return {.not_behind = true, .holders_reached = 2, .caught_up = true}; }

}  // namespace

TEST(DirectoryReadiness, ReadyOnceCaughtUpAndLoaded) { EXPECT_EQ(standing_of(caught_up(), loaded()), (Standing{Health::ready, ""})); }

TEST(DirectoryReadiness, NotBeforeTheOthersAreHeardFrom) { EXPECT_EQ(standing_of(std::nullopt, loaded()).health, Health::not_ready); }

TEST(DirectoryReadiness, NotWhileBehindANodeItReaches) {
  // Though it reaches most of them.
  EXPECT_EQ(standing_of(Reach{.not_behind = false, .holders_reached = 2, .caught_up = false}, loaded()).health, Health::not_ready);
}

// "A single node must never be unworkable just because it is alone."
TEST(DirectoryReadiness, AloneItServesAndSaysSo) {
  const auto standing = standing_of(Reach{.not_behind = true, .holders_reached = 0, .caught_up = false}, loaded());
  EXPECT_EQ(standing.health, Health::degraded);
  EXPECT_FALSE(standing.reason.empty());
}

TEST(DirectoryReadiness, WithTooFewOfTheOthersItServesAndSaysHowMany) {
  const auto standing = standing_of(Reach{.not_behind = true, .holders_reached = 1, .caught_up = false}, loaded());
  EXPECT_EQ(standing.health, Health::degraded);
  EXPECT_NE(standing.reason.find("1 of the other"), std::string::npos) << standing.reason;
}

TEST(DirectoryReadiness, AloneWithNothingLoadedItIsNotReady) {
  const Reach alone{.not_behind = true, .holders_reached = 0, .caught_up = false};
  EXPECT_EQ(standing_of(alone, Outcome<Follower::View>::failure(Fault::unavailable, "the directory is not loaded yet")).health, Health::not_ready);
  EXPECT_EQ(standing_of(alone, loaded(false)).health, Health::not_ready);
}

TEST(DirectoryReadiness, WhatTheStoreReportsOfTheOthers) {
  dagda::CaughtUp report;
  EXPECT_EQ(reach_of(report), std::nullopt) << "no answer says nothing";
  report.finished = true;
  report.unheard.resize(2);
  EXPECT_EQ(reach_of(report), (Reach{.not_behind = true, .holders_reached = 0, .caught_up = false}));
  report.unheard.resize(1);
  report.peers_compared = 1;
  report.behind.resize(1);
  EXPECT_EQ(reach_of(report), (Reach{.not_behind = false, .holders_reached = 1, .caught_up = false}));
  // Most of them have nothing it lacks: the store calls that caught up, and tells of no later change until it is not.
  report.caught_up = true;
  EXPECT_EQ(reach_of(report), (Reach{.not_behind = true, .holders_reached = 1, .caught_up = true}));
}

TEST(DirectoryReadiness, NotWhileTheViewCannotBeRead) {
  EXPECT_EQ(standing_of(caught_up(), Outcome<Follower::View>::failure(Fault::failed, "a record cannot be read")),
            (Standing{Health::not_ready, "a record cannot be read"}));
  // Whoever reads /ready is told in words, not by the model's name.
  EXPECT_EQ(standing_of(caught_up(), lugh::waiting_for<Follower::View>(lugh::Waits::arriving)),
            (Standing{Health::not_ready, std::string(lugh::waits_said(lugh::Waits::arriving))}));
}

TEST(DirectoryReadiness, NotWhereNoDirectoryHasBegun) { EXPECT_EQ(standing_of(caught_up(), loaded(false)).health, Health::not_ready); }
