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

#include "lugh/directory/image.h"
#include "lugh/directory/readiness.h"
#include "lugh/directory/shared_records.h"

// When a node may be sent traffic, from the design (TODO/2026-12-24-p83-directory.md, "Readiness").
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

dagda::CaughtUp caught_up() {
  dagda::CaughtUp report;
  report.finished = true;
  report.caught_up = true;
  return report;
}

}  // namespace

TEST(DirectoryReadiness, ReadyOnceCaughtUpAndLoaded) { EXPECT_EQ(standing_of(caught_up(), loaded()), (Standing{Health::ready, ""})); }

TEST(DirectoryReadiness, NotBeforeTheOthersAreHeardFrom) { EXPECT_EQ(standing_of(std::nullopt, loaded()).health, Health::not_ready); }

TEST(DirectoryReadiness, BehindSaysByHowMuchAndWhoIsUnheard) {
  auto report = caught_up();
  report.caught_up = false;
  report.behind.resize(2);
  report.unheard.resize(1);
  const auto standing = standing_of(report, loaded());
  EXPECT_EQ(standing.health, Health::not_ready);
  EXPECT_NE(standing.reason.find("2 heads"), std::string::npos) << standing.reason;
  EXPECT_NE(standing.reason.find("1 nodes"), std::string::npos) << standing.reason;
}

TEST(DirectoryReadiness, NoAnswerIsNotCaughtUp) {
  dagda::CaughtUp report;
  report.why = "stopping";
  const auto standing = standing_of(report, loaded());
  EXPECT_EQ(standing.health, Health::not_ready);
  EXPECT_NE(standing.reason.find("stopping"), std::string::npos) << standing.reason;
}

TEST(DirectoryReadiness, NotWhileTheViewCannotBeRead) {
  const auto standing = standing_of(caught_up(), Outcome<Follower::View>::failure(Fault::unavailable, "the directory is not loaded yet"));
  EXPECT_EQ(standing, (Standing{Health::not_ready, "the directory is not loaded yet"}));
}

TEST(DirectoryReadiness, NotWhereNoDirectoryHasBegun) { EXPECT_EQ(standing_of(caught_up(), loaded(false)).health, Health::not_ready); }
