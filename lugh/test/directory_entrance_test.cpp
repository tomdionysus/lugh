//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <chrono>
#include <future>
#include <stdexcept>

#include "lugh/directory/entrance.h"

// What keeps a late call out of Dagda once its node is stopping (TODO/2026-12-24-p83-directory.md, step 6, "Stopping").
using lugh::directory::Entrance;
using namespace std::chrono_literals;

TEST(DirectoryEntrance, NobodyEntersOnceClosed) {
  Entrance entrance;
  int calls = 0;
  EXPECT_TRUE(entrance.enter([&] { ++calls; }));
  entrance.close();
  EXPECT_FALSE(entrance.enter([&] { ++calls; }));
  EXPECT_EQ(calls, 1);
  entrance.close();
}

TEST(DirectoryEntrance, ClosingWaitsForWhoeverIsInsideAndRefusesWhatTheyCall) {
  Entrance entrance;
  std::promise<void> inside;
  std::promise<void> go_on;
  bool let_in = true;
  auto call = std::async(std::launch::async, [&] {
    entrance.enter([&] {
      inside.set_value();
      go_on.get_future().wait();
      // As a notice that unwatch waits for calls the space: refused, never held up.
      let_in = entrance.enter([] {});
    });
  });
  inside.get_future().wait();
  auto closed = std::async(std::launch::async, [&] { entrance.close(); });
  EXPECT_EQ(closed.wait_for(100ms), std::future_status::timeout);
  go_on.set_value();
  EXPECT_EQ(closed.wait_for(30s), std::future_status::ready);
  call.get();
  EXPECT_FALSE(let_in);
}

TEST(DirectoryEntrance, ACallThatThrowsHasLeft) {
  Entrance entrance;
  EXPECT_THROW(entrance.enter([] { throw std::invalid_argument("past a bound"); }), std::invalid_argument);
  entrance.close();
}
