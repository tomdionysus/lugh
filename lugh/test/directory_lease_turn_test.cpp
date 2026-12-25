//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <chrono>
#include <future>
#include <memory>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "lugh/directory/lease_turn.h"
#include "lugh/test/fixtures/recording_sink.h"

// The turn on Dagda's lease, on its in-process cluster (TODO/2026-12-24-p83-directory.md, step 4): one node at a time, and no
// lease that nothing uses keeps the others out.
using namespace lugh::directory;
using lugh::Fault;
using lugh::Outcome;
using namespace std::chrono_literals;

namespace {

using Answer = std::future<Outcome<>>;

class DirectoryLeaseTurn : public ::testing::Test {
 protected:
  void SetUp() override {
    cluster.add("a");
    cluster.add("b");
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
  }
  // Nothing of a turn runs once its node is taken down.
  void TearDown() override {
    for (const auto& turn : _turns) turn->stop();
    std::promise<void> quiet;
    boost::asio::post(_strand, [&quiet] { quiet.set_value(); });
    quiet.get_future().wait();
  }

  std::shared_ptr<LeaseTurn> turn_on(std::size_t node) {
    const auto turn = std::make_shared<LeaseTurn>(std::make_shared<RecordingSink>(), cluster[node].api(), cluster[node].id(), "lugh", "posix-numbers", _strand,
                                                  [strand = _strand](std::chrono::milliseconds after, std::function<void()> task) {
                                                    const auto timer = std::make_shared<boost::asio::steady_timer>(strand, after);
                                                    timer->async_wait([timer, task = std::move(task)](const boost::system::error_code& ec) {
                                                      if (!ec) task();
                                                    });
                                                    // Nothing is taken back: a deadline whose turn has answered does nothing.
                                                    return [] {};
                                                  });
    _turns.push_back(turn);
    return turn;
  }
  Answer take(LeaseTurn& turn, lugh::Deadline deadline = 20s) {
    auto promise = std::make_shared<std::promise<Outcome<>>>();
    auto answer = promise->get_future();
    turn.take(deadline, _strand, [promise](Outcome<> outcome) { promise->set_value(std::move(outcome)); });
    return answer;
  }
  static Outcome<> answered(Answer answer) {
    if (answer.wait_for(30s) != std::future_status::ready) return Outcome<>::failure(Fault::failed, "never answered");
    return answer.get();
  }

  dagda::test::Cluster cluster;

 private:
  boost::asio::any_io_executor _strand = boost::asio::make_strand(cluster.io().context);
  std::vector<std::shared_ptr<LeaseTurn>> _turns;
};

}  // namespace

TEST_F(DirectoryLeaseTurn, OneNodeHasItAtATime) {
  const auto a = turn_on(0);
  const auto b = turn_on(1);
  const auto asked = std::chrono::steady_clock::now();
  const auto first = answered(take(*a));
  ASSERT_TRUE(first.ok()) << first.message;
  RecordProperty("take_ms", static_cast<int>((std::chrono::steady_clock::now() - asked) / 1ms));

  auto second = take(*b);
  EXPECT_EQ(second.wait_for(1s), std::future_status::timeout) << "a has it still";
  a->give_back();
  const auto after = answered(std::move(second));
  EXPECT_TRUE(after.ok()) << after.message;
  b->give_back();
  // The same node again, asked for while its release is on its way.
  const auto again = answered(take(*b));
  EXPECT_TRUE(again.ok()) << again.message;
}

TEST_F(DirectoryLeaseTurn, OneMissedKeepsNobodyOut) {
  const auto a = turn_on(0);
  const auto b = turn_on(1);
  ASSERT_TRUE(answered(take(*a)).ok());
  EXPECT_EQ(answered(take(*b, 300ms)).fault, Fault::timed_out);
  a->give_back();
  const auto again = answered(take(*a));
  EXPECT_TRUE(again.ok()) << again.message;
}

// A node that stopped in its turn and came back holds the lease still, and is present, so no other could take it over.
TEST_F(DirectoryLeaseTurn, WhatANodeHeldBeforeItStartedIsGivenBack) {
  const auto held = cluster[0].api().leases().acquire("lugh", "posix-numbers", 10s);
  ASSERT_EQ(held.outcome, dagda::lease::Acquisition::Outcome::taken) << held.why;
  const auto b = turn_on(1);
  EXPECT_EQ(answered(take(*b, 1s)).fault, Fault::timed_out);
  turn_on(0)->start();
  const auto taken = answered(take(*b));
  EXPECT_TRUE(taken.ok()) << taken.message;
}

TEST_F(DirectoryLeaseTurn, ANodeTakesItOverItsOwnLeftover) {
  ASSERT_EQ(cluster[0].api().leases().acquire("lugh", "posix-numbers", 10s).outcome, dagda::lease::Acquisition::Outcome::taken);
  const auto taken = answered(take(*turn_on(0)));
  EXPECT_TRUE(taken.ok()) << taken.message;
}

TEST_F(DirectoryLeaseTurn, OneStoppedAnswersWhoeverWaits) {
  const auto a = turn_on(0);
  const auto b = turn_on(1);
  ASSERT_TRUE(answered(take(*a)).ok());
  auto waiting = take(*b);
  b->stop();
  EXPECT_EQ(answered(std::move(waiting)).fault, Fault::cancelled);
  EXPECT_EQ(answered(take(*b)).fault, Fault::cancelled);
}

// A sign-up in flight gives its turn back as the node stops, when Dagda's own node may be gone.
TEST_F(DirectoryLeaseTurn, OneStoppedAsksNothingMoreOfTheNode) {
  const auto a = turn_on(0);
  ASSERT_TRUE(answered(take(*a)).ok());
  a->stop();
  a->give_back();
  EXPECT_EQ(answered(take(*turn_on(1), 2s)).fault, Fault::timed_out) << "it was given back";
  turn_on(0)->start();
  const auto after = answered(take(*turn_on(1)));
  EXPECT_TRUE(after.ok()) << after.message;
}
