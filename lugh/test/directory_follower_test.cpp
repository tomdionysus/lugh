//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "lugh/directory/follower.h"
#include "lugh/test/fixtures/memory_space.h"
#include "lugh/test/fixtures/recording_sink.h"

// The view each node reads the directory from, from the design (TODO/2026-12-24-p83-directory.md, "Reading: the view").
using namespace lugh::directory;
using lugh::Fault;
using lugh::Outcome;
using lugh::SecureBuffer;
using namespace std::chrono_literals;

namespace {

constexpr Stamp kStart = 1'800'000'000'000'000;

MemorySpace::Values person(const std::string& name) {
  NewSharedUser made;
  made.name = name;
  return {encode(SharedUser::make(made, kStart))};
}

MemorySpace::Values unreadable() { return {SecureBuffer{'?'}}; }

class DirectoryFollower : public ::testing::Test {
 protected:
  using Answer = std::optional<Outcome<Follower::View>>;

  // Everything that can happen now, without time passing.
  void settle() {
    io.restart();
    io.poll();
  }
  void pass(std::chrono::milliseconds by) {
    now += by;
    while (!timers.empty() && timers.begin()->first <= now) {
      auto task = std::move(timers.begin()->second);
      timers.erase(timers.begin());
      task();
    }
    settle();
  }
  void start() {
    follower->start();
    settle();
  }
  std::shared_ptr<Answer> covered(std::chrono::milliseconds deadline = 10s) {
    auto answer = std::make_shared<Answer>();
    follower->covered(deadline, io.get_executor(), [answer](Outcome<Follower::View> outcome) { *answer = std::move(outcome); });
    return answer;
  }
  // The name of the person with this id, as reads are served now.
  std::string name_of(const std::string& id) const {
    const auto view = follower->current();
    if (!view.ok()) return std::string("(") + lugh::fault_name(view.fault) + ")";
    const auto* user = view.value->user(id);
    return user == nullptr ? "(absent)" : user->name;
  }

  boost::asio::io_context io;
  std::chrono::milliseconds now{0};
  std::multimap<std::chrono::milliseconds, std::function<void()>> timers;
  MemorySpace space;
  std::shared_ptr<RecordingSink> log = std::make_shared<RecordingSink>();
  std::shared_ptr<Follower> follower =
      std::make_shared<Follower>(log, space, io.get_executor(), [this](std::chrono::milliseconds after, std::function<void()> task) {
        const auto booked = std::make_shared<std::function<void()>>(std::move(task));
        timers.emplace(now + after, [booked] {
          if (const auto due = std::exchange(*booked, nullptr)) due();
        });
        return [booked] { *booked = nullptr; };
      });
};

}  // namespace

TEST_F(DirectoryFollower, SaysItIsNotLoadedRatherThanThatNobodyIsThere) {
  space.commit({{user_key("u1"), person("alice")}});
  space.holding = true;
  start();
  EXPECT_EQ(follower->current().fault, Fault::unavailable);
  space.holding = false;
  space.release();
  settle();
  EXPECT_EQ(name_of("u1"), "alice");
}

TEST_F(DirectoryFollower, TellsOfEachChangeOfWhatItAnswers) {
  std::vector<std::string> told;
  follower->on_change([&] { told.push_back(name_of("u1")); });
  space.commit({{user_key("u1"), person("alice")}});
  start();
  space.commit({{user_key("u1"), person("alicia")}});
  settle();
  space.commit({{user_key("u1"), unreadable()}});
  settle();
  EXPECT_EQ(told, (std::vector<std::string>{"alice", "alicia", "(failed)"}));
  space.commit({{user_key("u1"), person("alice")}});
  settle();
  EXPECT_EQ(told.back(), "alice");
}

// Consents are many, are written by sign-ins, and are read in the space: the view neither holds them nor is copied for one, and
// one that cannot be read does not stop it.
TEST_F(DirectoryFollower, StepsOverConsents) {
  int told = 0;
  follower->on_change([&] { ++told; });
  space.commit({{user_key("u1"), person("alice")}, {consent_key("u1", "app"), unreadable()}});
  start();
  ASSERT_EQ(name_of("u1"), "alice");
  const auto view = follower->current().value;
  EXPECT_EQ(told, 1);

  space.commit({{consent_key("u1", "app"), {}}, {consent_key("u1", "tv"), unreadable()}});
  const auto met = covered();
  settle();
  ASSERT_TRUE(*met && (*met)->ok()) << "a change is waited for though it changes nothing here";
  EXPECT_EQ((*met)->value, view) << "the very same view";
  EXPECT_EQ(told, 1);

  // With another change beside it, that one is made, and from there.
  space.commit({{consent_key("u1", "tv"), {}}, {user_key("u2"), person("bob")}});
  settle();
  EXPECT_EQ(name_of("u2"), "bob");
  EXPECT_EQ(name_of("u1"), "alice");
  EXPECT_EQ(told, 2);
  EXPECT_EQ(space.compared.back(), (std::pair<std::uint64_t, std::uint64_t>{2, 3}));
}

TEST_F(DirectoryFollower, LoadsEveryPageAtOneHeadWhileTheSpaceMoves) {
  space.page = 2;
  space.commit({{user_key("u1"), person("a")},
                {user_key("u2"), person("b")},
                {user_key("u3"), person("c")},
                {user_key("u4"), person("d")},
                {user_key("u5"), person("e")}});
  space.holding = true;
  follower->start();
  space.release();
  settle();
  space.commit({{user_key("u1"), {}}, {user_key("u5"), person("eve")}});
  space.holding = false;
  space.release();
  settle();
  EXPECT_EQ(space.listed, (std::vector<std::uint64_t>{1, 1, 1}));
  EXPECT_EQ(name_of("u1"), "(absent)");
  EXPECT_EQ(name_of("u3"), "c");
  EXPECT_EQ(name_of("u5"), "eve") << "what moved meanwhile is caught up with after the load";
}

TEST_F(DirectoryFollower, MovesByWhatChangedAndLeavesAReadersImageAlone) {
  space.page = 1;
  space.commit({{user_key("u1"), person("alice")}, {user_key("u2"), person("bob")}});
  start();
  const auto before = follower->current().value;
  space.listed.clear();
  space.commit({{user_key("u1"), {}}, {user_key("u2"), person("robert")}, {user_key("u3"), person("carol")}});
  settle();
  EXPECT_EQ(name_of("u1"), "(absent)");
  EXPECT_EQ(name_of("u2"), "robert");
  EXPECT_EQ(name_of("u3"), "carol");
  EXPECT_TRUE(space.listed.empty()) << "nothing was read whole";
  EXPECT_EQ(before->user("u1")->name, "alice");
  EXPECT_EQ(before->user("u2")->name, "bob");
}

TEST_F(DirectoryFollower, ManyNoticesTogetherAreOneMoreAdvance) {
  space.commit({{user_key("u1"), person("a")}});
  start();
  space.holding = true;
  space.commit({{user_key("u1"), person("b")}});
  settle();
  const auto asked = space.asked_newest.load();
  for (const char* name : {"c", "d", "e"}) space.commit({{user_key("u1"), person(name)}});
  settle();
  EXPECT_EQ(space.asked_newest, asked) << "one advance at a time";
  space.holding = false;
  space.release();
  settle();
  EXPECT_EQ(space.asked_newest, asked + 1);
  EXPECT_EQ(space.compared, (std::vector<std::pair<std::uint64_t, std::uint64_t>>{{1, 2}, {2, 5}}));
  EXPECT_EQ(name_of("u1"), "e");
}

TEST_F(DirectoryFollower, CoversWhatWasCommittedBeforeItWasAskedThoughAnAdvanceWasUnderWay) {
  space.telling = false;
  space.commit({{user_key("u1"), person("alice")}});
  start();
  space.holding = true;
  const auto first = covered();
  settle();
  space.commit({{user_key("u1"), person("alicia")}});
  const auto second = covered();
  space.release();
  settle();
  ASSERT_TRUE(first->has_value());
  EXPECT_FALSE(second->has_value()) << "the advance under way began before the commit";
  space.holding = false;
  space.release();
  settle();
  ASSERT_TRUE(second->has_value());
  ASSERT_TRUE((*second)->ok());
  EXPECT_EQ((*second)->value->user("u1")->name, "alicia");
}

TEST_F(DirectoryFollower, ReadsWholeAgainWhenItsHeadIsNoLongerHeld) {
  space.commit({{user_key("u1"), person("alice")}, {user_key("u2"), person("bob")}});
  start();
  space.listed.clear();
  space.telling = false;
  space.commit({{user_key("u1"), {}}});
  space.forget_old_heads();
  const auto answer = covered();
  settle();
  ASSERT_TRUE(answer->has_value());
  EXPECT_TRUE((*answer)->ok());
  EXPECT_EQ(space.listed, (std::vector<std::uint64_t>{2}));
  EXPECT_EQ(name_of("u1"), "(absent)");
  EXPECT_EQ(name_of("u2"), "bob");
}

// Dagda says that a head is gone only in words, so no reason for a difference that cannot be read is told from another.
TEST_F(DirectoryFollower, ReadsWholeAtOnceWhateverKeptItFromReadingTheDifference) {
  space.commit({{user_key("u1"), person("alice")}, {user_key("u2"), person("bob")}});
  start();
  space.listed.clear();
  space.telling = false;
  space.commit({{user_key("u1"), {}}});
  space.fail_next_changed = Fault::timed_out;
  const auto answer = covered();
  settle();
  ASSERT_TRUE(answer->has_value());
  EXPECT_TRUE((*answer)->ok());
  EXPECT_EQ(space.listed, (std::vector<std::uint64_t>{2}));
  EXPECT_EQ(name_of("u1"), "(absent)");
  EXPECT_EQ(name_of("u2"), "bob");
}

TEST_F(DirectoryFollower, ServesNothingWhileARecordCannotBeReadAndSaysWhichOnce) {
  space.commit({{user_key("u1"), person("alice")}});
  start();
  space.commit({{user_key("u2"), unreadable()}});
  const auto answer = covered();
  settle();
  EXPECT_EQ(follower->current().fault, Fault::failed);
  EXPECT_EQ((*answer)->fault, Fault::failed);
  EXPECT_NE(follower->current().message.find(user_key("u2")), std::string::npos);
  EXPECT_EQ(log->count(dannan::status::LogLevel::error, user_key("u2")), 1U);

  space.commit({{user_key("u2"), person("bob")}});
  settle();
  EXPECT_EQ(name_of("u1"), "alice");
  EXPECT_EQ(name_of("u2"), "bob");
}

TEST_F(DirectoryFollower, AnUnreadableFirstLoadServesNothing) {
  space.commit({{user_key("u1"), person("alice")}, {user_key("u2"), unreadable()}});
  start();
  EXPECT_EQ(follower->current().fault, Fault::failed);
  space.commit({{user_key("u2"), {}}});
  settle();
  EXPECT_EQ(name_of("u1"), "alice");
}

TEST_F(DirectoryFollower, AFailedAdvanceKeepsTheImageAndIsTriedAgainByItself) {
  space.commit({{user_key("u1"), person("alice")}});
  start();
  space.telling = false;
  space.commit({{user_key("u1"), person("alicia")}});
  space.fail_next = Fault::timed_out;
  const auto answer = covered();
  settle();
  ASSERT_TRUE(answer->has_value());
  EXPECT_EQ((*answer)->fault, Fault::timed_out) << "a write's caller is not told that the image covers it";
  EXPECT_EQ(name_of("u1"), "alice");
  pass(1s);
  EXPECT_EQ(name_of("u1"), "alicia");
}

TEST_F(DirectoryFollower, LoadsWhenTheSpaceComesToHaveAHead) {
  start();
  EXPECT_EQ(follower->current().fault, Fault::unavailable);
  space.telling = false;
  space.commit({{user_key("u1"), person("alice")}});
  pass(1s);
  EXPECT_EQ(name_of("u1"), "alice");
}

TEST_F(DirectoryFollower, AnswersAtTheDeadlineAndNeverInline) {
  space.commit({{user_key("u1"), person("alice")}});
  start();
  const auto prompt = covered();
  EXPECT_FALSE(prompt->has_value());
  settle();
  EXPECT_TRUE(prompt->has_value());

  space.holding = true;
  const auto late = covered(2s);
  settle();
  EXPECT_FALSE(late->has_value());
  pass(2s);
  ASSERT_TRUE(late->has_value());
  EXPECT_EQ((*late)->fault, Fault::timed_out);
}

TEST_F(DirectoryFollower, OnceStoppedItAsksNothingMoreAndAnswersWhoeverWaits) {
  space.commit({{user_key("u1"), person("alice")}});
  start();
  space.holding = true;
  const auto running = covered();
  settle();
  const auto waiting = covered();
  follower->stop();
  EXPECT_EQ(space.watchers(), 0U);
  const auto asked = space.asked_newest.load();
  space.holding = false;
  space.release();
  settle();
  const auto after = covered();
  settle();
  pass(10s);
  EXPECT_TRUE(running->has_value());
  ASSERT_TRUE(waiting->has_value());
  EXPECT_EQ((*waiting)->fault, Fault::cancelled);
  ASSERT_TRUE(after->has_value());
  EXPECT_EQ((*after)->fault, Fault::cancelled);
  EXPECT_EQ(space.asked_newest, asked);
}
