//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "lugh/core/waits.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/register_space.h"
#include "lugh/test/fixtures/recording_sink.h"

// The directory's space on Dagda's register map, on its in-process cluster (TODO/2026-12-24-p83-directory.md, "Reading: the
// view"): what a page says of a key, and that a peer's commit reaches this node's view.
using namespace lugh::directory;
using dagda::heads::RegisterOp;
using lugh::Fault;
using lugh::Outcome;
using namespace std::chrono_literals;

namespace {

constexpr lugh::Deadline kDeadline = 10s;
constexpr const char* kSpace = "lugh/directory";

class DirectoryRegisterSpace : public ::testing::Test {
 protected:
  // The values of each key, as text and in order of text.
  using Held = std::map<std::string, std::vector<std::string>>;

  void add(const std::string& name, bool joiner = false) {
    dagda::test::ClusterNodeOptions options;
    options.maintenance.automatic = true;
    options.maintenance.interval = 25ms;
    options.maintenance.gc_interval = std::chrono::hours(1);
    options.exchange.joiner = joiner;
    cluster.add(name, options);
  }
  dagda::heads::SpaceId open(std::size_t node) {
    const auto opened = cluster[node].api().registers().open(kSpace, RegisterSpace::options(), kDeadline);
    EXPECT_TRUE(opened.opened) << opened.why;
    return opened.space;
  }
  // Made on `node`; a node without most of the others is told it is not yet safe.
  void commit(std::size_t node, std::vector<RegisterOp> ops) {
    const auto made = cluster[node].api().registers().commit(cluster[node].api().heads().id_of(kSpace), std::move(ops), kDeadline);
    ASSERT_TRUE(made.mutation.finished || made.mutation.settled == dagda::MutationSettled::short_of_majority) << made.mutation.why;
  }
  static RegisterOp put(const std::string& key, std::string_view text) { return RegisterOp::put(key, lugh::Bytes(text.begin(), text.end())); }

  template <typename T, typename Ask>
  Outcome<T> wait(Ask&& ask) {
    auto promise = std::make_shared<std::promise<Outcome<T>>>();
    auto future = promise->get_future();
    ask(cluster.io().context.get_executor(), [promise](Outcome<T> outcome) { promise->set_value(std::move(outcome)); });
    if (future.wait_for(30s) != std::future_status::ready) return Outcome<T>::failure(Fault::timed_out, "never answered");
    return future.get();
  }
  Outcome<Head> newest(Space& space) {
    return wait<Head>([&](auto executor, auto done) { space.newest(kDeadline, executor, done); });
  }
  Outcome<Head> caught_up(Space& space, lugh::Deadline deadline = kDeadline) {
    return wait<Head>([&](auto executor, auto done) { space.caught_up(deadline, executor, done); });
  }
  // A key at the newest head.
  Stored stored(Space& space, const std::string& key) {
    const auto at = newest(space);
    EXPECT_TRUE(at.ok()) << at.message;
    if (!at.ok()) return {};
    const auto read = wait<Stored>([&](auto executor, auto done) { space.read(at.value, key, kDeadline, executor, done); });
    EXPECT_TRUE(read.ok()) << read.message;
    return read.value;
  }
  Outcome<Committed> written(Space& space, std::vector<Write> writes) {
    return wait<Committed>([&](auto executor, auto done) { space.commit(std::move(writes), kDeadline, executor, done); });
  }
  static lugh::SecureBuffer sealed(std::string_view text) { return {text.begin(), text.end()}; }
  static std::vector<std::string> texts(const Stored& stored) {
    std::vector<std::string> out;
    for (const auto& value : stored.values) out.emplace_back(value.begin(), value.end());
    std::sort(out.begin(), out.end());
    return out;
  }
  // Every page, with how many there were.
  Held listed(Space& space, const Head& at, std::size_t* pages = nullptr) {
    return gathered(pages, [&](auto after, auto executor, auto done) { space.list(at, after, kDeadline, executor, done); });
  }
  Held changed(Space& space, const Head& from, const Head& to, std::size_t* pages = nullptr) {
    return gathered(pages, [&](auto after, auto executor, auto done) { space.changed(from, to, after, kDeadline, executor, done); });
  }

  dagda::test::Cluster cluster;

 private:
  template <typename Ask>
  Held gathered(std::size_t* pages, Ask&& ask) {
    Held out;
    std::optional<std::string> after;
    do {
      const auto page = wait<Page>([&](auto executor, auto done) { ask(after, executor, done); });
      EXPECT_TRUE(page.ok()) << page.message;
      if (!page.ok()) return out;
      if (pages != nullptr) ++*pages;
      for (const auto& entry : page.value.entries) {
        auto& values = out[entry.key];
        for (const auto& value : entry.values) values.emplace_back(value.begin(), value.end());
        std::sort(values.begin(), values.end());
      }
      after = page.value.next;
    } while (after);
    return out;
  }
};

}  // namespace

TEST_F(DirectoryRegisterSpace, PagesAHeadAndWhatDiffersFromIt) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0), 2);
  commit(0, {put("k1", "one"), put("k2", "two"), put("k3", "three"), put("k4", "four"), put("k5", "five")});
  const auto first = newest(space);
  ASSERT_TRUE(first.ok()) << first.message;
  commit(0, {RegisterOp::remove("k1"), put("k3", "drei"), put("k6", "six")});
  const auto second = newest(space);
  ASSERT_TRUE(second.ok()) << second.message;

  std::size_t pages = 0;
  EXPECT_EQ(listed(space, first.value, &pages), (Held{{"k1", {"one"}}, {"k2", {"two"}}, {"k3", {"three"}}, {"k4", {"four"}}, {"k5", {"five"}}}));
  EXPECT_GT(pages, 1U);
  pages = 0;
  EXPECT_EQ(changed(space, first.value, second.value, &pages), (Held{{"k1", {}}, {"k3", {"drei"}}, {"k6", {"six"}}}));
  EXPECT_GT(pages, 1U);
  EXPECT_EQ(listed(space, second.value), (Held{{"k2", {"two"}}, {"k3", {"drei"}}, {"k4", {"four"}}, {"k5", {"five"}}, {"k6", {"six"}}}));
}

TEST_F(DirectoryRegisterSpace, ANodeStillWaitingForItsPeersHoldsNoHead) {
  add("a", true);
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  EXPECT_EQ(lugh::waits_of(newest(space)), lugh::Waits::arriving);
  EXPECT_EQ(caught_up(space, 2s).fault, Fault::unavailable) << "it compared nothing, and holds nothing";
}

TEST_F(DirectoryRegisterSpace, ANodeWithMostOfTheOthersIsCaughtUpWithWhatTheyMadeSafe) {
  add("a");
  add("b", true);
  add("c", true);
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  RegisterSpace on_a(cluster[0].api(), open(0));
  RegisterSpace on_b(cluster[1].api(), open(1));
  open(2);
  for (const std::string key : {"with all three", "with c gone"}) {
    SCOPED_TRACE(key);
    const auto made = written(on_a, {{key, sealed("v"), {}}});
    ASSERT_TRUE(made.ok()) << made.message;
    ASSERT_TRUE(made.value.safe);
    const auto at = caught_up(on_b);
    ASSERT_TRUE(at.ok()) << at.message;
    EXPECT_EQ(listed(on_b, at.value).count(key), 1U);
    cluster[2].stop();
  }
}

TEST_F(DirectoryRegisterSpace, ANodeCutOffFromMostOfTheOthersIsNotCaughtUpAndItsWriteIsNotSafe) {
  add("a");
  add("b", true);
  add("c", true);
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  RegisterSpace space(cluster[0].api(), open(0));
  open(1);
  open(2);
  ASSERT_TRUE(caught_up(space).ok());
  cluster[1].stop();
  cluster[2].stop();
  EXPECT_EQ(lugh::waits_of(caught_up(space, 2s)), lugh::Waits::no_majority);
  const auto made = written(space, {{"k", sealed("v"), {}}});
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_FALSE(made.value.safe);
  EXPECT_EQ(texts(stored(space, "k")), (std::vector<std::string>{"v"})) << "it stands here all the same";
}

TEST_F(DirectoryRegisterSpace, ASpaceFoundedHereIsAHeadToWriteOver) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  const auto founded = newest(space);
  ASSERT_TRUE(founded.ok()) << founded.message;
  EXPECT_EQ(listed(space, founded.value), Held{});
  EXPECT_TRUE(written(space, {{"k", sealed("v"), stored(space, "k").seen}}).ok());
  EXPECT_EQ(texts(stored(space, "k")), std::vector<std::string>{"v"});
}

// Nothing has read the space before the question, so nothing has founded it.
TEST_F(DirectoryRegisterSpace, ToAskWhetherItIsCaughtUpFoundsASpaceNobodyHas) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  const auto at = caught_up(space);
  ASSERT_TRUE(at.ok()) << at.message;
  EXPECT_GT(at.value.generation, 1U);
  EXPECT_EQ(listed(space, at.value), Held{});
}

TEST_F(DirectoryRegisterSpace, AHeadThatIsNotHeldFailsAndIsNotEmpty) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  commit(0, {put("k", "v")});
  const auto held = newest(space);
  ASSERT_TRUE(held.ok()) << held.message;
  const Head unknown{held.value.generation + 7, std::string(32, 'x')};
  EXPECT_EQ(wait<Page>([&](auto executor, auto done) { space.list(unknown, std::nullopt, kDeadline, executor, done); }).fault, Fault::failed);
  EXPECT_EQ(wait<Page>([&](auto executor, auto done) { space.changed(unknown, held.value, std::nullopt, kDeadline, executor, done); }).fault, Fault::failed);
}

TEST_F(DirectoryRegisterSpace, WhatTwoNodesDidApartIsAllGiven) {
  add("a");
  add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  open(0);
  open(1);
  commit(0, {put("edited", "before"), put("removed", "before")});
  ASSERT_TRUE(dagda::test::wait_until([&] {
    RegisterSpace there(cluster[1].api(), cluster[1].api().heads().id_of(kSpace));
    return newest(there).ok();
  })) << "b never took a's commit";

  cluster[1].stop();
  commit(0, {put("edited", "by a"), put("removed", "by a")});
  cluster[0].stop();
  cluster[1].start();
  open(1);
  RegisterSpace apart(cluster[1].api(), cluster[1].api().heads().id_of(kSpace));
  const auto before = newest(apart);
  ASSERT_TRUE(before.ok()) << before.message;
  commit(1, {put("edited", "by b"), RegisterOp::remove("removed")});
  cluster[0].start();
  open(0);

  const Held both{{"edited", {"by a", "by b"}}, {"removed", {"by a"}}};
  Head met;
  ASSERT_TRUE(dagda::test::wait_until([&] {
    const auto now = newest(apart);
    if (!now.ok()) return false;
    met = now.value;
    return listed(apart, met) == both;
  })) << "the two never met on b";
  EXPECT_EQ(changed(apart, before.value, met), both) << "an advance and a whole read agree";

  // Settled by naming everything the key holds, the removal too, which is no value.
  const auto removed = stored(apart, "removed");
  EXPECT_EQ(texts(removed), (std::vector<std::string>{"by a"}));
  ASSERT_EQ(removed.seen.size(), 2U);
  for (const auto& one : removed.seen) EXPECT_EQ(written(apart, {{"removed", sealed("half"), {one}}}).fault, Fault::conflict);
  const auto edited = stored(apart, "edited");
  EXPECT_EQ(texts(edited), (std::vector<std::string>{"by a", "by b"}));
  const auto settled = written(apart, {{"removed", sealed("one"), removed.seen}, {"edited", sealed("both"), edited.seen}});
  ASSERT_TRUE(settled.ok()) << settled.message;
  EXPECT_EQ(texts(stored(apart, "removed")), (std::vector<std::string>{"one"}));
  EXPECT_EQ(stored(apart, "removed").seen.size(), 1U);
  EXPECT_EQ(texts(stored(apart, "edited")), (std::vector<std::string>{"both"}));
}

TEST_F(DirectoryRegisterSpace, AWriteLandsOnlyOnWhatItSaw) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  // The first commit of all has nothing to read.
  const auto founded = written(space, {{"k", sealed("one"), {}}, {"other", sealed("same"), {}}});
  ASSERT_TRUE(founded.ok()) << founded.message;
  EXPECT_TRUE(founded.value.safe);
  const auto first = stored(space, "k");
  EXPECT_EQ(texts(first), (std::vector<std::string>{"one"}));
  ASSERT_TRUE(written(space, {{"k", sealed("two"), first.seen}}).ok());

  // One key that moved refuses the whole commit.
  EXPECT_EQ(written(space, {{"other", sealed("changed"), stored(space, "other").seen}, {"k", sealed("three"), first.seen}}).fault, Fault::conflict);
  EXPECT_EQ(texts(stored(space, "k")), (std::vector<std::string>{"two"}));
  EXPECT_EQ(texts(stored(space, "other")), (std::vector<std::string>{"same"}));
  EXPECT_EQ(written(space, {{"k", sealed("three"), {}}}).fault, Fault::conflict) << "it holds a value, and none was named";

  // A key never written, and one removed, hold no value; either can be written by naming nothing.
  EXPECT_TRUE(stored(space, "never").values.empty());
  EXPECT_TRUE(stored(space, "never").seen.empty());
  ASSERT_TRUE(written(space, {{"k", std::nullopt, stored(space, "k").seen}}).ok());
  EXPECT_TRUE(stored(space, "k").values.empty());
  ASSERT_TRUE(written(space, {{"k", sealed("again"), {}}}).ok());
  EXPECT_EQ(texts(stored(space, "k")), (std::vector<std::string>{"again"}));
}

TEST_F(DirectoryRegisterSpace, AReadAtAHeadThatIsNotHeldFailsAndIsNotAbsence) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  ASSERT_TRUE(written(space, {{"k", sealed("v"), {}}}).ok());
  const auto held = newest(space);
  ASSERT_TRUE(held.ok()) << held.message;
  const Head unknown{held.value.generation + 7, std::string(32, 'x')};
  EXPECT_EQ(wait<Stored>([&](auto executor, auto done) { space.read(unknown, "k", kDeadline, executor, done); }).fault, Fault::failed);
  EXPECT_THROW(space.commit({{"k", sealed("w"), {"not a token"}}}, kDeadline, cluster.io().context.get_executor(), [](Outcome<Committed>) {}),
               std::invalid_argument);
}

TEST_F(DirectoryRegisterSpace, APeersCommitReachesTheFollower) {
  add("a");
  add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  open(0);
  RegisterSpace space(cluster[1].api(), open(1));
  const auto executor = cluster.io().context.get_executor();
  // Never tried again by time: only the space's notice can bring the change.
  const auto follower =
      std::make_shared<Follower>(std::make_shared<RecordingSink>(), space, executor, [](std::chrono::milliseconds, std::function<void()>) { return [] {}; });
  follower->start();
  NewSharedUser made;
  made.name = "alice";
  const auto record = encode(SharedUser::make(made, 1'800'000'000'000'000));
  commit(0, {RegisterOp::put(user_key("u1"), lugh::Bytes(record.begin(), record.end()))});
  EXPECT_TRUE(dagda::test::wait_until([&] {
    const auto view = follower->current();
    const auto* user = view.ok() ? view.value->user("u1") : nullptr;
    return user != nullptr && user->name == "alice";
  }));
  follower->stop();
}

// What a request still in flight meets once the node under the space has stopped: its API is gone by then.
TEST_F(DirectoryRegisterSpace, OneClosedAnswersWithoutTheNode) {
  add("a");
  cluster.start_all();
  RegisterSpace space(cluster[0].api(), open(0));
  ASSERT_TRUE(written(space, {{"k", sealed("v"), {}}}).ok());
  const auto held = newest(space);
  ASSERT_TRUE(held.ok()) << held.message;
  const auto executor = cluster.io().context.get_executor();
  const auto watch = space.watch(executor, [] {});
  space.close();
  cluster[0].stop();

  EXPECT_EQ(newest(space).fault, Fault::unavailable);
  EXPECT_EQ(caught_up(space).fault, Fault::unavailable);
  EXPECT_EQ(wait<Page>([&](auto on, auto done) { space.list(held.value, std::nullopt, kDeadline, on, done); }).fault, Fault::unavailable);
  EXPECT_EQ(wait<Page>([&](auto on, auto done) { space.changed(held.value, held.value, std::nullopt, kDeadline, on, done); }).fault, Fault::unavailable);
  EXPECT_EQ(wait<Stored>([&](auto on, auto done) { space.read(held.value, "k", kDeadline, on, done); }).fault, Fault::unavailable);
  EXPECT_EQ(written(space, {{"k", sealed("w"), {}}}).fault, Fault::unavailable);
  EXPECT_THROW(space.watch(executor, [] {}), std::runtime_error);
  space.unwatch(watch);
  space.close();
}
