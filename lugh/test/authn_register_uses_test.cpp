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
#include <utility>
#include <vector>

#include "dannan/test/fixtures/recording_sink.h"
#include "dannan/test/fixtures/sim/agreement.h"
#include "lugh/authn/register_uses.h"

// Three nodes that agree by Dannan's own protocol, over the network and the time of its simulation.
namespace {

using lugh::Fault;
using lugh::Outcome;
using lugh::authn::RegisterUses;
using Slots = lugh::authn::Uses::Slots;
using dannan::test::sim::Cluster;

const std::string kFactor = "u1/totp/f1";
const std::string kCodes = "u1/recovery/f2";
constexpr std::chrono::seconds kDeadline{5};
// More of the world's events than any one operation takes.
constexpr std::uint64_t kSteps = 2'000'000;

class RegisterUsesTest : public ::testing::Test {
 protected:
  struct Node {
    Node(Cluster& cluster, std::size_t at, std::shared_ptr<dannan::status::LogSink> log)
        : registers(cluster.agreement(at), Cluster::space, cluster.time()), uses(std::move(log), registers) {}
    dannan::agree::Registers registers;
    RegisterUses uses;
  };

  RegisterUsesTest() {
    for (std::size_t i = 0; i < cluster.size(); ++i) nodes.push_back(std::make_unique<Node>(cluster, i, log));
  }

  template <typename T>
  Outcome<T> finished(const std::optional<Outcome<T>>& answer) {
    world.run_until([&] { return answer.has_value(); }, kSteps);
    return answer ? *answer : Outcome<T>::failure(Fault::failed, "no answer came");
  }

  std::shared_ptr<std::optional<Outcome<>>> begin_step(std::size_t node, std::uint64_t step, const std::string& factor = kFactor) {
    auto answer = std::make_shared<std::optional<Outcome<>>>();
    nodes[node]->uses.step_take(factor, step, kDeadline, world.io.get_executor(), [answer](Outcome<> got) { *answer = std::move(got); });
    return answer;
  }
  std::shared_ptr<std::optional<Outcome<Slots>>> begin_slot(std::size_t node, std::size_t slot, const std::string& factor = kCodes) {
    auto answer = std::make_shared<std::optional<Outcome<Slots>>>();
    nodes[node]->uses.slot_take(factor, slot, kDeadline, world.io.get_executor(), [answer](Outcome<Slots> got) { *answer = std::move(got); });
    return answer;
  }
  Outcome<> step(std::size_t node, std::uint64_t step, const std::string& factor = kFactor) { return finished(*begin_step(node, step, factor)); }
  Outcome<Slots> slot(std::size_t node, std::size_t slot, const std::string& factor = kCodes) { return finished(*begin_slot(node, slot, factor)); }
  Outcome<Slots> used(std::size_t node, const std::string& factor = kCodes) {
    std::optional<Outcome<Slots>> answer;
    nodes[node]->uses.slots_used(factor, kDeadline, world.io.get_executor(), [&](Outcome<Slots> got) { answer = std::move(got); });
    return finished(answer);
  }
  Outcome<> forget(std::size_t node, const std::string& factor) {
    std::optional<Outcome<>> answer;
    nodes[node]->uses.forget(factor, kDeadline, world.io.get_executor(), [&](Outcome<> got) { answer = std::move(got); });
    return finished(answer);
  }
  // Something else in the factor's register.
  bool spoil(const std::string& factor) {
    std::optional<dannan::agree::Outcome> answer;
    nodes[0]->registers.change(
        dannan::agree::Name(factor.begin(), factor.end()),
        [](const std::optional<dannan::agree::Bytes>&) {
          dannan::agree::Changed out;
          out.values = {dannan::agree::Bytes{1, 2, 3}};
          return out;
        },
        kDeadline, world.io.get_executor(), [&](dannan::agree::Outcome got) { answer = std::move(got); });
    world.run_until([&] { return answer.has_value(); }, kSteps);
    return answer && answer->committed;
  }
  void cut_off(std::size_t node) {
    for (std::size_t other = 0; other < cluster.size(); ++other) {
      if (other == node) continue;
      cluster.block(node, other);
      cluster.block(other, node);
    }
  }

  std::shared_ptr<dannan::test::RecordingSink> log = std::make_shared<dannan::test::RecordingSink>();
  dannan::test::sim::World world{86};
  Cluster cluster{world, 3, dannan::test::sim::NetworkFaults{}};
  std::vector<std::unique_ptr<Node>> nodes;
};

TEST_F(RegisterUsesTest, AStepIsTakenOnceWhicheverNodeIsAsked) {
  EXPECT_TRUE(step(0, 100).ok());
  EXPECT_EQ(step(0, 100).fault, Fault::refused);
  EXPECT_EQ(step(1, 100).fault, Fault::refused);
  EXPECT_EQ(step(2, 99).fault, Fault::refused);
  EXPECT_TRUE(step(2, 101).ok());
  EXPECT_EQ(step(0, 101).fault, Fault::refused);
}

TEST_F(RegisterUsesTest, EachFactorHasItsOwnSteps) {
  EXPECT_TRUE(step(0, 100).ok());
  EXPECT_TRUE(step(1, 100, "u2/totp/f1").ok());
}

TEST_F(RegisterUsesTest, OfTwoNodesOfferedOneStepAtOnceNoMoreThanOneTakesIt) {
  const auto first = begin_step(0, 100);
  const auto second = begin_step(1, 100);
  const auto one = finished(*first);
  const auto other = finished(*second);
  EXPECT_FALSE(one.ok() && other.ok());
  EXPECT_EQ(step(2, 100).fault, Fault::refused);
}

TEST_F(RegisterUsesTest, ASlotIsTakenOnceAndTheAnswerSaysWhichAreGone) {
  EXPECT_EQ(used(1).value, Slots{0});
  const auto first = slot(0, 0);
  ASSERT_TRUE(first.ok()) << first.message;
  EXPECT_EQ(first.value, Slots{0x0001});
  const auto last = slot(1, 15);
  ASSERT_TRUE(last.ok()) << last.message;
  EXPECT_EQ(last.value, Slots{0x8001});
  EXPECT_EQ(slot(2, 0).fault, Fault::refused);
  EXPECT_EQ(slot(2, 15).fault, Fault::refused);
  EXPECT_EQ(slot(2, 16).fault, Fault::invalid);
  const auto now = used(2);
  ASSERT_TRUE(now.ok()) << now.message;
  EXPECT_EQ(now.value, Slots{0x8001});
}

TEST_F(RegisterUsesTest, SlotsTakenAtOnceOnTwoNodesAreBothGone) {
  const auto first = begin_slot(0, 3);
  const auto second = begin_slot(1, 4);
  (void)finished(*first);
  (void)finished(*second);
  EXPECT_EQ(slot(2, 3).fault, Fault::refused);
  EXPECT_EQ(slot(2, 4).fault, Fault::refused);
}

TEST_F(RegisterUsesTest, ANodeCutOffFromTheOthersTakesNothing) {
  cut_off(0);
  EXPECT_EQ(step(0, 100).fault, Fault::unavailable);
  EXPECT_EQ(slot(0, 1).fault, Fault::unavailable);
  EXPECT_EQ(used(0).fault, Fault::unavailable);
  EXPECT_EQ(forget(0, kCodes).fault, Fault::unavailable);
  // The two that still have each other go on.
  EXPECT_TRUE(step(1, 100).ok());
  EXPECT_TRUE(slot(2, 1).ok());
  cluster.unblock_all();
  EXPECT_EQ(step(0, 100).fault, Fault::refused);
  EXPECT_EQ(slot(0, 1).fault, Fault::refused);
}

TEST_F(RegisterUsesTest, NothingIsLeftOfAFactorForgotten) {
  ASSERT_TRUE(slot(0, 2).ok());
  ASSERT_TRUE(forget(1, kCodes).ok());
  const auto left = used(2);
  ASSERT_TRUE(left.ok()) << left.message;
  EXPECT_EQ(left.value, Slots{0});
  // Nor is it a fault to forget what nothing was taken of.
  EXPECT_TRUE(forget(0, "u1/totp/never").ok());
}

TEST_F(RegisterUsesTest, ARegisterThatHoldsSomethingElseLetsNothingBeTaken) {
  ASSERT_TRUE(spoil(kFactor));
  ASSERT_TRUE(spoil(kCodes));
  EXPECT_EQ(step(1, 100).fault, Fault::failed);
  EXPECT_EQ(slot(1, 1).fault, Fault::failed);
  EXPECT_EQ(used(1).fault, Fault::failed);
}

}  // namespace
