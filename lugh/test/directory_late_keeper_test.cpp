//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <string>

#include "lugh/directory/image.h"
#include "lugh/directory/late_keeper.h"
#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/test/fixtures/memory_late.h"

// From TODO/2026-12-26-cluster-model.md, "Late data": every row of its table, for each thing the cluster can know of a write.

using lugh::directory::LateData;
using lugh::directory::LateKeeper;
using Standing = LateData::Standing;
using Why = LateData::Why;

namespace {

const std::string kSpace = "scope";
const std::string kMember = lugh::directory::membership_key("staff", "alice", "1");

// One key of each kind that is not a membership.
std::vector<std::string> records() {
  using namespace lugh::directory;
  return {user_key("alice"), group_key("staff"), app_key("web"), grant_key("staff"), group_policy_key("staff"), consent_key("alice", "web")};
}

}  // namespace

class LateKeeperTest : public ::testing::Test {
 protected:
  // One pass, and how many batches it left.
  std::size_t left() {
    const auto pass = wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor e, auto d) { keeper->settle(kTestDeadline, e, d); });
    EXPECT_TRUE(pass.ok()) << pass.message;
    return pass.value;
  }
  // The entries about memberships left out.
  std::vector<lugh::audit::Event> left_out() const {
    std::vector<lugh::audit::Event> out;
    for (const auto& entry : audit_entries(rig.audit, 1, 100000)) {
      if (entry.event.action == "group.member.left_out") out.push_back(entry.event);
    }
    return out;
  }

  AuthnRig rig;
  MemoryLate late;
  std::shared_ptr<LateKeeper> keeper = std::make_shared<LateKeeper>(rig.logger, rig.audit, late, kSpace);
};

TEST_F(LateKeeperTest, EveryRecordIsKeptBelowTheFrontierToo) {
  for (const auto why : {Why::below_frontier, Why::brought, Why::options_differ}) {
    for (const auto standing : {Standing::unseen, Standing::below_frontier}) {
      MemoryLate fresh;
      std::map<std::string, MemoryLate::Brought> brought;
      std::map<std::string, bool> wanted;
      for (const auto& key : records()) {
        brought[key] = {standing, false};
        wanted[key] = false;
      }
      fresh.bring(why, kSpace, brought);
      keeper = std::make_shared<LateKeeper>(rig.logger, rig.audit, fresh, kSpace);
      EXPECT_EQ(left(), 0u);
      EXPECT_EQ(fresh.kept(), wanted);
      EXPECT_TRUE(fresh.pending().empty());
      keeper.reset();
    }
  }
  EXPECT_TRUE(left_out().empty());
}

TEST_F(LateKeeperTest, AMembershipThatMayHaveBeenTakenAwayIsLeftOutAndAudited) {
  late.bring(Why::below_frontier, kSpace, {{kMember, {Standing::below_frontier, false}}, {lugh::directory::user_key("alice"), {Standing::unseen, false}}});
  EXPECT_EQ(left(), 0u);
  EXPECT_FALSE(late.kept().contains(kMember));
  EXPECT_TRUE(late.kept().contains(lugh::directory::user_key("alice")));
  EXPECT_TRUE(late.pending().empty());

  const auto told = left_out();
  ASSERT_EQ(told.size(), 1u);
  EXPECT_EQ(told[0].actor, "system");
  EXPECT_EQ(told[0].subject, "staff");
  EXPECT_NE(told[0].detail.find("user alice"), std::string::npos) << told[0].detail;
}

TEST_F(LateKeeperTest, AMembershipTheClusterNeverSawIsKept) {
  late.bring(Why::brought, kSpace, {{kMember, {Standing::unseen, false}}});
  EXPECT_EQ(left(), 0u);
  EXPECT_TRUE(late.kept().contains(kMember));
  EXPECT_TRUE(left_out().empty());
}

TEST_F(LateKeeperTest, TheRemovalOfAMembershipIsKeptBelowTheFrontierToo) {
  late.bring(Why::below_frontier, kSpace, {{kMember, {Standing::below_frontier, true}}});
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(late.kept(), (std::map<std::string, bool>{{kMember, true}}));
  EXPECT_TRUE(left_out().empty());
}

// Known to have been taken away, so there is nothing for an administrator to look into.
TEST_F(LateKeeperTest, ARemovalTheClusterSawStands) {
  late.bring(Why::brought, kSpace, {{kMember, {Standing::seen_and_removed, false}}});
  EXPECT_EQ(left(), 0u);
  EXPECT_TRUE(late.kept().empty());
  EXPECT_TRUE(late.pending().empty());
  EXPECT_TRUE(left_out().empty());
}

TEST_F(LateKeeperTest, ABatchOfManyPagesIsKeptWhole) {
  std::map<std::string, MemoryLate::Brought> brought;
  for (int i = 0; i < 1000; ++i) brought[lugh::directory::user_key("u" + std::to_string(i))] = {Standing::below_frontier, false};
  late.bring(Why::below_frontier, kSpace, brought);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(late.kept().size(), brought.size());
}

// A step that fails leaves the batch whole, and the next pass finishes it; the other batches do not wait for it.
TEST_F(LateKeeperTest, ABatchIsTakenOnlyWhenAllOfItIsDealtWith) {
  const auto alice = lugh::directory::user_key("alice");
  const auto bob = lugh::directory::user_key("bob");
  for (const std::string step : {std::string("keys"), alice, std::string("taken")}) {
    const auto first = late.bring(Why::brought, kSpace, {{alice, {Standing::unseen, false}}});
    late.bring(Why::brought, kSpace, {{bob, {Standing::unseen, false}}});
    late.fail_next(step);
    EXPECT_EQ(left(), 1u) << step;
    ASSERT_EQ(late.pending().size(), 1u) << step;
    EXPECT_EQ(late.pending()[0].token, first) << step;
    EXPECT_TRUE(late.kept().contains(bob)) << step;

    EXPECT_EQ(left(), 0u) << step;
    EXPECT_TRUE(late.pending().empty()) << step;
    EXPECT_TRUE(late.kept().contains(alice)) << step;
  }
}

// Nothing is said to have been left out of a batch whose keys are not all dealt with.
TEST_F(LateKeeperTest, WhatIsLeftOutIsAuditedOnceTheRestIsKept) {
  const auto alice = lugh::directory::user_key("alice");
  late.bring(Why::below_frontier, kSpace, {{kMember, {Standing::below_frontier, false}}, {alice, {Standing::unseen, false}}});
  late.fail_next(alice);
  EXPECT_EQ(left(), 1u);
  EXPECT_TRUE(left_out().empty());
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(left_out().size(), 1u);
}

// An operator's to answer: it is not taken, not waited for, and said once.
TEST_F(LateKeeperTest, WhatThereIsNoRuleForIsLeftForTheOperator) {
  late.bring(Why::no_entry, "", {});
  late.bring(Why::after_end, kSpace, {{lugh::directory::user_key("alice"), {Standing::unseen, false}}});
  late.bring(Why::brought, "another", {{kMember, {Standing::unseen, false}}});
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(late.pending().size(), 3u);
  EXPECT_TRUE(late.kept().empty());
  EXPECT_EQ(rig.logger->count(dannan::status::LogLevel::warn, "waits for an operator"), 3u);
}
