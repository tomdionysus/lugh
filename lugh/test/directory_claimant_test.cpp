//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <boost/asio/io_context.hpp>
#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "lugh/apps/shared_app.h"
#include "lugh/core/passes.h"
#include "lugh/directory/claimant.h"
#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/test/fixtures/memory_decided.h"

// From TODO/2026-12-26-cluster-model.md, "Settling claims": every row of its table, the outcomes nobody heard, and a node that
// dies between two steps, which is the state it leaves put there by hand.

using lugh::apps::SharedApp;
using lugh::directory::Claim;
using lugh::directory::Claimant;
using lugh::directory::Claimed;
using lugh::directory::Holding;
using lugh::directory::PosixNumbers;
using lugh::directory::SharedGroup;
using lugh::directory::SharedUser;
using lugh::directory::Stamp;
using lugh::directory::user_key;

namespace {

const std::string kA = "aaaaaaaaaaaaaaaa";
const std::string kB = "bbbbbbbbbbbbbbbb";
const std::string kC = "cccccccccccccccc";
constexpr Stamp kMade = 1000;

}  // namespace

class ClaimantTest : public ::testing::Test {
 protected:
  void user_put(const std::string& id, const SharedUser& user) {
    space.commit({{user_key(id), {encode(user)}}});
    rig.shared.followed();
  }
  static SharedUser named(const std::string& name, const std::string& email = "") {
    return SharedUser::make({lugh::directory::Kind::person, name, email, "", "", "", std::nullopt}, kMade);
  }
  // Renamed, or with a claim written, as another node would have done it.
  template <typename Edit>
  void user_edit(const std::string& id, Edit edit) {
    auto now = user(id);
    const auto stamp = now.next_stamp(rig.wall.unix_us());
    edit(now, stamp);
    now.touch(stamp);
    user_put(id, now);
  }
  void rename(const std::string& id, const std::string& to) {
    user_edit(id, [&](SharedUser& now, Stamp stamp) { now.name.set(to, stamp); });
  }
  SharedUser user(const std::string& id) const { return lugh::directory::read_user(space.everything().at(user_key(id))).value(); }
  SharedGroup group(const std::string& id) const { return lugh::directory::read_group(space.everything().at(lugh::directory::group_key(id))).value(); }

  void app_put(const std::string& id, const SharedApp& app) {
    space.commit({{lugh::directory::app_key(id), {encode(app)}}});
    rig.shared.followed();
  }
  static SharedApp api(const std::string& prefix) {
    lugh::apps::App made;
    made.name = prefix;
    made.kind = lugh::apps::Kind::api;
    made.prefix = prefix;
    return SharedApp::make(made, kMade);
  }
  SharedApp app(const std::string& id) const { return lugh::apps::read_app(space.everything().at(lugh::directory::app_key(id))).value(); }

  lugh::Outcome<std::size_t> settle() {
    return wait_for<lugh::Outcome<std::size_t>>([&](lugh::Executor e, auto d) { claimant->settle(kTestDeadline, e, d); });
  }
  // One pass, and how many records it left.
  std::size_t left() {
    const auto pass = settle();
    EXPECT_TRUE(pass.ok()) << pass.message;
    return pass.value;
  }
  // The cluster's answer, given to some node before this one asked.
  void decide(const std::string& key, const std::string& to) {
    using Answer = lugh::directory::Decided::Answer;
    const auto answer = wait_for<Answer>([&](lugh::Executor e, auto d) { decided.change(key, std::nullopt, to, kTestDeadline, e, d); });
    ASSERT_EQ(answer.result, lugh::directory::Decided::Result::done);
  }
  // A claim of `id`, asked for by its change at `asked`.
  static std::string claim(const std::string& id, Stamp asked = kMade) { return id + "/" + std::to_string(asked); }
  // Whose the cluster says `key` is, or nothing.
  std::string holder(const std::string& key) const {
    const auto at = decided.at(key);
    return at ? at->substr(0, at->rfind('/')) : "";
  }
  std::size_t audited(const std::string& action) const {
    const auto all = rig.actions();
    return static_cast<std::size_t>(std::count(all.begin(), all.end(), action));
  }

  // One that gives POSIX numbers too, in place of the one there was.
  void numbers_from(PosixNumbers::Range users, PosixNumbers::Range groups) {
    claimant = std::make_shared<Claimant>(rig.logger, rig.changes, rig.shared.follower, decided, rig.wall,
                                          std::make_shared<PosixNumbers>(rig.logger, rig.changes, rig.shared.follower, decided, rig.wall, users, groups));
    passes = passes_run();
  }
  std::shared_ptr<lugh::Passes> passes_run() {
    return lugh::passes_over(claimant, io.get_executor(), [this](auto after, auto then) { alarms.push_back({after, std::move(then)}); });
  }

  // Wakes it, and returns once it rests or waits.
  void wake() {
    passes->wake();
    rest();
  }
  // Ends the wait that was set first.
  void ring() {
    ASSERT_FALSE(alarms.empty());
    const auto alarm = std::move(alarms.front());
    alarms.erase(alarms.begin());
    alarm.then();
    rest();
  }
  void rest() {
    io.restart();
    io.run();
  }

  struct Alarm {
    std::chrono::milliseconds after;
    std::function<void()> then;
  };
  std::vector<Alarm> alarms;
  boost::asio::io_context io;
  AuthnRig rig;
  MemorySpace& space = rig.shared.space;
  MemoryDecided decided;
  std::shared_ptr<Claimant> claimant = std::make_shared<Claimant>(rig.logger, rig.changes, rig.shared.follower, decided, rig.wall);
  std::shared_ptr<lugh::Passes> passes = passes_run();
};

TEST_F(ClaimantTest, WhatNobodyHasIsClaimedAndTheRecordSaysSo) {
  user_put(kA, named("alice", "alice@example.com"));
  space.commit({{lugh::directory::group_key(kB), {encode(SharedGroup::make("staff", "", std::nullopt, kMade))}}});

  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("user/alice"), kA);
  EXPECT_EQ(holder("email/alice@example.com"), kA);
  EXPECT_EQ(holder("group/staff"), kB);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kA).email.claim(), Claim::confirmed);
  EXPECT_EQ(group(kB).name.claim(), Claim::confirmed);

  // Nothing is asked again of what is settled.
  const auto asked = decided.changes();
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(decided.changes(), asked);
}

TEST_F(ClaimantTest, ConfirmingANameIsNobodysEdit) {
  user_put(kA, named("alice"));
  const auto before = version_of(user(kA));
  const auto entries = rig.actions();
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(version_of(user(kA)), before);
  EXPECT_EQ(rig.actions(), entries);
}

// Whichever the cluster heard first has the name, whatever order the records are read in.
TEST_F(ClaimantTest, TheFirstDecidedHasTheNameAndTheOtherIsKeptWithoutIt) {
  for (const auto& [first, second] : {std::pair(kA, kB), std::pair(kB, kA)}) {
    const auto name = "alice-" + first.substr(0, 1);
    user_put(kA, named(name));
    user_put(kB, named(name));
    decide("user/" + name, claim(first));
    const auto before = version_of(user(second));
    const auto lost = audited("user.name_lost");

    EXPECT_EQ(left(), 0u);
    EXPECT_EQ(user(first).name.claim(), Claim::confirmed);
    EXPECT_EQ(user(second).name.claim(), Claim::lost);
    EXPECT_EQ(user(second).name.value, name);
    EXPECT_EQ(decided.at("user/" + name), claim(first));
    // A loss is something its readers must see, and is audited once.
    EXPECT_NE(version_of(user(second)), before);
    EXPECT_EQ(left(), 0u);
    EXPECT_EQ(audited("user.name_lost"), lost + 1);
  }
}

TEST_F(ClaimantTest, ALostAddressAndALostGroupNameAreAuditedAsWhatTheyAre) {
  user_put(kA, named("alice", "one@example.com"));
  user_put(kB, named("bob", "one@example.com"));
  space.commit({{lugh::directory::group_key(kA), {encode(SharedGroup::make("staff", "", std::nullopt, kMade))}},
                {lugh::directory::group_key(kB), {encode(SharedGroup::make("staff", "", std::nullopt, kMade))}}});
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(audited("user.email_lost"), 1u);
  EXPECT_EQ(audited("group.name_lost"), 1u);
  EXPECT_EQ(audited("user.name_lost"), 0u);
}

TEST_F(ClaimantTest, WithoutAMajorityTheRecordWaitsUnchangedAndIsSettledAfter) {
  user_put(kA, named("alice"));
  const auto before = user(kA);
  decided.unreachable_set(true);
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kA), before);

  decided.unreachable_set(false);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
}

// The next pass finds the claim there, this record's own, or finds nothing and claims it.
TEST_F(ClaimantTest, AnOutcomeNobodyHeardIsSettledByTheNextPass) {
  for (const bool carried_out : {true, false}) {
    const std::string name = carried_out ? "made" : "unmade";
    user_put(kA, named(name));
    decided.lose_next(carried_out);
    EXPECT_EQ(left(), 1u);
    EXPECT_EQ(user(kA).name.claim(), Claim::unconfirmed);
    const auto there = decided.at("user/" + name);
    EXPECT_EQ(there.has_value(), carried_out);

    EXPECT_EQ(left(), 0u);
    EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
    EXPECT_EQ(holder("user/" + name), kA);
    if (carried_out) {
      EXPECT_EQ(decided.at("user/" + name), there);
    }
  }
}

TEST_F(ClaimantTest, AClaimWonByANodeThatDiedBeforeWritingItIsWritten) {
  user_put(kA, named("alice"));
  rig.shared.fail_commit_after(0);
  EXPECT_EQ(left(), 1u);
  const auto won = decided.at("user/alice");
  ASSERT_EQ(holder("user/alice"), kA);
  EXPECT_EQ(user(kA).name.claim(), Claim::unconfirmed);

  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(decided.at("user/alice"), won);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, TheNameOfARemovedRecordIsTakenOver) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  user_edit(kA, [](SharedUser& now, Stamp stamp) { now.remove(stamp); });
  user_put(kB, named("alice"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("user/alice"), kB);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, ARecordThatHasNotArrivedKeepsItsClaimAndTheOtherWaits) {
  user_put(kB, named("alice"));
  decide("user/alice", claim(kA));
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kB).name.claim(), Claim::unconfirmed);
  EXPECT_EQ(decided.at("user/alice"), claim(kA));

  user_put(kA, named("alice"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kB).name.claim(), Claim::lost);
}

TEST_F(ClaimantTest, ARenamedRecordTakesItsNewNameAndGivesUpTheOld) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "alison");
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("user/alison"), kA);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_FALSE(decided.at("user/alice"));
  EXPECT_TRUE(user(kA).name.kept().empty());

  user_put(kB, named("alice"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, TheOldNameIsKeptUntilTheNewOneIsWon) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "alison");
  // The change that asks for the new name is the one nobody can answer: were the old one removed all the same, it would be here.
  decided.lose_next(false);
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kA).name.claim(), Claim::unconfirmed);
  EXPECT_EQ(decided.at("user/alice"), claim(kA));
  EXPECT_EQ(user(kA).name.kept(), (std::vector<Holding>{{"alice", kMade}}));

  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_FALSE(decided.at("user/alice"));
}

// Draft 4g, 3.7: "A thing that takes a name back rewrites the claim with the later version, and the name is unconfirmed until that
// is decided".
TEST_F(ClaimantTest, ANameTakenBackIsClaimedAnew) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "alison");
  rename(kA, "alice");
  const auto asked = user(kA).name.at;
  ASSERT_GT(asked, kMade);
  EXPECT_EQ(user(kA).name.claim(), Claim::unconfirmed);
  decided.unreachable_set(true);
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kA).name.claim(), Claim::unconfirmed);

  decided.unreachable_set(false);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(decided.at("user/alice"), claim(kA, asked));
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_FALSE(decided.at("user/alison"));
}

// "so a node with an older copy can free only a name nobody was shown as confirmed". This node has heard that alice became alison, and
// not that she took her name back and had it confirmed.
TEST_F(ClaimantTest, ANodeWithAnOlderCopyFreesNothing) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "alison");
  auto back = user(kA);
  const auto asked = back.name.at + 1;
  back.name.set("alice", asked);
  back.name.hold(back.name.wanted(), asked);
  back.touch(asked);
  decided.put("user/alice", claim(kA, asked));

  user_put(kB, named("alice"));
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(decided.at("user/alice"), claim(kA, asked)) << "neither for another nor as a name given up";
  EXPECT_EQ(user(kB).name.claim(), Claim::unconfirmed);

  user_put(kA, merge(user(kA), back));
  EXPECT_EQ(user(kA).name.value, "alice");
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(decided.at("user/alice"), claim(kA, asked));
  EXPECT_EQ(user(kB).name.claim(), Claim::lost);
  EXPECT_FALSE(decided.at("user/alison"));
}

// Draft 4g, 3.7: "a rename that loses goes back to the name it had".
TEST_F(ClaimantTest, ARenameThatLosesGoesBackToTheNameItHad) {
  user_put(kA, named("alice"));
  user_put(kB, named("bob"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "bob");
  const auto version = lugh::directory::version_of(user(kA));
  // It asks for the name anew, as anybody who takes one back does.
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kA).name.value, "alice");
  EXPECT_EQ(holder("user/alice"), kA);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(holder("user/alice"), kA);
  EXPECT_EQ(holder("user/bob"), kB);
  EXPECT_NE(lugh::directory::version_of(user(kA)), version) << "whoever read the other name must read it again before editing";
  EXPECT_EQ(audited("user.name_lost"), 1u);
}

TEST_F(ClaimantTest, AnAddressThatIsLostGoesBackToTheOneBefore) {
  user_put(kA, named("alice", "alice@example.test"));
  user_put(kB, named("bob", "bob@example.test"));
  ASSERT_EQ(left(), 0u);
  user_edit(kA, [](SharedUser& now, Stamp stamp) { now.email.set("bob@example.test", stamp); });
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).email.value, "alice@example.test");
  EXPECT_EQ(user(kA).email.claim(), Claim::confirmed);
  EXPECT_EQ(audited("user.email_lost"), 1u);
}

// "except where another thing asks for the old name, which is then let go at once, and a rename that loses after that is kept under a
// marked name like any loser".
TEST_F(ClaimantTest, AnOldNameAnotherAsksForIsLetGoAtOnce) {
  user_put(kB, named("alice"));
  user_put(kC, named("bob"));
  ASSERT_EQ(left(), 0u);
  rename(kB, "bob");
  user_put(kA, named("alice"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(holder("user/alice"), kA);
  EXPECT_EQ(user(kB).name.value, "bob");
  EXPECT_EQ(user(kB).name.claim(), Claim::lost);
}

// The one renamed is met first, and loses, while another already asks for the name it had.
TEST_F(ClaimantTest, ALoserDoesNotGoBackToANameAnotherAsksFor) {
  user_put(kA, named("alice"));
  user_put(kB, named("bob"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "bob");
  user_put(kC, named("alice"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kA).name.value, "bob");
  EXPECT_EQ(user(kA).name.claim(), Claim::lost);
  EXPECT_EQ(user(kC).name.claim(), Claim::confirmed);
  EXPECT_EQ(holder("user/alice"), kC);
}

// The node that won it died before its record said so, and the record has another name since.
TEST_F(ClaimantTest, AClaimItsLiveRecordNeverHeardOfIsHandedOver) {
  user_put(kA, named("zoe"));
  user_put(kB, named("alice"));
  decide("user/alice", claim(kA, kMade - 1));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("user/alice"), kB);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
}

// Another node removed the claim and died before its record said so, and somebody else has the name since.
TEST_F(ClaimantTest, AClaimAlreadyRemovedIsOnlyCrossedOff) {
  user_put(kA, named("alison"));
  ASSERT_EQ(left(), 0u);
  user_edit(kA, [](SharedUser& now, Stamp stamp) { now.name.hold({"alice", kMade - 1}, stamp); });
  ASSERT_FALSE(user(kA).name.is_settled());
  user_put(kB, named("alice"));
  decide("user/alice", claim(kB));
  EXPECT_EQ(left(), 0u);
  EXPECT_TRUE(user(kA).name.is_settled());
  EXPECT_EQ(decided.at("user/alice"), claim(kB));
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, AnOldClaimWhoseRemovalNobodyHeardOfIsNotCrossedOff) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  rename(kA, "alison");
  decided.before_change = [&](const std::string& key) {
    if (key == "user/alice") decided.lose_next(false);
  };
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kA).name.outgrown().size(), 1u);
  EXPECT_EQ(holder("user/alice"), kA);

  decided.before_change = nullptr;
  EXPECT_EQ(left(), 0u);
  EXPECT_FALSE(decided.at("user/alice"));
}

// A node that had not heard of the renaming made it again after it was removed.
TEST_F(ClaimantTest, AClaimGivenUpAndStillStandingIsReplacedByALaterOne) {
  auto alice = named("alice");
  alice.name.hold({"alice", kMade - 1}, kMade);
  alice.name.give_up({"alice", kMade - 1}, kMade);
  user_put(kA, alice);
  decide("user/alice", claim(kA, kMade - 1));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(decided.at("user/alice"), claim(kA));
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, AClaimAnotherRecordGaveUpAndLeftStandingIsTakenOver) {
  auto alison = named("alison");
  alison.name.hold({"alice", kMade - 1}, kMade);
  alison.name.give_up({"alice", kMade - 1}, kMade);
  user_put(kA, alison);
  user_put(kB, named("alice"));
  decide("user/alice", claim(kA, kMade - 1));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("user/alice"), kB);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, AClaimWonWhileTheRecordWasRenamedIsRememberedAndGivenUp) {
  user_put(kA, named("alice"));
  auto renamed = user(kA);
  renamed.name.set("alison", kMade + 1);
  renamed.touch(kMade + 1);
  space.before_commit = [&] { space.commit({{user_key(kA), {encode(renamed)}}}); };
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kA).name.value, "alison");
  EXPECT_EQ(holder("user/alice"), kA);

  std::size_t passes = 0;
  while (left() != 0 && passes < 5) ++passes;
  EXPECT_LT(passes, 5u);
  EXPECT_FALSE(decided.at("user/alice"));
  EXPECT_EQ(holder("user/alison"), kA);
}

TEST_F(ClaimantTest, AnApisPrefixIsClaimedAndTheOtherThatWantedItHasLost) {
  app_put("app_1", api("toms"));
  app_put("app_2", api("toms"));
  decide("prefix/toms", claim("app_2"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(app("app_2").prefix.claim(), Claim::confirmed);
  EXPECT_EQ(app("app_1").prefix.claim(), Claim::lost);
  EXPECT_EQ(audited("app.prefix_lost"), 1u);
  EXPECT_EQ(decided.at("prefix/toms"), claim("app_2"));
}

// Nothing is taken from anybody on the strength of a claim that cannot be read.
TEST_F(ClaimantTest, AClaimThisNodeCannotReadIsLeftAlone) {
  user_put(kA, named("alice"));
  for (const auto& text : {kB, kB + "/", kB + "/m1", kB + "/1000 "}) {
    decided.put("user/alice", text);
    EXPECT_EQ(left(), 1u) << text;
    EXPECT_EQ(decided.at("user/alice"), text);
    EXPECT_EQ(user(kA).name.claim(), Claim::unconfirmed) << text;
  }
}

// Where a removed person's name is taken over, a removed api's prefix is not: grants made for it may still be about.
TEST_F(ClaimantTest, ThePrefixOfARemovedApiIsNeverGivenAgain) {
  app_put("app_1", api("toms"));
  ASSERT_EQ(left(), 0u);
  auto removed = app("app_1");
  removed.remove(kMade + 1);
  app_put("app_1", removed);
  app_put("app_2", api("toms"));
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("prefix/toms"), "app_1");
  EXPECT_EQ(app("app_1").prefix.claim(), Claim::confirmed);
  EXPECT_EQ(app("app_2").prefix.claim(), Claim::lost);
}

TEST_F(ClaimantTest, AnApiRemovedBeforeItsPrefixWasDecidedIsSettledAllTheSame) {
  auto removed = api("toms");
  removed.remove(kMade + 1);
  app_put("app_1", removed);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(holder("prefix/toms"), "app_1");
  EXPECT_TRUE(app("app_1").is_removed());
  EXPECT_EQ(app("app_1").prefix.claim(), Claim::confirmed);
}

// The answer was about a name the record no longer wants, so it is no loss.
TEST_F(ClaimantTest, ALossIsNotWrittenOnARecordThatWantsAnotherNameNow) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);
  user_put(kB, named("alice"));
  auto renamed = user(kB);
  renamed.name.set("bob", kMade + 1);
  renamed.touch(kMade + 1);
  space.before_commit = [&] { space.commit({{user_key(kB), {encode(renamed)}}}); };
  EXPECT_EQ(left(), 1u);
  EXPECT_EQ(user(kB).name.claim(), Claim::unconfirmed);
  EXPECT_EQ(audited("user.name_lost"), 0u);
  EXPECT_EQ(left(), 0u);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
}

TEST_F(ClaimantTest, ADirectoryThatCannotBeReadIsNotOneWithNothingLeft) {
  user_put(kA, named("alice"));
  rig.shared.spoil();
  EXPECT_FALSE(settle().ok());
  rig.shared.mend();
  EXPECT_EQ(left(), 0u);
}

// The loop. The follower's news is not wired here, so only a test wakes it.

TEST_F(ClaimantTest, WokenItSettlesWhatThereIsAndRests) {
  user_put(kA, named("alice"));
  wake();
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, WhatIsLeftIsTriedAgainAtLongerAndLongerWaits) {
  user_put(kA, named("alice"));
  decided.unreachable_set(true);
  wake();
  for (const int seconds : {1, 2, 4, 8, 16, 30, 30}) {
    ASSERT_EQ(alarms.size(), 1u);
    EXPECT_EQ(alarms.front().after, std::chrono::seconds(seconds));
    ring();
  }

  decided.unreachable_set(false);
  ring();
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, NewsIsActedOnAtOnceAndTheWaitItCutShortIsForgotten) {
  user_put(kA, named("alice"));
  decided.unreachable_set(true);
  wake();
  ring();
  ASSERT_EQ(alarms.size(), 1u);
  ASSERT_EQ(alarms.front().after, std::chrono::seconds(2));

  auto asked = decided.changes();
  wake();
  EXPECT_GT(decided.changes(), asked);
  ASSERT_EQ(alarms.size(), 2u);
  EXPECT_EQ(alarms.back().after, std::chrono::seconds(1));

  asked = decided.changes();
  ring();
  EXPECT_EQ(decided.changes(), asked);
  ring();
  EXPECT_GT(decided.changes(), asked);
}

TEST_F(ClaimantTest, NewsDuringAPassIsNotLeftForTheNextWait) {
  user_put(kA, named("alice"));
  space.before_commit = [&] {
    space.commit({{user_key(kB), {encode(named("bob"))}}});
    passes->wake();
  };
  wake();
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, ADirectoryThatCannotBeReadIsTriedAgain) {
  user_put(kA, named("alice"));
  rig.shared.spoil();
  wake();
  EXPECT_EQ(alarms.size(), 1u);
  rig.shared.mend();
  ring();
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
}

// "Numbers": the same pass, after the names, on the same wait and the same news.

TEST_F(ClaimantTest, WhoeverIsNewHasTheirNameAndTheirNumberInOnePass) {
  numbers_from({1000, 1999}, {5000, 5999});
  user_put(kA, named("alice"));
  space.commit({{lugh::directory::group_key(kB), {encode(SharedGroup::make("staff", "", std::nullopt, kMade))}}});
  wake();
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kA).posix_number.value, 1000u);
  EXPECT_EQ(group(kB).posix_number.value, 5000u);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, ANumberNotDecidedIsTriedAgainThoughEveryNameIsSettled) {
  user_put(kA, named("alice"));
  ASSERT_EQ(left(), 0u);

  numbers_from({1000, 1999}, {5000, 5999});
  decided.unreachable_set(true);
  EXPECT_EQ(left(), 1u);
  wake();
  ASSERT_EQ(alarms.size(), 1u);

  decided.unreachable_set(false);
  ring();
  EXPECT_EQ(user(kA).posix_number.value, 1000u);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, ARangeUsedUpIsNotWaitedFor) {
  numbers_from({1000, 1000}, {5000, 5999});
  user_put(kA, named("alice"));
  user_put(kB, named("bob"));
  wake();
  EXPECT_TRUE(user(kA).posix_number.value.has_value() != user(kB).posix_number.value.has_value());
  EXPECT_EQ(user(kA).name.claim(), Claim::confirmed);
  EXPECT_EQ(user(kB).name.claim(), Claim::confirmed);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, WithoutRangesNobodyIsNumbered) {
  user_put(kA, named("alice"));
  wake();
  EXPECT_FALSE(user(kA).posix_number.value.has_value());
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, StoppedItBeginsNothingMore) {
  user_put(kA, named("alice"));
  decided.unreachable_set(true);
  wake();
  ASSERT_EQ(alarms.size(), 1u);
  const auto asked = decided.changes();
  passes->stop();
  ring();
  wake();
  EXPECT_EQ(decided.changes(), asked);
  EXPECT_TRUE(alarms.empty());
}

TEST_F(ClaimantTest, StoppedDuringAPassItBeginsNoOther) {
  user_put(kA, named("alice"));
  space.before_commit = [&] {
    space.commit({{user_key(kB), {encode(named("bob"))}}});
    passes->wake();
    passes->stop();
  };
  wake();
  EXPECT_EQ(user(kB).name.claim(), Claim::unconfirmed);
  EXPECT_TRUE(alarms.empty());
}
