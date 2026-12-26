//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "dagda/heads/messages.h"
#include "dagda/test/fixtures/cluster.h"
#include "lugh/apps/apps.h"
#include "lugh/apps/shared_app.h"
#include "lugh/authn/policy.h"
#include "lugh/directory/directory.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/readiness.h"
#include "lugh/directory/register_space.h"
#include "lugh/scopes/grants.h"
#include "lugh/test/fixtures/authn_rig.h"
#include "lugh/test/fixtures/held_space.h"

// One directory on three nodes (TODO/2026-12-24-p83-directory.md, "The records" and "What must be unique"): what one node changes the
// others read, what two change apart is merged alike on all, and what a node cut off from the others makes reaches them.
using namespace lugh::directory;
using lugh::Fault;
using lugh::Outcome;
using namespace std::chrono_literals;

namespace {

constexpr lugh::Deadline kDeadline = 10s;
constexpr const char* kSpace = RegisterSpace::kName;

// Three nodes that know each other, none of which has opened the space.
class ThreeNodes : public ::testing::Test {
 protected:
  // What a node last said of itself.
  struct Said {
    std::mutex mutex;
    Standing standing;
  };
  // What Lugh runs on one node. Made anew each time the node starts, but for its own store.
  struct Member {
    std::unique_ptr<RegisterSpace> space;
    std::unique_ptr<HeldSpace> asked;
    std::shared_ptr<Follower> follower;
    std::shared_ptr<Said> said;
    std::shared_ptr<Watchkeeper> watchkeeper;
    std::shared_ptr<MemoryStore> store = std::make_shared<MemoryStore>(all_tables());
    std::shared_ptr<lugh::audit::AuditLog> audit;
    std::shared_ptr<Directory> directory;
    std::shared_ptr<lugh::authn::Policies> policies;
    std::shared_ptr<lugh::apps::Apps> apps;
    std::shared_ptr<lugh::scopes::Grants> grants;
  };

  void SetUp() override {
    for (const auto* name : {"a", "b", "c"}) {
      dagda::test::ClusterNodeOptions options;
      options.maintenance.automatic = true;
      options.maintenance.interval = 25ms;
      options.maintenance.gc_interval = std::chrono::hours(1);
      cluster.add(name, options);
    }
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
  }
  void TearDown() override {
    for (std::size_t node = 0; node < members.size(); ++node) cluster[node].interpose({});
    for (std::size_t node = 0; node < members.size(); ++node) stop(node);
  }

  void start(std::size_t node) {
    cluster[node].start();
    serve(node);
  }
  void stop(std::size_t node) {
    auto& member = members[node];
    if (!member.directory) return;
    member.asked->release();
    // Whatever is under way still uses the node, and holds what it was asked of.
    member.grants.reset();
    member.apps.reset();
    member.policies.reset();
    EXPECT_TRUE(dagda::test::wait_until([&] { return member.directory.use_count() == 1; }));
    member.directory.reset();
    member.watchkeeper->stop();
    member.follower->stop();
    member.watchkeeper.reset();
    EXPECT_TRUE(dagda::test::wait_until([&] { return member.follower.use_count() == 1; }));
    member.follower.reset();
    member.asked.reset();
    member.space.reset();
    cluster[node].stop();
  }
  // `first` on a and `second` on b, later by the clock, neither having seen the other's; then all three together again.
  void apart(const std::function<void(Directory&)>& first, const std::function<void(Directory&)>& second) {
    stop(1);
    stop(2);
    first(*members[0].directory);
    stop(0);
    wall.advance(1s);
    start(1);
    second(*members[1].directory);
    start(0);
    start(2);
    meet();
  }
  // Until all three hold one head, and each one's view has it: what they then say is what they made of both.
  void meet() {
    EXPECT_TRUE(dagda::test::wait_until([&] {
      std::vector<Head> heads;
      for (auto& member : members) {
        const auto newest = wait<Head>([&](auto executor, auto done) { member.space->newest(kDeadline, executor, done); });
        if (!newest.ok()) return false;
        heads.push_back(newest.value);
      }
      return heads[0] == heads[1] && heads[1] == heads[2];
    })) << "the three never came to one head";
    for (auto& member : members) {
      const auto seen = wait<Follower::View>([&](auto executor, auto done) { member.follower->covered(kDeadline, executor, done); });
      EXPECT_TRUE(seen.ok()) << seen.message;
    }
  }

  template <typename T, typename Ask>
  std::future<Outcome<T>> asked(Ask&& ask) {
    auto promise = std::make_shared<std::promise<Outcome<T>>>();
    auto future = promise->get_future();
    ask(cluster.io().context.get_executor(), [promise](Outcome<T> outcome) { promise->set_value(std::move(outcome)); });
    return future;
  }
  template <typename T>
  static Outcome<T> answer(std::future<Outcome<T>> future) {
    if (future.wait_for(30s) != std::future_status::ready) return Outcome<T>::failure(Fault::timed_out, "never answered");
    return future.get();
  }
  template <typename T, typename Ask>
  Outcome<T> wait(Ask&& ask) {
    return answer(asked<T>(std::forward<Ask>(ask)));
  }
  std::future<Outcome<>> genesis(std::size_t node, lugh::Deadline deadline = kDeadline) {
    return asked<lugh::Nothing>([&](auto executor, auto done) { members[node].directory->begin(admin, kFounders, deadline, executor, done); });
  }
  Outcome<User> create(Directory& directory, const std::string& name) {
    return wait<User>(
        [&](auto executor, auto done) { directory.create_user(admin, {Kind::person, name, name + "@example.com", name, "", ""}, kDeadline, executor, done); });
  }
  Outcome<User> update(Directory& directory, const std::string& id, const UserChange& change) {
    return wait<User>([&](auto executor, auto done) { directory.update_user(admin, id, change, std::nullopt, kDeadline, executor, done); });
  }
  Outcome<User> disable(Directory& directory, const std::string& id, bool disabled) {
    return wait<User>([&](auto executor, auto done) { directory.disable_user(admin, id, disabled, std::nullopt, kDeadline, executor, done); });
  }
  Outcome<std::optional<User>> by_name(Directory& directory, const std::string& name) {
    return wait<std::optional<User>>([&](auto executor, auto done) { directory.user_by_name(name, kDeadline, executor, done); });
  }
  // Nothing for one that is not there, and while the node cannot say.
  std::optional<User> user(Directory& directory, const std::string& id) {
    const auto found = wait<std::optional<User>>([&](auto executor, auto done) { directory.user(id, kDeadline, executor, done); });
    return found.ok() ? found.value : std::nullopt;
  }
  // The founders' group's scopes.
  Outcome<lugh::scopes::Granted> scopes_set(Member& member, std::vector<std::string> scopes) {
    return wait<lugh::scopes::Granted>(
        [&](auto executor, auto done) { member.grants->group_set(admin, kFounders.group_id, std::move(scopes), std::nullopt, kDeadline, executor, done); });
  }
  Outcome<lugh::scopes::Granted> scopes_of(Member& member) {
    return wait<lugh::scopes::Granted>([&](auto executor, auto done) { member.grants->group(kFounders.group_id, kDeadline, executor, done); });
  }
  Outcome<> level_set(Member& member, lugh::authn::Assurance level) {
    return wait<lugh::Nothing>([&](auto executor, auto done) { member.policies->global_set(admin, level, kDeadline, executor, done); });
  }
  Outcome<lugh::authn::Assurance> level_of(Member& member) {
    return wait<lugh::authn::Assurance>([&](auto executor, auto done) { member.policies->global(kDeadline, executor, done); });
  }
  Outcome<lugh::apps::Apps::Made> registered(Member& member, lugh::apps::App draft) {
    return wait<lugh::apps::Apps::Made>([&](auto executor, auto done) { member.apps->create(admin, std::move(draft), kDeadline, executor, done); });
  }
  Outcome<lugh::apps::App> replaced(Member& member, lugh::apps::App changed) {
    return wait<lugh::apps::App>([&](auto executor, auto done) { member.apps->replace(admin, std::move(changed), std::nullopt, kDeadline, executor, done); });
  }
  // Nothing for one that is not there, and while the node cannot say.
  std::optional<lugh::apps::App> app(Member& member, const std::string& id) {
    const auto found = wait<std::optional<lugh::apps::App>>([&](auto executor, auto done) { member.apps->app(id, kDeadline, executor, done); });
    return found.ok() ? found.value : std::nullopt;
  }
  Standing standing(std::size_t node) {
    const std::lock_guard lock(members[node].said->mutex);
    return members[node].said->standing;
  }

  // Every node comes to answer `holds`.
  void everywhere(const std::string& what, const std::function<bool(Directory&)>& holds) {
    on_every(what, [&](Member& member) { return holds(*member.directory); });
  }
  void on_every(const std::string& what, const std::function<bool(Member&)>& holds) {
    for (std::size_t node = 0; node < members.size(); ++node)
      EXPECT_TRUE(dagda::test::wait_until([&] { return holds(members[node]); })) << what << ", on node " << node;
  }
  // Someone every node knows.
  std::string known(const std::string& name) {
    const auto made = create(*members[0].directory, name);
    EXPECT_TRUE(made.ok()) << made.message;
    everywhere(name, [&](Directory& directory) { return user(directory, made.value.id).has_value(); });
    wall.advance(1s);
    return made.value.id;
  }

  // Opens the space on a node and runs a directory on it. Held, the node asks its space nothing that would found it.
  void serve(std::size_t node, bool held = false) {
    const auto opened = cluster[node].api().registers().open(kSpace, RegisterSpace::options(), kDeadline);
    ASSERT_TRUE(opened.opened) << opened.why;
    auto& member = members[node];
    member.space = std::make_unique<RegisterSpace>(cluster[node].api(), opened.space);
    member.asked = std::make_unique<HeldSpace>(*member.space, held);
    member.follower = std::make_shared<Follower>(logger, *member.asked, cluster.io().context.get_executor(),
                                                 [this](std::chrono::milliseconds delay, std::function<void()> then) {
                                                   later(delay, std::move(then));
                                                   return [] {};
                                                 });
    member.audit = audit_open(logger, member.store, wall).value;
    const auto changes = std::make_shared<Changes>(logger, *member.asked, member.follower, member.audit);
    member.directory = std::make_shared<Directory>(logger, changes, member.follower, wall, password_ports().entropy);
    member.policies = std::make_shared<lugh::authn::Policies>(changes, member.follower, wall);
    member.apps = std::make_shared<lugh::apps::Apps>(changes, member.follower, wall, test_pool(), password_ports(), lugh::apps::Apps::Settings{});
    member.grants = std::make_shared<lugh::scopes::Grants>(changes, member.follower, wall);
    member.said = std::make_shared<Said>();
    member.watchkeeper = std::make_shared<Watchkeeper>(cluster[node].api(), opened.space, member.follower, boost::asio::make_strand(cluster.io().context),
                                                       [said = member.said](Standing standing) {
                                                         const std::lock_guard lock(said->mutex);
                                                         said->standing = std::move(standing);
                                                       });
    member.watchkeeper->start();
    member.follower->start();
  }

  const Founders kFounders{"root-id", "root", "Root", "administrators-id", "administrators", "", {"lugh:directory.read"}};
  // Before the cluster, whose nodes ask it.
  std::atomic<bool> apart_still = true;
  const lugh::audit::Actor admin{"admin", "192.0.2.10"};
  std::shared_ptr<RecordingSink> logger = std::make_shared<RecordingSink>();
  dannan::test::SteppedWall wall{1792281600000ull};
  dagda::test::Cluster cluster;
  std::array<Member, 3> members;

 private:
  // Real time, as the cluster's is: a node that starts may have to try its first load again.
  void later(std::chrono::milliseconds delay, std::function<void()> then) {
    auto timer = std::make_shared<boost::asio::steady_timer>(cluster.io().context, delay);
    timer->async_wait([timer, then = std::move(then)](const boost::system::error_code&) { then(); });
  }
};

// With a directory that has been begun, which every node reads.
class DirectoryThreeNodes : public ThreeNodes {
 protected:
  void SetUp() override {
    ThreeNodes::SetUp();
    if (HasFatalFailure()) return;
    for (std::size_t node = 0; node < members.size(); ++node) serve(node);
    // Any of the three may found the space, and more than one at once. These cases are of what comes after: DirectoryFounding has
    // the founding itself.
    meet();
    const auto begun = answer(genesis(0));
    ASSERT_TRUE(begun.ok()) << begun.message;
    everywhere("the genesis", [&](Directory& directory) { return user(directory, "root-id").has_value(); });
  }
};

// Genesis against the founding of the space it is written to (the design, "Genesis"), in each order the two can come. What another
// node has done by the time genesis asks is forced, never timed.
class DirectoryFounding : public ThreeNodes {
 protected:
  // Longer than what the others do while it is held.
  static constexpr lugh::Deadline kHeldDeadline = 25s;

  // No node answers another about its spaces' heads, or takes one from it, until together().
  void keep_apart() {
    for (std::size_t node = 0; node < members.size(); ++node)
      cluster[node].interpose(
          [this](dannan::net::MessageType type, const dannan::membership::NodeRecord&, const dannan::net::Message&) -> std::optional<dannan::net::Handled> {
            static const dagda::heads::message::Numbers numbers;
            if (!apart_still) return std::nullopt;
            if (type == numbers.notice) return dannan::net::Handled::processed();
            for (const auto heads : {numbers.put_history_entry, numbers.put_commit, numbers.accept_commit, numbers.get_history_entry, numbers.has_history_entry,
                                     numbers.get_heads, numbers.get_history_record, numbers.get_committed, numbers.get_current})
              if (type == heads) return dannan::net::Handled::failed(503, "kept_apart", "kept apart by the test");
            return std::nullopt;
          });
  }
  void together() { apart_still = false; }

  // The head a node founds the space with, or finds it founded at.
  Head founded(std::size_t node) {
    const auto newest = wait<Head>([&](auto executor, auto done) { members[node].space->newest(kDeadline, executor, done); });
    EXPECT_TRUE(newest.ok()) << "node " << node << ": " << newest.message;
    EXPECT_GT(newest.value.generation, 1u) << "node " << node;
    return newest.value;
  }

  // Genesis was made, or refused with nothing written and made by asking once more; then there is one of it on every node, and no
  // node makes another.
  void one_genesis(Outcome<> first) {
    if (!first.ok()) {
      EXPECT_EQ(first.fault, Fault::unavailable) << first.message;
      meet();
      const auto again = answer(genesis(0));
      ASSERT_TRUE(again.ok()) << "first: " << first.message << "; again: " << again.message;
    }
    everywhere("the genesis", [&](Directory& directory) { return user(directory, "root-id").has_value(); });
    meet();
    for (std::size_t node = 0; node < members.size(); ++node) {
      EXPECT_EQ(answer(genesis(node)).fault, Fault::refused) << "a second genesis, on node " << node;
      const auto view = members[node].follower->current();
      ASSERT_TRUE(view.ok()) << view.message;
      EXPECT_TRUE(view.value->has_begun()) << "node " << node;
      EXPECT_EQ(view.value->users().size(), 1u) << "node " << node;
      EXPECT_EQ(view.value->groups().size(), 1u) << "node " << node;
      EXPECT_EQ(view.value->memberships().size(), 1u) << "node " << node;
      EXPECT_TRUE(view.value->unsettled().empty()) << "node " << node;
    }
  }
};

}  // namespace

TEST_F(DirectoryThreeNodes, WhatOneNodeChangesTheOthersRead) {
  const auto id = known("alice");
  UserChange change;
  change.display_name = "Alice Liddell";
  ASSERT_TRUE(update(*members[1].directory, id, change).ok());
  everywhere("the new display name", [&](Directory& directory) {
    const auto now = user(directory, id);
    return now && now->display_name == "Alice Liddell";
  });
  ASSERT_TRUE(create(*members[1].directory, "bob").ok());
  everywhere("bob", [&](Directory& directory) {
    const auto bob = by_name(directory, "bob");
    return bob.ok() && bob.value;
  });
  EXPECT_EQ(create(*members[2].directory, "bob").fault, Fault::duplicate);
}

TEST_F(DirectoryThreeNodes, ANodeThatWasAwayHasWhatItMissed) {
  const auto id = known("alice");
  stop(2);
  ASSERT_TRUE(disable(*members[0].directory, id, true).ok());
  ASSERT_TRUE(create(*members[1].directory, "bob").ok());
  start(2);
  everywhere("alice disabled and bob made", [&](Directory& directory) {
    const auto alice = user(directory, id);
    const auto bob = by_name(directory, "bob");
    return alice && alice->disabled && bob.ok() && bob.value;
  });
}

// Restarted while the others are away, it has all it had, and serves from it: that it is alone is no reason not to.
TEST_F(DirectoryThreeNodes, ANodeAloneServesAndIsWholeOnceItHasHeardFromMostOfTheOthers) {
  for (std::size_t node = 0; node < members.size(); ++node) stop(node);
  start(0);
  EXPECT_TRUE(dagda::test::wait_until([&] { return user(*members[0].directory, "root-id").has_value(); })) << "it still answers from what it has";
  EXPECT_TRUE(dagda::test::wait_until([&] { return standing(0).health == dannan::status::Health::degraded; })) << standing(0).reason;
  start(1);
  EXPECT_TRUE(dagda::test::wait_until([&] { return standing(0).health == dannan::status::Health::ready; })) << standing(0).reason;
}

TEST_F(DirectoryThreeNodes, WhatIsMadeOnANodeCutOffReachesTheOthers) {
  const auto id = known("alice");
  stop(1);
  stop(2);
  auto& cut_off = *members[0].directory;
  const auto bob = create(cut_off, "bob");
  ASSERT_TRUE(bob.ok()) << bob.message;
  UserChange rename;
  rename.name = "alicia";
  const auto renamed = update(cut_off, id, rename);
  ASSERT_TRUE(renamed.ok()) << renamed.message;
  const auto disabled = disable(cut_off, id, true);
  ASSERT_TRUE(disabled.ok()) << disabled.message;
  EXPECT_TRUE(user(cut_off, id)->disabled) << "at once, where it was asked";
  start(1);
  start(2);
  everywhere("what was made while cut off", [&](Directory& directory) {
    const auto now = user(directory, id);
    const auto found = by_name(directory, "bob");
    return now && now->disabled && now->name == "alicia" && found.ok() && found.value && found.value->id == bob.value.id;
  });
}

TEST_F(DirectoryThreeNodes, EditsOfTwoFieldsMadeApartBothStand) {
  const auto id = known("alice");
  apart(
      [&](Directory& a) {
        UserChange change;
        change.given_name = "Alice";
        EXPECT_TRUE(update(a, id, change).ok());
      },
      [&](Directory& b) {
        UserChange change;
        change.family_name = "Liddell";
        EXPECT_TRUE(update(b, id, change).ok());
      });
  everywhere("both names", [&](Directory& directory) {
    const auto now = user(directory, id);
    return now && now->given_name == "Alice" && now->family_name == "Liddell";
  });
}

TEST_F(DirectoryThreeNodes, ARemovalWinsOverALaterEditMadeApart) {
  const auto id = known("alice");
  apart(
      [&](Directory& a) {
        const auto removed = wait<lugh::Nothing>([&](auto executor, auto done) { a.remove_user(admin, id, std::nullopt, kDeadline, executor, done); });
        EXPECT_TRUE(removed.ok()) << removed.message;
      },
      [&](Directory& b) {
        UserChange change;
        change.display_name = "Still here";
        EXPECT_TRUE(update(b, id, change).ok());
      });
  everywhere("no alice", [&](Directory& directory) {
    const auto now = by_name(directory, "alice");
    return now.ok() && !now.value;
  });
}

TEST_F(DirectoryThreeNodes, AnEnableUndoesOnlyTheDisableItSaw) {
  const auto id = known("alice");
  apart(
      [&](Directory& a) {
        EXPECT_TRUE(disable(a, id, true).ok());
        EXPECT_TRUE(disable(a, id, false).ok());
        UserChange change;
        change.given_name = "Seen";
        EXPECT_TRUE(update(a, id, change).ok());
      },
      [&](Directory& b) { EXPECT_TRUE(disable(b, id, true).ok()); });
  // The given name says that a's edits are in the record too.
  everywhere("disabled still", [&](Directory& directory) {
    const auto now = user(directory, id);
    return now && now->given_name == "Seen" && now->disabled;
  });
}

TEST_F(DirectoryThreeNodes, ANameTwoPeopleHoldFindsNeitherUntilOneIsRenamed) {
  const auto id = known("alice");
  // As two nodes that both looked before either had written would leave it.
  NewSharedUser other;
  other.name = "alice";
  const auto written = wait<Committed>([&](auto executor, auto done) {
    std::vector<Write> writes;
    writes.push_back({user_key("other-id"), encode(SharedUser::make(other, wall.unix_us())), {}});
    members[1].space->commit(std::move(writes), kDeadline, executor, done);
  });
  ASSERT_TRUE(written.ok()) << written.message;
  everywhere("neither found", [&](Directory& directory) { return by_name(directory, "alice").fault == Fault::refused; });
  EXPECT_EQ(create(*members[2].directory, "alice").fault, Fault::duplicate);

  UserChange rename;
  rename.name = "alicia";
  const auto renamed = update(*members[2].directory, "other-id", rename);
  ASSERT_TRUE(renamed.ok()) << renamed.message;
  everywhere("each found by a name of their own", [&](Directory& directory) {
    const auto alice = by_name(directory, "alice");
    const auto alicia = by_name(directory, "alicia");
    return alice.ok() && alice.value && alice.value->id == id && alicia.ok() && alicia.value && alicia.value->id == "other-id";
  });
}

// What a group may do, what a sign-in needs and which applications there are (TODO/2026-12-25-p84-access.md).
TEST_F(DirectoryThreeNodes, AScopeWithdrawnOnOneNodeAndAnotherGrantedOnAnotherBothStand) {
  const std::vector<std::string> before{"lugh:audit.read", "lugh:directory.read"};
  ASSERT_TRUE(scopes_set(members[0], before).ok());
  on_every("both scopes", [&](Member& member) { return scopes_of(member).value.scopes == before; });
  wall.advance(1s);
  apart([&](Directory&) { EXPECT_TRUE(scopes_set(members[0], {"lugh:directory.read"}).ok()); },
        [&](Directory&) { EXPECT_TRUE(scopes_set(members[1], {"lugh:audit.read", "lugh:directory.read", "lugh:keys.write"}).ok()); });
  const std::vector<std::string> after{"lugh:directory.read", "lugh:keys.write"};
  on_every("the one withdrawn gone and the other granted", [&](Member& member) {
    const auto now = scopes_of(member);
    return now.ok() && now.value.scopes == after;
  });
}

// The lowering is the later of the two, and did not see the raising.
TEST_F(DirectoryThreeNodes, ALevelRaisedOnOneNodeStandsAgainstItsLoweringOnAnother) {
  using lugh::authn::Assurance;
  ASSERT_TRUE(level_set(members[0], Assurance::mfa).ok());
  on_every("mfa", [&](Member& member) {
    const auto now = level_of(member);
    return now.ok() && now.value == Assurance::mfa;
  });
  wall.advance(1s);
  apart([&](Directory&) { EXPECT_TRUE(level_set(members[0], Assurance::phr).ok()); },
        [&](Directory&) { EXPECT_TRUE(level_set(members[1], Assurance::pwd).ok()); });
  on_every("phr", [&](Member& member) {
    const auto now = level_of(member);
    return now.ok() && now.value == Assurance::phr;
  });
  // One that has seen it lowers it, everywhere.
  wall.advance(1s);
  ASSERT_TRUE(level_set(members[2], Assurance::pwd).ok());
  on_every("pwd", [&](Member& member) {
    const auto now = level_of(member);
    return now.ok() && now.value == Assurance::pwd;
  });
}

TEST_F(DirectoryThreeNodes, AnApplicationDisabledOnOneNodeAndEditedOnAnotherIsBoth) {
  lugh::apps::App draft;
  draft.name = "Mail";
  draft.kind = lugh::apps::Kind::spa;
  draft.grants = lugh::apps::kAuthorizationCode;
  draft.redirect_uris = {"https://mail.example.com/signed-on"};
  const auto made = registered(members[0], draft);
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  on_every("the application", [&](Member& member) { return app(member, id).has_value(); });
  wall.advance(1s);
  apart(
      [&](Directory&) {
        auto changed = made.value.app;
        changed.state = lugh::apps::State::disabled;
        const auto done = replaced(members[0], changed);
        EXPECT_TRUE(done.ok()) << done.message;
      },
      [&](Directory&) {
        auto changed = made.value.app;
        changed.name = "Post";
        const auto done = replaced(members[1], changed);
        EXPECT_TRUE(done.ok()) << done.message;
      });
  on_every("disabled under its new name", [&](Member& member) {
    const auto now = app(member, id);
    return now && now->state == lugh::apps::State::disabled && now->name == "Post";
  });
}

// "A retry carries the same identity" (the cluster design, 3.7): an answer lost with its node, and the same asked of another that
// has not heard, are one person once they meet.
TEST_F(DirectoryThreeNodes, ACreationSentAgainToANodeThatHasNotHeardOfItMakesOnePerson) {
  const auto creation = creation_of("user", "admin", "one act", "{}");
  const auto created = [&](Directory& directory) {
    return wait<User>([&](auto executor, auto done) {
      directory.create_user(admin, {Kind::person, "alice", "alice@example.com", "Alice", "", ""}, kDeadline, executor, done, creation);
    });
  };
  Outcome<User> first, second;
  apart([&](Directory& directory) { first = created(directory); }, [&](Directory& directory) { second = created(directory); });
  ASSERT_TRUE(first.ok()) << first.message;
  ASSERT_TRUE(second.ok()) << second.message;
  EXPECT_EQ(first.value.id, second.value.id);
  everywhere("one alice", [&](Directory& directory) {
    const auto alice = by_name(directory, "alice");
    return alice.ok() && alice.value && alice.value->id == first.value.id;
  });
  const auto again = created(*members[2].directory);
  ASSERT_TRUE(again.ok()) << again.message;
  EXPECT_EQ(again.value.id, first.value.id);
}

TEST_F(DirectoryThreeNodes, APrefixTwoApplicationsHoldServesNeitherUntilOneIsRemoved) {
  lugh::apps::App api;
  api.name = "Post";
  api.kind = lugh::apps::Kind::api;
  api.prefix = "post";
  const auto made = registered(members[0], api);
  ASSERT_TRUE(made.ok()) << made.message;
  const auto id = made.value.app.client_id;
  on_every("the first serves", [&](Member& member) {
    const auto now = app(member, id);
    return now && lugh::apps::serves(*now);
  });
  // This node has heard of it by now, so it makes no second.
  EXPECT_EQ(registered(members[1], api).fault, Fault::duplicate);

  // As a node that had not heard would leave it.
  const auto written = wait<Committed>([&](auto executor, auto done) {
    std::vector<Write> writes;
    writes.push_back({app_key("app_other"), encode(lugh::apps::SharedApp::make(api, wall.unix_us())), {}});
    members[1].space->commit(std::move(writes), kDeadline, executor, done);
  });
  ASSERT_TRUE(written.ok()) << written.message;
  on_every("neither serves", [&](Member& member) {
    const auto first = app(member, id);
    const auto second = app(member, "app_other");
    return first && second && !lugh::apps::serves(*first) && !lugh::apps::serves(*second);
  });

  wall.advance(1s);
  const auto removed =
      wait<lugh::Nothing>([&](auto executor, auto done) { members[2].apps->remove(admin, "app_other", std::nullopt, kDeadline, executor, done); });
  ASSERT_TRUE(removed.ok()) << removed.message;
  on_every("the first serves again", [&](Member& member) {
    const auto now = app(member, id);
    return now && lugh::apps::serves(*now);
  });
}

TEST_F(DirectoryFounding, GenesisBeforeAnyOtherNodeHasOpenedTheSpace) {
  serve(0);
  auto first = answer(genesis(0));
  serve(1);
  serve(2);
  one_genesis(std::move(first));
}

TEST_F(DirectoryFounding, GenesisWhileTheOtherTwoFoundTheSpaceUnknownToEachOther) {
  keep_apart();
  serve(0, true);
  auto first = genesis(0, kHeldDeadline);
  ASSERT_TRUE(dagda::test::wait_until([&] { return members[0].asked->asking_caught_up() == 1; }));
  serve(1);
  serve(2);
  EXPECT_EQ(founded(1), founded(2)) << "whoever founds it founds the same";
  together();
  members[0].asked->release();
  one_genesis(answer(std::move(first)));
}

TEST_F(DirectoryFounding, GenesisAfterAnotherFoundedTheSpaceAndBeforeThisNodeKnows) {
  keep_apart();
  serve(0, true);
  serve(1);
  serve(2, true);
  founded(1);
  auto first = genesis(0, kHeldDeadline);
  ASSERT_TRUE(dagda::test::wait_until([&] { return members[0].asked->asking_caught_up() == 1; }));
  // What the first node learns of the founding, it learns from here on.
  together();
  members[0].asked->release();
  members[2].asked->release();
  one_genesis(answer(std::move(first)));
}
