//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <future>
#include <memory>
#include <set>

#include "lugh/api/ldap_routes.h"
#include "lugh/directory/image.h"
#include "lugh/directory/posix_numbers.h"
#include "lugh/directory/records.h"
#include "lugh/directory/shared_records.h"
#include "lugh/ldap/operations.h"
#include "lugh/ldap/tree.h"
#include "lugh/scopes/scope.h"
#include "lugh/test/fixtures/api_rig.h"
#include "lugh/test/fixtures/shared_turn.h"

using lugh::Executor;
using lugh::Outcome;
using lugh::directory::Group;
using lugh::directory::Kind;
using lugh::directory::Numbered;
using lugh::directory::PosixNumbers;
using lugh::directory::User;
using namespace lugh::ldap;

namespace {

class PosixTest : public ::testing::Test {
 protected:
  std::shared_ptr<PosixNumbers> counting(PosixNumbers::Range users = {10000, 19999}, PosixNumbers::Range groups = {20000, 29999}) {
    return std::make_shared<PosixNumbers>(rig.shared.space, turn, password_ports().entropy, test_pool(), users, groups);
  }
  void numbered(PosixNumbers::Range users = {10000, 19999}, PosixNumbers::Range groups = {20000, 29999}) {
    rig.directory->numbers_set(counting(users, groups));
  }
  // Written by other nodes, each with a mark of its own.
  void counter_is(const std::vector<std::uint32_t>& values) {
    MemorySpace::Values held;
    for (const auto value : values) held.push_back(lugh::directory::encode_counter(value, held.size() + 1));
    rig.shared.space.commit({{std::string(lugh::directory::kUserNumberKey), held}});
  }
  // `arrives` run between the next commit through the port and the read that follows it.
  void after_the_commit(std::function<void()> arrives) {
    rig.shared.space.before_commit = [this, arrives = std::move(arrives)] { rig.shared.space.before_caught_up = arrives; };
  }

  // Asked for all together, each of one of `counters` in turn.
  std::vector<std::future<Outcome<std::uint32_t>>> ask(const std::vector<std::shared_ptr<PosixNumbers>>& counters, std::size_t count) {
    std::vector<std::future<Outcome<std::uint32_t>>> answers;
    for (std::size_t i = 0; i < count; ++i) {
      auto given = std::make_shared<std::promise<Outcome<std::uint32_t>>>();
      answers.push_back(given->get_future());
      counters[i % counters.size()]->next_user(test_pool(), [given](Outcome<std::uint32_t> one) { given->set_value(std::move(one)); });
    }
    return answers;
  }
  static void all_different(std::vector<std::future<Outcome<std::uint32_t>>> answers) {
    std::set<std::uint32_t> seen;
    for (auto& answer : answers) {
      const auto one = answer.get();
      ASSERT_TRUE(one.ok()) << one.message;
      EXPECT_TRUE(seen.insert(one.value).second) << one.value;
    }
  }

  Outcome<User> person(const std::string& name) {
    return wait_for<Outcome<User>>([&](Executor executor, auto done) {
      rig.directory->create_user(rig.admin, {Kind::person, name, name + "@example.com", name, "", ""}, kTestDeadline, executor, done);
    });
  }
  Outcome<User> service(const std::string& name) {
    return wait_for<Outcome<User>>(
        [&](Executor executor, auto done) { rig.directory->create_user(rig.admin, {Kind::service, name, "", name, "", ""}, kTestDeadline, executor, done); });
  }
  Outcome<Group> group(const std::string& name) {
    return wait_for<Outcome<Group>>([&](Executor executor, auto done) { rig.directory->create_group(rig.admin, name, "", kTestDeadline, executor, done); });
  }
  Outcome<Numbered> allocate() {
    return wait_for<Outcome<Numbered>>([&](Executor executor, auto done) { rig.directory->allocate_numbers(rig.admin, kTestDeadline, executor, done); });
  }
  User read_user(const std::string& id) {
    return *read_value<std::optional<User>>([&](Executor executor, auto done) { rig.directory->user(id, kTestDeadline, executor, done); });
  }
  Group read_group(const std::string& id) {
    return *read_value<std::optional<Group>>([&](Executor executor, auto done) { rig.directory->group(id, kTestDeadline, executor, done); });
  }

  std::shared_ptr<SharedTurn> turn = std::make_shared<SharedTurn>();
  ApiRig rig;
};

}  // namespace

TEST_F(PosixTest, NotConfiguredNothingIsNumbered) {
  EXPECT_FALSE(person("alice").value.posix_number);
  EXPECT_FALSE(group("staff").value.posix_number);
  EXPECT_EQ(allocate().fault, lugh::Fault::refused);
}

TEST_F(PosixTest, NumberedWhenMade) {
  numbered();
  EXPECT_EQ(person("alice").value.posix_number, 10000u);
  EXPECT_EQ(person("bob").value.posix_number, 10001u);
  EXPECT_EQ(group("staff").value.posix_number, 20000u);
  EXPECT_EQ(group("ops").value.posix_number, 20001u);
  // Kept, as a read of the record shows.
  const auto carol = person("carol").value;
  EXPECT_EQ(read_user(carol.id).posix_number, 10002u);
}

// A service cannot have a posixAccount, so it spends no number.
TEST_F(PosixTest, AServiceHasNoNumber) {
  numbered();
  EXPECT_FALSE(service("bot").value.posix_number);
  EXPECT_EQ(person("alice").value.posix_number, 10000u);
}

// TODO/2026-11-04-ldap.md: a removed user's number dies with the tombstone.
TEST_F(PosixTest, ANumberIsNeverGivenAgain) {
  numbered();
  const auto alice = person("alice").value;
  ASSERT_TRUE(wait_for<Outcome<>>([&](Executor executor, auto done) {
                rig.directory->remove_user(rig.admin, alice.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  const auto again = person("alice").value;
  EXPECT_NE(again.id, alice.id);
  EXPECT_EQ(again.posix_number, 10001u);

  const auto staff = group("staff").value;
  ASSERT_TRUE(wait_for<Outcome<>>([&](Executor executor, auto done) {
                rig.directory->remove_group(rig.admin, staff.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(group("staff").value.posix_number, 20001u);
}

// One refused for its name still spends nothing a person would notice, and never a number twice.
TEST_F(PosixTest, ARefusedCreationSpendsNothing) {
  numbered();
  ASSERT_TRUE(person("alice").ok());
  EXPECT_EQ(person("alice").fault, lugh::Fault::duplicate);
  EXPECT_EQ(person("bob").value.posix_number, 10001u);
}

// A node over the same space goes on from where the counter is.
TEST_F(PosixTest, TheCounterIsInTheSpace) {
  numbered();
  ASSERT_EQ(person("alice").value.posix_number, 10000u);
  numbered();
  EXPECT_EQ(person("bob").value.posix_number, 10001u);
}

// Everyone waiting when the turn comes is served in it.
TEST_F(PosixTest, ManyAtOnceNeverShare) {
  turn->holding = true;
  auto answers = ask({counting()}, 32);
  turn->release();
  all_different(std::move(answers));
  EXPECT_EQ(turn->asked, 1u);
  EXPECT_EQ(turn->given_back, 1u);
}

TEST_F(PosixTest, TwoNodesNeverShare) { all_different(ask({counting(), counting()}, 32)); }

// Of a counter two nodes wrote apart, the greater; and one that moves while it is being counted is read again.
TEST_F(PosixTest, GoesOnFromTheGreatestCounterThereIs) {
  numbered();
  counter_is({10005, 10007});
  EXPECT_EQ(person("alice").value.posix_number, 10007u);
  rig.shared.space.before_commit = [this] { counter_is({10020}); };
  EXPECT_EQ(person("bob").value.posix_number, 10020u);
  EXPECT_EQ(turn->given_back, turn->asked);
}

// Without the turn nothing is counted, and nobody made; the next to ask asks for it again.
TEST_F(PosixTest, WithoutTheTurnNobodyIsMade) {
  numbered();
  turn->fail_next = lugh::Fault::unavailable;
  EXPECT_EQ(person("alice").fault, lugh::Fault::unavailable);
  EXPECT_EQ(turn->given_back, 0u) << "it never had it";
  EXPECT_EQ(person("alice").value.posix_number, 10000u);
}

// The next node to have the turn may not see a count that too few nodes were seen to hold, and would give its numbers again.
TEST_F(PosixTest, ACountTooFewNodesHoldGivesNoNumber) {
  numbered();
  rig.shared.space.safe = false;
  EXPECT_EQ(person("alice").fault, lugh::Fault::unavailable);
  rig.shared.space.safe = true;
  EXPECT_EQ(person("alice").value.posix_number, 10001u) << "passed over, never given twice";
  EXPECT_EQ(turn->given_back, turn->asked);
}

TEST_F(PosixTest, ASpaceThatCannotBeReadGivesNoNumber) {
  const auto counters = counting();
  for (const auto fault : {lugh::Fault::unavailable, lugh::Fault::failed}) {
    rig.shared.space.fail_next = fault;
    EXPECT_EQ(ask({counters}, 1).front().get().fault, fault);
  }
  EXPECT_EQ(turn->given_back, 2u);
  EXPECT_EQ(ask({counters}, 1).front().get().value, 10000u);
}

// Two nodes that each think it is their turn count on from the same value and write the same next one, and each is held by a
// majority. This node finds the other's write beside its own, so the number is given by neither or by the other, never here.
TEST_F(PosixTest, TheSameCountMadeByAnotherNodeGivesNoNumberTwice) {
  numbered();
  after_the_commit([this] {
    const std::string key(lugh::directory::kUserNumberKey);
    auto both = rig.shared.space.everything().at(key);
    both.push_back(lugh::directory::encode_counter(10001, 7));
    rig.shared.space.commit({{key, both}});
  });
  EXPECT_EQ(person("alice").value.posix_number, 10001u) << "10000 may be the other node's";
  EXPECT_EQ(person("bob").value.posix_number, 10002u);
  EXPECT_EQ(turn->given_back, turn->asked);
}

TEST_F(PosixTest, ACountAnotherNodeWroteOverIsMadeAgain) {
  numbered();
  after_the_commit([this] { counter_is({10005}); });
  EXPECT_EQ(person("alice").value.posix_number, 10005u);
}

// Cut off from most of the nodes, a creation is refused before a turn is asked for.
TEST_F(PosixTest, CutOffNoNumberIsGiven) {
  numbered();
  rig.shared.space.majority = false;
  EXPECT_EQ(person("alice").fault, lugh::Fault::unavailable);
  EXPECT_EQ(turn->asked, 0u);
  EXPECT_EQ(ask({counting()}, 1).front().get().fault, lugh::Fault::unavailable) << "nor to whoever asks for a number itself";
  EXPECT_EQ(turn->given_back, 1u);
  rig.shared.space.majority = true;
  EXPECT_EQ(person("alice").value.posix_number, 10000u);
}

// Cut off once the count is made, it cannot be known to be the only one.
TEST_F(PosixTest, CutOffAfterTheCountNoNumberIsGiven) {
  numbered();
  after_the_commit([this] { rig.shared.space.majority = false; });
  EXPECT_EQ(person("alice").fault, lugh::Fault::unavailable);
  rig.shared.space.majority = true;
  EXPECT_EQ(person("alice").value.posix_number, 10001u) << "passed over, never given twice";
  EXPECT_EQ(turn->given_back, turn->asked);
}

TEST_F(PosixTest, ARangeUsedUp) {
  numbered({10000, 10001}, {20000, 20000});
  EXPECT_TRUE(person("a").ok());
  EXPECT_TRUE(person("b").ok());
  const auto third = person("c");
  EXPECT_EQ(third.fault, lugh::Fault::refused);
  EXPECT_FALSE(read_value<std::optional<User>>([&](Executor executor, auto done) { rig.directory->user_by_name("c", kTestDeadline, executor, done); }));
  EXPECT_TRUE(group("g").ok());
  EXPECT_EQ(group("h").fault, lugh::Fault::refused);

  // A wider range goes on from there.
  numbered({10000, 10002}, {20000, 20001});
  EXPECT_EQ(person("c").value.posix_number, 10002u);
}

// Those made before a range was configured, in creation order, in one audited pass.
TEST_F(PosixTest, TheBackfill) {
  const auto alice = person("alice").value;
  rig.advance(std::chrono::seconds(1));
  const auto bob = person("bob").value;
  const auto bot = service("bot").value;
  const auto staff = group("staff").value;
  numbered();
  const auto carol = person("carol").value;

  const auto first = allocate();
  ASSERT_TRUE(first.ok()) << first.message;
  EXPECT_EQ(first.value.users, 2u);
  EXPECT_EQ(first.value.groups, 1u);
  EXPECT_EQ(carol.posix_number, 10000u);
  EXPECT_EQ(read_user(alice.id).posix_number, 10001u);
  EXPECT_EQ(read_user(bob.id).posix_number, 10002u);
  EXPECT_EQ(read_user(carol.id).posix_number, 10000u) << "already numbered, and left";
  EXPECT_FALSE(read_user(bot.id).posix_number);
  EXPECT_EQ(read_group(staff.id).posix_number, 20000u);
  EXPECT_TRUE(rig.audited("ldap.posix.allocate"));

  const auto second = allocate();
  ASSERT_TRUE(second.ok());
  EXPECT_EQ(second.value.users, 0u);
  EXPECT_EQ(second.value.groups, 0u);
}

TEST_F(PosixTest, AChangeKeepsTheNumber) {
  numbered();
  const auto alice = person("alice").value;
  lugh::directory::UserChange change;
  change.display_name = "Alice";
  ASSERT_TRUE(wait_for<Outcome<User>>([&](Executor executor, auto done) {
                rig.directory->update_user(rig.admin, alice.id, change, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u);
}

// What LDAP shows of them (TODO/2026-11-04-ldap.md, "Entries").
TEST_F(PosixTest, TheEntries) {
  numbered();
  ASSERT_TRUE(group("staff").ok());
  ASSERT_TRUE(person("alice").ok());
  ASSERT_TRUE(service("bot").ok());

  Tree::Settings settings;
  settings.base_dn = "dc=example,dc=com";
  settings.primary_group = "staff";
  settings.home = "/srv/home/{name}";
  settings.shell = "/bin/zsh";
  auto tree = std::make_shared<Tree>(rig.directory, settings);
  Operations::Settings operation_settings;
  auto operations = std::make_shared<Operations>(tree, operation_settings);
  Bound reader;
  reader.dn = "uid=alice,ou=people,dc=example,dc=com";
  reader.caller = lugh::http::Caller{lugh::http::Caller::Kind::user, "id", {lugh::scopes::kDirectoryRead}, "urn:lugh:acr:pwd"};

  const auto search = [&](
                          const std::string& base, Filter filter = [] {
                            Filter present;
                            present.kind = Filter::Kind::present;
                            present.attribute = "objectclass";
                            return present;
                          }()) {
    SearchRequest request;
    request.base = base;
    request.scope = Scope::base;
    request.filter = std::move(filter);
    return wait_for<SearchAnswer>([&](Executor executor, auto done) { operations->search(reader, std::move(request), std::nullopt, executor, done); });
  };
  const auto values = [](const SearchEntry& entry, const std::string& type) {
    for (const auto& one : entry.attributes) {
      if (one.type == type) return one.values;
    }
    return std::vector<std::string>{};
  };

  const auto alice = search(reader.dn).entries.at(0);
  const auto classes = values(alice, "objectClass");
  EXPECT_NE(std::find(classes.begin(), classes.end(), "posixAccount"), classes.end());
  EXPECT_EQ(values(alice, "uidNumber"), (std::vector<std::string>{"10000"}));
  EXPECT_EQ(values(alice, "gidNumber"), (std::vector<std::string>{"20000"})) << "the primary group's, not their own";
  EXPECT_EQ(values(alice, "homeDirectory"), (std::vector<std::string>{"/srv/home/alice"}));
  EXPECT_EQ(values(alice, "loginShell"), (std::vector<std::string>{"/bin/zsh"}));

  const auto bot = search("uid=bot,ou=services,dc=example,dc=com").entries.at(0);
  const auto bot_classes = values(bot, "objectClass");
  EXPECT_EQ(std::find(bot_classes.begin(), bot_classes.end(), "posixAccount"), bot_classes.end());
  EXPECT_TRUE(values(bot, "uidNumber").empty());

  const auto staff = search("cn=staff,ou=groups,dc=example,dc=com").entries.at(0);
  const auto group_classes = values(staff, "objectClass");
  EXPECT_NE(std::find(group_classes.begin(), group_classes.end(), "posixGroup"), group_classes.end());
  EXPECT_EQ(values(staff, "gidNumber"), (std::vector<std::string>{"20000"}));

  // Ordering works on them, by number and not as text.
  Filter at_least;
  at_least.kind = Filter::Kind::greater_or_equal;
  at_least.attribute = "uidnumber";
  at_least.value = "9999";
  EXPECT_EQ(search(reader.dn, at_least).entries.size(), 1u);
  at_least.value = "10001";
  EXPECT_TRUE(search(reader.dn, at_least).entries.empty());
}

// With no primary group, a number cannot make a whole posixAccount.
TEST_F(PosixTest, NoPrimaryGroupNoPosixAccount) {
  numbered();
  ASSERT_TRUE(person("alice").ok());
  Tree::Settings settings;
  settings.base_dn = "dc=example,dc=com";
  settings.primary_group = "nobody-made-this";
  auto operations = std::make_shared<Operations>(std::make_shared<Tree>(rig.directory, settings), Operations::Settings{});
  Bound reader;
  reader.caller = lugh::http::Caller{lugh::http::Caller::Kind::user, "id", {lugh::scopes::kDirectoryRead}, "urn:lugh:acr:pwd"};
  SearchRequest request;
  request.base = "uid=alice,ou=people,dc=example,dc=com";
  request.filter.kind = Filter::Kind::present;
  request.filter.attribute = "objectclass";
  const auto found =
      wait_for<SearchAnswer>([&](Executor executor, auto done) { operations->search(reader, std::move(request), std::nullopt, executor, done); });
  ASSERT_EQ(found.entries.size(), 1u);
  for (const auto& one : found.entries[0].attributes) EXPECT_NE(one.type, "uidNumber");
}

TEST_F(PosixTest, TheRoute) {
  numbered();
  lugh::api::LdapRoutes routes(rig.directory);
  routes.register_routes(*rig.router);
  ASSERT_TRUE(person("someone").ok());
  EXPECT_EQ(rig.request(lugh::http::verb::post, "/api/v1/ldap/posix/allocate", "", {}, "Bearer reader").status, 403u) << "a reader may not";
  const auto done = rig.request(lugh::http::verb::post, "/api/v1/ldap/posix/allocate");
  ASSERT_EQ(done.status, 200u);
  EXPECT_EQ(done.body.at("users"), 0) << "numbered when made, and nobody else exists";
  EXPECT_EQ(done.body.at("groups"), 0);
}

// A backfill that runs out of numbers numbers whom it can, says it ran out, and audits the pass;
// those left over are numbered by a later pass over a wider range.
TEST_F(PosixTest, ABackfillThatRunsOut) {
  const auto alice = person("alice").value;
  rig.advance(std::chrono::seconds(1));
  const auto bob = person("bob").value;
  const auto staff = group("staff").value;
  rig.advance(std::chrono::seconds(1));
  const auto ops = group("ops").value;
  numbered({10000, 10000}, {20000, 20000});

  const auto short_of = allocate();
  EXPECT_EQ(short_of.fault, lugh::Fault::refused) << short_of.message;
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u);
  EXPECT_FALSE(read_user(bob.id).posix_number);
  EXPECT_TRUE(rig.audited("ldap.posix.allocate"));

  numbered({10000, 10001}, {20000, 20000});
  EXPECT_EQ(allocate().fault, lugh::Fault::refused) << "the groups' range is still used up";
  EXPECT_EQ(read_user(bob.id).posix_number, 10001u);
  EXPECT_EQ(read_group(staff.id).posix_number, 20000u);
  EXPECT_FALSE(read_group(ops.id).posix_number);

  numbered({10000, 10001}, {20000, 20001});
  const auto done = allocate();
  ASSERT_TRUE(done.ok()) << done.message;
  EXPECT_EQ(read_group(ops.id).posix_number, 20001u);
}

// An allocation pass that cannot read what it numbers, or cannot count or write, says so; the
// first failure stops it, and what it did number stays numbered.
TEST_F(PosixTest, AnAllocationThatCannotFinish) {
  const auto alice = person("alice");
  const auto bob = person("bob");
  ASSERT_TRUE(alice.ok() && bob.ok());
  numbered();
  rig.shared.spoil();
  EXPECT_EQ(allocate().fault, lugh::Fault::failed);
  rig.shared.mend();
  // The counter.
  rig.shared.space.fail_next_commit = lugh::Fault::failed;
  EXPECT_EQ(allocate().fault, lugh::Fault::failed);
  EXPECT_FALSE(read_user(alice.value.id).posix_number);
  EXPECT_FALSE(read_user(bob.value.id).posix_number) << "the first failure stops the pass";
  // The person it was counted for.
  rig.shared.fail_commit_after(1);
  EXPECT_EQ(allocate().fault, lugh::Fault::failed);
  EXPECT_FALSE(read_user(alice.value.id).posix_number);
  EXPECT_FALSE(read_user(bob.value.id).posix_number) << "the first failure stops the pass";
  const auto done = allocate();
  ASSERT_TRUE(done.ok()) << done.message;
  EXPECT_TRUE(read_user(alice.value.id).posix_number);
  EXPECT_TRUE(read_user(bob.value.id).posix_number);
}

// A membership the space will not remove leaves the person in the group, and says so.
TEST_F(PosixTest, AMembershipTheSpaceWillNotRemove) {
  const auto alice = person("alice");
  const auto staff = group("staff");
  ASSERT_TRUE(wait_for<Outcome<>>([&](Executor executor, auto done) {
                rig.directory->add_member(rig.admin, staff.value.id, alice.value.id, kTestDeadline, executor, done);
              }).ok());
  rig.shared.space.fail_next_commit = lugh::Fault::failed;
  EXPECT_EQ(wait_for<Outcome<>>([&](Executor executor, auto done) {
              rig.directory->remove_member(rig.admin, staff.value.id, alice.value.id, kTestDeadline, executor, done);
            }).fault,
            lugh::Fault::failed);
  EXPECT_EQ(read_value<std::vector<std::string>>([&](Executor executor, auto done) { rig.directory->members(staff.value.id, kTestDeadline, executor, done); }),
            std::vector<std::string>{alice.value.id});
}
