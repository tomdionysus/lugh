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
#include "lugh/directory/posix_numbers.h"
#include "lugh/directory/records.h"
#include "lugh/directory/shared_records.h"
#include "lugh/ldap/operations.h"
#include "lugh/ldap/tree.h"
#include "lugh/scopes/scope.h"
#include "lugh/test/fixtures/api_rig.h"
#include "lugh/test/fixtures/memory_decided.h"

// From TODO/2026-12-26-cluster-model.md, "Numbers", and TODO/2026-11-04-ldap.md, "POSIX numbers" and "Entries".

using lugh::Executor;
using lugh::Fault;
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
  // Of one node; all of a test's nodes have the same directory and the same decided values.
  std::shared_ptr<PosixNumbers> numbers(PosixNumbers::Range users = {10000, 19999}, PosixNumbers::Range groups = {20000, 29999}) {
    return std::make_shared<PosixNumbers>(rig.logger, rig.changes, rig.shared.follower, decided, rig.wall, users, groups);
  }
  void configure(PosixNumbers::Range users = {10000, 19999}, PosixNumbers::Range groups = {20000, 29999}) {
    rig.directory->numbers_set(numbers(users, groups));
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
  void allocated() {
    const auto pass = allocate();
    ASSERT_TRUE(pass.ok()) << pass.message;
  }
  User read_user(const std::string& id) {
    return *read_value<std::optional<User>>([&](Executor executor, auto done) { rig.directory->user(id, kTestDeadline, executor, done); });
  }
  Group read_group(const std::string& id) {
    return *read_value<std::optional<Group>>([&](Executor executor, auto done) { rig.directory->group(id, kTestDeadline, executor, done); });
  }
  static std::string decided_for(const std::string& id) { return "number_of/user/" + id; }

  // What a reader finds at one entry.
  SearchAnswer search(const Tree::Settings& settings, const std::string& base, std::optional<Filter> filter = std::nullopt) {
    if (!filter) {
      filter.emplace();
      filter->kind = Filter::Kind::present;
      filter->attribute = "objectclass";
    }
    auto operations = std::make_shared<Operations>(std::make_shared<Tree>(rig.directory, settings), Operations::Settings{});
    Bound reader;
    reader.dn = "uid=alice,ou=people,dc=example,dc=com";
    reader.caller = lugh::http::Caller{lugh::http::Caller::Kind::user, "id", {lugh::scopes::kDirectoryRead}, "urn:lugh:acr:pwd"};
    SearchRequest request;
    request.base = base;
    request.scope = Scope::base;
    request.filter = *filter;
    return wait_for<SearchAnswer>([&](Executor executor, auto done) { operations->search(reader, std::move(request), std::nullopt, executor, done); });
  }
  static Tree::Settings tree_settings() {
    Tree::Settings settings;
    settings.base_dn = "dc=example,dc=com";
    settings.primary_group = "staff";
    settings.home = "/srv/home/{name}";
    settings.shell = "/bin/zsh";
    return settings;
  }
  static std::vector<std::string> values(const SearchEntry& entry, const std::string& type) {
    for (const auto& one : entry.attributes) {
      if (one.type == type) return one.values;
    }
    return {};
  }
  static bool is_a(const SearchEntry& entry, const std::string& object_class) {
    const auto classes = values(entry, "objectClass");
    return std::find(classes.begin(), classes.end(), object_class) != classes.end();
  }

  MemoryDecided decided;
  ApiRig rig;
};

}  // namespace

TEST_F(PosixTest, NotConfiguredNothingIsNumbered) {
  EXPECT_FALSE(person("alice").value.posix_number);
  EXPECT_FALSE(group("staff").value.posix_number);
  EXPECT_EQ(allocate().fault, Fault::refused);
}

// "Accept now, number when decided": making somebody asks nothing of the other nodes, and a node without a majority makes them too.
TEST_F(PosixTest, MadeAtOnceAndNumberedWhenDecided) {
  configure();
  rig.shared.space.majority = false;
  decided.unreachable_set(true);
  const auto alice = person("alice");
  const auto staff = group("staff");
  ASSERT_TRUE(alice.ok()) << alice.message;
  ASSERT_TRUE(staff.ok()) << staff.message;
  EXPECT_FALSE(alice.value.posix_number);
  EXPECT_FALSE(staff.value.posix_number);
  EXPECT_EQ(allocate().fault, Fault::unavailable);
  EXPECT_FALSE(read_user(alice.value.id).posix_number);

  rig.shared.space.majority = true;
  decided.unreachable_set(false);
  const auto pass = allocate();
  ASSERT_TRUE(pass.ok()) << pass.message;
  EXPECT_EQ(pass.value.users, 1u);
  EXPECT_EQ(pass.value.groups, 1u);
  EXPECT_EQ(read_user(alice.value.id).posix_number, 10000u);
  EXPECT_EQ(read_group(staff.value.id).posix_number, 20000u);
}

// A client that made somebody may still send the edit it was making.
TEST_F(PosixTest, NumberingIsNobodysEdit) {
  configure();
  const auto alice = person("alice").value;
  const auto staff = group("staff").value;
  allocated();
  EXPECT_TRUE(read_user(alice.id).posix_number);
  EXPECT_EQ(read_user(alice.id).version, alice.version);
  EXPECT_EQ(read_group(staff.id).version, staff.version);
}

// A service cannot have a posixAccount, so it spends no number.
TEST_F(PosixTest, AServiceHasNoNumber) {
  configure();
  const auto bot = service("bot").value;
  rig.advance(std::chrono::seconds(1));
  const auto alice = person("alice").value;
  allocated();
  EXPECT_FALSE(read_user(bot.id).posix_number);
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u);
}

TEST_F(PosixTest, ANumberIsNeverGivenAgain) {
  configure();
  const auto alice = person("alice").value;
  const auto staff = group("staff").value;
  allocated();
  ASSERT_TRUE(wait_for<Outcome<>>([&](Executor executor, auto done) {
                rig.directory->remove_user(rig.admin, alice.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  ASSERT_TRUE(wait_for<Outcome<>>([&](Executor executor, auto done) {
                rig.directory->remove_group(rig.admin, staff.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  const auto again = person("alice").value;
  const auto regrouped = group("staff").value;
  allocated();
  EXPECT_EQ(read_user(again.id).posix_number, 10001u);
  EXPECT_EQ(read_group(regrouped.id).posix_number, 20001u);
}

// Every node hears of a new record at the same moment, and each sets out to number it.
TEST_F(PosixTest, NodesNumberingTogetherGiveEachPersonOneNumber) {
  std::vector<std::string> ids;
  for (int i = 0; i < 12; ++i) ids.push_back(person("user" + std::to_string(i)).value.id);
  std::vector<std::shared_ptr<PosixNumbers>> nodes{numbers(), numbers(), numbers()};
  std::vector<std::future<PosixNumbers::Pass>> passes;
  for (const auto& node : nodes) {
    auto passed = std::make_shared<std::promise<PosixNumbers::Pass>>();
    passes.push_back(passed->get_future());
    node->give(rig.admin, kTestDeadline, test_pool(), [passed](PosixNumbers::Pass pass) { passed->set_value(std::move(pass)); });
  }
  for (auto& pass : passes) pass.get();
  // Whoever lost too many races is numbered by the next pass.
  configure();
  allocated();

  std::set<std::uint32_t> seen;
  for (const auto& id : ids) {
    const auto number = read_user(id).posix_number;
    ASSERT_TRUE(number);
    EXPECT_TRUE(seen.insert(*number).second) << *number << " given twice";
    EXPECT_EQ(decided.at(decided_for(id)), std::to_string(*number)) << "what is written is what was decided";
  }
}

// Between this node's count and its decision another node decides: its number is the one written, on both.
TEST_F(PosixTest, WhatAnotherNodeDecidedStands) {
  configure();
  const auto alice = person("alice").value;
  decided.before_change = [&](const std::string& key) {
    if (key == decided_for(alice.id)) decided.put(key, "10050");
  };
  allocated();
  EXPECT_EQ(read_user(alice.id).posix_number, 10050u);
}

// The other node's count is found, and its number taken up: one is spent on a person, not one by each node.
TEST_F(PosixTest, ANumberCountedForSomebodyIsTheirs) {
  configure();
  const auto alice = person("alice").value;
  decided.put("number/user", "10007/" + alice.id);
  allocated();
  EXPECT_EQ(read_user(alice.id).posix_number, 10006u);
  EXPECT_EQ(decided.at("number/user"), "10007/" + alice.id);
}

// The outcome of a count, or of a decision, that nobody heard. Made or not, the next pass gives one number, and spends no other.
TEST_F(PosixTest, AnOutcomeNobodyHeardIsFoundOutByTheNextPass) {
  configure();
  std::uint32_t expected = 10000;
  for (const bool counting : {true, false}) {
    for (const bool made : {true, false}) {
      SCOPED_TRACE(std::string(counting ? "the count, " : "the decision, ") + (made ? "made" : "not made"));
      const auto one = person("user" + std::to_string(expected)).value;
      const auto lost = counting ? std::string("number/user") : decided_for(one.id);
      decided.before_change = [&, lost](const std::string& key) {
        if (key == lost) decided.lose_next(made);
      };
      EXPECT_EQ(allocate().fault, Fault::timed_out) << "it may have been made, so it is not said that it was not";
      EXPECT_FALSE(read_user(one.id).posix_number);
      decided.before_change = nullptr;
      allocated();
      EXPECT_EQ(read_user(one.id).posix_number, expected);
      ++expected;
    }
  }
}

// A set re-formed with a loss may have lost the last counts: the numbers people have are past what it says.
TEST_F(PosixTest, ACounterBehindTheDirectoryIsPassed) {
  configure();
  const auto alice = person("alice").value;
  rig.shared.edit_user(alice.id, [](auto& user, auto stamp) { user.posix_number.set(10007, stamp); });
  decided.put("number/user", "10003/somebody");
  const auto bob = person("bob").value;
  allocated();
  EXPECT_EQ(read_user(bob.id).posix_number, 10008u);
}

// A counter that moves under it is counted on from where it stands, and one that never stands still is left for the next pass.
TEST_F(PosixTest, ACounterOthersAreMoving) {
  configure();
  const auto alice = person("alice").value;
  int moves = 1;
  std::uint32_t next = 10100;
  decided.before_change = [&](const std::string& key) {
    if (key == "number/user" && moves-- > 0) decided.put(key, std::to_string(++next) + "/somebody");
  };
  allocated();
  EXPECT_EQ(read_user(alice.id).posix_number, 10101u);

  const auto bob = person("bob").value;
  moves = 1000;
  EXPECT_EQ(allocate().fault, Fault::unavailable);
  EXPECT_GT(moves, 900) << "it gives up long before";
  EXPECT_FALSE(read_user(bob.id).posix_number);
}

// What cannot be read is not nothing: counting on from nothing would give numbers again.
TEST_F(PosixTest, ADecidedValueThatCannotBeReadGivesNoNumber) {
  configure();
  const auto alice = person("alice").value;
  for (const std::string bad : {"", "10000", "ten/somebody", "10000/", "99999999999/somebody", "0/somebody"}) {
    decided.put("number/user", bad);
    EXPECT_EQ(allocate().fault, Fault::failed) << bad;
  }
  decided.put("number/user", "10000/somebody");
  decided.put(decided_for(alice.id), "ten");
  EXPECT_EQ(allocate().fault, Fault::failed);
  EXPECT_FALSE(read_user(alice.id).posix_number);
}

// Nobody is refused for want of a number. Those over are numbered from a wider range, and one kind's range is not the other's.
TEST_F(PosixTest, ARangeUsedUp) {
  configure({10000, 10001}, {20000, 20000});
  std::vector<std::string> people;
  for (const auto* name : {"a", "b", "c"}) {
    const auto made = person(name);
    ASSERT_TRUE(made.ok()) << made.message;
    people.push_back(made.value.id);
    rig.advance(std::chrono::seconds(1));
  }
  const auto staff = group("staff").value;
  EXPECT_EQ(allocate().fault, Fault::refused);
  EXPECT_EQ(read_user(people[0]).posix_number, 10000u);
  EXPECT_EQ(read_user(people[1]).posix_number, 10001u);
  EXPECT_FALSE(read_user(people[2]).posix_number);
  EXPECT_EQ(read_group(staff.id).posix_number, 20000u) << "the groups have a range of their own";
  EXPECT_TRUE(rig.audited("ldap.posix.allocate"));

  configure({10000, 10002}, {20000, 20000});
  allocated();
  EXPECT_EQ(read_user(people[2]).posix_number, 10002u);
}

// Those made before a range was configured, in creation order, in one audited pass.
TEST_F(PosixTest, TheBackfill) {
  const auto alice = person("alice").value;
  rig.advance(std::chrono::seconds(1));
  const auto bob = person("bob").value;
  const auto bot = service("bot").value;
  const auto staff = group("staff").value;
  configure();

  const auto first = allocate();
  ASSERT_TRUE(first.ok()) << first.message;
  EXPECT_EQ(first.value.users, 2u);
  EXPECT_EQ(first.value.groups, 1u);
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u);
  EXPECT_EQ(read_user(bob.id).posix_number, 10001u);
  EXPECT_FALSE(read_user(bot.id).posix_number);
  EXPECT_EQ(read_group(staff.id).posix_number, 20000u);
  EXPECT_TRUE(rig.audited("ldap.posix.allocate"));

  const auto second = allocate();
  ASSERT_TRUE(second.ok());
  EXPECT_EQ(second.value.users, 0u);
  EXPECT_EQ(second.value.groups, 0u);
}

TEST_F(PosixTest, AChangeKeepsTheNumber) {
  configure();
  const auto alice = person("alice").value;
  allocated();
  lugh::directory::UserChange change;
  change.display_name = "Alice";
  ASSERT_TRUE(wait_for<Outcome<User>>([&](Executor executor, auto done) {
                rig.directory->update_user(rig.admin, alice.id, change, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u);
}

// A pass that cannot read what it numbers, or cannot write it, says so, and what it did number stays numbered.
TEST_F(PosixTest, APassThatCannotFinish) {
  const auto alice = person("alice").value;
  rig.advance(std::chrono::seconds(1));
  const auto bob = person("bob").value;
  configure();
  rig.shared.spoil();
  EXPECT_EQ(allocate().fault, Fault::failed);
  rig.shared.mend();

  rig.shared.space.fail_next_commit = Fault::failed;
  EXPECT_EQ(allocate().fault, Fault::failed);
  EXPECT_FALSE(read_user(alice.id).posix_number);
  EXPECT_FALSE(read_user(bob.id).posix_number) << "the first failure stops the pass";

  rig.shared.fail_commit_after(1);
  EXPECT_EQ(allocate().fault, Fault::failed);
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u);
  EXPECT_FALSE(read_user(bob.id).posix_number);

  allocated();
  EXPECT_EQ(read_user(alice.id).posix_number, 10000u) << "the one decided for them at first";
  EXPECT_EQ(read_user(bob.id).posix_number, 10001u);
}

// "number_pending" until it is there, on those who will have one.
TEST_F(PosixTest, TheMark) {
  const auto pending = [&](const std::string& path) {
    const auto marks = rig.get(path).body.at("marks").as_array();
    return std::find(marks.begin(), marks.end(), boost::json::value("number_pending")) != marks.end();
  };
  const auto alice = "/api/v1/users/" + person("alice").value.id;
  const auto bot = "/api/v1/users/" + service("bot").value.id;
  const auto staff = "/api/v1/groups/" + group("staff").value.id;
  EXPECT_FALSE(pending(alice)) << "no range is configured";
  EXPECT_FALSE(pending(staff));
  configure();
  EXPECT_TRUE(pending(alice));
  EXPECT_TRUE(pending(staff));
  EXPECT_FALSE(pending(bot)) << "a service never has one";
  allocated();
  EXPECT_FALSE(pending(alice));
  EXPECT_FALSE(pending(staff));
}

TEST_F(PosixTest, TheEntries) {
  configure();
  const auto settings = tree_settings();
  ASSERT_TRUE(group("staff").ok());
  ASSERT_TRUE(person("alice").ok());
  ASSERT_TRUE(service("bot").ok());
  const std::string alice_dn = "uid=alice,ou=people,dc=example,dc=com";
  EXPECT_FALSE(is_a(search(settings, alice_dn).entries.at(0), "posixAccount")) << "not without a number";
  allocated();

  const auto alice = search(settings, alice_dn).entries.at(0);
  EXPECT_TRUE(is_a(alice, "posixAccount"));
  EXPECT_EQ(values(alice, "uidNumber"), (std::vector<std::string>{"10000"}));
  EXPECT_EQ(values(alice, "gidNumber"), (std::vector<std::string>{"20000"})) << "the primary group's, not their own";
  EXPECT_EQ(values(alice, "homeDirectory"), (std::vector<std::string>{"/srv/home/alice"}));
  EXPECT_EQ(values(alice, "loginShell"), (std::vector<std::string>{"/bin/zsh"}));

  const auto bot = search(settings, "uid=bot,ou=services,dc=example,dc=com").entries.at(0);
  EXPECT_FALSE(is_a(bot, "posixAccount"));
  EXPECT_TRUE(values(bot, "uidNumber").empty());

  const auto staff = search(settings, "cn=staff,ou=groups,dc=example,dc=com").entries.at(0);
  EXPECT_TRUE(is_a(staff, "posixGroup"));
  EXPECT_EQ(values(staff, "gidNumber"), (std::vector<std::string>{"20000"}));

  // Ordering works on them, by number and not as text.
  Filter at_least;
  at_least.kind = Filter::Kind::greater_or_equal;
  at_least.attribute = "uidnumber";
  at_least.value = "9999";
  EXPECT_EQ(search(settings, alice_dn, at_least).entries.size(), 1u);
  at_least.value = "10001";
  EXPECT_TRUE(search(settings, alice_dn, at_least).entries.empty());
}

// "Older account keeps it": the other gets a new number, logged and audited, whether or not the lost one is still decided for it.
TEST_F(PosixTest, TheLaterOfTwoWithOneNumberIsGivenAnother) {
  configure();
  const auto ours = person("ours").value;
  allocated();
  for (const bool decided_still : {true, false}) {
    SCOPED_TRACE(decided_still);
    rig.advance(std::chrono::seconds(1));
    const auto later = person(decided_still ? "bob" : "carol").value;
    rig.shared.edit_user(later.id, [](auto& user, auto stamp) { user.posix_number.set(10000, stamp); });
    if (decided_still) decided.put(decided_for(later.id), "10000");
    EXPECT_FALSE(read_user(later.id).posix_number);

    const auto pass = allocate();
    ASSERT_TRUE(pass.ok()) << pass.message;
    EXPECT_EQ(pass.value.users, 1u);
    const auto number = decided_still ? 10001u : 10002u;
    const auto read = read_user(later.id);
    EXPECT_EQ(read.posix_number, number);
    EXPECT_EQ(read.version, later.version) << "it is nobody's edit";
    EXPECT_EQ(decided.at(decided_for(later.id)), std::to_string(number));
    EXPECT_EQ(read_user(ours.id).posix_number, 10000u);
    const auto said = std::to_string(number) + " instead of 10000";
    EXPECT_EQ(rig.logger->count(dannan::status::LogLevel::warn, said), 1u);
    const auto entries = audit_entries(rig.audit, 1, 1000);
    EXPECT_EQ(std::count_if(entries.begin(), entries.end(),
                            [&](const auto& entry) {
                              return entry.event.action == "user.update" && entry.event.subject == later.id &&
                                     entry.event.detail.find(said) != std::string::npos;
                            }),
              1);
  }
  EXPECT_EQ(allocate().value.users, 0u) << "it is settled";
}

// Each node with both records sets out to renumber the same one: it is given one number, and the older account none.
TEST_F(PosixTest, NodesRenumberingTogetherGiveOneNumber) {
  const auto older = person("older").value;
  rig.advance(std::chrono::seconds(1));
  const auto later = person("later").value;
  for (const auto& id : {older.id, later.id}) {
    rig.shared.edit_user(id, [](auto& user, auto stamp) { user.posix_number.set(10000, stamp); });
    decided.put(decided_for(id), "10000");
  }
  configure();
  // Another node decides between this one's count and its decision, and its number is the one written.
  decided.before_change = [&](const std::string& key) {
    if (key == decided_for(later.id)) decided.put(key, "10050");
  };
  allocated();
  EXPECT_EQ(read_user(later.id).posix_number, 10050u);
  EXPECT_EQ(read_user(older.id).posix_number, 10000u);
  EXPECT_EQ(decided.at(decided_for(older.id)), "10000");
}

// The outcome of the new number's decision that nobody heard: the next pass finds it, and spends no other.
TEST_F(PosixTest, ARenumberingNobodyHeardOfIsFoundOutByTheNextPass) {
  configure();
  ASSERT_TRUE(person("older").ok());
  allocated();
  std::uint32_t expected = 10001;
  for (const bool made : {true, false}) {
    SCOPED_TRACE(made);
    rig.advance(std::chrono::seconds(1));
    const auto later = person("later" + std::to_string(expected)).value;
    rig.shared.edit_user(later.id, [](auto& user, auto stamp) { user.posix_number.set(10000, stamp); });
    decided.put(decided_for(later.id), "10000");
    decided.before_change = [&](const std::string& key) {
      if (key == decided_for(later.id)) decided.lose_next(made);
    };
    EXPECT_EQ(allocate().fault, Fault::timed_out);
    EXPECT_FALSE(read_user(later.id).posix_number);
    decided.before_change = nullptr;
    allocated();
    EXPECT_EQ(read_user(later.id).posix_number, expected);
    ++expected;
  }
}

// With nothing left to give, or nobody to decide it with, the older account still has its number.
TEST_F(PosixTest, ANumberThatCannotBeReplacedStaysTheOlderAccounts) {
  configure({10000, 10000}, {20000, 20000});
  const auto older = person("older").value;
  allocated();
  rig.advance(std::chrono::seconds(1));
  const auto later = person("later").value;
  rig.shared.edit_user(later.id, [](auto& user, auto stamp) { user.posix_number.set(10000, stamp); });
  const auto unchanged = [&] {
    EXPECT_EQ(read_user(older.id).posix_number, 10000u);
    EXPECT_FALSE(read_user(later.id).posix_number);
    const auto marks = rig.get("/api/v1/users/" + later.id).body.at("marks").as_array();
    EXPECT_NE(std::find(marks.begin(), marks.end(), boost::json::value("number_pending")), marks.end());
  };
  EXPECT_EQ(allocate().fault, Fault::refused);
  unchanged();
  decided.unreachable_set(true);
  EXPECT_EQ(allocate().fault, Fault::unavailable);
  unchanged();
}

// Two people with one number have each other's files, so only the older account is shown with it.
TEST_F(PosixTest, ANumberTwoRecordsHaveIsShownForTheOlder) {
  configure();
  const auto settings = tree_settings();
  const auto staff = group("staff").value;
  const auto alice = person("alice").value;
  rig.advance(std::chrono::seconds(1));
  const auto ops = group("ops").value;
  const auto bob = person("bob").value;
  const auto carol = person("carol").value;
  const auto number = [&](const std::string& id, std::uint32_t to) {
    rig.shared.edit_user(id, [to](auto& user, auto stamp) { user.posix_number.set(to, stamp); });
  };
  const auto group_number = [&](const std::string& id, std::uint32_t to) {
    rig.shared.edit_group(id, [to](auto& one, auto stamp) { one.posix_number.set(to, stamp); });
  };
  const auto uid = [&](const std::string& name) { return values(search(settings, "uid=" + name + ",ou=people,dc=example,dc=com").entries.at(0), "uidNumber"); };
  number(alice.id, 10000);
  number(bob.id, 10000);
  number(carol.id, 10001);
  group_number(staff.id, 20000);
  group_number(ops.id, 20001);
  EXPECT_EQ(uid("alice"), (std::vector<std::string>{"10000"}));
  EXPECT_TRUE(uid("bob").empty());
  EXPECT_EQ(uid("carol"), (std::vector<std::string>{"10001"}));

  group_number(ops.id, 20000);
  EXPECT_FALSE(is_a(search(settings, "cn=ops,ou=groups,dc=example,dc=com").entries.at(0), "posixGroup"));
  EXPECT_TRUE(is_a(search(settings, "cn=staff,ou=groups,dc=example,dc=com").entries.at(0), "posixGroup"));
  EXPECT_FALSE(uid("carol").empty()) << "their primary group has kept its number";
  auto of_ops = settings;
  of_ops.primary_group = "ops";
  EXPECT_FALSE(is_a(search(of_ops, "uid=carol,ou=people,dc=example,dc=com").entries.at(0), "posixAccount")) << "that group has none of its own";
}

// With no primary group, a number cannot make a whole posixAccount.
TEST_F(PosixTest, NoPrimaryGroupNoPosixAccount) {
  configure();
  ASSERT_TRUE(person("alice").ok());
  allocated();
  auto settings = tree_settings();
  settings.primary_group = "nobody-made-this";
  const auto found = search(settings, "uid=alice,ou=people,dc=example,dc=com");
  ASSERT_EQ(found.entries.size(), 1u);
  EXPECT_TRUE(values(found.entries[0], "uidNumber").empty());
}

TEST_F(PosixTest, TheRoute) {
  configure();
  lugh::api::LdapRoutes routes(rig.directory);
  routes.register_routes(*rig.router);
  ASSERT_TRUE(person("someone").ok());
  EXPECT_EQ(rig.request(lugh::http::verb::post, "/api/v1/ldap/posix/allocate", "", {}, "Bearer reader").status, 403u) << "a reader may not";
  const auto done = rig.request(lugh::http::verb::post, "/api/v1/ldap/posix/allocate");
  ASSERT_EQ(done.status, 200u);
  EXPECT_EQ(done.body.at("users"), 1);
  EXPECT_EQ(done.body.at("groups"), 0);
}

// A membership the space will not remove leaves the person in the group, and says so.
TEST_F(PosixTest, AMembershipTheSpaceWillNotRemove) {
  const auto alice = person("alice");
  const auto staff = group("staff");
  ASSERT_TRUE(wait_for<Outcome<>>([&](Executor executor, auto done) {
                rig.directory->add_member(rig.admin, staff.value.id, alice.value.id, kTestDeadline, executor, done);
              }).ok());
  rig.shared.space.fail_next_commit = Fault::failed;
  EXPECT_EQ(wait_for<Outcome<>>([&](Executor executor, auto done) {
              rig.directory->remove_member(rig.admin, staff.value.id, alice.value.id, kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  EXPECT_EQ(read_value<std::vector<std::string>>([&](Executor executor, auto done) { rig.directory->members(staff.value.id, kTestDeadline, executor, done); }),
            std::vector<std::string>{alice.value.id});
}
