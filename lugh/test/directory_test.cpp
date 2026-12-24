//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/directory.h"

#include <gtest/gtest.h>

#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using namespace lugh::directory;

namespace {

class RecordingDependent : public Dependent {
 public:
  void forget(lugh::audit::Actor, std::string user_id, lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Status> done) override {
    forgotten.push_back(user_id);
    lugh::answer_now<lugh::Status>(executor, std::move(done), lugh::Status::success());
  }
  std::vector<std::string> forgotten;
};

class DirectoryTest : public ::testing::Test {
 protected:
  AuthnRig rig;
  std::shared_ptr<Directory>& directory = rig.directory;
  lugh::audit::Actor admin = rig.admin;
};

}  // namespace

TEST_F(DirectoryTest, APersonStartsNotEnrolled) {
  const auto made = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    directory->create_user(admin, {Kind::person, "Alice", "Alice@Example.com", "Alice Smith", "", ""}, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_EQ(made.value.id.size(), 32u);
  EXPECT_EQ(made.value.version, 1u);
  EXPECT_EQ(made.value.name, "alice");
  EXPECT_EQ(made.value.email, "alice@example.com");
  EXPECT_FALSE(made.value.enrolled);
  EXPECT_FALSE(made.value.disabled);
  EXPECT_EQ(made.value.created, 1792281600u);

  const auto found = read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { directory->user(made.value.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(found);
  EXPECT_EQ(found->display_name, "Alice Smith");
  EXPECT_EQ(read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->user_by_name("ALICE", kTestDeadline, executor, done);
            })->id,
            made.value.id);
  EXPECT_EQ(read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->user_by_email("alice@EXAMPLE.com", kTestDeadline, executor, done);
            })->id,
            made.value.id);
  EXPECT_EQ(read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->user_by_login("alice@example.com", kTestDeadline, executor, done);
            })->id,
            made.value.id);
  EXPECT_EQ(read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->user_by_login("alice", kTestDeadline, executor, done);
            })->id,
            made.value.id);
  EXPECT_TRUE(rig.audited("user.create"));
}

TEST_F(DirectoryTest, AServiceIsEnrolledAndNeedsNoAddress) {
  const auto made = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    directory->create_user(admin, {Kind::service, "backup", "", "Nightly backup", "", ""}, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_TRUE(made.value.enrolled);
  EXPECT_EQ(made.value.kind, Kind::service);
}

TEST_F(DirectoryTest, WhatCannotBeStoredIsRefused) {
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->create_user(admin, {Kind::person, "al ice", "a@example.com", "", "", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->create_user(admin, {Kind::person, "alice", "not an address", "", "", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->create_user(admin, {Kind::person, "alice", "a@example.com", "bell\x07", "", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
  EXPECT_TRUE(
      read_value<std::vector<lugh::directory::User>>([&](lugh::Executor executor, auto done) { directory->users(kTestDeadline, executor, done); }).empty());
}

TEST_F(DirectoryTest, NamesAndAddressesAreUniqueWhateverTheCase) {
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                directory->create_user(admin, {Kind::person, "alice", "alice@example.com", "", "", ""}, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->create_user(admin, {Kind::person, "ALICE", "other@example.com", "", "", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::duplicate);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->create_user(admin, {Kind::person, "alice2", "ALICE@example.com", "", "", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::duplicate);
  EXPECT_EQ(read_value<std::vector<lugh::directory::User>>([&](lugh::Executor executor, auto done) { directory->users(kTestDeadline, executor, done); }).size(),
            1u);
}

TEST_F(DirectoryTest, NamePartsAreOptionalAndChecked) {
  const auto alice = rig.person("alice");
  EXPECT_TRUE(alice.given_name.empty());
  EXPECT_TRUE(alice.family_name.empty());

  const auto named = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    directory->update_user(admin, alice.id, {std::nullopt, std::nullopt, std::nullopt, "Alice", "Smith"}, alice.version, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(named.ok()) << named.message;
  EXPECT_EQ(named.value.given_name, "Alice");
  EXPECT_EQ(named.value.family_name, "Smith");
  EXPECT_EQ(named.value.version, 2u);
  const auto read =
      read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) { directory->user(alice.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(read);
  EXPECT_EQ(read->family_name, "Smith");

  // Setting the same again changes nothing, so the version stays.
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {std::nullopt, std::nullopt, std::nullopt, "Alice", std::nullopt}, std::nullopt, kTestDeadline, executor,
                                     done);
            }).value.version,
            2u);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {std::nullopt, std::nullopt, std::nullopt, std::nullopt, "tab\there"}, std::nullopt, kTestDeadline,
                                     executor, done);
            }).fault,
            Fault::invalid);

  lugh::directory::NewUser fresh;
  fresh.name = "bob";
  fresh.email = "bob@example.com";
  fresh.given_name = std::string(129, 'b');
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->create_user(admin, fresh, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
}

TEST_F(DirectoryTest, UpdatesAreChangedFieldsOnlyAndCheckTheVersion) {
  const auto alice = rig.person("alice");
  rig.person("bob");

  const auto renamed = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    directory->update_user(admin, alice.id, {"Alicia", std::nullopt, std::nullopt, std::nullopt, std::nullopt}, alice.version, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(renamed.ok()) << renamed.message;
  EXPECT_EQ(renamed.value.name, "alicia");
  EXPECT_EQ(renamed.value.email, "alice@example.com");
  EXPECT_EQ(renamed.value.version, 2u);
  EXPECT_FALSE(read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { directory->user_by_name("alice", kTestDeadline, executor, done); }));

  // A writer holding the old version loses.
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {std::nullopt, std::nullopt, "A", std::nullopt, std::nullopt}, alice.version, kTestDeadline, executor,
                                     done);
            }).fault,
            Fault::conflict);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {"bob", std::nullopt, std::nullopt, std::nullopt, std::nullopt}, std::nullopt, kTestDeadline, executor,
                                     done);
            }).fault,
            Fault::duplicate);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {std::nullopt, "not an address", std::nullopt, std::nullopt, std::nullopt}, std::nullopt, kTestDeadline,
                                     executor, done);
            }).fault,
            Fault::invalid);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, "nobody", {}, std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);

  // Nothing changed is no write.
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {"alicia", std::nullopt, std::nullopt, std::nullopt, std::nullopt}, std::nullopt, kTestDeadline, executor,
                                     done);
            }).value.version,
            2u);
}

TEST_F(DirectoryTest, DisablingIsAuditedAndReversible) {
  const auto alice = rig.person("alice");
  const auto off = wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, executor, done); });
  ASSERT_TRUE(off.ok());
  EXPECT_TRUE(off.value.disabled);
  EXPECT_TRUE(rig.audited("user.disable"));
  const auto on = wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { directory->disable_user(admin, alice.id, false, std::nullopt, kTestDeadline, executor, done); });
  EXPECT_FALSE(on.value.disabled);
  EXPECT_TRUE(rig.audited("user.enable"));
}

TEST_F(DirectoryTest, RemovalTakesEverythingOfTheirsAndFreesTheName) {
  auto dependent = std::make_shared<RecordingDependent>();
  directory->dependent_add(dependent);
  const auto alice = rig.person("alice");
  const auto group = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                       directory->create_group(admin, "staff", "", kTestDeadline, executor, done);
                     }).value;
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->add_member(admin, group.id, alice.id, kTestDeadline, executor, done);
              }).ok());

  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->remove_user(admin, alice.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_FALSE(
      read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) { directory->user(alice.id, kTestDeadline, executor, done); }));
  EXPECT_TRUE(
      read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { directory->members(group.id, kTestDeadline, executor, done); }).empty());
  EXPECT_EQ(dependent->forgotten, std::vector<std::string>{alice.id});
  EXPECT_TRUE(rig.audited("user.remove"));

  // A new person may take the name, under a new ID.
  const auto again = rig.person("alice");
  EXPECT_NE(again.id, alice.id);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              directory->remove_user(admin, alice.id, std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
}

TEST_F(DirectoryTest, RemovalChecksTheVersion) {
  const auto alice = rig.person("alice");
  wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, executor, done); });
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              directory->remove_user(admin, alice.id, alice.version, kTestDeadline, executor, done);
            }).fault,
            Fault::conflict);
  EXPECT_TRUE(
      read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) { directory->user(alice.id, kTestDeadline, executor, done); }));
}

TEST_F(DirectoryTest, GroupsAndMembers) {
  const auto alice = rig.person("alice");
  const auto bob = rig.person("bob");
  const auto staff = wait_for<lugh::Outcome<lugh::directory::Group>>(
      [&](lugh::Executor executor, auto done) { directory->create_group(admin, "Staff", "Everyone", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  EXPECT_EQ(staff.value.name, "staff");
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
              directory->create_group(admin, "STAFF", "", kTestDeadline, executor, done);
            }).fault,
            Fault::duplicate);
  const auto admins = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                        directory->create_group(admin, "admins", "", kTestDeadline, executor, done);
                      }).value;

  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, executor, done);
              }).ok());
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->add_member(admin, staff.value.id, bob.id, kTestDeadline, executor, done);
              }).ok());
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->add_member(admin, admins.id, alice.id, kTestDeadline, executor, done);
              }).ok());
  // Again: no second membership.
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, executor, done);
              }).ok());

  EXPECT_EQ(read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) {
              directory->members(staff.value.id, kTestDeadline, executor, done);
            }).size(),
            2u);
  EXPECT_EQ(
      read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { directory->groups_of(alice.id, kTestDeadline, executor, done); }).size(),
      2u);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              directory->add_member(admin, "nothing", alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              directory->add_member(admin, staff.value.id, "nobody", kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);

  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->remove_member(admin, staff.value.id, alice.id, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(
      read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { directory->members(staff.value.id, kTestDeadline, executor, done); }),
      std::vector<std::string>{bob.id});
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
              directory->remove_member(admin, staff.value.id, alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);

  // A removal is final for its record, not for the person: they can join again.
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) {
              directory->members(staff.value.id, kTestDeadline, executor, done);
            }).size(),
            2u);

  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                directory->remove_group(admin, staff.value.id, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { directory->groups_of(alice.id, kTestDeadline, executor, done); }),
            std::vector<std::string>{admins.id});
  EXPECT_FALSE(read_value<std::optional<lugh::directory::Group>>(
      [&](lugh::Executor executor, auto done) { directory->group_by_name("staff", kTestDeadline, executor, done); }));
}

TEST_F(DirectoryTest, GroupUpdates) {
  const auto group = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                       directory->create_group(admin, "staff", "", kTestDeadline, executor, done);
                     }).value;
  wait_for<lugh::Outcome<lugh::directory::Group>>(
      [&](lugh::Executor executor, auto done) { directory->create_group(admin, "admins", "", kTestDeadline, executor, done); });
  const auto changed = wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
    directory->update_group(admin, group.id, {"people", "Everyone here"}, group.version, kTestDeadline, executor, done);
  });
  ASSERT_TRUE(changed.ok());
  EXPECT_EQ(changed.value.name, "people");
  EXPECT_EQ(changed.value.description, "Everyone here");
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
              directory->update_group(admin, group.id, {"admins", std::nullopt}, std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::duplicate);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
              directory->update_group(admin, group.id, {std::nullopt, "x"}, group.version, kTestDeadline, executor, done);
            }).fault,
            Fault::conflict);
}

TEST_F(DirectoryTest, EveryChangeNamesItsActor) {
  rig.person("alice");
  const auto entry = audit_entries(rig.audit, 1, 1).at(0);
  EXPECT_EQ(entry.event.actor, "admin");
  EXPECT_EQ(entry.event.source, "192.0.2.10");
}

namespace {

// A store whose reads take longer than any deadline the test gives: the answer arrives,
// late, after the caller has been told.
class SlowStore : public lugh::store::Store {
 public:
  explicit SlowStore(std::shared_ptr<lugh::store::Store> inner) : _inner(std::move(inner)) {}
  lugh::Task<std::optional<lugh::store::Record>> get(std::string table, std::string key) const override {
    co_await _pause();
    co_return co_await _inner->get(std::move(table), std::move(key));
  }
  lugh::Task<std::optional<lugh::store::Record>> find(std::string table, std::string index, std::string value) const override {
    co_await _pause();
    co_return co_await _inner->find(std::move(table), std::move(index), std::move(value));
  }
  lugh::Task<std::vector<lugh::store::Record>> list(std::string table) const override {
    co_await _pause();
    co_return co_await _inner->list(std::move(table));
  }
  lugh::Task<bool> removed(std::string table, std::string key) const override { co_return co_await _inner->removed(std::move(table), std::move(key)); }
  lugh::Task<lugh::store::Write> put(std::string table, std::string key, lugh::SecureBuffer value, std::optional<std::uint64_t> expected) override {
    co_return co_await _inner->put(std::move(table), std::move(key), std::move(value), expected);
  }
  lugh::Task<lugh::store::Write> remove(std::string table, std::string key, std::optional<std::uint64_t> expected) override {
    co_return co_await _inner->remove(std::move(table), std::move(key), expected);
  }

 private:
  static lugh::Task<void> _pause() {
    boost::asio::steady_timer timer(co_await boost::asio::this_coro::executor, std::chrono::milliseconds(300));
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
  std::shared_ptr<lugh::store::Store> _inner;
};

}  // namespace

// A read past its deadline timed out, never "no such user": a timeout must not pass for
// absence. A write past its deadline says it may yet be made.
TEST_F(DirectoryTest, PastTheDeadlineIsATimeoutNeverAbsence) {
  auto slow = std::make_shared<lugh::directory::Directory>(rig.logger, std::make_shared<SlowStore>(rig.store), rig.wall, password_ports().entropy, rig.audit);
  const auto read = wait_for<lugh::Outcome<std::optional<lugh::directory::User>>>(
      [&](lugh::Executor executor, auto done) { slow->user_by_name("alice", std::chrono::milliseconds(20), executor, done); });
  EXPECT_EQ(read.fault, Fault::timed_out);
  EXPECT_NE(read.message.find("deadline"), std::string::npos) << read.message;

  const auto made = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
    slow->create_user(admin, {Kind::person, "alice", "", "", "", ""}, std::chrono::milliseconds(20), executor, done);
  });
  EXPECT_EQ(made.fault, Fault::timed_out);
  EXPECT_NE(made.message.find("may yet be made"), std::string::npos) << made.message;
}

// The store's refusals as the directory says them: what is gone is not found, a stale version
// is a conflict, a taken unique value a duplicate.
TEST(DirectoryFaults, TheStoresRefusalsAsTheDirectorySaysThem) {
  using lugh::store::StoreError;
  EXPECT_EQ(fault_of(StoreError::none), Fault::none);
  EXPECT_EQ(fault_of(StoreError::not_found), Fault::not_found);
  EXPECT_EQ(fault_of(StoreError::removed), Fault::not_found);
  EXPECT_EQ(fault_of(StoreError::conflict), Fault::conflict);
  EXPECT_EQ(fault_of(StoreError::duplicate), Fault::duplicate);
  EXPECT_EQ(fault_of(StoreError::invalid), Fault::invalid);
  EXPECT_EQ(fault_of(StoreError::failed), Fault::failed);
}

// A display name and a group's description are printable UTF-8 within their caps, when made and
// when changed (records.h).
TEST_F(DirectoryTest, DisplayNamesAndDescriptionsArePrintable) {
  const auto alice = rig.person("alice");
  UserChange shown;
  shown.display_name = std::string("Alice\x07");
  EXPECT_EQ(wait_for<lugh::Outcome<User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, shown, std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
  shown.display_name = std::string(kMostDisplayBytes + 1, 'a');
  EXPECT_EQ(wait_for<lugh::Outcome<User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, shown, std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);

  const auto bell = std::string("ring\x07");
  EXPECT_EQ(wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) {
              directory->create_group(admin, "staff", bell, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
  const auto staff =
      wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok()) << staff.message;
  GroupChange described;
  described.description = std::string(kMostDescriptionBytes + 1, 'a');
  EXPECT_EQ(wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) {
              directory->update_group(admin, staff.value.id, described, std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::invalid);
  EXPECT_EQ(read_value<std::optional<User>>([&](lugh::Executor executor, auto done) { directory->user(alice.id, kTestDeadline, executor, done); })->version,
            alice.version)
      << "nothing changed";
}

namespace {

// What a call answers with the next read of `table` failing, as a failed disk's does.
template <class Answer, class Call>
Answer with_read_failing(AuthnRig& rig, const char* table, Call call) {
  rig.store->fail_reads(table);
  return wait_for<Answer>(call);
}

}  // namespace

// A read the store fails is a failure, never an absence (lugh/store/store_calls.h): not "no such
// user", not an empty list, and not a change made on what could not be read.
TEST_F(DirectoryTest, AStoreThatCannotBeReadIsNeverTakenForAbsence) {
  const auto alice = rig.person("alice");
  const auto staff =
      wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  using OneUser = lugh::Outcome<std::optional<User>>;
  using OneGroup = lugh::Outcome<std::optional<Group>>;
  using Names = lugh::Outcome<std::vector<std::string>>;
  EXPECT_FALSE((with_read_failing<OneUser>(rig, kUsers, [&](lugh::Executor e, auto d) { directory->user(alice.id, kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE((with_read_failing<OneUser>(rig, kUsers, [&](lugh::Executor e, auto d) { directory->user_by_name("alice", kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE(
      (with_read_failing<OneUser>(rig, kUsers, [&](lugh::Executor e, auto d) { directory->user_by_email("alice@example.com", kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE(
      (with_read_failing<lugh::Outcome<std::vector<User>>>(rig, kUsers, [&](lugh::Executor e, auto d) { directory->users(kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE((with_read_failing<OneGroup>(rig, kGroups, [&](lugh::Executor e, auto d) { directory->group(staff.value.id, kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE((with_read_failing<OneGroup>(rig, kGroups, [&](lugh::Executor e, auto d) { directory->group_by_name("staff", kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE(
      (with_read_failing<lugh::Outcome<std::vector<Group>>>(rig, kGroups, [&](lugh::Executor e, auto d) { directory->groups(kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE((with_read_failing<Names>(rig, kMemberships, [&](lugh::Executor e, auto d) { directory->members(staff.value.id, kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE((with_read_failing<Names>(rig, kMemberships, [&](lugh::Executor e, auto d) { directory->groups_of(alice.id, kTestDeadline, e, d); }).ok()));

  // Changes read first, and a failed read changes nothing.
  using Changed = lugh::Outcome<User>;
  UserChange renamed;
  renamed.display_name = "Alice B";
  EXPECT_FALSE((with_read_failing<Changed>(rig, kUsers, [&](lugh::Executor e, auto d) {
                  directory->update_user(admin, alice.id, renamed, std::nullopt, kTestDeadline, e, d);
                }).ok()));
  EXPECT_FALSE((with_read_failing<Changed>(rig, kUsers, [&](lugh::Executor e, auto d) {
                  directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, e, d);
                }).ok()));
  EXPECT_FALSE(
      (with_read_failing<Changed>(rig, kUsers, [&](lugh::Executor e, auto d) { directory->enrolled_set(admin, alice.id, true, kTestDeadline, e, d); }).ok()));
  EXPECT_FALSE((with_read_failing<lugh::Outcome<>>(rig, kUsers, [&](lugh::Executor e, auto d) {
                  directory->remove_user(admin, alice.id, std::nullopt, kTestDeadline, e, d);
                }).ok()));
  GroupChange described;
  described.description = "everyone";
  EXPECT_FALSE((with_read_failing<lugh::Outcome<Group>>(rig, kGroups, [&](lugh::Executor e, auto d) {
                  directory->update_group(admin, staff.value.id, described, std::nullopt, kTestDeadline, e, d);
                }).ok()));
  EXPECT_FALSE((with_read_failing<lugh::Outcome<>>(rig, kGroups, [&](lugh::Executor e, auto d) {
                  directory->remove_group(admin, staff.value.id, std::nullopt, kTestDeadline, e, d);
                }).ok()));
  for (const auto* table : {kGroups, kUsers, kMemberships}) {
    EXPECT_FALSE((with_read_failing<lugh::Outcome<>>(
                      rig, table, [&](lugh::Executor e, auto d) { directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); })
                      .ok()))
        << table;
  }
  EXPECT_FALSE((with_read_failing<lugh::Outcome<>>(rig, kMemberships, [&](lugh::Executor e, auto d) {
                  directory->remove_member(admin, staff.value.id, alice.id, kTestDeadline, e, d);
                }).ok()));

  const auto after = read_value<std::optional<User>>([&](lugh::Executor e, auto d) { directory->user(alice.id, kTestDeadline, e, d); });
  ASSERT_TRUE(after);
  EXPECT_EQ(after->version, alice.version) << "nothing changed";
  EXPECT_TRUE(read_value<std::vector<std::string>>([&](lugh::Executor e, auto d) { directory->groups_of(alice.id, kTestDeadline, e, d); }).empty());
}

// A write the store refuses changes nothing, and says why.
TEST_F(DirectoryTest, AWriteTheStoreRefusesChangesNothing) {
  const auto alice = rig.person("alice");
  const auto staff =
      wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  rig.store->fail_writes(kUsers, lugh::store::StoreError::failed);
  EXPECT_EQ(
      wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, e, d); }).fault,
      Fault::failed);
  rig.store->fail_writes(kMemberships, lugh::store::StoreError::failed);
  EXPECT_FALSE(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); }).ok());
  rig.store->fail_writes(kGroups, lugh::store::StoreError::failed);
  EXPECT_FALSE(
      wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_group(admin, staff.value.id, std::nullopt, kTestDeadline, e, d); }).ok());
  rig.store->fail_writes(kUsers, lugh::store::StoreError::failed);
  EXPECT_FALSE(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_user(admin, alice.id, std::nullopt, kTestDeadline, e, d); }).ok());

  const auto after = read_value<std::optional<User>>([&](lugh::Executor e, auto d) { directory->user(alice.id, kTestDeadline, e, d); });
  ASSERT_TRUE(after);
  EXPECT_FALSE(after->disabled);
  EXPECT_TRUE(read_value<std::optional<Group>>([&](lugh::Executor e, auto d) { directory->group(staff.value.id, kTestDeadline, e, d); }));
}

// Who is not there is not found, a version that has moved on is a conflict, and a change to
// what is already so is no change: the version stays, and nothing is audited for it.
TEST_F(DirectoryTest, UnknownStaleAndUnchanged) {
  const auto alice = rig.person("alice");
  const auto staff = wait_for<lugh::Outcome<Group>>(
      [&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "the staff", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  EXPECT_EQ(
      wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->disable_user(admin, "nobody", true, std::nullopt, kTestDeadline, e, d); }).fault,
      Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->enrolled_set(admin, "nobody", true, kTestDeadline, e, d); }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) {
              directory->update_group(admin, "nobody", GroupChange{}, std::nullopt, kTestDeadline, e, d);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_group(admin, "nobody", std::nullopt, kTestDeadline, e, d); }).fault,
            Fault::not_found);

  EXPECT_EQ(wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) {
              directory->disable_user(admin, alice.id, true, alice.version + 1, kTestDeadline, e, d);
            }).fault,
            Fault::conflict);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) {
              directory->remove_group(admin, staff.value.id, staff.value.version + 1, kTestDeadline, e, d);
            }).fault,
            Fault::conflict);

  const auto still =
      wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->disable_user(admin, alice.id, false, std::nullopt, kTestDeadline, e, d); });
  ASSERT_TRUE(still.ok());
  EXPECT_EQ(still.value.version, alice.version);
  const auto enrolled =
      wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->enrolled_set(admin, alice.id, alice.enrolled, kTestDeadline, e, d); });
  ASSERT_TRUE(enrolled.ok());
  EXPECT_EQ(enrolled.value.version, alice.version);
  UserChange same;
  same.email = alice.email;
  same.display_name = alice.display_name;
  same.family_name = alice.family_name;
  const auto unchanged_user =
      wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->update_user(admin, alice.id, same, std::nullopt, kTestDeadline, e, d); });
  ASSERT_TRUE(unchanged_user.ok()) << unchanged_user.message;
  EXPECT_EQ(unchanged_user.value.email, alice.email);
  GroupChange same_group;
  same_group.name = "staff";
  same_group.description = "the staff";
  const auto unchanged_group = wait_for<lugh::Outcome<Group>>(
      [&](lugh::Executor e, auto d) { directory->update_group(admin, staff.value.id, same_group, std::nullopt, kTestDeadline, e, d); });
  ASSERT_TRUE(unchanged_group.ok());
  EXPECT_EQ(unchanged_group.value.version, staff.value.version);

  GroupChange bad_name;
  bad_name.name = "two words";
  EXPECT_EQ(wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) {
              directory->update_group(admin, staff.value.id, bad_name, std::nullopt, kTestDeadline, e, d);
            }).fault,
            Fault::invalid);
  EXPECT_EQ(wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) { directory->create_group(admin, "two words", "", kTestDeadline, e, d); }).fault,
            Fault::invalid);
  // A lookup by what could never be a name or an address finds no one, without asking the store.
  EXPECT_FALSE(read_value<std::optional<User>>([&](lugh::Executor e, auto d) { directory->user_by_email("not an address", kTestDeadline, e, d); }));
  EXPECT_FALSE(read_value<std::optional<Group>>([&](lugh::Executor e, auto d) { directory->group_by_name("two words", kTestDeadline, e, d); }));
}

// A record that does not decode is not a user, a group or a membership: lists leave it out, and a
// read of it finds nothing.
TEST_F(DirectoryTest, RecordsThatDoNotDecodeAreLeftOut) {
  const auto alice = rig.person("alice");
  const std::vector<unsigned char> garbage{0xff, 0x00, 0x13, 0x37};
  ASSERT_TRUE(rig.store->put_now(kUsers, "garbage", garbage).ok());
  ASSERT_TRUE(rig.store->put_now(kGroups, "garbage", garbage).ok());
  ASSERT_TRUE(rig.store->put_now(kMemberships, "garbage/" + alice.id + "/00", garbage).ok());
  const auto users = read_value<std::vector<User>>([&](lugh::Executor e, auto d) { directory->users(kTestDeadline, e, d); });
  ASSERT_EQ(users.size(), 1u);
  EXPECT_EQ(users[0].id, alice.id);
  EXPECT_TRUE(read_value<std::vector<Group>>([&](lugh::Executor e, auto d) { directory->groups(kTestDeadline, e, d); }).empty());
  EXPECT_FALSE(read_value<std::optional<User>>([&](lugh::Executor e, auto d) { directory->user("garbage", kTestDeadline, e, d); }));
  EXPECT_FALSE(read_value<std::optional<Group>>([&](lugh::Executor e, auto d) { directory->group("garbage", kTestDeadline, e, d); }));
  EXPECT_TRUE(read_value<std::vector<std::string>>([&](lugh::Executor e, auto d) { directory->groups_of(alice.id, kTestDeadline, e, d); }).empty());
}
