//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/directory/directory.h"

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>

#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::SecureBuffer;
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
  std::optional<User> read(const std::string& id) {
    return read_value<std::optional<User>>([&](lugh::Executor executor, auto done) { directory->user(id, kTestDeadline, executor, done); });
  }
  lugh::Outcome<std::optional<User>> find(const std::string& name) {
    return wait_for<lugh::Outcome<std::optional<User>>>(
        [&](lugh::Executor executor, auto done) { directory->user_by_name(name, kTestDeadline, executor, done); });
  }
  lugh::Outcome<User> update(const std::string& id, const UserChange& change, std::optional<std::uint64_t> expected = std::nullopt) {
    return wait_for<lugh::Outcome<User>>(
        [&](lugh::Executor executor, auto done) { directory->update_user(admin, id, change, expected, kTestDeadline, executor, done); });
  }
  Head newest() {
    return read_value<Head>([&](lugh::Executor executor, auto done) { space.newest(kTestDeadline, executor, done); });
  }
  std::uint64_t generation() { return newest().generation; }
  std::vector<SecureBuffer> values_of(const std::string& key) {
    const auto at = newest();
    return read_value<Stored>([&](lugh::Executor executor, auto done) { space.read(at, key, kTestDeadline, executor, done); }).values;
  }
  // The record as the space holds it, for a test to edit as another node would.
  SharedUser stored(const std::string& id) { return read_user(values_of(user_key(id))).value(); }
  // The same with one field edited there.
  SharedUser edited(SharedUser user, Stamped<std::string> SharedUser::* field, const std::string& to) {
    const auto stamp = user.next_stamp(rig.wall.unix_us());
    (user.*field).set(to, stamp);
    user.touch(stamp);
    return user;
  }

  // Made first, for a test whose change is still under way when its caller has been answered.
  boost::asio::io_context io;
  AuthnRig rig;
  MemorySpace& space = rig.shared.space;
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
  EXPECT_NE(made.value.version, 0u);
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
  EXPECT_NE(named.value.version, alice.version);
  const auto read =
      read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) { directory->user(alice.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(read);
  EXPECT_EQ(read->family_name, "Smith");

  // Setting the same again changes nothing, so the version stays.
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              directory->update_user(admin, alice.id, {std::nullopt, std::nullopt, std::nullopt, "Alice", std::nullopt}, std::nullopt, kTestDeadline, executor,
                                     done);
            }).value.version,
            named.value.version);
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
  EXPECT_NE(renamed.value.version, alice.version);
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
            renamed.value.version);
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

// A change past its deadline says it may yet be made. A creation that had not begun by then is not. A read waits on nothing: it
// is answered from what this node holds, though the space answers no one.
TEST_F(DirectoryTest, PastItsDeadlineACreationNotYetBegunIsNotMade) {
  const auto alice = rig.person("alice");
  const auto before = generation();
  space.holding = true;
  std::optional<lugh::Outcome<User>> made;
  directory->create_user(admin, {Kind::person, "bob", "", "", "", ""}, std::chrono::milliseconds(20), io.get_executor(),
                         [&](lugh::Outcome<User> answer) { made = std::move(answer); });
  io.run();
  ASSERT_TRUE(made);
  EXPECT_EQ(made->fault, Fault::timed_out);
  EXPECT_NE(made->message.find("may yet be made"), std::string::npos) << made->message;
  EXPECT_TRUE(read(alice.id));

  space.holding = false;
  space.release();
  rig.shared.followed();
  io.restart();
  io.run();
  EXPECT_EQ(generation(), before);
}

// One whose commit was made and whose answer came late was made, and is read once this node has met it.
TEST_F(DirectoryTest, PastItsDeadlineAChangeCommittedIsMade) {
  space.before_commit = [&] { space.holding = true; };
  std::optional<lugh::Outcome<User>> made;
  directory->create_user(admin, {Kind::person, "bob", "", "", "", ""}, std::chrono::seconds(1), io.get_executor(),
                         [&](lugh::Outcome<User> answer) { made = std::move(answer); });
  io.run();
  ASSERT_TRUE(made);
  EXPECT_EQ(made->fault, Fault::timed_out);

  space.holding = false;
  space.release();
  rig.shared.followed();
  EXPECT_TRUE(read_value<std::optional<User>>([&](lugh::Executor executor, auto done) { directory->user_by_name("bob", kTestDeadline, executor, done); }));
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

// While the space holds a record this node cannot read, every read is a failure, never an absence: not "no such user", not an
// empty list, and not a change made on what could not be read. It ends when the record is mended.
TEST_F(DirectoryTest, ADirectoryThatCannotBeReadIsNeverTakenForAbsence) {
  const auto alice = rig.person("alice");
  const auto staff =
      wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  rig.shared.spoil();
  using OneUser = lugh::Outcome<std::optional<User>>;
  using OneGroup = lugh::Outcome<std::optional<Group>>;
  using Names = lugh::Outcome<std::vector<std::string>>;
  using Users = lugh::Outcome<std::vector<User>>;
  using Groups = lugh::Outcome<std::vector<Group>>;
  using Members = lugh::Outcome<std::vector<Membership>>;
  EXPECT_EQ(wait_for<OneUser>([&](lugh::Executor e, auto d) { directory->user(alice.id, kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<OneUser>([&](lugh::Executor e, auto d) { directory->user_by_name("alice", kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<OneUser>([&](lugh::Executor e, auto d) { directory->user_by_email("alice@example.com", kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<Users>([&](lugh::Executor e, auto d) { directory->users(kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<OneGroup>([&](lugh::Executor e, auto d) { directory->group(staff.value.id, kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<OneGroup>([&](lugh::Executor e, auto d) { directory->group_by_name("staff", kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<Groups>([&](lugh::Executor e, auto d) { directory->groups(kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<Names>([&](lugh::Executor e, auto d) { directory->members(staff.value.id, kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<Names>([&](lugh::Executor e, auto d) { directory->groups_of(alice.id, kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<Members>([&](lugh::Executor e, auto d) { directory->memberships(kTestDeadline, e, d); }).fault, Fault::failed);

  // Changes read first, and a failed read changes nothing.
  const auto before = generation();
  using Changed = lugh::Outcome<User>;
  UserChange renamed;
  renamed.display_name = "Alice B";
  GroupChange described;
  described.description = "everyone";
  EXPECT_EQ(
      wait_for<Changed>([&](lugh::Executor e, auto d) { directory->create_user(admin, {Kind::person, "bob", "", "", "", ""}, kTestDeadline, e, d); }).fault,
      Fault::failed);
  EXPECT_EQ(wait_for<Changed>([&](lugh::Executor e, auto d) { directory->update_user(admin, alice.id, renamed, std::nullopt, kTestDeadline, e, d); }).fault,
            Fault::failed);
  EXPECT_EQ(wait_for<Changed>([&](lugh::Executor e, auto d) { directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, e, d); }).fault,
            Fault::failed);
  EXPECT_EQ(wait_for<Changed>([&](lugh::Executor e, auto d) { directory->enrolled_set(admin, alice.id, true, kTestDeadline, e, d); }).fault, Fault::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_user(admin, alice.id, std::nullopt, kTestDeadline, e, d); }).fault,
            Fault::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) {
              directory->update_group(admin, staff.value.id, described, std::nullopt, kTestDeadline, e, d);
            }).fault,
            Fault::failed);
  EXPECT_EQ(
      wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_group(admin, staff.value.id, std::nullopt, kTestDeadline, e, d); }).fault,
      Fault::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); }).fault,
            Fault::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); }).fault,
            Fault::failed);
  EXPECT_EQ(generation(), before);

  rig.shared.mend();
  const auto after = read_value<std::optional<User>>([&](lugh::Executor e, auto d) { directory->user(alice.id, kTestDeadline, e, d); });
  ASSERT_TRUE(after);
  EXPECT_EQ(after->version, alice.version) << "nothing changed";
  EXPECT_TRUE(read_value<std::vector<std::string>>([&](lugh::Executor e, auto d) { directory->groups_of(alice.id, kTestDeadline, e, d); }).empty());
}

// A commit the space does not make changes nothing, and what the space said of it is what the caller is told: refused is not
// the same as one that may yet land.
TEST_F(DirectoryTest, ACommitTheSpaceDoesNotMakeChangesNothing) {
  const auto alice = rig.person("alice");
  const auto staff =
      wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  for (const auto fault : {Fault::failed, Fault::refused, Fault::unavailable, Fault::timed_out}) {
    space.fail_next_commit = fault;
    EXPECT_EQ(wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) {
                directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, e, d);
              }).fault,
              fault);
  }
  space.fail_next_commit = Fault::failed;
  EXPECT_FALSE(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); }).ok());
  space.fail_next_commit = Fault::failed;
  EXPECT_FALSE(
      wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_group(admin, staff.value.id, std::nullopt, kTestDeadline, e, d); }).ok());
  space.fail_next_commit = Fault::failed;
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

// A record that does not decode, of any of the three kinds, stops every read: what cannot be read is not left out as though it
// were not there.
TEST_F(DirectoryTest, ARecordThatDoesNotDecodeStopsEveryRead) {
  const auto alice = rig.person("alice");
  for (const auto& key : {user_key("garbage"), group_key("garbage"), membership_key("garbage", alice.id, "00")}) {
    space.commit({{key, {SecureBuffer{0xff, 0x00, 0x13, 0x37}}}});
    rig.shared.followed();
    EXPECT_EQ(find("alice").fault, Fault::failed) << key;
    EXPECT_EQ(wait_for<lugh::Outcome<std::vector<Group>>>([&](lugh::Executor e, auto d) { directory->groups(kTestDeadline, e, d); }).fault, Fault::failed)
        << key;
    space.commit({{key, {}}});
    rig.shared.followed();
    EXPECT_TRUE(read(alice.id)) << key;
  }
}

// Another node's edit between a change's read and its commit is not lost, and neither is the change: it is made again over what
// is there now.
TEST_F(DirectoryTest, AChangeOvertakenIsMadeOverWhatOvertookIt) {
  const auto alice = rig.person("alice");
  const auto theirs = edited(stored(alice.id), &SharedUser::family_name, "Jones");
  space.before_commit = [&] { space.commit({{user_key(alice.id), {encode(theirs)}}}); };
  UserChange ours;
  ours.display_name = "Alice J";
  const auto made = update(alice.id, ours);
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_EQ(made.value.family_name, "Jones");
  EXPECT_EQ(made.value.display_name, "Alice J");
  EXPECT_EQ(read(alice.id)->version, made.value.version);
}

// A change that names the version it was made on is refused once another node has moved it, even between the read and the commit.
TEST_F(DirectoryTest, AChangeToAVersionOvertakenIsAConflict) {
  const auto alice = rig.person("alice");
  const auto theirs = edited(stored(alice.id), &SharedUser::family_name, "Jones");
  space.before_commit = [&] { space.commit({{user_key(alice.id), {encode(theirs)}}}); };
  UserChange ours;
  ours.display_name = "Alice J";
  EXPECT_EQ(update(alice.id, ours, alice.version).fault, Fault::conflict);
  rig.shared.followed();
  const auto after = read(alice.id);
  ASSERT_TRUE(after);
  EXPECT_EQ(after->family_name, "Jones");
  EXPECT_EQ(after->display_name, alice.display_name);
}

// Two nodes' edits to one person read as their merge. Writing the merge changes no version, so a caller who read before it may
// still name what they read; and a change leaves one value.
TEST_F(DirectoryTest, SettlingAnEntryKeepsItsVersion) {
  const auto alice = rig.person("alice");
  const auto base = stored(alice.id);
  const auto one = edited(base, &SharedUser::family_name, "Jones");
  const auto other = edited(base, &SharedUser::given_name, "Alicia");
  space.commit({{user_key(alice.id), {encode(one), encode(other)}}});
  rig.shared.followed();
  const auto apart = read(alice.id);
  ASSERT_TRUE(apart);
  EXPECT_EQ(apart->family_name, "Jones");
  EXPECT_EQ(apart->given_name, "Alicia");
  EXPECT_NE(apart->version, alice.version);

  space.commit({{user_key(alice.id), {encode(merge(one, other))}}});
  rig.shared.followed();
  EXPECT_EQ(read(alice.id)->version, apart->version);

  space.commit({{user_key(alice.id), {encode(one), encode(other)}}});
  UserChange ours;
  ours.display_name = "Alice J";
  const auto made = update(alice.id, ours, apart->version);
  ASSERT_TRUE(made.ok()) << made.message;
  EXPECT_EQ(made.value.family_name, "Jones");
  EXPECT_EQ(made.value.given_name, "Alicia");
  EXPECT_EQ(values_of(user_key(alice.id)).size(), 1u);
}

// A person and their memberships go together, in one commit: no head shows one without the other.
TEST_F(DirectoryTest, ARemovalTakesItsMembershipsInTheSameCommit) {
  const auto alice = rig.person("alice");
  const auto staff =
      wait_for<lugh::Outcome<Group>>([&](lugh::Executor executor, auto done) { directory->create_group(admin, "staff", "", kTestDeadline, executor, done); });
  ASSERT_TRUE(staff.ok());
  ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); }).ok());
  const auto memberships = read_value<std::vector<Membership>>([&](lugh::Executor e, auto d) { directory->memberships(kTestDeadline, e, d); });
  ASSERT_EQ(memberships.size(), 1u);
  const auto key = std::string(kMembershipKeys) + memberships[0].key;
  ASSERT_EQ(values_of(key).size(), 1u);

  const auto before = generation();
  ASSERT_TRUE(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_user(admin, alice.id, std::nullopt, kTestDeadline, e, d); }).ok());
  EXPECT_EQ(generation(), before + 1);
  EXPECT_TRUE(values_of(key).empty());
  EXPECT_TRUE(stored(alice.id).is_removed());
}

// Two nodes each made an "alice", neither having seen the other's. The name leads to neither until one of them is renamed; each
// is still read by its id.
TEST_F(DirectoryTest, ANameTwoPeopleHoldIsRefusedUntilOneIsRenamed) {
  const auto alice = rig.person("alice");
  const std::string other(32, 'b');
  space.commit({{user_key(other), {encode(SharedUser::make({Kind::person, "alice", "", "", "", "", std::nullopt}, rig.wall.unix_us()))}}});
  rig.shared.followed();
  const auto found = find("alice");
  EXPECT_EQ(found.fault, Fault::refused);
  EXPECT_NE(found.message.find("alice"), std::string::npos) << found.message;
  EXPECT_TRUE(read(alice.id));
  EXPECT_TRUE(read(other));
  EXPECT_EQ(wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) {
              directory->create_user(admin, {Kind::person, "alice", "", "", "", ""}, kTestDeadline, e, d);
            }).fault,
            Fault::duplicate);

  UserChange renamed;
  renamed.name = "alison";
  ASSERT_TRUE(update(other, renamed).ok());
  const auto one = find("alice");
  ASSERT_TRUE(one.ok()) << one.message;
  ASSERT_TRUE(one.value);
  EXPECT_EQ(one.value->id, alice.id);
}

// Two creations of one name under way at once on one node: one is made, and the other is told the name is taken.
TEST_F(DirectoryTest, OfTwoCreationsOfOneNameAtOnceOneIsMade) {
  std::vector<lugh::Outcome<User>> answers;
  const auto create = [&] {
    directory->create_user(admin, {Kind::person, "alice", "", "", "", ""}, kTestDeadline, io.get_executor(),
                           [&](lugh::Outcome<User> answer) { answers.push_back(std::move(answer)); });
  };
  create();
  create();
  io.run();
  ASSERT_EQ(answers.size(), 2u);
  EXPECT_NE(answers[0].ok(), answers[1].ok());
  EXPECT_EQ((answers[0].ok() ? answers[1] : answers[0]).fault, Fault::duplicate);
  EXPECT_TRUE(find("alice").ok());

  // The name is held by the record now, and by no change: once that is renamed it is free.
  UserChange renamed;
  renamed.name = "alison";
  ASSERT_TRUE(update((answers[0].ok() ? answers[0] : answers[1]).value.id, renamed).ok());
  EXPECT_TRUE(wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) {
                directory->create_user(admin, {Kind::person, "alice", "", "", "", ""}, kTestDeadline, e, d);
              }).ok());
}

// One creation asked for twice at once on one node is one person: the second is told to ask again, never that the name it is itself
// being given is another's (TODO/2026-12-26-cluster-model.md, "A retried creation").
TEST_F(DirectoryTest, ACreationAskedForAgainWhileItIsBeingMadeIsNeverADuplicate) {
  const auto creation = creation_of("user", "admin", "one act", "{}");
  std::vector<lugh::Outcome<User>> answers;
  const auto create = [&] {
    directory->create_user(
        admin, {Kind::person, "alice", "", "", "", ""}, kTestDeadline, io.get_executor(),
        [&](lugh::Outcome<User> answer) { answers.push_back(std::move(answer)); }, creation);
  };
  create();
  create();
  io.run();
  ASSERT_EQ(answers.size(), 2u);
  ASSERT_TRUE(answers[0].ok() || answers[1].ok());
  const auto& made = answers[0].ok() ? answers[0] : answers[1];
  const auto& other = answers[0].ok() ? answers[1] : answers[0];
  if (other.ok()) {
    EXPECT_EQ(other.value.id, made.value.id);
  } else {
    EXPECT_EQ(other.fault, Fault::unavailable) << other.message;
  }

  io.restart();
  create();
  io.run();
  ASSERT_EQ(answers.size(), 3u);
  ASSERT_TRUE(answers[2].ok()) << answers[2].message;
  EXPECT_EQ(answers[2].value.id, made.value.id);
  EXPECT_EQ(read_value<std::vector<User>>([&](lugh::Executor e, auto d) { directory->users(kTestDeadline, e, d); }).size(), 1u);
}

// A Change-Id is its caller's, for one kind of thing; the same on every node.
TEST(Creations, OneActOfOneCallerForOneKindOfThing) {
  const auto one = creation_of("user", "alice", "id", "body");
  EXPECT_EQ(one.id.size(), kAskedBytes);
  EXPECT_EQ(one.asked.size(), kAskedBytes);
  const auto again = creation_of("user", "alice", "id", "body");
  EXPECT_EQ(again.id, one.id);
  EXPECT_EQ(again.asked, one.asked);
  EXPECT_NE(creation_of("group", "alice", "id", "body").id, one.id);
  EXPECT_NE(creation_of("user", "bob", "id", "body").id, one.id);
  EXPECT_NE(creation_of("user", "alice", "other", "body").id, one.id);
  EXPECT_NE(creation_of("usera", "lice", "id", "body").id, one.id) << "where one part ends is part of it";
  EXPECT_EQ(creation_of("user", "alice", "id", "another").id, one.id);
  EXPECT_NE(creation_of("user", "alice", "id", "another").asked, one.asked);
}

// A commit that stands here and that no majority was seen to hold is made all the same; the log says what is owed.
TEST_F(DirectoryTest, AChangeShortOfAMajorityIsMadeAndLogged) {
  const auto log = std::make_shared<RecordingSink>();
  const auto changes = std::make_shared<Changes>(log, space, rig.shared.follower, rig.audit);
  const auto logged = std::make_shared<Directory>(log, changes, rig.shared.follower, rig.wall, password_ports().entropy);
  const auto create = [&](const std::string& name) {
    return wait_for<lugh::Outcome<User>>(
        [&](lugh::Executor e, auto d) { logged->create_user(admin, {Kind::person, name, "", "", "", ""}, kTestDeadline, e, d); });
  };
  const auto alice = create("alice");
  ASSERT_TRUE(alice.ok()) << alice.message;
  EXPECT_FALSE(owed(alice));
  EXPECT_EQ(log->count(dannan::status::LogLevel::warn, "no majority"), 0u);
  space.safe = false;
  const auto bob = create("bob");
  ASSERT_TRUE(bob.ok()) << bob.message;
  EXPECT_TRUE(owed(bob));
  EXPECT_TRUE(read(bob.value.id));
  EXPECT_EQ(log->count(dannan::status::LogLevel::warn, "no majority"), 1u);
}

// Cut off from most of the nodes, people and groups are made and renamed all the same (TODO/2026-12-26-cluster-model.md, "Unique
// values"): the name is not yet known to be theirs, and what this node knows to be taken is still refused.
TEST_F(DirectoryTest, CutOffANameOrAnAddressIsTakenAndNotYetConfirmed) {
  const auto alice = rig.person("alice");
  const auto staff = wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) { directory->create_group(admin, "staff", "", kTestDeadline, e, d); });
  ASSERT_TRUE(staff.ok());
  const auto user_made = [&](Kind kind, const std::string& name, const std::string& email) {
    return wait_for<lugh::Outcome<User>>(
        [&](lugh::Executor e, auto d) { directory->create_user(admin, {kind, name, email, "", "", ""}, kTestDeadline, e, d); });
  };
  const auto group_made = [&](const std::string& name) {
    return wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) { directory->create_group(admin, name, "", kTestDeadline, e, d); });
  };
  const auto asked = space.asked_caught_up.load();

  space.majority = false;
  const auto bob = user_made(Kind::person, "bob", "bob@example.com");
  ASSERT_TRUE(bob.ok()) << bob.message;
  EXPECT_TRUE(owed(bob));
  EXPECT_EQ(bob.value.name_claim, Claim::unconfirmed);
  EXPECT_EQ(bob.value.email_claim, Claim::unconfirmed);
  EXPECT_FALSE(bob.value.disabled);
  EXPECT_EQ(find("bob").value->id, bob.value.id) << "found by it at once";
  EXPECT_TRUE(owed(user_made(Kind::service, "backup", "")));
  const auto wheel = group_made("wheel");
  EXPECT_TRUE(owed(wheel)) << wheel.message;
  EXPECT_EQ(wheel.value.name_claim, Claim::unconfirmed);
  UserChange name;
  name.name = "alison";
  EXPECT_TRUE(owed(update(alice.id, name)));
  UserChange email;
  email.email = "alison@example.com";
  EXPECT_TRUE(owed(update(alice.id, email)));
  GroupChange group;
  group.name = "everyone";
  EXPECT_TRUE(owed(wait_for<lugh::Outcome<Group>>(
      [&](lugh::Executor e, auto d) { directory->update_group(admin, staff.value.id, group, std::nullopt, kTestDeadline, e, d); })));

  EXPECT_EQ(user_made(Kind::person, "bob", "").fault, Fault::duplicate);
  EXPECT_EQ(user_made(Kind::person, "carol", "bob@example.com").fault, Fault::duplicate);
  EXPECT_EQ(group_made("wheel").fault, Fault::duplicate);
  UserChange theirs;
  theirs.name = "bob";
  EXPECT_EQ(update(alice.id, theirs).fault, Fault::duplicate);
  EXPECT_EQ(space.asked_caught_up.load(), asked) << "nor were the other nodes waited for";
}

// What takes no name is made there all the same, a disable and a removal above all, and its caller is told it is owed.
TEST_F(DirectoryTest, CutOffEveryOtherChangeIsMade) {
  const auto alice = rig.person("alice");
  const auto bob = rig.person("bob");
  const auto staff = wait_for<lugh::Outcome<Group>>([&](lugh::Executor e, auto d) { directory->create_group(admin, "staff", "", kTestDeadline, e, d); });
  ASSERT_TRUE(staff.ok());

  space.majority = false;
  UserChange shown;
  shown.display_name = "Alice J";
  EXPECT_TRUE(owed(update(alice.id, shown)));
  const auto again = update(alice.id, shown);
  EXPECT_TRUE(again.ok()) << again.message;
  EXPECT_FALSE(owed(again)) << "nothing was left to change";
  GroupChange described;
  described.description = "the staff";
  EXPECT_TRUE(owed(wait_for<lugh::Outcome<Group>>(
      [&](lugh::Executor e, auto d) { directory->update_group(admin, staff.value.id, described, std::nullopt, kTestDeadline, e, d); })));
  EXPECT_TRUE(owed(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->add_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); })));
  EXPECT_TRUE(
      owed(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_member(admin, staff.value.id, alice.id, kTestDeadline, e, d); })));
  const auto disabled =
      wait_for<lugh::Outcome<User>>([&](lugh::Executor e, auto d) { directory->disable_user(admin, alice.id, true, std::nullopt, kTestDeadline, e, d); });
  ASSERT_TRUE(disabled.ok()) << disabled.message;
  EXPECT_TRUE(owed(disabled));
  EXPECT_TRUE(disabled.value.disabled);
  EXPECT_TRUE(owed(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_user(admin, bob.id, std::nullopt, kTestDeadline, e, d); })));
  EXPECT_FALSE(read(bob.id));
  EXPECT_TRUE(
      owed(wait_for<lugh::Outcome<>>([&](lugh::Executor e, auto d) { directory->remove_group(admin, staff.value.id, std::nullopt, kTestDeadline, e, d); })));
}

// A name another node gave out and this one had not heard of: both people are made and kept, and which has it is decided later.
TEST_F(DirectoryTest, ANameTakenOnANodeNotYetHeardIsBothTheirsUntilDecided) {
  const std::string other(32, 'b');
  space.before_commit = [&] {
    space.commit({{user_key(other), {encode(SharedUser::make({Kind::person, "alice", "", "", "", "", std::nullopt}, rig.wall.unix_us()))}}});
  };
  const auto made = wait_for<lugh::Outcome<User>>(
      [&](lugh::Executor e, auto d) { directory->create_user(admin, {Kind::person, "alice", "", "", "", ""}, kTestDeadline, e, d); });
  ASSERT_TRUE(made.ok()) << made.message;
  rig.shared.followed();
  for (const auto& id : {made.value.id, other}) {
    const auto kept = read(id);
    ASSERT_TRUE(kept) << id;
    EXPECT_EQ(kept->name, "alice");
    EXPECT_EQ(kept->name_claim, Claim::unconfirmed);
  }
  EXPECT_EQ(find("alice").fault, Fault::refused) << "it leads to neither until then";
}

// Whoever lost their name cannot sign in until an administrator gives them one: enabling them would not let them, and says so.
TEST_F(DirectoryTest, WhoeverLostTheirNameIsNotEnabledUntilTheyHaveOne) {
  const auto alice = rig.person("alice");
  const auto disable = [&](bool disabled) {
    return wait_for<lugh::Outcome<User>>(
        [&](lugh::Executor e, auto d) { directory->disable_user(admin, alice.id, disabled, std::nullopt, kTestDeadline, e, d); });
  };
  auto lost = stored(alice.id);
  const auto stamp = lost.next_stamp(rig.wall.unix_us());
  lost.name.lose(stamp);
  lost.touch(stamp);
  space.commit({{user_key(alice.id), {encode(lost)}}});
  rig.shared.followed();
  ASSERT_TRUE(read(alice.id)->disabled);

  const auto refused = disable(false);
  EXPECT_EQ(refused.fault, Fault::refused);
  EXPECT_NE(refused.message.find("alice"), std::string::npos) << refused.message;
  // Disabled by an administrator as well, they stay so when they are given a name.
  EXPECT_TRUE(disable(true).ok());
  EXPECT_EQ(disable(false).fault, Fault::refused);
  UserChange renamed;
  renamed.name = "alison";
  const auto named = update(alice.id, renamed);
  ASSERT_TRUE(named.ok()) << named.message;
  EXPECT_TRUE(named.value.disabled);
  const auto enabled = disable(false);
  ASSERT_TRUE(enabled.ok()) << enabled.message;
  EXPECT_FALSE(enabled.value.disabled);
}
