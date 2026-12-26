//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <set>

#include "lugh/authn/genesis.h"
#include "lugh/core/waits.h"
#include "lugh/directory/image.h"
#include "lugh/directory/records.h"
#include "lugh/directory/shared_records.h"
#include "lugh/scopes/scope.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Secret;
using lugh::text_secret;
using namespace lugh::authn;
using Kind = Step::Kind;
using Stage = SignIn::Stage;

namespace {

constexpr const char* kSource = "192.0.2.1";

// One whose directory nobody has begun.
struct NewRig : AuthnRig {
  NewRig() : AuthnRig({}, {}, totp_crypto(), FollowedSpace::Begun::no) {}
};

lugh::Outcome<Secret> genesis_of(AuthnRig& rig) {
  return wait_for<lugh::Outcome<Secret>>([&](lugh::Executor executor, auto done) {
    Genesis(password_ports().entropy, rig.directory, rig.passwords, rig.links, rig.audit).run(kTestDeadline, executor, done);
  });
}

class GenesisTest : public ::testing::Test {
 protected:
  lugh::Outcome<Secret> genesis() { return genesis_of(rig); }

  NewRig rig;
};

}  // namespace

TEST_F(GenesisTest, RootInAdministratorsWithARandomPassword) {
  const auto password = genesis();
  ASSERT_TRUE(password.ok()) << password.message;
  EXPECT_EQ(password.value.size(), 24u);

  const auto root = read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->user_by_name("root", kTestDeadline, executor, done); });
  ASSERT_TRUE(root);
  EXPECT_EQ(root->kind, lugh::directory::Kind::person);
  EXPECT_FALSE(root->enrolled);
  EXPECT_TRUE(root->email.empty());
  const auto administrators = read_value<std::optional<lugh::directory::Group>>(
      [&](lugh::Executor executor, auto done) { rig.directory->group_by_name("administrators", kTestDeadline, executor, done); });
  ASSERT_TRUE(administrators);
  EXPECT_EQ(read_value<std::vector<std::string>>(
                [&](lugh::Executor executor, auto done) { rig.directory->members(administrators->id, kTestDeadline, executor, done); }),
            std::vector<std::string>{root->id});

  EXPECT_TRUE(
      read_value<bool>([&](lugh::Executor executor, auto done) { rig.passwords->verify(root->id, copy_of(password.value), kTestDeadline, executor, done); }));
  EXPECT_TRUE(rig.audited("genesis"));

  // Administrators hold every Lugh scope, and so root does; nothing else is granted.
  const auto every = lugh::scopes::united(lugh::scopes::lugh_scopes());
  EXPECT_EQ(read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { rig.grants->effective(root->id, kTestDeadline, executor, done); }),
            every);
  std::string begun;
  for (const auto& entry : audit_entries(rig.audit, 1, 100)) begun = entry.event.action == "directory.begin" ? entry.event.detail : begun;
  for (const auto& scope : every) EXPECT_NE(begun.find(scope), std::string::npos) << scope << " is not in the audit log";
}

TEST_F(GenesisTest, OnceOnly) {
  const auto password = genesis();
  ASSERT_TRUE(password.ok()) << password.message;
  EXPECT_EQ(genesis().fault, Fault::refused);
  const auto users =
      read_value<std::vector<lugh::directory::User>>([&](lugh::Executor executor, auto done) { rig.directory->users(kTestDeadline, executor, done); });
  ASSERT_EQ(users.size(), 1u);
  EXPECT_TRUE(read_value<bool>([&](lugh::Executor executor, auto done) {
    rig.passwords->verify(users[0].id, copy_of(password.value), kTestDeadline, executor, done);
  })) << "root's password is still the first one";
}

TEST(GenesisElsewhere, NotOnADirectoryAlreadyBegun) {
  AuthnRig rig;
  EXPECT_EQ(genesis_of(rig).fault, Fault::refused);
  EXPECT_FALSE(read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->user_by_name("root", kTestDeadline, executor, done); }));
}

// A space nobody has begun is not an empty directory: it answers nobody, and takes no change.
TEST_F(GenesisTest, BeforeItThereIsNoDirectory) {
  const auto read = wait_for<lugh::Outcome<std::vector<lugh::directory::User>>>(
      [&](lugh::Executor executor, auto done) { rig.directory->users(kTestDeadline, executor, done); });
  EXPECT_EQ(read.fault, Fault::unavailable);
  EXPECT_EQ(lugh::waits_of(read), lugh::Waits::not_founded) << read.message;
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
              rig.directory->create_user(rig.admin, {lugh::directory::Kind::person, "alice", "", "Alice", "", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::unavailable);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
              rig.directory->create_group(rig.admin, "staff", "", kTestDeadline, executor, done);
            }).fault,
            Fault::unavailable);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
              rig.directory->remove_user(rig.admin, "00112233445566778899aabbccddeeff", std::nullopt, kTestDeadline, executor, done);
            }).fault,
            Fault::unavailable);
  EXPECT_TRUE(genesis().ok()) << "and none of that was a beginning";
}

// Two halves of a new cluster must not each begin a directory with a root of its own.
TEST_F(GenesisTest, OnANodeCutOffFromMostOfTheOthersNothingIsBegun) {
  rig.shared.space.majority = false;
  const auto refused = genesis();
  EXPECT_EQ(lugh::waits_of(refused), lugh::Waits::no_majority) << refused.message;
  EXPECT_EQ(refused.value.size(), 0u) << "no password is shown for a root that is not there";
  rig.shared.space.majority = true;
  const auto password = genesis();
  ASSERT_TRUE(password.ok()) << password.message;
  EXPECT_EQ(password.value.size(), 24u);
}

TEST_F(GenesisTest, EachGenesisAPasswordOfItsOwn) {
  const auto first = genesis().value;
  // Another cluster.
  NewRig other;
  const auto second = genesis_of(other).value;
  EXPECT_FALSE(first == second);
}

// A thing made by an explicit act has a random identity (the cluster model, 3.7), root as anybody.
TEST_F(GenesisTest, EachGenesisARootOfItsOwn) {
  ASSERT_TRUE(genesis().ok());
  NewRig other;
  ASSERT_TRUE(genesis_of(other).ok());
  const auto one = rig.shared.followed();
  const auto two = other.shared.followed();
  ASSERT_EQ(one.value->users().size(), 1u);
  ASSERT_EQ(two.value->users().size(), 1u);
  EXPECT_NE(one.value->users()[0].id, two.value->users()[0].id);
  EXPECT_NE(one.value->groups()[0].id, two.value->groups()[0].id);
}

TEST_F(GenesisTest, RootsFirstSignInIsEnrolment) {
  const auto password = genesis().value;
  auto& auth = rig.authenticator;
  const auto first = wait_for<lugh::authn::Step>(
      [&](lugh::Executor executor, auto done) { auth->password("root", copy_of(password), kSource, kTestDeadline, executor, done); });
  ASSERT_EQ(first.kind, Kind::next);
  EXPECT_EQ(first.sign_in.stage, Stage::enrolment);

  const auto setup = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>(
      [&](lugh::Executor executor, auto done) { auth->enrol_begin(first.sign_in, kSource, kTestDeadline, executor, done); });
  ASSERT_TRUE(setup.ok());
  const auto finished = wait_for<lugh::authn::Step>([&](lugh::Executor executor, auto done) {
    auth->enrol_confirm(first.sign_in, setup.value.factor_id, rig.code_for(setup.value.secret), kSource, kTestDeadline, executor, done);
  });
  ASSERT_EQ(finished.kind, Kind::next);
  EXPECT_EQ(finished.sign_in.stage, Stage::complete);
  EXPECT_EQ(finished.sign_in.reached, Assurance::mfa);
  EXPECT_EQ(finished.recovery_codes.size(), Factors::kRecoveryCodes);
  EXPECT_TRUE(read_value<std::optional<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                rig.directory->user_by_name("root", kTestDeadline, executor, done);
              })->enrolled);

  // From then on, as anyone: the password, then a code.
  rig.advance(std::chrono::seconds(30));
  const auto again = wait_for<lugh::authn::Step>(
      [&](lugh::Executor executor, auto done) { auth->password("root", copy_of(password), kSource, kTestDeadline, executor, done); });
  ASSERT_EQ(again.kind, Kind::next);
  EXPECT_EQ(again.sign_in.stage, Stage::second_factor);
}

TEST_F(GenesisTest, TheFirstSignInHappensOnce) {
  const auto password = genesis().value;
  auto& auth = rig.authenticator;
  const auto first = wait_for<lugh::authn::Step>(
      [&](lugh::Executor executor, auto done) { auth->password("root", copy_of(password), kSource, kTestDeadline, executor, done); });
  const auto setup = wait_for<lugh::Outcome<lugh::authn::TotpSetup>>([&](lugh::Executor executor, auto done) {
                       auth->enrol_begin(first.sign_in, kSource, kTestDeadline, executor, done);
                     }).value;
  wait_for<lugh::authn::Step>([&](lugh::Executor executor, auto done) {
    auth->enrol_confirm(first.sign_in, setup.factor_id, rig.code_for(setup.secret), kSource, kTestDeadline, executor, done);
  });

  // Reset, root's password alone no longer opens enrolment: a new link must.
  const auto root = *read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->user_by_name("root", kTestDeadline, executor, done); });
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::Nothing>>([&](lugh::Executor executor, auto done) {
                auth->reset_factors(rig.admin, root.id, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(wait_for<lugh::authn::Step>([&](lugh::Executor executor, auto done) {
              auth->password("root", copy_of(password), kSource, kTestDeadline, executor, done);
            }).kind,
            Kind::refused);
}

TEST_F(GenesisTest, AWrongPasswordIsStillWrong) {
  genesis();
  const auto step = wait_for<lugh::authn::Step>([&](lugh::Executor executor, auto done) {
    rig.authenticator->password("root", text_secret("not the generated one"), kSource, kTestDeadline, executor, done);
  });
  EXPECT_EQ(step.kind, Kind::refused);
  EXPECT_EQ(step.sign_in.stage, Stage::ended);
}

// Genesis fails at whichever step the directory or the store refuses, saying so, and shows no password: the read, each write of
// the scopes, the password and the first sign-in, and the commit. There is no directory then, so it is run again, and is whole.
TEST(GenesisSteps, EachStepRefusedIsRunAgain) {
  using lugh::store::StoreError;
  const auto whole_after = [](AuthnRig& rig, const std::string& step) {
    EXPECT_EQ(wait_for<lugh::Outcome<std::vector<lugh::directory::User>>>([&](lugh::Executor executor, auto done) {
                rig.directory->users(kTestDeadline, executor, done);
              }).fault,
              Fault::unavailable)
        << step;
    const auto password = genesis_of(rig);
    ASSERT_TRUE(password.ok()) << step << ": " << password.message;
    const auto first = wait_for<lugh::authn::Step>(
        [&](lugh::Executor executor, auto done) { rig.authenticator->password("root", copy_of(password.value), kSource, kTestDeadline, executor, done); });
    EXPECT_EQ(first.sign_in.stage, Stage::enrolment) << step;
  };
  {
    NewRig unread;
    unread.shared.spoil();
    EXPECT_EQ(genesis_of(unread).fault, Fault::failed);
    unread.shared.mend();
    whole_after(unread, "the read");
  }
  for (const char* table : {lugh::authn::Passwords::kTable, lugh::authn::EnrolmentLinks::kTable}) {
    NewRig rig;
    rig.store->fail_writes(table, StoreError::failed);
    EXPECT_FALSE(genesis_of(rig).ok()) << table;
    whole_after(rig, table);
  }
  NewRig rig;
  rig.shared.fail_commit_after(0);
  EXPECT_FALSE(genesis_of(rig).ok());
  whole_after(rig, "the commit");
}

// Two geneses, each made before it heard of the other: a root and an administrators of each, whole, whichever is met first. Nothing of
// one is merged into the other, and which root has the name is decided afterwards, as for any two people.
TEST(GenesisTwice, TwoBegunApartAreTwoRootsInOneDirectory) {
  NewRig one;
  NewRig other;
  other.advance(std::chrono::seconds(90));
  ASSERT_TRUE(genesis_of(one).ok());
  ASSERT_TRUE(genesis_of(other).ok());
  const auto first = one.shared.space.everything();
  const auto second = other.shared.space.everything();
  ASSERT_EQ(first.size(), 5u);

  for (const bool swapped : {false, true}) {
    std::map<std::string, MemorySpace::Values> both = swapped ? second : first;
    for (const auto& [key, values] : swapped ? first : second) both[key].insert(both[key].end(), values.begin(), values.end());
    ASSERT_EQ(both.size(), 9u) << "the genesis, and four entries of each";
    NewRig met;
    met.shared.space.commit(both);
    const auto view = met.shared.followed();
    ASSERT_TRUE(view.ok()) << view.message;
    EXPECT_TRUE(view.value->has_begun());
    const auto roots = view.value->users();
    ASSERT_EQ(roots.size(), 2u);
    EXPECT_NE(roots[0].id, roots[1].id);
    std::set<std::string> groups;
    for (const auto& root : roots) {
      EXPECT_EQ(root.name, "root");
      const auto administrators = view.value->groups_of(root.id);
      ASSERT_EQ(administrators.size(), 1u);
      groups.insert(administrators[0]);
      EXPECT_EQ(view.value->members(administrators[0]), std::vector<std::string>{root.id});
      EXPECT_EQ(view.value->scopes_of(root.id), lugh::scopes::united(lugh::scopes::lugh_scopes()));
    }
    EXPECT_EQ(groups.size(), 2u);
  }
}
