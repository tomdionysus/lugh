//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/authn/genesis.h"
#include "lugh/directory/records.h"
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

class GenesisTest : public ::testing::Test {
 protected:
  lugh::Outcome<Secret> genesis() {
    return wait_for<lugh::Outcome<Secret>>([&](lugh::Executor executor, auto done) {
      Genesis(password_ports().entropy, rig.directory, rig.passwords, rig.links, rig.grants, rig.audit).run(kTestDeadline, executor, done);
    });
  }

  AuthnRig rig;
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
  EXPECT_EQ(read_value<std::vector<std::string>>([&](lugh::Executor executor, auto done) { rig.grants->effective(root->id, kTestDeadline, executor, done); }),
            lugh::scopes::united(lugh::scopes::lugh_scopes()));
  EXPECT_TRUE(rig.audited("scopes.set"));
}

TEST_F(GenesisTest, OnceOnly) {
  ASSERT_TRUE(genesis().ok());
  EXPECT_EQ(genesis().fault, Fault::refused);
  EXPECT_EQ(
      read_value<std::vector<lugh::directory::User>>([&](lugh::Executor executor, auto done) { rig.directory->users(kTestDeadline, executor, done); }).size(),
      1u);
}

TEST_F(GenesisTest, NotOnADirectoryWithAnyoneInIt) {
  rig.person("alice");
  EXPECT_EQ(genesis().fault, Fault::refused);
  EXPECT_FALSE(read_value<std::optional<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->user_by_name("root", kTestDeadline, executor, done); }));
}

TEST_F(GenesisTest, EachGenesisAPasswordOfItsOwn) {
  const auto first = genesis().value;
  // Another cluster.
  AuthnRig other;
  const auto second =
      wait_for<lugh::Outcome<Secret>>([&](lugh::Executor executor, auto done) {
        Genesis(password_ports().entropy, other.directory, other.passwords, other.links, other.grants, other.audit).run(kTestDeadline, executor, done);
      }).value;
  EXPECT_FALSE(first == second);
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

// Genesis fails at whichever step the directory or the store refuses, saying so, and shows no
// password: the read, and each write of root, administrators, the membership, the scopes, the
// password and the first sign-in.
TEST(GenesisSteps, EachStepTheStoreRefuses) {
  using lugh::store::StoreError;
  const auto run_genesis = [](AuthnRig& rig) {
    return wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
      lugh::authn::Genesis(password_ports().entropy, rig.directory, rig.passwords, rig.links, rig.grants, rig.audit).run(kTestDeadline, executor, done);
    });
  };
  {
    AuthnRig unread;
    unread.shared.spoil();
    EXPECT_EQ(run_genesis(unread).fault, lugh::Fault::failed);
  }
  for (const std::size_t made : {0u, 1u, 2u}) {
    AuthnRig rig;
    rig.shared.fail_commit_after(made);
    EXPECT_FALSE(run_genesis(rig).ok()) << "with " << made << " of root, administrators and the membership made";
  }
  for (const char* table : {lugh::scopes::Grants::kTable, lugh::authn::Passwords::kTable, lugh::authn::EnrolmentLinks::kTable}) {
    AuthnRig rig;
    rig.store->fail_writes(table, StoreError::failed);
    EXPECT_FALSE(run_genesis(rig).ok()) << table;
  }
  // A group there already is a cluster that has had its genesis.
  AuthnRig rig;
  ASSERT_TRUE(wait_for<lugh::Outcome<lugh::directory::Group>>([&](lugh::Executor executor, auto done) {
                rig.directory->create_group(rig.admin, "staff", "", kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(run_genesis(rig).fault, lugh::Fault::refused);
}
