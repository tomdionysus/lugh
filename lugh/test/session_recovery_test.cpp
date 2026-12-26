//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/core/waits.h"
#include "lugh/directory/records.h"
#include "lugh/scopes/scope.h"
#include "lugh/session/recovery.h"
#include "lugh/session/sessions.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Outcome;
using lugh::Secret;
using lugh::Status;
using lugh::text_secret;
using lugh::authn::Assurance;
using lugh::authn::SignIn;
using lugh::authn::Step;
using lugh::directory::User;
using lugh::session::Recovery;
using lugh::session::Sessions;

// A node cut off from the others, or behind them, still takes an account back: only one with no directory to do it in does not.
TEST(RecoveryFooting, OnlyANodeWithNothingToGoOnRefuses) {
  using lugh::Waits;
  using lugh::directory::Head;
  using lugh::session::Footing;
  using lugh::session::footing_of;
  EXPECT_EQ(footing_of(Outcome<Head>::success(Head{2, "h"})), Footing::settled);
  EXPECT_EQ(footing_of(lugh::waiting_for<Head>(Waits::no_majority)), Footing::held_here);
  EXPECT_EQ(footing_of(lugh::waiting_for<Head>(Waits::not_caught_up)), Footing::held_here);
  EXPECT_EQ(footing_of(lugh::waiting_for<Head>(Waits::arriving)), Footing::none);
  EXPECT_EQ(footing_of(Outcome<Head>::failure(Fault::unavailable, "this node is stopping")), Footing::none);
  EXPECT_EQ(footing_of(Outcome<Head>::failure(Fault::failed, "no")), Footing::none);
}

// A person's account taken back from the host: whoever had it is out by every way in, the person
// enrols anew from a link shown once, and what their groups let them do is as it was.

namespace {

constexpr const char* kSource = "192.0.2.1";
constexpr const char* kPassword = "correct horse battery";

class RecoveryTest : public ::testing::Test {
 protected:
  RecoveryTest() {
    EXPECT_TRUE(wait_for<Status>([&](lugh::Executor executor, auto done) { sessions->open(kTestDeadline, executor, done); }).ok);
  }

  Outcome<Recovery::Recovered> recover(const std::string& name) {
    return wait_for<Outcome<Recovery::Recovered>>([&](lugh::Executor executor, auto done) {
      Recovery(password_ports().entropy, rig.directory, rig.passwords, rig.factors, rig.app_passwords, sessions, rig.links, rig.grants, rig.audit)
          .run(name, kTestDeadline, executor, done);
    });
  }

  User user(const std::string& name) {
    return *read_value<std::optional<User>>([&](lugh::Executor executor, auto done) { rig.directory->user_by_name(name, kTestDeadline, executor, done); });
  }

  Step password(const std::string& name) {
    return wait_for<Step>(
        [&](lugh::Executor executor, auto done) { rig.authenticator->password(name, text_secret(kPassword), kSource, kTestDeadline, executor, done); });
  }

  Sessions::Created session(const std::string& user_id) {
    auto made = wait_for<Outcome<Sessions::Created>>(
        [&](lugh::Executor executor, auto done) { sessions->create(rig.admin, user_id, Assurance::mfa, {"pwd", "otp"}, kTestDeadline, executor, done); });
    EXPECT_TRUE(made.ok()) << made.message;
    return std::move(made.value);
  }

  void administrator(const User& person) {
    const auto group = wait_for<Outcome<lugh::directory::Group>>(
        [&](lugh::Executor executor, auto done) { rig.directory->create_group(rig.admin, "administrators", "", kTestDeadline, executor, done); });
    ASSERT_TRUE(group.ok()) << group.message;
    ASSERT_TRUE(wait_for<Outcome<>>([&](lugh::Executor executor, auto done) {
                  rig.directory->add_member(rig.admin, group.value.id, person.id, kTestDeadline, executor, done);
                }).ok());
    ASSERT_TRUE(wait_for<Outcome<lugh::scopes::Granted>>([&](lugh::Executor executor, auto done) {
                  rig.grants->group_set(rig.admin, group.value.id, lugh::scopes::lugh_scopes(), 0, kTestDeadline, executor, done);
                }).ok());
  }

  AuthnRig rig;
  std::shared_ptr<Sessions> sessions =
      std::make_shared<Sessions>(rig.store, rig.wall, password_ports().entropy, hmac_sha256(), rig.directory, rig.grants, rig.audit, Sessions::Settings{});
};

}  // namespace

TEST_F(RecoveryTest, WhoeverHadTheAccountIsOut) {
  const auto alice = rig.enrolled("alice", kPassword);
  const auto held = session(alice.id);
  auto app = wait_for<Outcome<lugh::authn::AppPasswords::Made>>(
      [&](lugh::Executor executor, auto done) { rig.app_passwords->create(rig.admin, alice.id, "mail", {}, {}, kTestDeadline, executor, done); });
  ASSERT_TRUE(app.ok()) << app.message;

  const auto recovered = recover("alice");
  ASSERT_TRUE(recovered.ok()) << recovered.message;

  EXPECT_NE(password("alice").kind, Step::Kind::next) << "the old password opens nothing, enrolment least of all";
  EXPECT_FALSE(
      read_value<bool>([&](lugh::Executor executor, auto done) { rig.passwords->verify(alice.id, text_secret(kPassword), kTestDeadline, executor, done); }));
  EXPECT_TRUE(read_value<std::vector<lugh::authn::FactorInfo>>([&](lugh::Executor executor, auto done) {
                rig.factors->list(alice.id, kTestDeadline, executor, done);
              }).empty());
  EXPECT_EQ(wait_for<Outcome<lugh::authn::AppPasswordMatch>>([&](lugh::Executor executor, auto done) {
              rig.app_passwords->verify(alice.id, copy_of(app.value.password), kSource, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_FALSE(sessions->find(lugh::secret_text(held.handle)));
  EXPECT_FALSE(sessions->live_sid(held.session.sid)) << "a refresh token hangs on it";
  EXPECT_FALSE(user("alice").enrolled);
}

TEST_F(RecoveryTest, ThePersonEnrolsAnewFromTheLink) {
  rig.enrolled("alice", kPassword);
  const auto recovered = recover("alice");
  ASSERT_TRUE(recovered.ok()) << recovered.message;

  const auto redeemed = wait_for<Step>([&](lugh::Executor executor, auto done) {
    rig.authenticator->redeem(copy_of(recovered.value.token), text_secret("another good passphrase"), kSource, kTestDeadline, executor, done);
  });
  ASSERT_EQ(redeemed.kind, Step::Kind::next);
  EXPECT_EQ(redeemed.sign_in.stage, SignIn::Stage::enrolment);
  EXPECT_TRUE(read_value<bool>([&](lugh::Executor executor, auto done) {
    rig.passwords->verify(user("alice").id, text_secret("another good passphrase"), kTestDeadline, executor, done);
  }));
  // Once.
  EXPECT_NE(wait_for<Step>([&](lugh::Executor executor, auto done) {
              rig.authenticator->redeem(copy_of(recovered.value.token), text_secret("a third good passphrase"), kSource, kTestDeadline, executor, done);
            }).kind,
            Step::Kind::next);
}

TEST_F(RecoveryTest, ADisabledAccountIsEnabled) {
  const auto alice = rig.enrolled("alice", kPassword);
  ASSERT_TRUE(wait_for<Outcome<User>>([&](lugh::Executor executor, auto done) {
                rig.directory->disable_user(rig.admin, alice.id, true, std::nullopt, kTestDeadline, executor, done);
              }).ok());
  ASSERT_TRUE(recover("alice").ok());
  EXPECT_FALSE(user("alice").disabled);
}

TEST_F(RecoveryTest, AnOlderLinkNoLongerWorks) {
  const auto bob = rig.person("bob");
  const auto older = wait_for<Outcome<Secret>>([&](lugh::Executor executor, auto done) { rig.links->issue(rig.admin, bob.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(older.ok());
  ASSERT_TRUE(recover("bob").ok());
  EXPECT_FALSE(
      wait_for<Outcome<std::string>>([&](lugh::Executor executor, auto done) { rig.links->peek(copy_of(older.value), kTestDeadline, executor, done); }).ok());
}

TEST_F(RecoveryTest, ItSaysWhetherThePersonStillAdministers) {
  administrator(rig.enrolled("alice", kPassword));
  rig.enrolled("bob", kPassword);
  const auto alice = recover("alice");
  ASSERT_TRUE(alice.ok()) << alice.message;
  EXPECT_TRUE(alice.value.administers) << "their groups are as they were";
  const auto bob = recover("bob");
  ASSERT_TRUE(bob.ok()) << bob.message;
  EXPECT_FALSE(bob.value.administers);
}

TEST_F(RecoveryTest, NobodyElseIsTouched) {
  rig.enrolled("alice", kPassword);
  const auto bob = rig.enrolled("bob", kPassword);
  const auto theirs = session(bob.id);
  ASSERT_TRUE(recover("alice").ok());
  EXPECT_TRUE(user("bob").enrolled);
  EXPECT_EQ(password("bob").kind, Step::Kind::next);
  EXPECT_TRUE(sessions->find(lugh::secret_text(theirs.handle)));
}

TEST_F(RecoveryTest, AuditedAsTheHosts) {
  const auto alice = rig.enrolled("alice", kPassword);
  ASSERT_TRUE(recover("alice").ok());
  bool found = false;
  for (const auto& entry : audit_entries(rig.audit, 1, 100000)) {
    if (entry.event.action != "user.recover") continue;
    found = true;
    EXPECT_EQ(entry.event.actor, "host");
    EXPECT_EQ(entry.event.subject, alice.id);
  }
  EXPECT_TRUE(found);
}

TEST_F(RecoveryTest, NobodyByThatNameAndNoService) {
  EXPECT_EQ(recover("nobody").fault, Fault::not_found);
  ASSERT_TRUE(wait_for<Outcome<User>>([&](lugh::Executor executor, auto done) {
                rig.directory->create_user(rig.admin, {lugh::directory::Kind::service, "backup", "", "Backup", "", ""}, kTestDeadline, executor, done);
              }).ok());
  EXPECT_EQ(recover("backup").fault, Fault::refused);
  EXPECT_TRUE(user("backup").enrolled) << "left as it was";
}

// A write the store refuses part way: no link is shown, the account is shut, and running it again
// once the store works finishes it.
TEST_F(RecoveryTest, OneThatFailsPartWayLeavesTheAccountShut) {
  rig.enrolled("alice", kPassword);
  rig.store->fail_writes(lugh::authn::Passwords::kTable, lugh::store::StoreError::failed);
  EXPECT_FALSE(recover("alice").ok());
  EXPECT_FALSE(user("alice").enrolled);
  EXPECT_NE(password("alice").kind, Step::Kind::next);
}
