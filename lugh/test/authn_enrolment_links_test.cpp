//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/authn/enrolment_links.h"
#include "lugh/directory/records.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Secret;
using lugh::text_secret;
using lugh::authn::EnrolmentLinks;

namespace {

class EnrolmentLinksTest : public ::testing::Test {
 protected:
  void SetUp() override { alice = rig.person("alice"); }

  AuthnRig rig;
  std::shared_ptr<EnrolmentLinks>& links = rig.links;
  lugh::directory::User alice;
};

}  // namespace

TEST_F(EnrolmentLinksTest, ALinkWorksOnce) {
  const auto token =
      wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) { links->issue(rig.admin, alice.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(token.ok()) << token.message;
  EXPECT_EQ(token.value.size(), 43u);

  EXPECT_EQ(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token.value), kTestDeadline, executor, done); }).value,
      alice.id);
  EXPECT_EQ(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token.value), kTestDeadline, executor, done); }).value,
      alice.id);
  const auto spent = wait_for<lugh::Outcome<std::string>>(
      [&](lugh::Executor executor, auto done) { links->spend(copy_of(token.value), {"anonymous", "192.0.2.1"}, kTestDeadline, executor, done); });
  ASSERT_TRUE(spent.ok());
  EXPECT_EQ(spent.value, alice.id);
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) {
              links->spend(copy_of(token.value), {"anonymous", "192.0.2.1"}, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token.value), kTestDeadline, executor, done); }).fault,
      Fault::not_found);
  EXPECT_TRUE(rig.audited("enrolment.issue"));
  EXPECT_TRUE(rig.audited("enrolment.redeem"));
}

TEST_F(EnrolmentLinksTest, TheTableHoldsNoToken) {
  const auto token = wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
                       links->issue(rig.admin, alice.id, kTestDeadline, executor, done);
                     }).value;
  for (const auto& record : rig.store->list_now(EnrolmentLinks::kTable)) {
    EXPECT_EQ(record.key.find(lugh::secret_text(token)), std::string::npos);
    const std::string value(record.value.begin(), record.value.end());
    EXPECT_EQ(value.find(lugh::secret_text(token)), std::string::npos);
  }
}

TEST_F(EnrolmentLinksTest, ALinkExpires) {
  const auto token = wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
                       links->issue(rig.admin, alice.id, kTestDeadline, executor, done);
                     }).value;
  rig.advance(std::chrono::hours(72) - std::chrono::seconds(1));
  EXPECT_TRUE(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token), kTestDeadline, executor, done); }).ok());
  rig.advance(std::chrono::seconds(1));
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token), kTestDeadline, executor, done); }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) {
              links->spend(copy_of(token), {"anonymous", ""}, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
}

// A link issued by a clock that was fast: refused once the clock is right and its time is more than
// 60 seconds ahead, and good at 60.
TEST_F(EnrolmentLinksTest, ALinkFromAheadOfTheClock) {
  rig.wall.advance(std::chrono::seconds(61));
  const auto token =
      wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) { links->issue(rig.admin, alice.id, kTestDeadline, executor, done); });
  ASSERT_TRUE(token.ok()) << token.message;
  const auto peek = [&] {
    return wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token.value), kTestDeadline, executor, done); });
  };
  const auto spend = [&] {
    return wait_for<lugh::Outcome<std::string>>(
        [&](lugh::Executor executor, auto done) { links->spend(copy_of(token.value), {"anonymous", "192.0.2.1"}, kTestDeadline, executor, done); });
  };
  ASSERT_TRUE(peek().ok());

  rig.wall.advance(-std::chrono::seconds(61));
  EXPECT_EQ(peek().fault, Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<EnrolmentLinks::Link>>([&](lugh::Executor executor, auto done) {
              links->link(copy_of(token.value), kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(spend().fault, Fault::not_found);

  rig.wall.advance(std::chrono::seconds(1));
  EXPECT_TRUE(peek().ok()) << "60 seconds ahead";
  EXPECT_TRUE(spend().ok());
}

TEST_F(EnrolmentLinksTest, ANewLinkEndsTheOld) {
  const auto first = wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
                       links->issue(rig.admin, alice.id, kTestDeadline, executor, done);
                     }).value;
  const auto second = wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
                        links->issue(rig.admin, alice.id, kTestDeadline, executor, done);
                      }).value;
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(first), kTestDeadline, executor, done); }).fault,
            Fault::not_found);
  EXPECT_TRUE(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(second), kTestDeadline, executor, done); }).ok());
}

TEST_F(EnrolmentLinksTest, OnlyForAPersonWhoIsNotEnrolled) {
  const auto service = wait_for<lugh::Outcome<lugh::directory::User>>([&](lugh::Executor executor, auto done) {
                         rig.directory->create_user(rig.admin, {lugh::directory::Kind::service, "backup", "", "", "", ""}, kTestDeadline, executor, done);
                       }).value;
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
              links->issue(rig.admin, service.id, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
              links->issue(rig.admin, "nobody", kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);

  wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->enrolled_set(rig.admin, alice.id, true, kTestDeadline, executor, done); });
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
              links->issue(rig.admin, alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
  wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->enrolled_set(rig.admin, alice.id, false, kTestDeadline, executor, done); });
  wait_for<lugh::Outcome<lugh::directory::User>>(
      [&](lugh::Executor executor, auto done) { rig.directory->disable_user(rig.admin, alice.id, true, std::nullopt, kTestDeadline, executor, done); });
  EXPECT_EQ(wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) {
              links->issue(rig.admin, alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::refused);
}

TEST_F(EnrolmentLinksTest, AnythingElseIsNoLink) {
  wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) { links->issue(rig.admin, alice.id, kTestDeadline, executor, done); });
  EXPECT_EQ(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(text_secret(""), kTestDeadline, executor, done); }).fault,
      Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) {
              links->peek(text_secret(std::string(43, 'A')), kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) {
              links->peek(text_secret(std::string(42, 'A') + "!"), kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
}

TEST_F(EnrolmentLinksTest, RecordsRoundTrip) {
  const EnrolmentLinks::Link link{"u1", 5, 10};
  const auto back = EnrolmentLinks::decode(EnrolmentLinks::encode(link));
  ASSERT_TRUE(back);
  EXPECT_EQ(back->user_id, "u1");
  EXPECT_EQ(back->expires, 10u);
  EXPECT_FALSE(EnrolmentLinks::decode(EnrolmentLinks::encode(EnrolmentLinks::Link{"", 5, 10})));
}

// A store that cannot answer fails each call, and is never taken for a link that is not there;
// a link record that does not decode is passed over when a new link ends the earlier ones.
TEST_F(EnrolmentLinksTest, WhenTheStoreCannotAnswer) {
  using lugh::store::StoreError;
  const auto issue = [&] {
    return wait_for<lugh::Outcome<lugh::Secret>>([&](lugh::Executor executor, auto done) { links->issue(rig.admin, alice.id, kTestDeadline, executor, done); });
  };
  rig.store->fail_reads(lugh::directory::kUsers);
  EXPECT_EQ(issue().fault, Fault::failed);
  rig.store->fail_reads(EnrolmentLinks::kTable);
  EXPECT_EQ(issue().fault, Fault::failed);
  rig.store->fail_writes(EnrolmentLinks::kTable, StoreError::failed);
  EXPECT_EQ(issue().fault, Fault::failed);

  ASSERT_TRUE(rig.store->put_now(EnrolmentLinks::kTable, "enrol/garbled", std::vector<unsigned char>{9}).ok());
  const auto token = issue();
  ASSERT_TRUE(token.ok()) << token.message;

  rig.store->fail_reads(EnrolmentLinks::kTable);
  EXPECT_EQ(wait_for<lugh::Outcome<EnrolmentLinks::Link>>([&](lugh::Executor executor, auto done) {
              links->link(copy_of(token.value), kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<EnrolmentLinks::Link>>([&](lugh::Executor executor, auto done) {
              links->link(text_secret("not a token"), kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) {
              links->spend(text_secret("not a token"), {"anonymous", "192.0.2.1"}, kTestDeadline, executor, done);
            }).fault,
            Fault::not_found);
  rig.store->fail_writes(EnrolmentLinks::kTable, StoreError::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) {
              links->spend(copy_of(token.value), {"anonymous", "192.0.2.1"}, kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  EXPECT_TRUE(
      wait_for<lugh::Outcome<std::string>>([&](lugh::Executor executor, auto done) { links->peek(copy_of(token.value), kTestDeadline, executor, done); }).ok())
      << "a spend not written leaves the link";

  // Root's first sign-in: its record cannot be written, or read when it is spent.
  rig.store->fail_writes(EnrolmentLinks::kTable, StoreError::failed);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) {
              links->first_sign_in_allow(rig.admin, alice.id, kTestDeadline, executor, done);
            }).fault,
            Fault::failed);
  rig.store->fail_reads(EnrolmentLinks::kTable);
  EXPECT_EQ(wait_for<lugh::Outcome<>>([&](lugh::Executor executor, auto done) { links->first_sign_in_spend(alice.id, kTestDeadline, executor, done); }).fault,
            Fault::failed);
}

// The stored link: its format, and a user to name.
TEST(EnrolmentLinkRecord, WhatEncodingWouldNotMake) {
  EnrolmentLinks::Link link;
  link.user_id = "u1";
  link.issued = 1;
  link.expires = 2;
  auto bytes = EnrolmentLinks::encode(link);
  ASSERT_TRUE(EnrolmentLinks::decode(bytes));
  bytes[0] = 9;
  EXPECT_FALSE(EnrolmentLinks::decode(bytes));
  link.user_id.clear();
  EXPECT_FALSE(EnrolmentLinks::decode(EnrolmentLinks::encode(link)));
}
