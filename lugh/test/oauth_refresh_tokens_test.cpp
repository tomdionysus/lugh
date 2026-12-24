//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// Refresh token families at their own level (lugh/oauth/refresh_tokens.h; RFC 9700 section
// 4.14.2): what a token that is not one is, the family that is not the client's, and the store
// failing at each step, which is never taken for a token that is not good.

#include <gtest/gtest.h>

#include "lugh/oauth/refresh_tokens.h"
#include "lugh/session/sessions.h"
#include "lugh/test/fixtures/authn_rig.h"

using lugh::Fault;
using lugh::Outcome;
using lugh::oauth::CodeGrant;
using lugh::oauth::Family;
using lugh::oauth::RefreshTokens;
using lugh::store::StoreError;

namespace {

class RefreshTokensTest : public ::testing::Test {
 protected:
  void SetUp() override {
    sessions = std::make_shared<lugh::session::Sessions>(rig.store, rig.wall, password_ports().entropy, hmac_sha256(), rig.directory, rig.grants, rig.audit,
                                                         lugh::session::Sessions::Settings{});
    ASSERT_TRUE(wait_for<lugh::Status>([&](lugh::Executor executor, auto done) { sessions->open(kTestDeadline, executor, done); }).ok);
    tokens = std::make_shared<RefreshTokens>(rig.store, rig.wall, password_ports().entropy, sessions, rig.audit);
    const auto alice = rig.person("alice");
    const auto session = wait_for<Outcome<lugh::session::Sessions::Created>>([&](lugh::Executor executor, auto done) {
      sessions->create(rig.admin, alice.id, lugh::authn::Assurance::mfa, {"pwd", "otp"}, kTestDeadline, executor, done);
    });
    ASSERT_TRUE(session.ok());
    app.client_id = "app_client";
    grant.client_id = app.client_id;
    grant.user_id = alice.id;
    grant.sid = session.value.session.sid;
    grant.acr = lugh::authn::Assurance::mfa;
  }

  Outcome<std::string> issue() {
    return wait_for<Outcome<std::string>>(
        [&](lugh::Executor executor, auto done) { tokens->issue(app, grant, {"openid"}, "", kTestDeadline, executor, done); });
  }
  Outcome<RefreshTokens::Rotated> rotate(const std::string& token, const std::string& client_id = "app_client") {
    return wait_for<Outcome<RefreshTokens::Rotated>>(
        [&](lugh::Executor executor, auto done) { tokens->rotate(token, client_id, std::nullopt, kTestDeadline, executor, done); });
  }
  Outcome<std::optional<Family>> inspect(const std::string& token, const std::string& client_id = "app_client") {
    return wait_for<Outcome<std::optional<Family>>>(
        [&](lugh::Executor executor, auto done) { tokens->inspect(token, client_id, kTestDeadline, executor, done); });
  }
  Outcome<> revoke(const std::string& token, const std::string& client_id = "app_client") {
    return wait_for<Outcome<>>([&](lugh::Executor executor, auto done) { tokens->revoke(rig.admin, token, client_id, kTestDeadline, executor, done); });
  }
  // The family a token names: what is between "rt." and the next dot.
  static std::string family_of(const std::string& token) { return token.substr(3, token.find('.', 3) - 3); }

  AuthnRig rig;
  std::shared_ptr<lugh::session::Sessions> sessions;
  std::shared_ptr<RefreshTokens> tokens;
  lugh::apps::App app;
  CodeGrant grant;
};

}  // namespace

// Anything not shaped as a token Lugh makes is no token: refused to rotate, inactive, and
// nothing to revoke.
TEST_F(RefreshTokensTest, WhatIsNotATokenIsNone) {
  const auto good = issue();
  ASSERT_TRUE(good.ok());
  const auto family = family_of(good.value);
  for (const auto& token : std::vector<std::string>{"", "xx." + family + ".secret", "rt." + family, "rt." + std::string(130, 'a'), "rt.!!!.x",
                                                    "rt.AAAA." + good.value.substr(good.value.rfind('.') + 1), "rt." + family + ".AAAA"}) {
    EXPECT_EQ(rotate(token).fault, Fault::refused) << token;
    const auto inspected = inspect(token);
    ASSERT_TRUE(inspected.ok()) << token;
    EXPECT_FALSE(inspected.value) << token;
    EXPECT_TRUE(revoke(token).ok()) << token;
  }
  EXPECT_TRUE(rotate(good.value).ok()) << "the good one is untouched";
}

// A family stored by a clock that was fast, in a session that was not: refused once the clock is
// right and the time it holds is more than 60 seconds ahead, and good at 60.
TEST_F(RefreshTokensTest, AFamilyFromAheadOfTheClock) {
  app.refresh_idle_seconds = 24 * 3600;
  app.refresh_absolute_seconds = 30 * 24 * 3600;
  rig.wall.advance(std::chrono::seconds(61));
  const auto token = issue();
  ASSERT_TRUE(token.ok());
  ASSERT_TRUE(inspect(token.value).value);

  rig.wall.advance(-std::chrono::seconds(61));
  ASSERT_TRUE(sessions->live_sid(grant.sid)) << "the session itself is good";
  EXPECT_FALSE(inspect(token.value).value);
  EXPECT_EQ(rotate(token.value).fault, Fault::refused);

  rig.wall.advance(std::chrono::seconds(1));
  EXPECT_TRUE(inspect(token.value).value) << "60 seconds ahead";
  EXPECT_TRUE(rotate(token.value).ok());
}

// Either stored time alone: a family made in good time and last rotated under a fast clock.
TEST_F(RefreshTokensTest, AFamilyLastUsedAheadOfTheClock) {
  app.refresh_idle_seconds = 24 * 3600;
  app.refresh_absolute_seconds = 30 * 24 * 3600;
  const auto token = issue();
  ASSERT_TRUE(token.ok());
  rig.wall.advance(std::chrono::hours(5));
  const auto rotated = rotate(token.value);
  ASSERT_TRUE(rotated.ok());
  rig.wall.advance(-std::chrono::hours(5));
  ASSERT_TRUE(sessions->live_sid(grant.sid)) << "the session itself is good";
  EXPECT_FALSE(inspect(rotated.value.token).value);
  EXPECT_EQ(rotate(rotated.value.token).fault, Fault::refused);
}

// Another client's family is not this client's to use, see or revoke.
TEST_F(RefreshTokensTest, AnotherClientsFamily) {
  const auto token = issue();
  ASSERT_TRUE(token.ok());
  EXPECT_EQ(rotate(token.value, "app_other").fault, Fault::refused);
  EXPECT_FALSE(inspect(token.value, "app_other").value);
  EXPECT_TRUE(revoke(token.value, "app_other").ok());
  EXPECT_TRUE(inspect(token.value).value) << "still live for its own client";

  // Revoked: inactive, and revoking again changes nothing.
  ASSERT_TRUE(revoke(token.value).ok());
  EXPECT_FALSE(inspect(token.value).value);
  EXPECT_TRUE(revoke(token.value).ok());
  EXPECT_EQ(rotate(token.value).fault, Fault::refused);
}

// A store that cannot answer fails the call; a write another rotation beat is that rotation's
// reuse, and revokes the family.
TEST_F(RefreshTokensTest, WhenTheStoreCannotAnswer) {
  rig.store->fail_writes(RefreshTokens::kTable, StoreError::failed);
  EXPECT_EQ(issue().fault, Fault::failed);

  const auto token = issue();
  ASSERT_TRUE(token.ok());
  rig.store->fail_reads(RefreshTokens::kTable);
  EXPECT_EQ(rotate(token.value).fault, Fault::failed);
  rig.store->fail_reads(RefreshTokens::kTable);
  EXPECT_EQ(inspect(token.value).fault, Fault::failed);
  rig.store->fail_reads(RefreshTokens::kTable);
  EXPECT_EQ(revoke(token.value).fault, Fault::failed);
  rig.store->fail_writes(RefreshTokens::kTable, StoreError::failed);
  EXPECT_EQ(rotate(token.value).fault, Fault::failed);
  EXPECT_TRUE(inspect(token.value).value) << "a rotation that was not written left the token as it was";

  rig.store->fail_writes(RefreshTokens::kTable, StoreError::conflict);
  EXPECT_EQ(rotate(token.value).fault, Fault::refused);
  EXPECT_FALSE(inspect(token.value).value) << "a raced rotation revokes the family";
  EXPECT_TRUE(rig.audited("refresh.revoke"));

  // A family whose record does not decode is a failure, not a token that is not good.
  const auto other = issue();
  ASSERT_TRUE(other.ok());
  ASSERT_TRUE(rig.store->put_now(RefreshTokens::kTable, "refresh/" + family_of(other.value), std::vector<unsigned char>{9}).ok());
  EXPECT_EQ(rotate(other.value).fault, Fault::failed);
}

// The stored family: each closed field refuses what encoding never writes. The offsets are a
// family's with a one-byte client, user and sid, no scopes or methods, and no current hash or
// key: the format, three strings (a u32 length and its bytes), the scope count, the acr, the
// method count, three u64s, two u32s, the current hash, the revoked byte, the key.
TEST(RefreshFamily, AFieldOutOfRangeIsRefused) {
  Family family;
  family.client_id = "c";
  family.user_id = "u";
  family.sid = "s";
  family.acr = lugh::authn::Assurance::mfa;
  const auto bytes = RefreshTokens::encode(family);
  ASSERT_EQ(bytes.size(), 66u);
  ASSERT_TRUE(RefreshTokens::decode(bytes));
  ASSERT_EQ(bytes[20], static_cast<unsigned char>(lugh::authn::Assurance::mfa));

  const auto changed = [&](std::size_t offset, unsigned char value) {
    auto out = bytes;
    out[offset] = value;
    return RefreshTokens::decode(out);
  };
  EXPECT_FALSE(changed(0, 9)) << "no such format";
  EXPECT_FALSE(changed(17, 0x01)) << "more than 1024 scopes";
  EXPECT_FALSE(changed(20, 0)) << "acr below pwd";
  EXPECT_FALSE(changed(20, 4)) << "acr beyond phr";
  EXPECT_FALSE(changed(61, 2)) << "revoked is 0 or 1";

  // Format 1 had no DPoP key: read, as a family bound to none.
  auto first = bytes;
  first[0] = 1;
  first.resize(first.size() - 4);
  const auto old = RefreshTokens::decode(first);
  ASSERT_TRUE(old);
  EXPECT_TRUE(old->jkt.empty());
}

// A token of Lugh's shape whose family the store no longer holds is no token; and a secret that is
// not base64url is no secret.
TEST_F(RefreshTokensTest, AFamilyTheStoreNoLongerHolds) {
  const auto token = issue();
  ASSERT_TRUE(token.ok());
  const auto family = family_of(token.value);
  const auto inspected = inspect("rt." + family + ".!!!");
  ASSERT_TRUE(inspected.ok());
  EXPECT_FALSE(inspected.value) << "a secret that is not base64url";

  ASSERT_TRUE(rig.store->remove_now(RefreshTokens::kTable, "refresh/" + family).ok());
  EXPECT_EQ(rotate(token.value).fault, Fault::refused);
  const auto gone = inspect(token.value);
  ASSERT_TRUE(gone.ok());
  EXPECT_FALSE(gone.value);
  EXPECT_TRUE(revoke(token.value).ok()) << "nothing to revoke";
}
