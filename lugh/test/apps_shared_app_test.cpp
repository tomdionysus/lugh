//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "lugh/apps/shared_app.h"
#include "lugh/test/fixtures/merging.h"

// An application as every node holds it, from the design (TODO/2026-12-25-p84-access.md, "The records").
using namespace lugh::apps;
using lugh::SecureBuffer;
using lugh::authn::PasswordHash;
using lugh::client::SigningAlgorithm;
using lugh::directory::kRemembered;
using lugh::directory::Stamp;
using lugh::test::merged_in_every_order;

namespace {

constexpr Stamp kSecond = 1'000'000;
constexpr Stamp kStart = 1'800'000'000 * kSecond;
constexpr Stamp kOverlap = 3600 * kSecond;

using Words = std::vector<std::string>;

// Every field away from its default, the lists sorted.
App mail() {
  App app;
  app.client_id = "client";
  app.name = "Mail";
  app.icon_uri = "https://mail.example.test/icon.svg";
  app.home_uri = "https://mail.example.test/";
  app.kind = Kind::web;
  app.auth = ClientAuth::client_secret_basic;
  app.redirect_uris = {"https://mail.example.test/a", "https://mail.example.test/b"};
  app.post_logout_uris = {"https://mail.example.test/bye"};
  app.backchannel_logout_uri = "https://mail.example.test/logout";
  app.grants = kAuthorizationCode | kRefreshToken;
  app.scopes = {"email", "openid"};
  app.audiences = {"lugh"};
  app.client_scopes = {"lugh:users"};
  app.access = {"group-a", "group-b"};
  app.roles = {{"group-a", {"admin", "reader"}}, {"group-b", {"reader"}}};
  app.acr = "mfa";
  app.max_age = 600;
  app.first_party = true;
  app.opaque_access_tokens = true;
  app.signing = SigningAlgorithm::es256;
  app.sender = SenderConstraint::dpop;
  app.access_seconds = 60;
  app.id_seconds = 61;
  app.refresh_idle_seconds = 62;
  app.refresh_absolute_seconds = 63;
  return app;
}

PasswordHash hash(unsigned char of) {
  PasswordHash out;
  std::ranges::fill(out.salt, of);
  std::ranges::fill(out.hash, of);
  return out;
}

// What each secret held is, by the byte it was made of, and when it expires; the current ones first.
std::vector<std::pair<int, Stamp>> secrets(const SharedApp& app) {
  std::vector<std::pair<int, Stamp>> out;
  for (const auto& one : app_of("client", app).secrets) out.emplace_back(one.hash.hash[0], one.expires * kSecond);
  return out;
}

using Secrets = std::vector<std::pair<int, Stamp>>;

template <typename Change>
SharedApp edited(SharedApp from, Stamp stamp, Change change) {
  auto app = app_of("client", from);
  change(app);
  EXPECT_TRUE(from.edit(app, stamp));
  return from;
}

// All an application says, but for its secrets, and its fault, which is judged and not said.
auto said(const App& app) {
  return std::tie(app.client_id, app.version, app.name, app.icon_uri, app.home_uri, app.kind, app.prefix, app.auth, app.jwks, app.tls_subject,
                  app.tls_thumbprint, app.redirect_uris, app.post_logout_uris, app.backchannel_logout_uri, app.grants, app.scopes, app.audiences,
                  app.client_scopes, app.access, app.roles, app.acr, app.max_age, app.first_party, app.opaque_access_tokens, app.signing, app.sender,
                  app.access_seconds, app.id_seconds, app.refresh_idle_seconds, app.refresh_absolute_seconds, app.state, app.created, app.updated);
}

}  // namespace

TEST(SharedApps, SaysWhatTheApplicationItWasMadeFromSays) {
  const auto shared = SharedApp::make(mail(), kStart);
  const auto app = app_of("client", shared);
  auto wanted = mail();
  wanted.version = app.version;
  wanted.created = wanted.updated = kStart / kSecond;
  // Not EXPECT_EQ, which would have to print it.
  EXPECT_TRUE(said(app) == said(wanted));
  EXPECT_TRUE(app.secrets.empty());
  EXPECT_EQ(app.client_id, "client");
  EXPECT_NE(app.version, 0U);
}

TEST(SharedApps, RoundTripsAndWhatIsNotOne) {
  auto live = SharedApp::make(mail(), kStart);
  live.rotate(hash(1), kStart + 1, kStart + 1 + kOverlap);
  live.rotate(hash(2), kStart + 2, kStart + 2 + kOverlap);
  live = edited(live, kStart + 3, [](App& app) { app.state = State::disabled; });
  auto removed = live;
  removed.remove(kStart + 4);
  for (const auto& app : {live, removed}) {
    const auto bytes = encode(app);
    ASSERT_EQ(decode_shared_app(bytes), app);
    for (std::size_t length = 0; length < bytes.size(); ++length) {
      EXPECT_FALSE(decode_shared_app(std::span<const unsigned char>(bytes.data(), length))) << length;
    }
    auto longer = bytes;
    longer.push_back(0);
    EXPECT_FALSE(decode_shared_app(longer));
    auto format = bytes;
    format[0] = 0;
    EXPECT_FALSE(decode_shared_app(format));
  }
}

// Every closed field refuses a value encoding never writes. The offsets are those of a live record whose name is one byte and whose
// strings and lists are otherwise empty: three bytes of form, two moments, the kind, the prefix with its claims (32 bytes when there
// are none), the digest of what it was made for (a string, empty here), then each field with its stamp of eight bytes, a string being
// a u32 length and its bytes.
TEST(SharedApps, AFieldOutOfRangeIsRefused) {
  App plain;
  plain.name = "n";
  const auto bytes = encode(SharedApp::make(plain, kStart));
  ASSERT_TRUE(decode_shared_app(bytes));
  ASSERT_EQ(bytes[19], static_cast<unsigned char>(Kind::web));
  ASSERT_EQ(bytes[195], static_cast<unsigned char>(ClientAuth::none));
  ASSERT_EQ(bytes[225], static_cast<unsigned char>(SigningAlgorithm::ml_dsa_65));
  ASSERT_EQ(bytes[234], static_cast<unsigned char>(SenderConstraint::none));
  const std::vector<std::pair<std::size_t, unsigned char>> changes = {
      {1, 6},     // another record's type
      {2, 2},     // neither live nor removed
      {19, 0},    // kind below web
      {19, 6},    // kind beyond api
      {117, 2},   // first_party neither true nor false
      {126, 2},   // opaque_access_tokens neither true nor false
      {195, 0},   // client authentication below none
      {195, 5},   // client authentication beyond client_secret_basic
      {216, 16},  // a grant beyond the four
      {225, 3},   // a signature nobody knows
      {234, 0},   // sender constraint below none
      {234, 4},   // sender constraint beyond mtls
  };
  for (const auto& [offset, value] : changes) {
    auto changed = bytes;
    changed[offset] = value;
    EXPECT_FALSE(decode_shared_app(changed)) << "offset " << offset << " = " << int(value);
  }
  auto counted = bytes;
  counted.back() = 1;
  EXPECT_FALSE(decode_shared_app(counted)) << "one client secret, and no hash where it would be";
}

// What it was made for stays with it through every edit, and goes with it.
TEST(SharedApps, WhatItWasMadeForIsKeptUntilItIsRemoved) {
  auto app = SharedApp::make(mail(), kStart);
  app.asked = std::string(16, '\x07');
  EXPECT_EQ(decode_shared_app(encode(app)), app);
  const auto later = edited(app, kStart + 3, [](App& draft) { draft.state = State::disabled; });
  EXPECT_EQ(later.asked, app.asked);
  EXPECT_EQ(merge(app, later).asked, app.asked);

  auto removed = app;
  removed.remove(kStart + 4);
  EXPECT_TRUE(removed.asked.empty());
  EXPECT_TRUE(merge(app, removed).asked.empty());
  EXPECT_TRUE(merge(removed, app).asked.empty());

  app.asked = "neither empty nor a digest";
  EXPECT_FALSE(decode_shared_app(encode(app)));
  app.asked = "short";
  EXPECT_FALSE(decode_shared_app(encode(app)));
}

// A client secret whose hash names a cost no stored password has.
TEST(SharedApps, ASecretOfAnUnknownCostIsRefused) {
  App plain;
  plain.name = "n";
  const auto without = encode(SharedApp::make(plain, kStart));
  auto app = SharedApp::make(plain, kStart);
  app.rotate(hash(1), kStart, kStart + kOverlap);
  auto bytes = encode(app);
  ASSERT_TRUE(decode_shared_app(bytes));
  // The hash follows the count that ends the other, after its own length.
  bytes[without.size() + 4] = 0x7f;
  EXPECT_FALSE(decode_shared_app(bytes));
}

TEST(SharedApps, AnEditThatSaysTheSameIsNoChange) {
  auto app = SharedApp::make(mail(), kStart);
  auto again = mail();
  std::ranges::reverse(again.redirect_uris);
  std::ranges::reverse(again.roles);
  EXPECT_FALSE(app.edit(again, kStart + 5)) << "the lists are sets";
  EXPECT_EQ(app, SharedApp::make(mail(), kStart));
}

TEST(SharedApps, EditsOfDifferentPartsAllStand) {
  const auto before = SharedApp::make(mail(), kStart);
  const auto name = edited(before, kStart + 1, [](App& app) { app.name = "Post"; });
  const auto uris = edited(before, kStart + 2, [](App& app) { app.redirect_uris = {"https://mail.example.test/b", "https://mail.example.test/c"}; });
  const auto roles = edited(before, kStart + 3, [](App& app) { app.roles = {{"group-a", {"admin"}}, {"group-b", {"reader", "writer"}}}; });
  const auto app = app_of("client", merged_in_every_order<SharedApp>({before, name, uris, roles}));
  EXPECT_EQ(app.name, "Post");
  EXPECT_EQ(app.redirect_uris, (Words{"https://mail.example.test/b", "https://mail.example.test/c"}));
  EXPECT_EQ(app.roles, (std::vector<RoleMapping>{{"group-a", {"admin"}}, {"group-b", {"reader", "writer"}}}));
  EXPECT_EQ(app.updated, (kStart + 3) / kSecond);
}

TEST(SharedApps, HowItProvesItselfIsTakenWholeFromOneEdit) {
  const auto before = SharedApp::make(mail(), kStart);
  const auto key = edited(before, kStart + 2, [](App& app) {
    app.auth = ClientAuth::private_key_jwt;
    app.jwks = "{\"keys\":[]}";
  });
  const auto certificate = edited(before, kStart + 1, [](App& app) {
    app.auth = ClientAuth::tls_client_auth;
    app.tls_subject = "CN=mail";
  });
  const auto app = app_of("client", merged_in_every_order<SharedApp>({key, certificate}));
  EXPECT_EQ(app.auth, ClientAuth::private_key_jwt);
  EXPECT_EQ(app.jwks, "{\"keys\":[]}");
  EXPECT_EQ(app.tls_subject, "");
}

TEST(SharedApps, DisabledStandsAgainstAnEditThatDidNotSeeIt) {
  const auto before = SharedApp::make(mail(), kStart);
  const auto disabled = edited(before, kStart + 1, [](App& app) { app.state = State::disabled; });
  const auto renamed = edited(before, kStart + 9, [](App& app) { app.name = "Post"; });
  const auto both = app_of("client", merged_in_every_order<SharedApp>({disabled, renamed}));
  EXPECT_EQ(both.state, State::disabled);
  EXPECT_EQ(both.name, "Post");

  const auto enabled = edited(disabled, kStart + 10, [](App& app) { app.state = State::enabled; });
  EXPECT_EQ(app_of("client", merged_in_every_order<SharedApp>({disabled, enabled})).state, State::enabled);
}

TEST(SharedApps, ARemovalKeepsThePrefixAndNothingElseAndWinsOverAnyEdit) {
  App api;
  api.kind = Kind::api;
  api.prefix = "mail";
  api.name = "Mail";
  const auto before = SharedApp::make(api, kStart);
  auto removed = before;
  removed.remove(kStart + 1);
  const auto renamed = edited(before, kStart + 9, [](App& app) { app.name = "Post"; });
  const auto merged = merged_in_every_order<SharedApp>({removed, renamed, before});
  const auto app = app_of("client", merged);
  EXPECT_EQ(app.state, State::removed);
  EXPECT_EQ(app.kind, Kind::api);
  EXPECT_EQ(app.prefix, "mail");
  EXPECT_EQ(app.name, "");

  auto after = merged;
  EXPECT_FALSE(after.edit(api, kStart + 20));
  after.rotate(hash(1), kStart + 20, kStart + 30);
  after.remove(kStart + 20);
  EXPECT_EQ(after, merged) << "nothing changes one that is removed";
}

// A claim won for an api on one node stands though another removed it meanwhile, and neither is an edit of anybody's.
TEST(SharedApps, ItsClaimToThePrefixOutlivesItAndIsNobodysEdit) {
  App api;
  api.kind = Kind::api;
  api.prefix = "mail";
  api.name = "Mail";
  const auto before = SharedApp::make(api, kStart);
  auto settled = before;
  ASSERT_TRUE(settled.prefix.hold(settled.prefix.wanted(), kStart + 1));
  EXPECT_EQ(version_of(settled), version_of(before));
  EXPECT_EQ(app_of("client", settled).version, app_of("client", before).version);

  auto removed = before;
  removed.remove(kStart + 2);
  EXPECT_NE(version_of(removed), version_of(before));
  const auto merged = merged_in_every_order<SharedApp>({before, settled, removed});
  EXPECT_TRUE(merged.is_removed());
  EXPECT_EQ(merged.prefix.claim(), lugh::directory::Claim::confirmed);
  EXPECT_EQ(decode_shared_app(encode(merged)), merged);

  auto lost = before;
  lost.prefix.lose(kStart + 1);
  EXPECT_NE(version_of(lost), version_of(before)) << "it is not served now, which its readers must see";
}

TEST(SharedApps, ARotationGivesTheCurrentSecretItsOverlapAndEndsTheOneBefore) {
  auto app = SharedApp::make(mail(), kStart);
  app.rotate(hash(1), kStart, kStart + kOverlap);
  EXPECT_EQ(secrets(app), (Secrets{{1, 0}}));
  const auto second = kStart + 10 * kSecond;
  app.rotate(hash(2), second, second + kOverlap);
  EXPECT_EQ(secrets(app), (Secrets{{2, 0}, {1, second + kOverlap}}));
  const auto third = kStart + 20 * kSecond;
  app.rotate(hash(3), third, third + kOverlap);
  EXPECT_EQ(secrets(app), (Secrets{{3, 0}, {1, third}, {2, third + kOverlap}}));
}

TEST(SharedApps, TwoSecretsRotatedApartBothWorkUntilTheNextRotation) {
  auto before = SharedApp::make(mail(), kStart);
  before.rotate(hash(1), kStart, kStart + kOverlap);
  auto a = before;
  a.rotate(hash(2), kStart + 10 * kSecond, kStart + 10 * kSecond + kOverlap);
  auto b = before;
  b.rotate(hash(3), kStart + 20 * kSecond, kStart + 20 * kSecond + kOverlap);
  auto both = merged_in_every_order<SharedApp>({before, a, b});
  EXPECT_EQ(secrets(both), (Secrets{{2, 0}, {3, 0}, {1, kStart + 10 * kSecond + kOverlap}})) << "the earlier of two expiries";

  const auto next = kStart + 30 * kSecond;
  both.rotate(hash(4), next, next + kOverlap);
  EXPECT_EQ(secrets(both), (Secrets{{4, 0}, {1, next}, {2, next + kOverlap}, {3, next + kOverlap}}));
}

TEST(SharedApps, AnExpiredSecretIsRememberedSoThatNoNodeBringsItBack) {
  auto stale = SharedApp::make(mail(), kStart);
  stale.rotate(hash(1), kStart, kStart + kOverlap);
  auto app = stale;
  app.rotate(hash(2), kStart + kSecond, kStart + 2 * kSecond);
  const auto late = kStart + kRemembered;
  app.rotate(hash(3), late, late + kOverlap);
  EXPECT_EQ(secrets(merged_in_every_order<SharedApp>({app, stale})), (Secrets{{3, 0}, {1, kStart + 2 * kSecond}, {2, late + kOverlap}}));

  const auto past = kStart + kRemembered + 3 * kSecond;
  app.rotate(hash(4), past, past + kOverlap);
  EXPECT_EQ(secrets(app), (Secrets{{4, 0}, {2, past}, {3, past + kOverlap}})) << "forgotten after its time";
  EXPECT_EQ(secrets(merged_in_every_order<SharedApp>({app, stale})), secrets(app)) << "and not brought back by a node away for longer";
  EXPECT_EQ(decode_shared_app(encode(app)), app);
}

TEST(SharedApps, ASecretMadeApartAfterTheOneForgottenStands) {
  auto before = SharedApp::make(mail(), kStart);
  before.rotate(hash(1), kStart, kStart + kOverlap);
  before.rotate(hash(2), kStart + kSecond, kStart + 2 * kSecond);
  auto apart = before;
  apart.rotate(hash(3), kStart + 10 * kSecond, kStart + 10 * kSecond + kOverlap);

  // Forgets the first, and has not heard of the third.
  auto app = before;
  const auto past = kStart + kRemembered + 3 * kSecond;
  app.rotate(hash(4), past, past + kOverlap);
  EXPECT_EQ(secrets(app), (Secrets{{4, 0}, {2, past + kOverlap}}));
  EXPECT_EQ(secrets(merged_in_every_order<SharedApp>({app, apart, before})), (Secrets{{3, 0}, {4, 0}, {2, kStart + 10 * kSecond + kOverlap}}));
}

TEST(SharedApps, LeavingSecretsAndComingBackDoesNotBringAnOldOneBack) {
  auto app = SharedApp::make(mail(), kStart);
  app.rotate(hash(1), kStart, kStart + kOverlap);
  const auto left = kStart + 10 * kSecond;
  app = edited(app, left, [](App& to) {
    to.auth = ClientAuth::private_key_jwt;
    to.jwks = "{\"keys\":[]}";
  });
  EXPECT_EQ(secrets(app), (Secrets{{1, left}}));
  app = edited(app, kStart + 20 * kSecond, [](App& to) {
    to.auth = ClientAuth::client_secret_basic;
    to.jwks.clear();
  });
  EXPECT_EQ(secrets(app), (Secrets{{1, left}}));
}

TEST(SharedApps, OneValueThatCannotBeReadIsNoAnswer) {
  const auto sound = encode(SharedApp::make(mail(), kStart));
  EXPECT_TRUE(read_app({sound}));
  EXPECT_FALSE(read_app({sound, SecureBuffer{1, 2, 3}}));
  EXPECT_FALSE(read_app({}));
}
