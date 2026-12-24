//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "dannan/test/fixtures/stepped_time.h"
#include "lugh/oauth/device_grants.h"
#include "lugh/test/fixtures/password_ports.h"

using lugh::oauth::CodeGrant;
using lugh::oauth::DeviceGrants;
using Poll = DeviceGrants::Poll;
using std::chrono::seconds;

// RFC 8628 section 6.1: eight letters from twenty consonants, shown as XXXX-XXXX, typed any way.
TEST(DeviceGrants, UserCodes) {
  dannan::test::SteppedTime time;
  DeviceGrants devices(time, password_ports().entropy);
  const auto started = devices.start("app_tv", {"openid"});
  ASSERT_EQ(started.user_code.size(), 9u);
  EXPECT_EQ(started.user_code[4], '-');
  for (const char c : started.user_code) EXPECT_TRUE(c == '-' || DeviceGrants::kAlphabet.find(c) != std::string_view::npos) << c;
  EXPECT_NE(started.device_code, started.user_code);

  auto typed = started.user_code;
  for (auto& c : typed) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  std::erase(typed, '-');
  ASSERT_TRUE(devices.find(typed));
  EXPECT_EQ(devices.find(typed)->client_id, "app_tv");
  EXPECT_FALSE(DeviceGrants::normal("AEIO-UBCD"));
  EXPECT_FALSE(DeviceGrants::normal("BCDF"));
  EXPECT_FALSE(devices.find("BCDF-GHJK"));
}

TEST(DeviceGrants, PollingUntilAnswered) {
  dannan::test::SteppedTime time;
  DeviceGrants devices(time, password_ports().entropy);
  const auto started = devices.start("app_tv", {"openid"});
  EXPECT_EQ(devices.poll(started.device_code, "app_tv").state, Poll::pending);
  // Too soon: slow_down, and the interval grows to ten seconds.
  EXPECT_EQ(devices.poll(started.device_code, "app_tv").state, Poll::slow_down);
  time.advance(seconds(6));
  EXPECT_EQ(devices.poll(started.device_code, "app_tv").state, Poll::slow_down);
  time.advance(seconds(16));
  EXPECT_EQ(devices.poll(started.device_code, "app_tv").state, Poll::pending);
  // Another client's poll for it learns nothing.
  EXPECT_EQ(devices.poll(started.device_code, "app_other").state, Poll::unknown);

  CodeGrant grant;
  grant.user_id = "u1";
  EXPECT_TRUE(devices.approve(started.user_code, grant));
  EXPECT_FALSE(devices.approve(started.user_code, grant));
  EXPECT_FALSE(devices.find(started.user_code));
  time.advance(seconds(20));
  const auto approved = devices.poll(started.device_code, "app_tv");
  ASSERT_EQ(approved.state, Poll::approved);
  EXPECT_EQ(approved.grant->user_id, "u1");
  EXPECT_EQ(approved.grant->client_id, "app_tv");
  EXPECT_EQ(approved.grant->scopes, std::vector<std::string>{"openid"});
  // Answered once.
  EXPECT_EQ(devices.poll(started.device_code, "app_tv").state, Poll::unknown);
}

TEST(DeviceGrants, DeniedAndExpired) {
  dannan::test::SteppedTime time;
  DeviceGrants devices(time, password_ports().entropy);
  const auto denied = devices.start("app_tv", {});
  EXPECT_TRUE(devices.deny(denied.user_code));
  EXPECT_EQ(devices.poll(denied.device_code, "app_tv").state, Poll::denied);

  const auto late = devices.start("app_tv", {});
  time.advance(seconds(601));
  EXPECT_FALSE(devices.find(late.user_code));
  EXPECT_FALSE(devices.approve(late.user_code, CodeGrant{}));
  EXPECT_EQ(devices.poll(late.device_code, "app_tv").state, Poll::expired);
}

// What is held is bounded, since anyone may start a grant: past its lifetime a grant goes at the
// next start, and at the bound the oldest goes to make room, so a flood of starts never grows it.
TEST(DeviceGrants, TheHeldAreBounded) {
  dannan::test::SteppedTime time;
  DeviceGrants devices(time, password_ports().entropy, 2);
  const auto first = devices.start("app_tv", {});
  time.advance(seconds(1));
  const auto second = devices.start("app_tv", {});
  time.advance(seconds(1));
  const auto third = devices.start("app_tv", {});
  EXPECT_FALSE(devices.find(first.user_code)) << "the oldest made room";
  EXPECT_TRUE(devices.find(second.user_code));
  EXPECT_TRUE(devices.find(third.user_code));

  // Past their lifetime both go at the next start, which is then the one held.
  time.advance(seconds(601));
  const auto fourth = devices.start("app_tv", {});
  EXPECT_FALSE(devices.find(second.user_code));
  EXPECT_FALSE(devices.find(third.user_code));
  EXPECT_TRUE(devices.find(fourth.user_code));
  EXPECT_EQ(devices.poll(second.device_code, "app_tv").state, Poll::unknown) << "gone, not merely expired";
}

// A user code is answered once: approved or denied, it is no longer waiting, and a code that is
// not one, not held, or expired changes nothing.
TEST(DeviceGrants, ACodeIsAnsweredOnce) {
  dannan::test::SteppedTime time;
  DeviceGrants devices(time, password_ports().entropy);
  EXPECT_FALSE(devices.approve("not a code", CodeGrant{}));
  EXPECT_FALSE(devices.deny("not a code"));
  EXPECT_FALSE(devices.find("not a code"));
  EXPECT_FALSE(devices.approve("BCDF-GHJK", CodeGrant{}));
  EXPECT_FALSE(devices.deny("BCDF-GHJK"));

  const auto approved = devices.start("app_tv", {"openid"});
  ASSERT_TRUE(devices.approve(approved.user_code, CodeGrant{}));
  EXPECT_FALSE(devices.find(approved.user_code)) << "answered";
  EXPECT_FALSE(devices.approve(approved.user_code, CodeGrant{}));
  EXPECT_FALSE(devices.deny(approved.user_code));

  const auto denied = devices.start("app_tv", {"openid"});
  ASSERT_TRUE(devices.deny(denied.user_code));
  EXPECT_FALSE(devices.find(denied.user_code));
  EXPECT_FALSE(devices.approve(denied.user_code, CodeGrant{}));
  EXPECT_FALSE(devices.deny(denied.user_code));

  const auto stale = devices.start("app_tv", {"openid"});
  time.advance(DeviceGrants::kLifetime + seconds(1));
  EXPECT_FALSE(devices.find(stale.user_code));
  EXPECT_FALSE(devices.approve(stale.user_code, CodeGrant{}));
}

// Expired grants are dropped as new ones start, and past the most it holds, the oldest goes.
TEST(DeviceGrants, AtMostItHolds) {
  dannan::test::SteppedTime time;
  DeviceGrants devices(time, password_ports().entropy, 2);
  const auto first = devices.start("app_tv", {});
  time.advance(seconds(1));
  const auto second = devices.start("app_tv", {});
  time.advance(seconds(1));
  const auto third = devices.start("app_tv", {});
  EXPECT_FALSE(devices.find(first.user_code)) << "the oldest went";
  EXPECT_TRUE(devices.find(second.user_code));
  EXPECT_TRUE(devices.find(third.user_code));
  time.advance(DeviceGrants::kLifetime + seconds(1));
  const auto fourth = devices.start("app_tv", {});
  EXPECT_FALSE(devices.find(second.user_code));
  EXPECT_TRUE(devices.find(fourth.user_code));
}
