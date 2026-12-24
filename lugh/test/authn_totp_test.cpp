//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/authn/totp.h"
#include "lugh/test/fixtures/password_ports.h"

using lugh::byte_span;
using namespace lugh::authn;

namespace {

// The RFCs' shared secret: "12345678901234567890".
const auto kSecret = byte_span("12345678901234567890");

}  // namespace

// RFC 4226, appendix D.
TEST(Totp, HotpKnownAnswers) {
  const std::uint32_t expected[] = {755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489};
  for (std::uint64_t counter = 0; counter < 10; ++counter) EXPECT_EQ(hotp(hmac_sha1(), kSecret, counter, 6), expected[counter]) << counter;
}

// RFC 6238, appendix B, the SHA-1 rows (eight digits there).
TEST(Totp, TotpKnownAnswers) {
  const std::pair<std::uint64_t, std::uint32_t> rows[] = {
      {59, 94287082}, {1111111109, 7081804}, {1111111111, 14050471}, {1234567890, 89005924}, {2000000000, 69279037}, {20000000000, 65353130},
  };
  for (const auto& [time, code] : rows) EXPECT_EQ(hotp(hmac_sha1(), kSecret, totp_step(time), 8), code) << time;
}

TEST(Totp, SixDigitsZeroPadded) {
  // RFC 4226's counter 0, which has no leading zero, and a search for one that does.
  EXPECT_EQ(totp_code(hmac_sha1(), kSecret, 0), "755224");
  for (std::uint64_t step = 0; step < 1000; ++step) {
    const auto code = totp_code(hmac_sha1(), kSecret, step);
    ASSERT_EQ(code.size(), 6u);
    if (code[0] == '0') return;
  }
  FAIL() << "no code with a leading zero in 1000 steps";
}

TEST(Totp, OneStepEitherSide) {
  const std::uint64_t now = 1111111111;
  const auto& mac = hmac_sha1();
  const auto step = totp_step(now);
  EXPECT_EQ(totp_match(mac, kSecret, totp_code(mac, kSecret, step), now, std::nullopt), step);
  EXPECT_EQ(totp_match(mac, kSecret, totp_code(mac, kSecret, step - 1), now, std::nullopt), step - 1);
  EXPECT_EQ(totp_match(mac, kSecret, totp_code(mac, kSecret, step + 1), now, std::nullopt), step + 1);
  EXPECT_FALSE(totp_match(mac, kSecret, totp_code(mac, kSecret, step - 2), now, std::nullopt));
  EXPECT_FALSE(totp_match(mac, kSecret, totp_code(mac, kSecret, step + 2), now, std::nullopt));
}

TEST(Totp, AUsedStepOrAnEarlierOneIsRefused) {
  const std::uint64_t now = 1111111111;
  const auto& mac = hmac_sha1();
  const auto step = totp_step(now);
  const auto code = totp_code(mac, kSecret, step);
  EXPECT_FALSE(totp_match(mac, kSecret, code, now, step));
  EXPECT_FALSE(totp_match(mac, kSecret, code, now, step + 1));
  EXPECT_FALSE(totp_match(mac, kSecret, totp_code(mac, kSecret, step - 1), now, step - 1));
  EXPECT_EQ(totp_match(mac, kSecret, totp_code(mac, kSecret, step + 1), now, step), step + 1);
}

TEST(Totp, OnlySixDigits) {
  const std::uint64_t now = 59;
  EXPECT_FALSE(totp_match(hmac_sha1(), kSecret, "", now, std::nullopt));
  EXPECT_FALSE(totp_match(hmac_sha1(), kSecret, "28708", now, std::nullopt));
  EXPECT_FALSE(totp_match(hmac_sha1(), kSecret, "2870820", now, std::nullopt));
  EXPECT_FALSE(totp_match(hmac_sha1(), kSecret, "28708a", now, std::nullopt));
  EXPECT_FALSE(totp_match(hmac_sha1(), kSecret, " 287082", now, std::nullopt));
}

TEST(Totp, OtpauthUri) {
  const auto uri = otpauth_uri("Lugh", "alice smith", kSecret);
  EXPECT_EQ(lugh::secret_text(uri), "otpauth://totp/Lugh:alice%20smith?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Lugh&algorithm=SHA1&digits=6&period=30");
}

// No key is no code; a code of anything but six digits matches nothing; and at the first step
// there is no step before it to look at.
TEST(Totp, TheEdgesOfAMatch) {
  const std::vector<unsigned char> none;
  EXPECT_FALSE(lugh::authn::hotp(hmac_sha1(), none, 0, 6));
  EXPECT_EQ(lugh::authn::totp_code(hmac_sha1(), none, 1), "");
  EXPECT_FALSE(lugh::authn::totp_match(hmac_sha1(), none, "123456", 1000, std::nullopt));

  const std::vector<unsigned char> secret(20, 0x31);
  EXPECT_FALSE(lugh::authn::totp_match(hmac_sha1(), secret, "12345a", 1000, std::nullopt));
  const auto first = lugh::authn::totp_code(hmac_sha1(), secret, 0);
  EXPECT_EQ(lugh::authn::totp_match(hmac_sha1(), secret, first, 10, std::nullopt), 0u) << "step zero, at the epoch";
}

// RFC 3986: the issuer and account in the otpauth URI are escaped, all but the unreserved.
TEST(Totp, TheUriEscapesAllButTheUnreserved) {
  const std::vector<unsigned char> secret(20, 0x31);
  const auto uri = std::string(lugh::secret_text(lugh::authn::otpauth_uri("Lugh-1.0_x~y", "a b@c", secret)));
  EXPECT_NE(uri.find("Lugh-1.0_x~y:a%20b%40c"), std::string::npos) << uri;
}
