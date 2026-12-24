//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include "lugh/crypto/argon2.h"
#include "lugh/test/fixtures/password_ports.h"

// Argon2id itself is Dannan's, tested there against RFC 9106. What Lugh adds is the stretch
// into its secure buffer, with a failure as a Result.
using lugh::crypto::Argon2Costs;

TEST(Argon2, StretchIsArgon2id) {
  const auto salt = std::vector<unsigned char>(16, 0x02);
  const auto password = lugh::text_secret("correct horse battery");
  const auto& argon2id = password_ports().argon2id;
  const auto one = lugh::crypto::stretch(argon2id, password, salt, Argon2Costs{64, 1, 1}, 32);
  const auto two = lugh::crypto::stretch(argon2id, password, salt, Argon2Costs{64, 1, 1}, 32);
  ASSERT_TRUE(one.ok) << one.error;
  EXPECT_EQ(one.value.size(), 32u);
  EXPECT_EQ(one.value, two.value);
  EXPECT_FALSE(lugh::crypto::stretch(argon2id, password, std::vector<unsigned char>(4, 0), Argon2Costs{64, 1, 1}, 32).ok);
}
