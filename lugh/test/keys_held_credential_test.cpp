//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <filesystem>

#include "dannan/crypto/openssl/standard.h"
#include "lugh/keys/custody.h"
#include "lugh/keys/held_credential.h"
#include "lugh/test/fixtures/temp_directory.h"
#include "lugh/test/fixtures/test_host.h"

// The credential `lugh-node init` has just made, given to the node it runs before systemd can load it.

namespace {

using dannan::storage::ErrorClass;
using dannan::storage::OpenMode;
using lugh::keys::Custody;
using lugh::keys::HeldCredential;

struct Made {
  TempDirectory dir;
  TestHost host;
  dannan::crypto::openssl::StandardSuite crypto;
  std::filesystem::path state = dir.path() / "state";
  // Where systemd would load it: a directory that is never made.
  std::filesystem::path credentials = dir.path() / "credentials";
  std::filesystem::path credential = credentials / lugh::keys::kCredentialName;
};

}  // namespace

TEST(KeysHeldCredential, OpensTheCustodyJustMadeWithNothingWritten) {
  Made made;
  const auto custody = lugh::keys::dannan_custody(made.host.disk, made.state.string(), made.crypto.suite());
  const auto created = custody->create(Custody::Source::credential(made.credentials.string()));
  ASSERT_TRUE(created.root.has_value());

  HeldCredential files(made.host.disk, made.credential, *created.root);
  const auto opened = lugh::keys::dannan_custody(files, made.state.string(), made.crypto.suite())->open(Custody::Source::credential(made.credentials.string()));
  EXPECT_TRUE(opened == created.keyring_key) << "the same custody, so the same key";
  EXPECT_FALSE(std::filesystem::exists(made.credentials)) << "the root is on no disk";
}

TEST(KeysHeldCredential, IsReadAndNeverWrittenMovedOrRemoved) {
  Made made;
  HeldCredential files(made.host.disk, made.credential, lugh::SecureBuffer(32, 7));

  const auto whole = dannan::storage::read_whole(files, made.credential);
  ASSERT_TRUE(whole.ok());
  EXPECT_EQ(whole.value(), std::vector<std::uint8_t>(32, 7));

  for (const auto& mode : {OpenMode::writing(), OpenMode::creating(), OpenMode::creating(true)}) {
    const auto opened = files.open(made.credential, mode);
    ASSERT_FALSE(opened.ok());
    EXPECT_EQ(opened.error().kind, ErrorClass::denied);
  }
  EXPECT_FALSE(files.rename(made.credential, made.dir.path() / "elsewhere").ok());
  EXPECT_FALSE(files.link(made.credential, made.dir.path() / "elsewhere").ok());
  EXPECT_FALSE(files.remove(made.credential).ok());
  EXPECT_FALSE(files.lock(made.credential).ok());
  EXPECT_TRUE(files.open(made.credentials / "." / lugh::keys::kCredentialName, OpenMode::reading()).ok()) << "the same path, spelled otherwise";
}

TEST(KeysHeldCredential, EverythingElseIsTheDisks) {
  Made made;
  HeldCredential files(made.host.disk, made.credential, lugh::SecureBuffer(32, 7));
  const auto other = made.dir.path() / "other";
  {
    auto file = files.open(other, OpenMode::creating());
    ASSERT_TRUE(file.ok());
    const std::vector<std::uint8_t> bytes{1, 2, 3};
    ASSERT_TRUE(file.value()->append(bytes).ok());
    ASSERT_TRUE(file.value()->close().ok());
  }
  EXPECT_EQ(std::filesystem::file_size(other), 3u);
  EXPECT_TRUE(files.stat(other).ok());
  const auto absent = files.open(made.credentials / "another", OpenMode::reading());
  ASSERT_FALSE(absent.ok());
  EXPECT_EQ(absent.error().kind, ErrorClass::absent);
}
