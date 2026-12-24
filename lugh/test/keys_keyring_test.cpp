//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>

#include "lugh/keys/keyring.h"
#include "lugh/test/fixtures/at_rest.h"
#include "lugh/test/fixtures/hex.h"

using namespace lugh::keys;

namespace {

const lugh::Bytes kMaster = repeated(0x5a, kMasterKeyBytes);

KeyringHeader header(unsigned char id = 0x11) {
  KeyringHeader out;
  out.id = repeated(id, kKeyringIdBytes);
  return out;
}

Keyring made() {
  auto keyring = Keyring::create(at_rest(), header(), kMaster);
  EXPECT_TRUE(keyring.ok) << keyring.error;
  return std::move(keyring.value);
}

lugh::Bytes plain(const lugh::SecureBuffer& secure) { return lugh::Bytes(secure.begin(), secure.end()); }

}  // namespace

TEST(Keyring, ANewKeyringIsEmpty) {
  const auto keyring = made();
  EXPECT_EQ(keyring.size(), 0u);
  EXPECT_EQ(keyring.current("users"), nullptr);
  EXPECT_EQ(keyring.id_hex(), std::string(32, '1'));
}

TEST(Keyring, SealThenOpen) {
  auto keyring = made();
  ASSERT_TRUE(keyring.rotate(at_rest().entropy, "users").ok);
  ASSERT_TRUE(keyring.rotate(at_rest().entropy, "audit").ok);

  const auto file = keyring.seal(at_rest());
  ASSERT_TRUE(file.ok) << file.error;

  const auto opened = Keyring::open(at_rest(), file.value, kMaster);
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.size(), 2u);
  EXPECT_EQ(opened.value.id_hex(), keyring.id_hex());
  ASSERT_NE(opened.value.current("users"), nullptr);
  EXPECT_EQ(plain(opened.value.current("users")->key), plain(keyring.current("users")->key));
}

// Written from the format in keyring_format.h by another implementation (Node's crypto), so a
// keyring already on disk opens whatever seals the next one: the master key is the bytes 40 to 5f.
TEST(Keyring, AKeyringSealedElsewhereOpens) {
  const auto file = from_hex(
      "4c5547484b4559530101b0b1b2b3b4b5b6b7b8b9babbbcbdbebf505152535455"
      "565758595a5be67ce9c110548777e1755b06f2ebe569908be53c15816a5acd3b"
      "fce5d0df1adc712406948edec0f741411e619fcd5db020102e7f25719a312437"
      "853c0d538494caa7326a340dc952c4cbff12c880e98e10025e90774665d6c82b"
      "6416acc55dc68bbd1056cfefda495139");
  const auto master = from_hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");

  const auto opened = Keyring::open(at_rest(), file, master);
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value.id_hex(), "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
  EXPECT_EQ(opened.value.size(), 2u);

  const auto* first = opened.value.find("users", 1);
  const auto* second = opened.value.find("users", 2);
  ASSERT_NE(first, nullptr);
  ASSERT_NE(second, nullptr);
  EXPECT_EQ(to_hex(first->key), "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f");
  EXPECT_EQ(to_hex(second->key), "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  EXPECT_EQ(opened.value.current("users"), second);
}

TEST(Keyring, TheKeysAreNotInTheFile) {
  auto keyring = made();
  ASSERT_TRUE(keyring.rotate(at_rest().entropy, "users").ok);
  const auto file = keyring.seal(at_rest()).value;
  const auto key = plain(keyring.current("users")->key);
  EXPECT_EQ(std::search(file.begin(), file.end(), key.begin(), key.end()), file.end());
}

TEST(Keyring, TheWrongMasterKeyOpensNothing) {
  const auto file = made().seal(at_rest()).value;

  auto wrong = kMaster;
  wrong[31] ^= 1;
  const auto opened = Keyring::open(at_rest(), file, wrong);
  EXPECT_FALSE(opened.ok);
  EXPECT_NE(opened.error.find("wrong key"), std::string::npos);

  EXPECT_FALSE(Keyring::open(at_rest(), file, repeated(0x5a, 31)).ok);
  EXPECT_FALSE(Keyring::create(at_rest(), header(), repeated(0x5a, 16)).ok);
}

TEST(Keyring, AnyEditIsRefused) {
  auto keyring = made();
  ASSERT_TRUE(keyring.rotate(at_rest().entropy, "users").ok);
  const auto file = keyring.seal(at_rest()).value;

  for (std::size_t i = 0; i < file.size(); ++i) {
    auto edited = file;
    edited[i] ^= 0x01;
    EXPECT_FALSE(Keyring::open(at_rest(), edited, kMaster).ok) << "byte " << i;
  }
  for (std::size_t length = 0; length < file.size(); ++length) {
    EXPECT_FALSE(Keyring::open(at_rest(), std::span(file).first(length), kMaster).ok) << "length " << length;
  }
}

// The header is bound into the seal: a keyring's body moved under another header (another
// id, so another KEK salt) does not open.
TEST(Keyring, ABodyCannotMoveToAnotherHeader) {
  const auto first = made().seal(at_rest()).value;
  auto second = Keyring::create(at_rest(), header(0x99), kMaster).value.seal(at_rest()).value;

  const auto header_length = encode_header(header()).size();
  lugh::Bytes spliced(second.begin(), second.begin() + header_length);
  spliced.insert(spliced.end(), first.begin() + header_length, first.end());
  EXPECT_FALSE(Keyring::open(at_rest(), spliced, kMaster).ok);
}

TEST(Keyring, EachSealIsFresh) {
  const auto keyring = made();
  const auto a = keyring.seal(at_rest()).value;
  const auto b = keyring.seal(at_rest()).value;
  EXPECT_NE(a, b);
  EXPECT_TRUE(Keyring::open(at_rest(), a, kMaster).ok);
  EXPECT_TRUE(Keyring::open(at_rest(), b, kMaster).ok);
}

TEST(Keyring, RotationAddsAnEpoch) {
  auto keyring = made();

  EXPECT_EQ(keyring.rotate(at_rest().entropy, "users").value, 1u);
  const auto first = plain(keyring.current("users")->key);
  EXPECT_EQ(keyring.rotate(at_rest().entropy, "users").value, 2u);
  EXPECT_EQ(keyring.rotate(at_rest().entropy, "audit").value, 1u);

  EXPECT_EQ(keyring.current("users")->epoch, 2u);
  EXPECT_NE(plain(keyring.current("users")->key), first);
  ASSERT_NE(keyring.find("users", 1), nullptr);
  EXPECT_EQ(plain(keyring.find("users", 1)->key), first);
  EXPECT_EQ(keyring.find("users", 3), nullptr);
  EXPECT_EQ(keyring.size(), 3u);
}

TEST(Keyring, RotationRefusesBadNames) {
  auto keyring = made();
  EXPECT_FALSE(keyring.rotate(at_rest().entropy, "Users").ok);
  EXPECT_FALSE(keyring.rotate(at_rest().entropy, "").ok);
  EXPECT_EQ(keyring.size(), 0u);
}

TEST(Keyring, AddTakesAKeyMadeElsewhere) {
  auto keyring = made();
  DataKey key{"users", 7, lugh::SecureBuffer(kDataKeyBytes, 0x42)};
  ASSERT_TRUE(keyring.add(key).ok);
  EXPECT_EQ(keyring.current("users")->epoch, 7u);

  EXPECT_FALSE(keyring.add(key).ok);
  EXPECT_FALSE(keyring.add(DataKey{"users", 0, lugh::SecureBuffer(kDataKeyBytes, 1)}).ok);
  EXPECT_FALSE(keyring.add(DataKey{"users", 8, lugh::SecureBuffer(16, 1)}).ok);
  EXPECT_FALSE(keyring.add(DataKey{"Users", 8, lugh::SecureBuffer(kDataKeyBytes, 1)}).ok);
  EXPECT_EQ(keyring.size(), 1u);
}

TEST(Keyring, RekeyMovesToANewMasterKey) {
  auto keyring = made();
  ASSERT_TRUE(keyring.rotate(at_rest().entropy, "users").ok);
  const auto key = plain(keyring.current("users")->key);

  const auto next = repeated(0x77, kMasterKeyBytes);
  ASSERT_TRUE(keyring.rekey(at_rest(), header(0x12), next).ok);
  const auto file = keyring.seal(at_rest()).value;

  EXPECT_FALSE(Keyring::open(at_rest(), file, kMaster).ok);
  const auto opened = Keyring::open(at_rest(), file, next);
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(plain(opened.value.current("users")->key), key);
}

TEST(Keyring, RefusesBadHeaders) {
  auto short_id = header();
  short_id.id.pop_back();
  EXPECT_FALSE(Keyring::create(at_rest(), short_id, kMaster).ok);

  KeyringHeader passphrase = header();
  passphrase.source = MasterKeySource::passphrase;
  passphrase.salt = repeated(1, 15);
  EXPECT_FALSE(Keyring::create(at_rest(), passphrase, kMaster).ok);

  passphrase.salt = repeated(1, kPassphraseSaltBytes);
  passphrase.argon2.iterations = 0;
  EXPECT_FALSE(Keyring::create(at_rest(), passphrase, kMaster).ok);
}

TEST(Keyring, AnEmptyKeyringSealsNothing) { EXPECT_FALSE(Keyring().seal(at_rest()).ok); }
