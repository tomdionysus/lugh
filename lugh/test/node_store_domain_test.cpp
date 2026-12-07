//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string_view>

#include "dannan/identity/crypto.h"
#include "lugh/node/store_domain.h"

namespace {

std::span<const uint8_t> bytes_of(std::string_view text) { return {reinterpret_cast<const uint8_t*>(text.data()), text.size()}; }

dannan::identity::ClusterKey cluster(uint8_t fill) {
  std::array<uint8_t, 32> master{};
  master.fill(fill);
  return dannan::identity::ClusterKey::from_master(master);
}

bool same(std::span<const uint8_t, 32> a, std::span<const uint8_t, 32> b) { return std::equal(a.begin(), a.end(), b.begin()); }

}  // namespace

// Lugh's domain is its own: its id fixed by its label as Dagda fixes v1's, never Macha's.
TEST(StoreDomainTest, LughsDomainIsItsOwn) {
  const auto domain = lugh::lugh_domain();
  const auto digest = dannan::identity::sha256(bytes_of("lugh/domain/v1"));
  EXPECT_TRUE(std::equal(domain.id.bytes.begin(), domain.id.bytes.end(), digest.bytes.begin()));
  EXPECT_EQ(domain.name, "lugh");
  EXPECT_EQ(domain.role, dagda::domain::Role::member);

  const auto macha = dagda::domain::domain_v1_descriptor();
  EXPECT_NE(domain.id.bytes, macha.id.bytes);
  EXPECT_EQ(lugh::lugh_domain().id.bytes, domain.id.bytes) << "the same on every node";
}

// The domain's key is the cluster key's, under Lugh's label: the same on every node of the cluster,
// another cluster's differs, and it is never Macha's domain v1 key.
TEST(StoreDomainTest, TheKeyIsTheClusterKeysUnderLughsLabel) {
  const auto ours = cluster(7);
  const auto key = lugh::lugh_storage_key(ours);
  ASSERT_NE(key, nullptr);
  const auto expected = ours.derive("lugh/storage/v1");
  EXPECT_TRUE(same(key->bytes(), std::span<const uint8_t, 32>(expected)));
  EXPECT_TRUE(same(key->bytes(), lugh::lugh_storage_key(ours)->bytes()));

  EXPECT_FALSE(same(key->bytes(), lugh::lugh_storage_key(cluster(8))->bytes()));
  const auto macha = dagda::domain::StorageKey::derive_v1(ours);
  EXPECT_FALSE(same(key->bytes(), macha.bytes()));
}
