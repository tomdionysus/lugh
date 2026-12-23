//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <string_view>

#include "dagda/domain/domain.h"
#include "dagda/domain/storage_key.h"
#include "dannan/identity/cluster_key.h"

// Lugh's place in Dagda (P8.1, Dagda's answer of 2026-11-29): one domain of its own, never Macha's,
// whose key only the cluster key gives, and the advert that says a node serves Lugh.
namespace lugh {

// What a node serving Lugh advertises on Dannan's membership, with an empty value.
inline constexpr std::string_view kLughAdvert = "lugh";
// The labels the domain's id and key are derived under; a change of either is a new store.
inline constexpr std::string_view kDomainLabel = "lugh/domain/v1";
inline constexpr std::string_view kStorageKeyLabel = "lugh/storage/v1";

// Lugh's Dagda domain: its id the first sixteen bytes of SHA-256("lugh/domain/v1"), named "lugh",
// this node a member. Waits on nothing.
dagda::domain::Domain lugh_domain();

// The domain's key: HKDF-SHA256 of the cluster key's version 1 master (the SHA-256 of the key file)
// under "lugh/storage/v1", no salt, 32 bytes, so every node of the cluster derives the same one and
// no other cluster can. `v1` is the key file loaded as version 1 (dannan::identity::cluster_key_v1
// with the SHA-256 adapters), which only the root does: the version 2 key would give another key,
// and a store written before Dannan 0.15.0 would not open. It stays so until Dagda's layout 20,
// which seals everything again. Waits on nothing.
std::shared_ptr<const dagda::domain::StorageKey> lugh_storage_key(const dannan::identity::ClusterKey& v1);

}  // namespace lugh
