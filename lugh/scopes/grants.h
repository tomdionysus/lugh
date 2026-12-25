//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "dannan/contract/time_source.h"
#include "lugh/apps/apps.h"
#include "lugh/audit/audit_log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/core/secure_bytes.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/image.h"

namespace lugh::scopes {

// The scopes one group grants its members, and the version of that record, for the API's
// ETags: zero when the group has never been granted anything.
using Granted = directory::Granted;

// Which group grants which scopes, one record per group in the directory's space, as every node holds it
// (TODO/2026-11-04-oauth.md, "Grants: groups hold scopes"; TODO/2026-12-25-p84-access.md). A principal's effective
// scopes are the union over its groups, read when they are needed, so taking someone out
// of a group takes effect at the next read. There is no grant to a person alone: a group
// of one does that. Removing a group removes its grant in the same commit (Directory::remove_group), and genesis writes the first
// (Directory::begin).
//
// Two nodes that change one grant apart both have their way with each scope they touched; a scope withdrawn on either stays
// withdrawn. The reads and the changes answer as Directory's do.
//
// Every operation takes Dannan's shape (core/completion.h). Made with std::make_shared.
class Grants : public std::enable_shared_from_this<Grants> {
 public:
  // A group grants at most this many.
  static constexpr std::size_t kMostScopes = 256;

  // `changes` is over the same follower.
  Grants(std::shared_ptr<directory::Changes> changes, std::shared_ptr<directory::Follower> follower, const dannan::contract::WallClock& wall,
         std::shared_ptr<apps::Apps> apps);

  // not_found when there is no such group.
  void group(std::string group_id, Deadline deadline, Executor executor, Done<Outcome<Granted>> done) const;

  // Replaces the group's set with `scopes`, each checked by grantable(), an application's
  // only once an api with its prefix is registered; sorted and each once. `expected` is the version last read (zero for a group never granted anything);
  // conflict when it is not current; without one, made against the version just read. The set it is already writes nothing.
  void group_set(audit::Actor actor, std::string group_id, std::vector<std::string> scopes, std::optional<std::uint64_t> expected, Deadline deadline,
                 Executor executor, Done<Outcome<Granted>> done);

  // Every scope the user's groups grant, sorted, each once. Empty for a user in no group,
  // or one who does not exist.
  void effective(std::string user_id, Deadline deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const;

  // A list of scopes as the sealed store holds it, for the consents that are still there.
  static SecureBuffer encode(const std::vector<std::string>& scopes);
  static std::optional<std::vector<std::string>> decode(std::span<const unsigned char> value);

 private:
  std::shared_ptr<directory::Changes> _changes;
  std::shared_ptr<directory::Follower> _follower;
  const dannan::contract::WallClock& _wall;
  std::shared_ptr<apps::Apps> _apps;
};

}  // namespace lugh::scopes
