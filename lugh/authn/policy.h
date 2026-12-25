//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "dannan/contract/time_source.h"
#include "lugh/audit/audit_log.h"
#include "lugh/authn/assurance.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/follower.h"

namespace lugh::authn {

// The level each person must reach, set globally and per group, the strictest winning, in the
// directory's space as every node holds it (TODO/2026-12-25-p84-access.md). With nothing set, `mfa`
// for everyone (architecture.md, open question 9). Two nodes that change one level apart leave the stricter.
//
// Every operation takes Dannan's shape (core/completion.h). A read answers from this node's view, and never with
// a default when that cannot be read. Setting the level it has already writes nothing. Made with std::make_shared.
class Policies : public std::enable_shared_from_this<Policies> {
 public:
  static constexpr Assurance kDefault = Assurance::mfa;

  // `changes` is over the same follower.
  Policies(std::shared_ptr<directory::Changes> changes, std::shared_ptr<directory::Follower> follower, const dannan::contract::WallClock& wall);

  void global(Deadline deadline, Executor executor, Done<Outcome<Assurance>> done) const;
  void global_set(audit::Actor actor, Assurance level, Deadline deadline, Executor executor, Done<Outcome<>> done);

  // nothing when the group sets nothing of its own, or is not there.
  void group(std::string group_id, Deadline deadline, Executor executor, Done<Outcome<std::optional<Assurance>>> done) const;
  // not_found when there is no such group. The group's removal removes its level (Directory::remove_group).
  void group_set(audit::Actor actor, std::string group_id, std::optional<Assurance> level, Deadline deadline, Executor executor, Done<Outcome<>> done);

  // The strictest of the global level and each of the user's groups', all of one view.
  void required(std::string user_id, Deadline deadline, Executor executor, Done<Outcome<Assurance>> done) const;

 private:
  // The level at `key`, set; judged with the group whose it is, if it is a group's.
  void _set(audit::Actor actor, std::string key, std::optional<std::string> group_id, std::optional<Assurance> level, Deadline deadline, Executor executor,
            Done<Outcome<>> done);

  std::shared_ptr<directory::Changes> _changes;
  std::shared_ptr<directory::Follower> _follower;
  const dannan::contract::WallClock& _wall;
};

}  // namespace lugh::authn
