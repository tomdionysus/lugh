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
#include <vector>

#include "dannan/contract/time_source.h"
#include "lugh/audit/audit_log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/directory.h"
#include "lugh/directory/space.h"

namespace lugh::oauth {

// What a person has let a third-party application have, so they are asked once (docs/
// architecture.md, "Rules": first-party applications skip consent). One record per person and application in the directory's
// space, as every node holds it, and read there when it is asked for: the directory's view leaves them out, so one that cannot be
// read stops one person at one application. Consents given on two nodes apart both stand.
//
// Made with std::make_shared.
class Consents : public directory::Dependent, public std::enable_shared_from_this<Consents> {
 public:
  // `changes` is over the same space, which outlives this.
  Consents(std::shared_ptr<directory::Changes> changes, directory::Space& space, const dannan::contract::WallClock& wall);

  // The scopes consented to, in order; empty when none ever were.
  void scopes(std::string user_id, std::string client_id, Deadline deadline, Executor executor, Done<Outcome<std::vector<std::string>>> done) const;

  // Adds `scopes` to what the person has consented to for the client; not_found when there is no such person. What they had consented
  // to already writes nothing. Answers as Directory's changes do, whether or not most of the other nodes are heard.
  void grant(audit::Actor actor, std::string user_id, std::string client_id, std::vector<std::string> scopes, Deadline deadline, Executor executor,
             Done<Outcome<>> done);

  // All that the person consented to, once they are removed.
  void forget(audit::Actor actor, std::string user_id, Deadline deadline, Executor executor, Done<Status> done) override;

 private:
  using Keys = std::shared_ptr<std::vector<std::string>>;

  // The keys of the person's consents at `at`, from `after` on, added to `keys`.
  void _list(directory::Head at, std::string user_id, std::string after, Keys keys, Deadline deadline, Executor executor, Done<Outcome<>> done) const;

  std::shared_ptr<directory::Changes> _changes;
  directory::Space& _space;
  const dannan::contract::WallClock& _wall;
};

}  // namespace lugh::oauth
