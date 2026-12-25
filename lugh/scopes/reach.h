//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "lugh/apps/apps.h"
#include "lugh/audit/audit_log.h"
#include "lugh/authn/factors.h"
#include "lugh/core/async_mutex.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/directory/follower.h"

namespace lugh::scopes {

// Whether a caller may change what holds scopes. Whoever changes a group, a person's account or
// credentials, or a client can come to hold all it holds, so the caller must hold that already.
// A caller who may set which group grants what (lugh:policies.write) can give themselves
// anything, and is refused only what would leave nobody who can.
//
// A check and its write are not one commit, so they are kept together by a turn:
// every write to the directory, the grants and the applications that can change an answer here is
// made while holding one, and one is held at a time. A write that passes its deadline may land after its turn.
// A turn is this node's own: each question is judged by one view of the directory, as this node holds it, and two nodes
// may each allow what they would not have allowed together.
//
// Made with std::make_shared, once, in the composition root.
class Reach : public std::enable_shared_from_this<Reach> {
 public:
  // Who asks, with what they hold.
  struct Asking {
    audit::Actor actor;
    std::vector<std::string> scopes;
  };

  // What is about to change. Something named here that does not exist holds nothing: the write
  // itself says it is not there.
  struct Change {
    std::vector<std::string> groups;
    std::vector<std::string> people;
    std::vector<std::string> clients;
    // Scopes the request itself would give.
    std::vector<std::string> scopes;

    // Whether the change takes from a person what a group grants them now: the person can no
    // longer sign in, the membership ends, or the group goes or grants it no longer. Unset for a
    // change that takes nothing away.
    std::function<bool(const std::string& group_id, const std::string& user_id)> takes;

    // The factor being removed, by its id; empty for none.
    std::string factor;
  };

  // The right to make the change, until the last copy goes.
  class Held {
   public:
    Held(std::shared_ptr<Reach> reach, AsyncMutex::Guard guard) : _reach(std::move(reach)), _guard(std::move(guard)) {}

   private:
    // The guard goes first: the lock is the Reach's.
    std::shared_ptr<Reach> _reach;
    AsyncMutex::Guard _guard;
  };
  using Turn = std::shared_ptr<Held>;

  struct Answer {
    enum class Kind { allowed, lacking, undecided };
    Kind kind = Kind::undecided;
    // Why not: `refused` for the last administrator, otherwise what could not be read. For
    // `lacking` the message is all the caller is told, and names no scope.
    Outcome<> why;
    Turn turn;
  };

  Reach(std::shared_ptr<directory::Follower> follower, std::shared_ptr<apps::Apps> apps, std::shared_ptr<authn::Factors> factors,
        std::shared_ptr<audit::AuditLog> audit);

  void ask(Asking asking, Change change, Deadline deadline, Executor executor, Done<Answer> done);

  // For shutdown, once nothing runs the executors any more (core/async_mutex.h).
  void abandon_waiters() { _one_at_a_time.abandon(); }

 private:
  struct Asked;

  void _compare(std::shared_ptr<Asked> asked);
  void _last_administrator(std::shared_ptr<Asked> asked);

  std::shared_ptr<directory::Follower> _follower;
  std::shared_ptr<apps::Apps> _apps;
  std::shared_ptr<authn::Factors> _factors;
  std::shared_ptr<audit::AuditLog> _audit;
  AsyncMutex _one_at_a_time;
};

}  // namespace lugh::scopes
