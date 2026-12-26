//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "dannan/contract/time_source.h"
#include "dannan/status/log.h"
#include "lugh/audit/audit_log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/decided.h"
#include "lugh/directory/follower.h"

namespace lugh::directory {

// How many a pass numbered.
struct Numbered {
  std::size_t users = 0;
  std::size_t groups = 0;
};

// uidNumber and gidNumber, each from a range of its own (TODO/2026-12-26-cluster-model.md, "Numbers"). A record is made without one
// and has it once the cluster has decided which: decided once for each record, so that nodes numbering one record together give it
// one number, and that number never changes and is never another's.
//
// Every node has one, and any of them may number any record. Made with std::make_shared; safe from any number of threads.
// `decided` and the clock outlive it.
class PosixNumbers : public std::enable_shared_from_this<PosixNumbers> {
 public:
  struct Range {
    std::uint32_t first = 0;
    std::uint32_t last = 0;
  };
  // What a pass did, and what stopped it, if anything did: `refused` when a range is used up, `unavailable` without a majority.
  struct Pass {
    Numbered numbered;
    Outcome<> outcome = Outcome<>::success();
  };

  PosixNumbers(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower, Decided& decided,
               const dannan::contract::WallClock& wall, Range users, Range groups);

  // Every person and group without a number given one, in the order they were made. A range used up stops its own kind, and
  // anything else the pass; those done stay done. `deadline` is for each step.
  void give(audit::Actor actor, Deadline deadline, Executor executor, Done<Pass> done);

 private:
  using Then = std::function<void(Outcome<>)>;
  struct Kind;
  // One pass. Each step's `kind` is one of its two.
  struct Run;
  using RunPtr = std::shared_ptr<Run>;

  void _give_kind(RunPtr run, const Kind& kind, Then then);
  void _number(RunPtr run, const Kind& kind, std::string id, Then then);
  // The next number of the range, for `id`, unless the last one given was already for it. `stands` is what the counter has.
  void _count(RunPtr run, const Kind& kind, std::string id, std::optional<std::string> stands, int tries, Then then);
  // `number` for the record for good, or the one it has already.
  void _decide(RunPtr run, const Kind& kind, std::string id, std::uint32_t number, Then then);
  void _write(RunPtr run, const Kind& kind, std::string id, std::uint32_t number, Then then);

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<Changes> _changes;
  std::shared_ptr<Follower> _follower;
  Decided& _decided;
  const dannan::contract::WallClock& _wall;
  Range _users;
  Range _groups;
  // A range used up is said once: only a wider one helps, and that is a new start.
  std::atomic<bool> _users_said{false};
  std::atomic<bool> _groups_said{false};
};

}  // namespace lugh::directory
