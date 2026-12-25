//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/directory/space.h"
#include "lugh/directory/turn.h"

namespace lugh::directory {

// uidNumber and gidNumber (TODO/2026-11-04-ldap.md, "POSIX numbers"): each range a counter in the directory's space, moved on only
// by the node whose turn it is, so two creations cannot share a number and one given out is never given again, whatever becomes of
// who had it. One turn serves everything then waiting on this node, in one commit. Safe from any number of threads; made with
// std::make_shared. What it asks is answered on its own `executor`, since it asks for more callers than one.
class PosixNumbers : public std::enable_shared_from_this<PosixNumbers> {
 public:
  struct Range {
    std::uint32_t first = 0;
    std::uint32_t last = 0;
  };

  PosixNumbers(Space& space, std::shared_ptr<Turn> turn, Executor executor, Range users, Range groups);

  // The next number; refused once the range is used up.
  void next_user(Executor executor, Done<Outcome<std::uint32_t>> done);
  void next_group(Executor executor, Done<Outcome<std::uint32_t>> done);

 private:
  struct Asked {
    bool for_user = false;
    Executor executor;
    Done<Outcome<std::uint32_t>> done;
  };
  struct Batch;

  void _ask(Asked asked);
  void _take_turn();
  // Reads both counters, gives everyone in the batch a number, and commits.
  void _count(std::shared_ptr<Batch> batch, int tries);
  void _give(std::shared_ptr<Batch> batch, int tries);
  void _end(std::shared_ptr<Batch> batch);
  std::vector<Asked> _all_waiting();

  Space& _space;
  std::shared_ptr<Turn> _turn;
  Executor _executor;
  Range _users;
  Range _groups;

  dannan::contract::Mutex _mutex;
  // Whether a turn is being taken or served.
  bool _running DANNAN_GUARDED_BY(_mutex) = false;
  std::vector<Asked> _waiting DANNAN_GUARDED_BY(_mutex);
};

}  // namespace lugh::directory
