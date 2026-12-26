//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <functional>
#include <memory>
#include <string>

#include "dannan/contract/time_source.h"
#include "dannan/status/log.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/claimed.h"
#include "lugh/directory/decided.h"
#include "lugh/directory/follower.h"
#include "lugh/directory/posix_numbers.h"

namespace lugh::directory {

// Settles who has each unique value: asks the cluster for the names and addresses the records want, writes what it answers into
// them, and gives up what they no longer want (TODO/2026-12-26-cluster-model.md, "Settling claims"). A record is made and renamed
// without it, and waits for nobody. The POSIX numbers, decided the same way, are given in the same pass, after the names.
//
// Every node has one, any of them may settle any record, and settling one twice does no harm. Passes (core/passes.h) runs it: woken
// at the start, when the directory has changed, and when this node becomes able to decide. Made with std::make_shared; safe from
// any number of threads. `decided` and the clock outlive it.
class Claimant : public std::enable_shared_from_this<Claimant> {
 public:
  // Without `numbers`, no POSIX numbers are given.
  Claimant(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower, Decided& decided,
           const dannan::contract::WallClock& wall, std::shared_ptr<PosixNumbers> numbers = nullptr);

  // One pass over the records with something to settle. Answers how many still have, for the next pass: those that wait for a
  // majority or for another record, and those that have a step left. Numbers that could not be decided now count as one more; a
  // range used up does not, since no later pass would find it otherwise.
  void settle(Deadline deadline, Executor executor, Done<Outcome<std::size_t>> done);

 private:
  using Then = std::function<void()>;

  // One claimed value of one record, in one pass.
  struct Matter {
    // The record's key, its id, and which value of it: `user`, `email`, `group` or `prefix`, which its claims are kept under too.
    std::string key;
    std::string id;
    std::string kind;
    std::function<bool()> over;
    Deadline deadline;
    Executor executor;
  };
  using MatterPtr = std::shared_ptr<const Matter>;

  // A claim as the cluster has it, and as it is written there.
  struct Standing {
    std::string id;
    Holding holding;
    std::string text;
  };
  // A removed api counts as live: its prefix is never given again.
  enum class Presence { absent, removed, live };
  struct Seen {
    Presence presence = Presence::absent;
    Claimed claimed;
  };

  // The numbers, and then whether any wait for the next pass.
  void _give_numbers(Deadline deadline, Executor executor, std::function<void(bool wait)> then);
  void _settle(MatterPtr matter, Then then);
  // Each claim the record has outgrown, out of the cluster's hands and then out of the record's.
  void _give_up(MatterPtr matter, const Claimed& claimed, Then then);
  void _claim(MatterPtr matter, Holding wanted, Then then);
  // `standing` is there already, for this record or another.
  void _answer_standing(MatterPtr matter, Holding wanted, Standing standing, Then then);
  void _replace(MatterPtr matter, Holding wanted, Standing standing, Then then);

  void _hold(MatterPtr matter, Holding holding, Then then);
  // Another record has the value. This one goes back to one it kept that no other asks for, and is without one when there is none.
  void _lose(MatterPtr matter, Holding wanted, Then then);

  // What is done to a claimed value, given the directory as it is read there.
  using Apply = std::function<void(Claimed&, Stamp, const Image&)>;
  // The record at the newest head here.
  void _look(MatterPtr matter, std::function<void(Outcome<Seen>)> then);
  // What `apply` does to a live record's claimed value, written when it changes it. A loss is audited, and nothing else is.
  void _edit(MatterPtr matter, Apply apply, std::function<void(Outcome<Seen>)> then);

  static MatterPtr _matter_of(const Matter& like, const std::string& id);

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<Changes> _changes;
  std::shared_ptr<Follower> _follower;
  Decided& _decided;
  const dannan::contract::WallClock& _wall;
  std::shared_ptr<PosixNumbers> _numbers;
};

}  // namespace lugh::directory
