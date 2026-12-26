//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "dannan/contract/thread_safety.h"
#include "dannan/contract/time_source.h"
#include "dannan/crypto/ports.h"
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
// Every node has one, any of them may settle any record, and settling one twice does no harm. Made with std::make_shared; safe
// from any number of threads. `decided`, the clock, the entropy and the executor outlive it.
class Claimant : public std::enable_shared_from_this<Claimant> {
 public:
  // Without `numbers`, no POSIX numbers are given.
  Claimant(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower, Decided& decided,
           const dannan::contract::WallClock& wall, dannan::crypto::Entropy& entropy, Executor executor, dannan::contract::Schedule schedule,
           std::shared_ptr<PosixNumbers> numbers = nullptr);

  // There may be something to settle: at the start, when the directory has changed, and when this node becomes able to decide.
  // Passes follow, one at a time, until nothing is left; while something is and no news comes, after longer and longer waits.
  void wake();
  // A pass under way ends without another.
  void stop();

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

  // A claim as the cluster has it.
  struct Standing {
    std::string id;
    Holding holding;
    std::string text;
  };
  // What a record has now in place of a claim that was to be written into it.
  enum class Kept { yes, leaving, given_up, no_record };
  // A removed api counts as live: its prefix is never given again.
  enum class Presence { absent, removed, live };
  struct Seen {
    Presence presence = Presence::absent;
    Claimed claimed;
  };

  void _pass();
  void _passed(const Outcome<std::size_t>& left);
  void _ring(std::uint64_t alarm);

  // The numbers, and then whether any wait for the next pass.
  void _give_numbers(Deadline deadline, Executor executor, std::function<void(bool wait)> then);
  void _settle(MatterPtr matter, Then then);
  // Each claim in `claimed.leaving()` out of the cluster's hands, then out of the record's.
  void _finish_leaving(MatterPtr matter, const Claimed& claimed, Then then);
  void _claim(MatterPtr matter, std::string value, Then then);
  // `standing` is there already, for this record or another.
  void _answer_standing(MatterPtr matter, Standing standing, Then then);
  void _replace(MatterPtr matter, Standing standing, Then then);
  void _begin_leaving(MatterPtr matter, Then then);

  void _hold(MatterPtr matter, Holding holding, std::function<void(Outcome<Kept>)> then);
  // Another record has the value. This one goes back to one it kept that no other asks for, and is without one when there is none.
  void _lose(MatterPtr matter, std::string value, Then then);
  // `other` holds the claim and has another value now, perhaps undecided: it lets go of it for the record of `matter`, which asks.
  void _let_go(MatterPtr other, MatterPtr matter, Standing standing, Then then);

  // What is done to a claimed value, given the directory as it is read there.
  using Apply = std::function<void(Claimed&, Stamp, const Image&)>;
  // The record at the newest head here.
  void _look(MatterPtr matter, std::function<void(Outcome<Seen>)> then);
  // What `apply` does to a live record's claimed value, written when it changes it. A loss is audited, and nothing else is.
  void _edit(MatterPtr matter, Apply apply, std::function<void(Outcome<Seen>)> then);

  static MatterPtr _matter_of(const Matter& like, const std::string& id);
  std::string _new_mark() const;

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<Changes> _changes;
  std::shared_ptr<Follower> _follower;
  Decided& _decided;
  const dannan::contract::WallClock& _wall;
  dannan::crypto::Entropy& _entropy;
  Executor _executor;
  dannan::contract::Schedule _schedule;
  std::shared_ptr<PosixNumbers> _numbers;

  dannan::contract::Mutex _mutex;
  bool _running DANNAN_GUARDED_BY(_mutex) = false;
  bool _again DANNAN_GUARDED_BY(_mutex) = false;
  bool _stopped DANNAN_GUARDED_BY(_mutex) = false;
  std::chrono::milliseconds _wait DANNAN_GUARDED_BY(_mutex){};
  // The wait that counts: one set before the last news does nothing when it ends.
  std::uint64_t _alarm DANNAN_GUARDED_BY(_mutex) = 0;
};

}  // namespace lugh::directory
