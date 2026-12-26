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
#include "dannan/crypto/ports.h"
#include "dannan/status/log.h"
#include "lugh/directory/changes.h"
#include "lugh/directory/claimed.h"
#include "lugh/directory/decided.h"
#include "lugh/directory/follower.h"

namespace lugh::directory {

// Settles who has each unique value: asks the cluster for the names and addresses the records want, writes what it answers into
// them, and gives up what they no longer want (TODO/2026-12-26-cluster-model.md, "Settling claims"). A record is made and renamed
// without it, and waits for nobody.
//
// Every node has one, any of them may settle any record, and settling one twice does no harm. Made with std::make_shared; safe
// from any number of threads. `decided`, the clock and the entropy outlive it.
class Claimant : public std::enable_shared_from_this<Claimant> {
 public:
  Claimant(std::shared_ptr<dannan::status::LogSink> log, std::shared_ptr<Changes> changes, std::shared_ptr<Follower> follower, Decided& decided,
           const dannan::contract::WallClock& wall, dannan::crypto::Entropy& entropy);

  // One pass over the records with something to settle. Answers how many still have, for the next pass: those that wait for a
  // majority or for another record, and those that have a step left.
  void settle(Deadline deadline, Executor executor, Done<Outcome<std::size_t>> done);

 private:
  using Then = std::function<void()>;

  // One claimed value of one record, in one pass.
  struct Matter {
    // The record's key, its id, and which value of it: `user`, `email` or `group`, which is what its claims are kept under too.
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
  enum class Presence { absent, removed, live };
  struct Seen {
    Presence presence = Presence::absent;
    Claimed claimed;
  };

  void _settle(MatterPtr matter, Then then);
  // Each claim in `claimed.leaving()` out of the cluster's hands, then out of the record's.
  void _finish_leaving(MatterPtr matter, const Claimed& claimed, Then then);
  void _claim(MatterPtr matter, std::string value, Then then);
  // `standing` is there already, for this record or another.
  void _answer_standing(MatterPtr matter, Standing standing, Then then);
  void _replace(MatterPtr matter, Standing standing, Then then);
  void _begin_leaving(MatterPtr matter, Then then);

  void _hold(MatterPtr matter, Holding holding, std::function<void(Outcome<Kept>)> then);
  void _lose(MatterPtr matter, std::string value, Then then);

  // The record at the newest head here.
  void _look(MatterPtr matter, std::function<void(Outcome<Seen>)> then);
  // What `apply` does to a live record's claimed value, written when it changes it. A loss is audited, and nothing else is.
  void _edit(MatterPtr matter, std::function<void(Claimed&, Stamp)> apply, std::function<void(Outcome<Seen>)> then);

  static MatterPtr _matter_of(const Matter& like, const std::string& id);
  std::string _new_mark() const;

  dannan::status::ScopedLogger _logger;
  std::shared_ptr<Changes> _changes;
  std::shared_ptr<Follower> _follower;
  Decided& _decided;
  const dannan::contract::WallClock& _wall;
  dannan::crypto::Entropy& _entropy;
};

}  // namespace lugh::directory
