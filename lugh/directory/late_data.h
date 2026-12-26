//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"

namespace lugh::directory {

// What a node brought that the cluster would not merge unasked, in batches that wait on that node until they are answered
// (TODO/2026-12-26-cluster-model.md, "Late data"). A batch outlives a restart, and nothing here waits for another node.
//
// Every operation takes Dannan's shape (core/completion.h). Safe from any number of threads.
class LateData {
 public:
  enum class Why : std::uint8_t {
    // The cluster may have removed these keys and forgotten that it did.
    below_frontier,
    // The space ended before the cluster saw them.
    after_end,
    // A member that had been away, or had left, brought them.
    brought,
    // Nothing is known of the domain they are of.
    no_entry,
    // They were written under settings that did not stand.
    options_differ,
  };

  struct Batch {
    std::uint64_t token = 0;
    Why why = Why::brought;
    // The space's name in Lugh's domain; empty for what is not one space's, or not Lugh's.
    std::string space;
  };

  // What the cluster knows of a brought write.
  enum class Standing : std::uint8_t {
    // It holds the same.
    held,
    unseen,
    seen_and_removed,
    // Removed and forgotten, or never seen: it cannot be told.
    below_frontier,
  };

  struct Key {
    std::string key;
    // Whether what was brought is the key's removal.
    bool removal = false;
  };
  struct Page {
    // In order.
    std::vector<Key> keys;
    // What to ask for the next page after; empty at the end.
    std::string next;
  };

  struct Kept {
    // Whether the space has the write now, at its own stamp, beside or under whatever else was written there.
    bool merged = false;
    Standing standing = Standing::held;
  };

  virtual ~LateData() = default;

  virtual std::vector<Batch> pending() const = 0;
  // At most `most` of a batch's keys, from after `after`.
  virtual void keys(std::uint64_t token, std::string after, std::size_t most, Deadline deadline, Executor executor, Done<Outcome<Page>> done) = 0;
  // Merges one key as it was written. A removal the cluster saw stands, and one below the frontier is merged only with
  // `below_frontier_too`. Keeping a key twice is keeping it once.
  virtual void keep(std::uint64_t token, std::string key, bool below_frontier_too, Deadline deadline, Executor executor, Done<Outcome<Kept>> done) = 0;
  // Everything wanted from the batch has been kept: it goes.
  virtual void taken(std::uint64_t token, Deadline deadline, Executor executor, Done<Outcome<>> done) = 0;
};

}  // namespace lugh::directory
