//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "dagda/context.h"
#include "dannan/status/readiness.h"
#include "lugh/directory/follower.h"

namespace lugh::directory {

// Whether this node may be sent traffic, as far as the directory goes, and why not.
struct Standing {
  dannan::status::Health health = dannan::status::Health::not_ready;
  std::string reason;
  bool operator==(const Standing&) const = default;
};

// `report` is the last word on whether this node has what the others have: none before the first.
Standing standing_of(const std::optional<dagda::CaughtUp>& report, const Outcome<Follower::View>& view);

// Says where the directory stands on this node, at the start and each time it changes. For readiness only: what decides whether a name
// may be given out is asked afresh each time (Space::caught_up), never read from here.
//
// Made with std::make_shared. The node and the executor outlive it; stop() comes before the node's.
class Watchkeeper : public std::enable_shared_from_this<Watchkeeper> {
 public:
  // `executor` runs one thing at a time (a strand), and `say` on it.
  Watchkeeper(dagda::Context& dagda, dagda::heads::SpaceId space, std::shared_ptr<Follower> follower, Executor executor, std::function<void(Standing)> say);

  // Before the follower's. Throws when the space cannot be watched.
  void start();
  void stop();

 private:
  void _look();

  dagda::Context& _dagda;
  const dagda::heads::SpaceId _space;
  std::shared_ptr<Follower> _follower;
  Executor _executor;
  std::function<void(Standing)> _say;
  // From start() to stop(), which one thread calls.
  std::optional<std::uint64_t> _watch;
  // Only on the executor.
  std::optional<dagda::CaughtUp> _report;
  std::optional<Standing> _said;
};

}  // namespace lugh::directory
