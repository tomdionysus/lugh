//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <memory>
#include <string>

#include "dagda/context.h"
#include "dannan/contract/thread_safety.h"
#include "dannan/identity/node_id.h"
#include "dannan/status/log.h"
#include "lugh/directory/entrance.h"
#include "lugh/directory/turn.h"

namespace lugh::directory {

// A turn on Dagda's lease `scope`/`name`, asked for again while another node has it.
//
// Dagda answers "held" to anyone on the node that holds a lease, so one that this node holds and nothing here uses (it stopped
// in its turn, or a take or a release landed after its answer) would keep every node out for ever. It is looked for from
// start() on, every few seconds, and given back. For the same reason a turn is never begun on a lease found already held: a
// release of it may still be on its way.
//
// One take at a time, as Turn's one user asks. Safe from any number of threads; made with std::make_shared. The node and the
// executor outlive it, and stop() comes before the node's.
class LeaseTurn final : public Turn, public std::enable_shared_from_this<LeaseTurn> {
 public:
  LeaseTurn(std::shared_ptr<dannan::status::LogSink> log, dagda::Context& dagda, dannan::identity::NodeId self, std::string scope, std::string name,
            Executor executor, dannan::contract::Schedule schedule);

  void start();
  // Whoever waits is answered, and nothing here calls the node again. A lease held now is given back by the next start.
  void stop();

  void take(Deadline deadline, Executor executor, Done<Outcome<>> done) override;
  void give_back() override;

 private:
  enum class State { idle, asking, mine, giving_back };

  // Whether a take still waits for its answer.
  bool _wanted() const DANNAN_REQUIRES(_mutex);
  void _ask();
  void _asked(dagda::lease::Acquisition got);
  void _ask_again();
  void _release(dagda::lease::Lease lease);
  void _given_back();
  // The waiting take was answered without the turn.
  void _missed();
  void _sweep();
  // Runs `step` after a wait, unless stopped by then.
  void _later(std::chrono::milliseconds after, std::function<void(LeaseTurn&)> step);

  dannan::status::ScopedLogger _logger;
  dagda::Context& _dagda;
  const dannan::identity::NodeId _self;
  const std::string _scope;
  const std::string _name;
  Executor _executor;
  dannan::contract::Schedule _schedule;
  Entrance _entrance;

  mutable dannan::contract::Mutex _mutex;
  State _state DANNAN_GUARDED_BY(_mutex) = State::idle;
  bool _stopped DANNAN_GUARDED_BY(_mutex) = false;
  // The lease while the state is `mine`.
  dagda::lease::Lease _lease DANNAN_GUARDED_BY(_mutex);
  std::shared_ptr<Completion<Outcome<>>> _waiter DANNAN_GUARDED_BY(_mutex);
};

}  // namespace lugh::directory
