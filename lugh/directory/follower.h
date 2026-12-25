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

#include "dannan/contract/thread_safety.h"
#include "dannan/status/log.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"
#include "lugh/directory/image.h"
#include "lugh/directory/space.h"

namespace lugh::directory {

// Keeps this node's image of the directory at the newest head of its space: loaded whole once, then moved by what
// changed. A notice only says that there is something to do; every advance goes from where the image is to the newest head, so
// notices that run together lose nothing. One advance runs at a time.
//
// Safe from any number of threads; made with std::make_shared. The space and the executor outlive it.
class Follower : public std::enable_shared_from_this<Follower> {
 public:
  using View = std::shared_ptr<const Image>;

  // `schedule` is the node's injected time: it runs the deadlines and the wait before a failed advance is tried again.
  Follower(std::shared_ptr<dannan::status::LogSink> log, Space& space, Executor executor, dannan::contract::Schedule schedule);

  // `changed` runs on the executor after each change of what current() answers. Before start().
  void on_change(std::function<void()> changed);
  // Watches the space and loads. Once, before anything is served.
  void start();
  // Watches no more. An advance under way ends without another; whoever waits is answered.
  void stop();

  // The image as it stands, which does not change under its reader. `unavailable` until the first load has finished, and
  // `failed` while the newest head holds something this node cannot read: never taken for absence. Waits on nothing.
  Outcome<View> current() const;
  // The image once it covers everything this node's space held at the call: a write's answer waits for it.
  void covered(Deadline deadline, Executor executor, Done<Outcome<View>> done);

 private:
  using Waiter = std::shared_ptr<Completion<Outcome<View>>>;
  struct Advance;

  // Begins an advance, or has the one running followed by another. `waiter` may be null.
  void _advance(Waiter waiter);
  void _find_newest();
  void _move_to(Head head);
  void _load(Head head);
  void _next_page(std::shared_ptr<Advance> advance, std::optional<std::string> after);
  void _take(std::shared_ptr<Advance> advance, Outcome<Page> page);
  void _publish(std::shared_ptr<Advance> advance);
  // Ends the advance: its waiters answered, and the next begun when one was asked for.
  void _end(Outcome<View> outcome, bool try_again);
  void _try_later();

  dannan::status::ScopedLogger _logger;
  Space& _space;
  Executor _executor;
  dannan::contract::Schedule _schedule;
  // Set before start(), and not after.
  std::function<void()> _changed = [] {};

  mutable dannan::contract::Mutex _mutex;
  View _view DANNAN_GUARDED_BY(_mutex);
  Head _at DANNAN_GUARDED_BY(_mutex);
  // Why the newest head cannot be served; empty when it can.
  std::string _unreadable DANNAN_GUARDED_BY(_mutex);
  bool _running DANNAN_GUARDED_BY(_mutex) = false;
  bool _again DANNAN_GUARDED_BY(_mutex) = false;
  bool _trying_later DANNAN_GUARDED_BY(_mutex) = false;
  bool _stopped DANNAN_GUARDED_BY(_mutex) = false;
  std::optional<std::uint64_t> _watch DANNAN_GUARDED_BY(_mutex);
  // Those the running advance answers, and those who asked after it began.
  std::vector<Waiter> _waiting DANNAN_GUARDED_BY(_mutex);
  std::vector<Waiter> _next DANNAN_GUARDED_BY(_mutex);
};

}  // namespace lugh::directory
