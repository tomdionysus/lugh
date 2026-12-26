//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>

#include "dannan/contract/thread_safety.h"
#include "dannan/contract/time_source.h"
#include "lugh/core/completion.h"
#include "lugh/core/outcome.h"

namespace lugh {

// Runs passes of work that settles what it can and leaves the rest: at once when told of news, one at a time, and again after
// longer and longer waits while anything is left. Made with std::make_shared; safe from any number of threads.
class Passes : public std::enable_shared_from_this<Passes> {
 public:
  // Told whether anything is left for another pass.
  using Rested = std::function<void(bool left)>;
  // One pass. It answers once, and never before it returns.
  using Pass = std::function<void(Rested)>;

  static constexpr std::chrono::milliseconds kFirstWait = std::chrono::seconds(1);
  static constexpr std::chrono::milliseconds kLongestWait = std::chrono::seconds(30);

  static constexpr Deadline kPassDeadline = std::chrono::seconds(30);

  Passes(dannan::contract::Schedule schedule, Pass pass) : _schedule(std::move(schedule)), _pass(std::move(pass)) {}

  // There may be something to do: at the start, and at any news.
  void wake() {
    {
      dannan::contract::Lock lock(_mutex);
      if (_stopped) return;
      _wait = kFirstWait;
      if (_running) {
        _again = true;
        return;
      }
      _running = true;
      ++_alarm;
    }
    _run();
  }

  // A pass under way ends without another.
  void stop() {
    dannan::contract::Lock lock(_mutex);
    _stopped = true;
  }

 private:
  void _run() {
    _pass([self = shared_from_this()](bool left) { self->_rested(left); });
  }

  void _rested(bool left) {
    std::chrono::milliseconds wait{};
    std::uint64_t alarm = 0;
    bool again = false;
    {
      dannan::contract::Lock lock(_mutex);
      again = std::exchange(_again, false) && !_stopped;
      if (!again) {
        _running = false;
        if (_stopped || !left) return;
        wait = _wait;
        _wait = std::min(_wait * 2, kLongestWait);
        alarm = ++_alarm;
      }
    }
    if (again) return _run();
    _schedule(wait, [weak = weak_from_this(), alarm] {
      if (const auto self = weak.lock()) self->_ring(alarm);
    });
  }

  void _ring(std::uint64_t alarm) {
    {
      dannan::contract::Lock lock(_mutex);
      if (_stopped || _running || alarm != _alarm) return;
      _running = true;
    }
    _run();
  }

  const dannan::contract::Schedule _schedule;
  const Pass _pass;

  dannan::contract::Mutex _mutex;
  bool _running DANNAN_GUARDED_BY(_mutex) = false;
  bool _again DANNAN_GUARDED_BY(_mutex) = false;
  bool _stopped DANNAN_GUARDED_BY(_mutex) = false;
  std::chrono::milliseconds _wait DANNAN_GUARDED_BY(_mutex){};
  // The wait that counts: one set before the last news does nothing when it ends.
  std::uint64_t _alarm DANNAN_GUARDED_BY(_mutex) = 0;
};

// Passes over whatever settles in passes: `worker->settle` answers how many things it left, and one that failed left some.
template <typename Worker>
std::shared_ptr<Passes> passes_over(std::shared_ptr<Worker> worker, Executor executor, dannan::contract::Schedule schedule) {
  return std::make_shared<Passes>(std::move(schedule), [worker = std::move(worker), executor = std::move(executor)](Passes::Rested rested) {
    worker->settle(Passes::kPassDeadline, executor, [rested = std::move(rested)](Outcome<std::size_t> left) { rested(!left.ok() || left.value != 0); });
  });
}

}  // namespace lugh
