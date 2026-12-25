//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <condition_variable>
#include <cstddef>
#include <utility>

#include "dannan/contract/thread_safety.h"

namespace lugh::directory {

// Lets calls into something that will stop, until it is closed. No lock is held across a call: Dagda's unwatch waits for a
// notice running elsewhere, and that notice makes calls of its own. Safe from any number of threads.
class Entrance {
 public:
  // Runs `call`, unless closed. Returns whether it ran.
  template <typename Call>
  bool enter(Call&& call) {
    {
      dannan::contract::Lock lock(_mutex);
      if (_closed) return false;
      ++_inside;
    }
    const Leaving leaving{*this};
    std::forward<Call>(call)();
    return true;
  }
  // Returns once nobody is inside; nobody enters again. Never called from inside.
  void close() {
    dannan::contract::Lock lock(_mutex);
    _closed = true;
    while (_inside > 0) _left.wait(lock.native());
  }

 private:
  struct Leaving {
    Entrance& entrance;
    ~Leaving() { entrance._leave(); }
  };
  void _leave() {
    dannan::contract::Lock lock(_mutex);
    if (--_inside == 0) _left.notify_all();
  }

  dannan::contract::Mutex _mutex;
  std::condition_variable _left;
  std::size_t _inside DANNAN_GUARDED_BY(_mutex) = 0;
  bool _closed DANNAN_GUARDED_BY(_mutex) = false;
};

}  // namespace lugh::directory
