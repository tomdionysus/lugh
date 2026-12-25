//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <atomic>
#include <cstddef>
#include <deque>
#include <functional>
#include <optional>
#include <utility>

#include "dannan/contract/thread_safety.h"
#include "lugh/core/completion.h"
#include "lugh/directory/turn.h"

// One turn among everyone who is given this object, as the cluster's lease is among nodes: whoever asks while another has it
// waits. Held back while `holding`, until release().
class SharedTurn final : public lugh::directory::Turn {
 public:
  void take(lugh::Deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<>> done) override {
    ++asked;
    if (const auto fault = fail_next.exchange(std::nullopt))
      return lugh::answer_now(executor, std::move(done), lugh::Outcome<>::failure(*fault, "the turn failed as the test asked"));
    dannan::contract::Lock lock(_mutex);
    _waiting.push_back([executor, done = std::move(done)]() mutable { lugh::answer_now(executor, std::move(done), lugh::Outcome<>::success({})); });
    if (!holding) _next();
  }
  void give_back() override {
    dannan::contract::Lock lock(_mutex);
    _taken = false;
    ++given_back;
    if (!holding) _next();
  }

  void release() {
    dannan::contract::Lock lock(_mutex);
    holding = false;
    _next();
  }

  std::atomic<bool> holding = false;
  // The next to ask is answered with this instead.
  std::atomic<std::optional<lugh::Fault>> fail_next;
  std::atomic<std::size_t> asked = 0;
  std::atomic<std::size_t> given_back = 0;

 private:
  void _next() DANNAN_REQUIRES(_mutex) {
    if (_taken || _waiting.empty()) return;
    _taken = true;
    auto next = std::move(_waiting.front());
    _waiting.pop_front();
    next();
  }

  dannan::contract::Mutex _mutex;
  bool _taken DANNAN_GUARDED_BY(_mutex) = false;
  std::deque<std::function<void()>> _waiting DANNAN_GUARDED_BY(_mutex);
};
