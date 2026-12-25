//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <functional>
#include <utility>
#include <vector>

#include "dannan/contract/thread_safety.h"
#include "lugh/directory/space.h"

// A space whose node asks it nothing until release(): the two calls that found a space nobody has, `newest` and `caught_up`, wait
// there, so that a test says what the other nodes have done by the time they are made. Every other call goes straight on.
class HeldSpace : public lugh::directory::Space {
 public:
  HeldSpace(lugh::directory::Space& space, bool held) : _space(space), _held(held) {}

  void release() {
    std::vector<std::function<void()>> waiting;
    {
      dannan::contract::Lock lock(_mutex);
      _held = false;
      waiting.swap(_waiting);
    }
    for (auto& ask : waiting) ask();
  }
  // How many wait for release() to be told whether they are caught up: a change that takes a name is one.
  std::size_t asking_caught_up() const {
    dannan::contract::Lock lock(_mutex);
    return _held ? _asking_caught_up : 0;
  }

  void newest(lugh::Deadline deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<lugh::directory::Head>> done) override {
    _ask(false, [this, deadline, executor, done] { _space.newest(deadline, executor, done); });
  }
  void caught_up(lugh::Deadline deadline, lugh::Executor executor, lugh::Done<lugh::Outcome<lugh::directory::Head>> done) override {
    _ask(true, [this, deadline, executor, done] { _space.caught_up(deadline, executor, done); });
  }
  void list(lugh::directory::Head at, std::optional<std::string> after, lugh::Deadline deadline, lugh::Executor executor,
            lugh::Done<lugh::Outcome<lugh::directory::Page>> done) override {
    _space.list(std::move(at), std::move(after), deadline, std::move(executor), std::move(done));
  }
  void changed(lugh::directory::Head from, lugh::directory::Head to, std::optional<std::string> after, lugh::Deadline deadline, lugh::Executor executor,
               lugh::Done<lugh::Outcome<lugh::directory::Page>> done) override {
    _space.changed(std::move(from), std::move(to), std::move(after), deadline, std::move(executor), std::move(done));
  }
  void read(lugh::directory::Head at, std::string key, lugh::Deadline deadline, lugh::Executor executor,
            lugh::Done<lugh::Outcome<lugh::directory::Stored>> done) override {
    _space.read(std::move(at), std::move(key), deadline, std::move(executor), std::move(done));
  }
  void commit(std::vector<lugh::directory::Write> writes, lugh::Deadline deadline, lugh::Executor executor,
              lugh::Done<lugh::Outcome<lugh::directory::Committed>> done) override {
    _space.commit(std::move(writes), deadline, std::move(executor), std::move(done));
  }
  std::uint64_t watch(lugh::Executor executor, std::function<void()> notice) override { return _space.watch(std::move(executor), std::move(notice)); }
  void unwatch(std::uint64_t watch) override { _space.unwatch(watch); }

 private:
  void _ask(bool caught_up, std::function<void()> ask) {
    {
      dannan::contract::Lock lock(_mutex);
      if (_held) {
        if (caught_up) ++_asking_caught_up;
        _waiting.push_back(std::move(ask));
        return;
      }
    }
    ask();
  }

  lugh::directory::Space& _space;
  mutable dannan::contract::Mutex _mutex;
  bool _held DANNAN_GUARDED_BY(_mutex);
  std::size_t _asking_caught_up DANNAN_GUARDED_BY(_mutex) = 0;
  std::vector<std::function<void()>> _waiting DANNAN_GUARDED_BY(_mutex);
};
