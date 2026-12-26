//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#pragma once

#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>

#include "dannan/contract/thread_safety.h"
#include "lugh/directory/decided.h"

// What the cluster agrees on, in memory, one for all the nodes of a test. unreachable_set() stands for a node without a majority;
// lose_next() for an outcome that nobody heard, of a change that was made or was not.
class MemoryDecided final : public lugh::directory::Decided {
 public:
  void change(std::string key, std::optional<std::string> from, std::optional<std::string> to, lugh::Deadline, lugh::Executor executor,
              lugh::Done<Answer> done) override {
    if (before_change) before_change(key);
    dannan::contract::Lock lock(_mutex);
    ++_changes;
    if (_unreachable) return lugh::answer_now(executor, std::move(done), _not_now());
    const auto lost = std::exchange(_lose, std::nullopt);
    if (lost && !*lost) return lugh::answer_now(executor, std::move(done), Answer{});
    const auto now = _at(key);
    if (now != from) return lugh::answer_now(executor, std::move(done), lost ? Answer{} : Answer{Result::declined, now, {}});
    if (to) {
      _values[key] = *to;
    } else {
      _values.erase(key);
    }
    lugh::answer_now(executor, std::move(done), lost ? Answer{} : Answer{Result::done, to, {}});
  }

  void read(std::string key, lugh::Deadline, lugh::Executor executor, lugh::Done<Answer> done) override {
    dannan::contract::Lock lock(_mutex);
    lugh::answer_now(executor, std::move(done), _unreachable ? _not_now() : Answer{Result::done, _at(key), {}});
  }

  // What another node does just before a change to `key` is made. Set while nothing is asked.
  std::function<void(const std::string& key)> before_change;
  // `key` as another node had it decided.
  void put(const std::string& key, const std::string& value) {
    dannan::contract::Lock lock(_mutex);
    _values[key] = value;
  }

  void unreachable_set(bool unreachable) {
    dannan::contract::Lock lock(_mutex);
    _unreachable = unreachable;
  }
  // The next change answers `unknown`, having been carried out or not.
  void lose_next(bool carried_out) {
    dannan::contract::Lock lock(_mutex);
    _lose = carried_out;
  }

  std::optional<std::string> at(const std::string& key) const {
    dannan::contract::Lock lock(_mutex);
    return _at(key);
  }
  std::size_t changes() const {
    dannan::contract::Lock lock(_mutex);
    return _changes;
  }

 private:
  static Answer _not_now() { return {Result::not_now, std::nullopt, "no_majority"}; }
  std::optional<std::string> _at(const std::string& key) const DANNAN_REQUIRES(_mutex) {
    const auto found = _values.find(key);
    return found == _values.end() ? std::nullopt : std::optional<std::string>(found->second);
  }

  mutable dannan::contract::Mutex _mutex;
  std::map<std::string, std::string> _values DANNAN_GUARDED_BY(_mutex);
  std::size_t _changes DANNAN_GUARDED_BY(_mutex) = 0;
  bool _unreachable DANNAN_GUARDED_BY(_mutex) = false;
  std::optional<bool> _lose DANNAN_GUARDED_BY(_mutex);
};
